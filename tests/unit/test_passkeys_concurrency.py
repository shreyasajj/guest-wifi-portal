"""Write isolation (BEGIN IMMEDIATE) with two real connections on two threads against the file database."""

import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager

import pytest
from sqlmodel import Session, select

from app import passkeys as passkeys_module
from app.db import get_engine, immediate, session_scope
from app.models import AccessLevel, PasskeyCredential, PasskeyIdentity, Person, Setting

from ..webauthn_fake import SoftAuthenticator

MAC = "aa:bb:cc:00:00:01"
HOLD = 0.4  # how long the first writer keeps its transaction open


@pytest.fixture
def settings(settings):
    settings.secret_key = "s" * 40
    settings.public_guest_url = "https://wifi.home.example"
    settings.forward_auth_untrusted_networks = "10.0.20.0/24"
    settings.passkey_max_pending = 1
    return settings


@pytest.fixture
def maya(session):
    person = Person(contact_uid="u1", display_name="Maya", access_level=AccessLevel.elevated.value)
    session.add(person)
    session.commit()
    return person


def run_both(first, second, entered: threading.Event):
    """Start `first`; once it is inside its transaction, start `second`. Returns each one's result or
    the exception it raised."""
    with ThreadPoolExecutor(max_workers=2) as pool:
        a = pool.submit(first)
        assert entered.wait(5)
        b = pool.submit(second)
        return tuple(f.exception(10) or f.result() for f in (a, b))


def two_registrations(services, maya):
    svc = services.passkeys
    with session_scope() as s:
        ceremonies = [svc.registration_options(s, maya, binding=f"n{i}", mac=MAC) for i in range(2)]
    responses = [SoftAuthenticator().create(c.options) for c in ceremonies]

    def finish(i):
        with session_scope() as s:
            return svc.finish_registration(
                s,
                maya,
                challenge_id=ceremonies[i].challenge_id,
                binding=f"n{i}",
                response=responses[i],
                name=None,
                ip="10.0.20.50",
                mac=MAC,
                user_agent="x",
            )

    return finish


def slow_first_kind_check(monkeypatch, svc, entered):
    """The first caller of _kind (inside the write transaction) holds it open for HOLD seconds."""
    real = svc._kind
    calls = []

    def kind(*args, **kwargs):
        result = real(*args, **kwargs)
        calls.append(1)
        if len(calls) == 1:
            entered.set()
            time.sleep(HOLD)
        return result

    monkeypatch.setattr(svc, "_kind", kind)


def test_concurrent_registrations_cannot_both_pass_the_pending_limit(services, maya, monkeypatch):
    finish = two_registrations(services, maya)
    entered = threading.Event()
    slow_first_kind_check(monkeypatch, services.passkeys, entered)
    first, second = run_both(lambda: finish(0), lambda: finish(1), entered)
    assert isinstance(first, PasskeyCredential)
    assert isinstance(second, passkeys_module.PasskeyError) and second.reason == "pending_limit"
    with session_scope() as s:
        assert len(s.exec(select(PasskeyCredential)).all()) == 1


def test_without_immediate_the_race_is_real(services, maya, monkeypatch):
    """Control: with a plain deferred transaction both registrations pass the limit, so the test above
    really measures the isolation."""

    @contextmanager
    def deferred(session, *, join=False):
        yield session
        session.commit()

    monkeypatch.setattr(passkeys_module, "immediate", deferred)
    finish = two_registrations(services, maya)
    entered = threading.Event()
    slow_first_kind_check(monkeypatch, services.passkeys, entered)
    first, second = run_both(lambda: finish(0), lambda: finish(1), entered)
    assert isinstance(first, PasskeyCredential) and isinstance(second, PasskeyCredential)


def test_approve_racing_reset_loses_and_changes_nothing(services, maya):
    svc = services.passkeys
    auth = SoftAuthenticator()
    with session_scope() as s:
        ceremony = svc.registration_options(s, maya, binding="n", mac=MAC)
        cred = svc.finish_registration(
            s,
            maya,
            challenge_id=ceremony.challenge_id,
            binding="n",
            response=auth.create(ceremony.options),
            name=None,
            ip=None,
            mac=MAC,
            user_agent=None,
        )
    entered = threading.Event()

    def hold(session, person_uid, *, credential_pk, reason):  # runs inside reset's transaction
        entered.set()
        time.sleep(HOLD)

    svc.on_sessions_revoke = hold

    def reset():
        with session_scope() as s:
            return svc.reset(s, "u1", actor="alice")

    def approve():
        with session_scope() as s:
            return svc.approve(s, cred.id, actor="bob")

    first, second = run_both(reset, approve, entered)
    assert first == 1
    assert isinstance(second, passkeys_module.PasskeyError) and second.reason == "not_pending"
    with session_scope() as s:
        got = s.get(PasskeyCredential, cred.id)
        identity = s.get(PasskeyIdentity, "u1")
        assert got.status == "revoked" and got.revoked_by == "alice" and got.decided_by is None  # never approved
        assert identity.generation == 1 and not identity.established


# ---------------------------------------------------------------- the helper itself


def test_immediate_refuses_an_open_write_transaction(services):
    with Session(get_engine()) as s:
        s.add(Setting(key="a", value="1"))
        s.flush()
        with pytest.raises(RuntimeError), immediate(s):
            pass
        s.rollback()


def test_immediate_rolls_back_on_error(services):
    with Session(get_engine()) as s:
        with pytest.raises(ValueError), immediate(s):
            s.add(Setting(key="a", value="1"))
            s.flush()
            raise ValueError
        assert s.exec(select(Setting)).all() == []


def test_immediate_join_leaves_the_transaction_to_the_caller(services):
    with Session(get_engine()) as s:
        s.add(Setting(key="a", value="1"))
        s.flush()
        with immediate(s, join=True):
            s.add(Setting(key="b", value="2"))
            s.flush()
        s.rollback()
        assert s.exec(select(Setting)).all() == []
        with immediate(s, join=True):  # nothing open: begins and commits itself
            s.add(Setting(key="c", value="3"))
        s.rollback()
        assert [r.key for r in s.exec(select(Setting)).all()] == ["c"]


def test_immediate_takes_the_write_lock_before_reading(services):
    """A second writer waits for the first; it then sees the first's committed row."""
    entered = threading.Event()

    def writer(key, hold):
        with Session(get_engine()) as s:
            with immediate(s):
                seen = len(s.exec(select(Setting)).all())
                if hold:
                    entered.set()
                    time.sleep(HOLD)
                s.add(Setting(key=key, value=str(seen)))
            return seen

    first, second = run_both(lambda: writer("a", True), lambda: writer("b", False), entered)
    assert (first, second) == (0, 1)
