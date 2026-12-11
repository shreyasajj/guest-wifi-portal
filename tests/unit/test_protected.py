"""ProtectedAppService: applications, grants, return paths, transactions, codes, sessions and revocation."""

from __future__ import annotations

import json
import logging
from datetime import timedelta

import pytest
from sqlalchemy import update
from sqlmodel import select

from app.models import (
    AppGrant,
    AppSession,
    AuditLog,
    AuthTransaction,
    Device,
    Event,
    PasskeyCredential,
    PasskeyIdentity,
    Person,
    ProtectedApp,
    utcnow,
)
from app.protected import AppConfigError, SignInError, digest, hostname_of, validate_return_path

from ..conftest import GUEST_IP, GUEST_MAC
from ..passkey_flow import (
    APP_HOST,
    NONCE,
    OTHER_HOST,
    SAM,
    SAM_IP,
    SAM_MAC,
    approved_passkey,
    configure,
    elevated_person,
    make_app,
)
from ..webauthn_fake import SoftAuthenticator

IP = GUEST_IP
MAC = GUEST_MAC


@pytest.fixture
def settings(settings):
    configure(settings)
    return settings


@pytest.fixture
def svc(services):
    return services.protected


@pytest.fixture
async def maya(services, session):
    return await elevated_person(services, session)


@pytest.fixture
def lock(services, session):
    return make_app(services, session)


def events(session, type_):
    session.expire_all()
    return [json.loads(e.payload_json) for e in session.exec(select(Event).where(Event.type == type_)).all()]


def audits(session, action):
    return session.exec(select(AuditLog).where(AuditLog.action == action)).all()


def fresh(session, model, key):
    return session.get(model, key, populate_existing=True)


def signed_in(services, session, app, person, *, mac=MAC, ip=IP, now=None, presented=None):
    """A session through the service API: transaction, stamp + code, redemption."""
    svc = services.protected
    cred = session.exec(
        select(PasskeyCredential).where(
            PasskeyCredential.person_uid == person.contact_uid, PasskeyCredential.status == "approved"
        )
    ).first()
    tx, state = svc.start_transaction(session, app, return_to="/x", person_uid=person.contact_uid, ip=ip, now=now)
    code = svc.authenticate(session, tx.id, app=app, person_uid=person.contact_uid, credential_pk=cred.id, mac=mac, now=now)
    return svc.complete_sign_in(
        session,
        app,
        tx_id=tx.id,
        code=code,
        state=state,
        person_uid=person.contact_uid,
        mac=mac,
        ip=ip,
        user_agent="UA",
        presented_token=presented,
        now=now,
    )


@pytest.fixture
def cred(services, session, maya):
    return approved_passkey(services, session, maya)[0]


# ------------------------------------------------------------------ helpers
@pytest.mark.parametrize(
    "value, expected",
    [
        ("Lock.Home.Example", "lock.home.example"),
        ("lock.home.example:443", "lock.home.example"),
        ("lock.home.example.", "lock.home.example"),
        ("lock.home.example:x", ""),
        ("[::1]:443", ""),
        ("localhost", ""),
        ("", ""),
        (None, ""),
        ("evil.example/path", ""),
    ],
)
def test_hostname_of(value, expected):
    assert hostname_of(value) == expected


def test_digest():
    assert digest("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"


@pytest.mark.parametrize(
    "rt, prefixes, expected",
    [
        ("/x", ["/"], "/x"),
        ("/x?a=1&b=%2F", ["/"], "/x?a=1&b=%2F"),
        ("/app/page?q", ["/app"], "/app/page?q"),
        ("/app", ["/app/"], "/app"),
        ("/apple", ["/app"], "/"),
        ("/other", ["/app", "/b"], "/"),
        ("//evil.example/x", ["/"], "/"),
        ("/%2Fevil.example", ["/"], "/"),
        ("https://evil.example/", ["/"], "/"),
        ("x", ["/"], "/"),
        ("/a\\b", ["/"], "/"),
        ("/a%5Cb", ["/"], "/"),
        ("/a\nb", ["/"], "/"),
        ("/a%0Ab", ["/"], "/"),
        ("/_guest_auth/start", ["/"], "/"),
        ("/_GUEST_AUTH/callback", ["/"], "/"),
        ("/%5Fguest_auth/start", ["/"], "/"),
        ("/" + "a" * 2000, ["/"], "/"),
        ("/" + "a" * 1999, ["/"], "/" + "a" * 1999),
        (None, ["/"], "/"),
        (["/x"], ["/"], "/"),
        ("/app/%2E%2E/admin", ["/app"], "/"),
        ("/x/../_guest_auth/logout", ["/"], "/"),
        ("/%2e%2e/_guest_auth/start", ["/"], "/"),
        ("/%252e%252e/_guest_auth/start", ["/"], "/"),
        ("/%252e%252e/x", ["/"], "/"),
        ("/./x", ["/"], "/"),
        ("/x/.", ["/"], "/"),
        ("/x/..", ["/"], "/"),
        ("/x/.hidden/..x/a.b", ["/"], "/x/.hidden/..x/a.b"),
        ("/files/100%25", ["/"], "/files/100%25"),
        ("/x?next=/../_guest_auth/", ["/"], "/x?next=/../_guest_auth/"),
        ("/ap%70/x", ["/app"], "/"),
        # Pure ASCII out: anything else is percent-encoded (UTF-8), existing escapes are kept.
        ("/%E2%82%AC", ["/"], "/%E2%82%AC"),
        ("/\u20ac", ["/"], "/%E2%82%AC"),
        ("/caf\u00e9?q=\u00e9#\u00e9", ["/"], "/caf%C3%A9?q=%C3%A9#%C3%A9"),
        ("/\u20ac" * 300, ["/"], "/"),  # too long once encoded
        ("/\u200b/x", ["/"], "/"),  # format character
    ],
)
def test_validate_return_path(rt, prefixes, expected):
    app = ProtectedApp(app_id="a", hostname=APP_HOST, return_prefixes_json=json.dumps(prefixes))
    assert validate_return_path(app, rt) == expected


# ------------------------------------------------------------------ applications
def test_create_app_with_defaults(services, session):
    app = make_app(services, session)
    assert (app.app_id, app.name, app.hostname, app.policy, app.enabled, app.audience) == (
        "lock",
        "Lock",
        APP_HOST,
        "verified_elevated",
        True,
        "all",
    )
    assert app.return_prefixes == ["/"]
    assert (app.session_absolute_seconds, app.session_idle_seconds, app.reauth_seconds, app.generation) == (28800, 1800, 0, 0)
    (entry,) = audits(session, "app_created")
    assert entry.target == "lock" and entry.detail["hostname"] == APP_HOST


def test_create_app_normalizes(svc, session):
    app = svc.create_app(
        session,
        actor="admin",
        app_id="media",
        hostname="Media.Home.Example.",
        name="  Media   room ",
        policy="elevated",
        audience="selected",
        return_prefixes="/a,\n/b, /a",
        allowed_networks="10.0.20.0/25, 10.0.20.200/32",
        session_absolute_seconds="600",
        session_idle_seconds=120,
        reauth_seconds=300,
        enabled=0,
    )
    assert (app.hostname, app.name, app.policy, app.audience, app.enabled) == (
        "media.home.example",
        "Media room",
        "elevated",
        "selected",
        False,
    )
    assert app.return_prefixes == ["/a", "/b"]
    assert app.allowed_networks == "10.0.20.0/25,10.0.20.200/32"
    assert (app.session_absolute_seconds, app.session_idle_seconds, app.reauth_seconds) == (600, 120, 300)


def test_name_defaults_to_the_id(svc, session):
    assert svc.create_app(session, actor="a", app_id="x1", hostname="x1.home.example").name == "x1"


@pytest.mark.parametrize(
    "fields, field",
    [
        ({"app_id": "Lock"}, "app_id"),
        ({"app_id": "-x"}, "app_id"),
        ({"app_id": "a" * 64}, "app_id"),
        ({"hostname": "https://lock.home.example"}, "hostname"),
        ({"hostname": "lock.home.example:443"}, "hostname"),
        ({"hostname": "localhost"}, "hostname"),
        ({"hostname": "wifi.home.example"}, "hostname"),
        ({"hostname": "admin.home.example"}, "hostname"),
        ({"policy": "admin"}, "policy"),
        ({"audience": "some"}, "audience"),
        ({"name": "x" * 81}, "name"),
        ({"description": "bad\x00"}, "description"),
        ({"icon": "x" * 17}, "icon"),
        ({"return_prefixes": ["//x"]}, "return_prefixes"),
        ({"return_prefixes": ["/_guest_auth/"]}, "return_prefixes"),
        ({"return_prefixes": ["x"]}, "return_prefixes"),
        ({"return_prefixes": ["/" + "a" * 200]}, "return_prefixes"),
        ({"return_prefixes": ["/a/../b"]}, "return_prefixes"),
        ({"return_prefixes": ["/a/%2e%2e"]}, "return_prefixes"),
        ({"session_absolute_seconds": "abc"}, "session_absolute_seconds"),
        ({"session_absolute_seconds": 119, "session_idle_seconds": 120}, "session_absolute_seconds"),
        ({"session_absolute_seconds": 31 * 86400}, "session_absolute_seconds"),
        ({"session_idle_seconds": 119}, "session_idle_seconds"),
        ({"session_absolute_seconds": 600, "session_idle_seconds": 601}, "session_idle_seconds"),
        ({"reauth_seconds": -1}, "reauth_seconds"),
        ({"reauth_seconds": 1}, "reauth_seconds"),
        ({"reauth_seconds": 59}, "reauth_seconds"),
        ({"session_absolute_seconds": 600, "session_idle_seconds": 120, "reauth_seconds": 601}, "reauth_seconds"),
        ({"allowed_networks": "10.0.20.0/33"}, "allowed_networks"),
        ({"allowed_networks": "10.0.0.0/16"}, "allowed_networks"),
        ({"allowed_networks": "192.168.1.0/24"}, "allowed_networks"),
        ({"allowed_networks": "fd00::/64"}, "allowed_networks"),
    ],
)
def test_create_app_rejects(svc, session, fields, field):
    base = {"app_id": "lock", "hostname": APP_HOST}
    with pytest.raises(AppConfigError) as exc:
        svc.create_app(session, actor="admin", **{**base, **fields})
    assert exc.value.field == field and exc.value.message
    assert session.exec(select(ProtectedApp)).all() == []


def test_create_app_requires_id_and_hostname(svc, session):
    with pytest.raises(AppConfigError) as exc:
        svc.create_app(session, actor="a", hostname=APP_HOST)
    assert exc.value.field == "app_id"
    with pytest.raises(AppConfigError) as exc:
        svc.create_app(session, actor="a", app_id="lock")
    assert exc.value.field == "hostname"


def test_networks_must_lie_inside_guest_networks_even_when_none(svc, session, settings):
    settings.forward_auth_untrusted_networks = ""
    with pytest.raises(AppConfigError):
        svc.create_app(session, actor="a", app_id="lock", hostname=APP_HOST, allowed_networks="10.0.20.0/24")


def test_ids_and_hostnames_are_unique(svc, session, lock):
    with pytest.raises(AppConfigError) as exc:
        svc.create_app(session, actor="a", app_id="lock", hostname=OTHER_HOST)
    assert exc.value.message == "already in use"
    with pytest.raises(AppConfigError) as exc:
        svc.create_app(session, actor="a", app_id="media", hostname=APP_HOST)
    assert exc.value.field == "hostname"


def test_list_get_and_host_lookup(svc, session, lock):
    media = svc.create_app(session, actor="a", app_id="media", hostname=OTHER_HOST, policy="elevated")
    assert [a.app_id for a in svc.list_apps(session)] == ["lock", "media"]
    assert svc.get_app(session, "nope") is None
    assert svc.app_for_host(session, "LOCK.home.example:443").app_id == "lock"
    assert svc.app_for_host(session, OTHER_HOST) is None  # not verified_elevated
    assert svc.app_for_host(session, "unknown.home.example") is None
    assert svc.app_for_host(session, "bad host") is None
    svc.update_app(session, "lock", actor="a", enabled=False)
    assert svc.app_for_host(session, APP_HOST) is None
    assert media.policy == "elevated"


@pytest.mark.parametrize(
    "change, bumps",
    [
        ({"enabled": False}, True),
        ({"policy": "elevated"}, True),
        ({"hostname": OTHER_HOST}, True),
        ({"audience": "selected"}, True),
        ({"audience": "all"}, False),
        ({"name": "Front door"}, False),
        ({"enabled": True}, False),
        ({"policy": "verified_elevated"}, False),
        ({"reauth_seconds": 60}, False),
    ],
)
def test_update_app_bumps_generation_when_it_must(svc, session, lock, change, bumps):
    app = svc.update_app(session, "lock", actor="alice", **change)
    assert app.generation == (1 if bumps else 0)
    entry = audits(session, "app_updated")[-1]
    assert entry.actor == "alice" and entry.detail["sessions_ended"] is bumps


def test_update_app_validates(svc, session, lock):
    svc.create_app(session, actor="a", app_id="media", hostname=OTHER_HOST)
    with pytest.raises(AppConfigError):
        svc.update_app(session, "lock", actor="a", hostname=OTHER_HOST)
    with pytest.raises(AppConfigError):
        svc.update_app(session, "lock", actor="a", session_idle_seconds=40000)
    with pytest.raises(AppConfigError):
        svc.update_app(session, "nope", actor="a", name="x")
    svc.update_app(session, "lock", actor="a", hostname=APP_HOST)  # its own hostname is fine
    assert svc.get_app(session, "lock").generation == 0


async def test_delete_app_removes_everything(services, svc, session, lock, maya, cred):
    svc.add_grant(session, "lock", "u1", actor="a")
    result = signed_in(services, session, lock, maya)
    svc.start_transaction(session, lock, return_to="/", person_uid="u1", ip=IP)
    assert svc.delete_app(session, "lock", actor="admin")
    for model in (ProtectedApp, AppGrant, AuthTransaction, AppSession):
        assert session.exec(select(model)).all() == []
    assert [e["id"] for e in events(session, "app_session_revoked")] == [result.row.id]
    assert events(session, "app_session_revoked")[0]["reason"] == "app_deleted"
    assert audits(session, "app_deleted")[0].target == "lock"
    assert not svc.delete_app(session, "lock", actor="admin")


async def test_bump_app_generation_ends_sessions(services, svc, session, lock, maya, cred):
    result = signed_in(services, session, lock, maya)
    assert svc.bump_app_generation(session, "lock", actor="admin") == 1
    assert fresh(session, AppSession, result.row.id).revoke_reason == "revoke_all"
    assert not svc.check_session(session, fresh(session, ProtectedApp, "lock"), result.token, person_uid="u1").ok
    with pytest.raises(AppConfigError):
        svc.bump_app_generation(session, "nope", actor="admin")


# ------------------------------------------------------------------ grants and networks
async def test_grants(services, svc, session, lock, maya, cred):
    svc.update_app(session, "lock", actor="a", audience="selected")
    lock = svc.get_app(session, "lock")
    assert not svc.in_audience(session, lock, "u1")
    assert svc.add_grant(session, "lock", "u1", actor="alice")
    assert not svc.add_grant(session, "lock", "u1", actor="alice")
    assert svc.in_audience(session, lock, "u1")
    with pytest.raises(AppConfigError):
        svc.add_grant(session, "lock", "nobody", actor="alice")
    with pytest.raises(AppConfigError):
        svc.add_grant(session, "nope", "u1", actor="alice")
    result = signed_in(services, session, lock, maya)
    assert svc.remove_grant(session, "lock", "u1", actor="alice")
    assert not svc.remove_grant(session, "lock", "u1", actor="alice")
    assert fresh(session, AppSession, result.row.id).revoke_reason == "grant_removed"
    assert [a.action for a in session.exec(select(AuditLog).where(AuditLog.action.like("app_grant%"))).all()] == [
        "app_grant_added",
        "app_grant_removed",
    ]
    # Re-granting does not revive the session.
    svc.add_grant(session, "lock", "u1", actor="alice")
    assert svc.check_session(session, lock, result.token, person_uid="u1").reason == "revoked"


def test_unknown_audience_value_admits_nobody(svc, session, lock):
    lock.audience = "bogus"
    assert not svc.in_audience(session, lock, "u1")


def test_network_checks(svc, session, lock, settings):
    assert svc.in_app_networks(lock, "10.0.20.5")
    assert not svc.in_app_networks(lock, "192.168.1.5")
    assert svc.app_networks_allow(lock, "192.168.1.5")  # no networks listed: no restriction
    lock.allowed_networks = "10.0.20.0/28"
    assert svc.in_app_networks(lock, "10.0.20.5") and not svc.in_app_networks(lock, "10.0.20.100")
    assert svc.app_networks_allow(lock, "10.0.20.5") and not svc.app_networks_allow(lock, "10.0.20.100")
    lock.allowed_networks = "garbage"
    assert not svc.in_app_networks(lock, "10.0.20.5")
    assert not svc.app_networks_allow(lock, "10.0.20.5")


# ------------------------------------------------------------------ transactions and codes
async def test_start_transaction_stores_only_hashes(svc, session, lock, maya):
    tx, state = svc.start_transaction(session, lock, return_to="//evil", person_uid="u1", ip=IP)
    row = fresh(session, AuthTransaction, tx.id)
    assert row.binding == digest(state) and state not in json.dumps(row.model_dump(), default=str)
    assert (row.return_to, row.start_person_uid, row.client_ip, row.status) == ("/", "u1", IP, "started")
    assert row.expires_at - row.created_at == timedelta(seconds=600)
    assert svc.open_transaction(session, tx.id).id == tx.id
    for bad in (None, "", 5, "x" * 200, "unknown"):
        assert svc.open_transaction(session, bad) is None
    assert svc.open_transaction(session, tx.id, now=utcnow() + timedelta(seconds=601)) is None


def test_start_rate_limit(svc, session, lock):
    t0 = utcnow()
    for i in range(30):
        assert svc.start_retry_after(session, IP, t0) == 0
        svc.start_transaction(session, lock, return_to="/", person_uid="u1", ip=IP, now=t0 + timedelta(seconds=i))
    assert 0 < svc.start_retry_after(session, IP, t0 + timedelta(seconds=30)) <= 600
    assert svc.start_retry_after(session, "10.0.20.99", t0) == 0
    assert svc.start_retry_after(session, IP, t0 + timedelta(seconds=601)) == 0


async def test_authenticate_stamps_once_and_mints_one_code(services, svc, session, lock, maya, cred):
    tx, _ = svc.start_transaction(session, lock, return_to="/", person_uid="u1", ip=IP)
    code = svc.authenticate(session, tx.id, app=lock, person_uid="u1", credential_pk=cred.id, mac=MAC)
    row = fresh(session, AuthTransaction, tx.id)
    assert row.status == "authenticated" and row.code_hash == digest(code) and row.mac == MAC
    assert (row.person_uid, row.credential_pk, row.generation) == ("u1", cred.id, 0)
    assert row.code_expires_at - row.authenticated_at == timedelta(seconds=60)
    with pytest.raises(SignInError) as exc:
        svc.authenticate(session, tx.id, app=lock, person_uid="u1", credential_pk=cred.id, mac=MAC)
    assert exc.value.reason == "transaction_invalid"
    assert svc.mint_code(session, tx.id, now=utcnow()) is None  # one code per transaction


async def test_authenticate_refuses(services, svc, session, lock, maya, cred, opn):
    sam = await elevated_person(services, session, SAM, SAM_MAC, SAM_IP)
    sam_cred = approved_passkey(services, session, sam, mac=SAM_MAC)[0]

    def attempt(*, person="u1", credential=cred.id, mac=MAC, app=lock, starter="u1"):
        tx, _ = svc.start_transaction(session, lock, return_to="/", person_uid=starter, ip=IP)
        with pytest.raises(SignInError) as exc:
            svc.authenticate(session, tx.id, app=app, person_uid=person, credential_pk=credential, mac=mac)
        assert fresh(session, AuthTransaction, tx.id).status == "started"
        return exc.value.reason

    assert attempt(starter="u2") == "transaction_invalid"  # someone else's transaction
    assert attempt(mac=SAM_MAC) == "device_not_eligible"  # Sam's device
    assert attempt(credential=sam_cred.id) == "credential_invalid"
    assert attempt(credential="nope") == "credential_invalid"
    other = svc.create_app(session, actor="a", app_id="media", hostname=OTHER_HOST)
    assert attempt(app=other) == "app_unavailable"
    with pytest.raises(SignInError) as exc:
        svc.authenticate(session, "missing", app=lock, person_uid="u1", credential_pk=cred.id, mac=MAC)
    assert exc.value.reason == "app_unavailable"
    svc.update_app(session, "lock", actor="a", audience="selected")
    assert attempt(app=svc.get_app(session, "lock")) == "not_in_audience"
    svc.update_app(session, "lock", actor="a", audience="all")
    session.execute(update(PasskeyCredential).where(PasskeyCredential.id == cred.id).values(generation=5))
    session.commit()
    assert attempt(app=svc.get_app(session, "lock")) == "credential_invalid"
    session.execute(update(PasskeyCredential).where(PasskeyCredential.id == cred.id).values(generation=0))
    session.commit()
    svc.update_app(session, "lock", actor="a", enabled=False)
    assert attempt(app=svc.get_app(session, "lock")) == "app_unavailable"


async def test_authenticate_refuses_without_identity(services, svc, session, lock, maya, cred):
    tx, _ = svc.start_transaction(session, lock, return_to="/", person_uid="u1", ip=IP)
    session.connection().exec_driver_sql("PRAGMA foreign_keys=OFF")
    session.execute(PasskeyIdentity.__table__.delete())
    session.commit()
    with pytest.raises(SignInError) as exc:
        svc.authenticate(session, tx.id, app=lock, person_uid="u1", credential_pk=cred.id, mac=MAC)
    assert exc.value.reason == "credential_invalid"


async def test_complete_sign_in_creates_a_session(services, svc, session, lock, maya, cred):
    result = signed_in(services, session, lock, maya)
    row = fresh(session, AppSession, result.row.id)
    assert row.token_hash == digest(result.token) and result.token not in json.dumps(row.model_dump(), default=str)
    assert (row.app_id, row.app_generation, row.person_uid, row.generation, row.credential_pk) == ("lock", 0, "u1", 0, cred.id)
    assert (row.created_ip, row.created_mac, row.user_agent) == (IP, MAC, "UA")
    assert row.expires_at - row.created_at == timedelta(seconds=28800)
    assert result.return_to == "/x"
    tx = session.exec(select(AuthTransaction)).one()
    assert tx.status == "completed" and tx.code_consumed_at is not None
    (event,) = events(session, "app_session_started")
    assert event == {"id": row.id, "app_id": "lock", "person_uid": "u1", "person_name": "Maya Chen", "reason": "signed_in"}
    assert audits(session, "app_session_started")[0].target == row.id
    assert svc.check_session(session, lock, result.token, person_uid="u1").ok


async def test_code_is_single_use_and_bound(services, svc, session, lock, maya, cred, caplog):
    caplog.set_level(logging.DEBUG)
    tx, state = svc.start_transaction(session, lock, return_to="/", person_uid="u1", ip=IP)
    code = svc.authenticate(session, tx.id, app=lock, person_uid="u1", credential_pk=cred.id, mac=MAC)
    kw = {"person_uid": "u1", "mac": MAC, "ip": IP, "user_agent": None}
    svc.complete_sign_in(session, lock, tx_id=tx.id, code=code, state=state, **kw)
    with pytest.raises(SignInError) as exc:
        svc.complete_sign_in(session, lock, tx_id=tx.id, code=code, state=state, **kw)
    assert exc.value.reason == "transaction_invalid"
    assert len(session.exec(select(AppSession)).all()) == 1
    for secret in (code, state):
        assert secret not in caplog.text
        assert all(secret not in a.detail_json for a in session.exec(select(AuditLog)).all())
        assert all(secret not in e.payload_json for e in session.exec(select(Event)).all())


async def fresh_code(svc, session, lock, cred, *, starter="u1"):
    tx, state = svc.start_transaction(session, lock, return_to="/", person_uid=starter, ip=IP)
    code = svc.authenticate(session, tx.id, app=lock, person_uid=starter, credential_pk=cred.id, mac=MAC)
    return tx.id, code, state


@pytest.mark.parametrize(
    "mutate, reason",
    [
        (lambda c: c.update(state="wrong"), "state_mismatch"),
        (lambda c: c.update(state=None), "missing_parameter"),
        (lambda c: c.update(code="wrong"), "code_invalid"),
        (lambda c: c.update(code="x" * 200), "missing_parameter"),
        (lambda c: c.update(tx_id="unknown"), "transaction_invalid"),
        (lambda c: c.update(person_uid="u2"), "person_mismatch"),
        (lambda c: c.update(mac=SAM_MAC), "device_not_eligible"),
        (lambda c: c.update(mac=None), "missing_parameter"),
    ],
)
async def test_complete_sign_in_refusals_cancel_the_transaction(services, svc, session, lock, maya, cred, mutate, reason):
    tx_id, code, state = await fresh_code(svc, session, lock, cred)
    call = {"tx_id": tx_id, "code": code, "state": state, "person_uid": "u1", "mac": MAC}
    mutate(call)
    with pytest.raises(SignInError) as exc:
        svc.complete_sign_in(session, lock, ip=IP, user_agent=None, **call)
    assert exc.value.reason == reason
    if call["tx_id"] == tx_id:
        assert fresh(session, AuthTransaction, tx_id).status == "cancelled"
    assert session.exec(select(AppSession)).all() == []
    # The right values no longer work either.
    if call["tx_id"] == tx_id:
        with pytest.raises(SignInError):
            svc.complete_sign_in(
                session, lock, tx_id=tx_id, code=code, state=state, person_uid="u1", mac=MAC, ip=IP, user_agent=None
            )


async def test_complete_sign_in_refuses_after_expiry_and_for_another_app(services, svc, session, lock, maya, cred):
    other = svc.create_app(session, actor="a", app_id="media", hostname=OTHER_HOST)
    kw = {"person_uid": "u1", "mac": MAC, "ip": IP, "user_agent": None}
    tx_id, code, state = await fresh_code(svc, session, lock, cred)
    with pytest.raises(SignInError) as exc:
        svc.complete_sign_in(session, other, tx_id=tx_id, code=code, state=state, **kw)
    assert exc.value.reason == "transaction_invalid"
    tx_id, code, state = await fresh_code(svc, session, lock, cred)
    with pytest.raises(SignInError) as exc:
        svc.complete_sign_in(session, lock, tx_id=tx_id, code=code, state=state, now=utcnow() + timedelta(seconds=61), **kw)
    assert exc.value.reason == "code_invalid"
    tx_id, code, state = await fresh_code(svc, session, lock, cred)
    with pytest.raises(SignInError) as exc:
        svc.complete_sign_in(session, lock, tx_id=tx_id, code=code, state=state, now=utcnow() + timedelta(seconds=601), **kw)
    assert exc.value.reason == "transaction_expired"


@pytest.mark.parametrize("change", ["disabled", "generation", "credential"])
async def test_complete_sign_in_rechecks_app_identity_and_credential(services, svc, session, lock, maya, cred, change):
    tx_id, code, state = await fresh_code(svc, session, lock, cred)
    if change == "disabled":
        session.execute(update(ProtectedApp).values(enabled=False))
    elif change == "generation":
        session.execute(update(PasskeyIdentity).values(generation=3))
    else:
        session.execute(update(PasskeyCredential).values(status="revoked"))
    session.commit()
    with pytest.raises(SignInError) as exc:
        svc.complete_sign_in(session, lock, tx_id=tx_id, code=code, state=state, person_uid="u1", mac=MAC, ip=IP, user_agent=None)
    assert (
        exc.value.reason
        == {"disabled": "app_unavailable", "generation": "generation_changed", "credential": "credential_invalid"}[change]
    )


async def test_reset_cancels_an_authenticated_transaction(services, svc, session, lock, maya, cred):
    tx_id, code, state = await fresh_code(svc, session, lock, cred)
    services.passkeys.reset(session, "u1", actor="admin")
    assert fresh(session, AuthTransaction, tx_id).status == "cancelled"
    with pytest.raises(SignInError) as exc:
        svc.complete_sign_in(session, lock, tx_id=tx_id, code=code, state=state, person_uid="u1", mac=MAC, ip=IP, user_agent=None)
    assert exc.value.reason == "transaction_invalid"


async def test_rotation_revokes_the_presented_session(services, svc, session, lock, maya, cred):
    first = signed_in(services, session, lock, maya)
    second = signed_in(services, session, lock, maya, presented=first.token)
    assert fresh(session, AppSession, first.row.id).revoke_reason == "rotated"
    assert svc.check_session(session, lock, second.token, person_uid="u1").ok
    third = signed_in(services, session, lock, maya, presented="x" * 200)  # too long to be one: ignored
    assert svc.check_session(session, lock, third.token, person_uid="u1").ok


# ------------------------------------------------------------------ session checks
async def test_check_session_rules(services, svc, session, lock, maya, cred):
    result = signed_in(services, session, lock, maya)
    now = utcnow()

    def check(token=result.token, app=lock, person="u1", at=now):
        return svc.check_session(session, app, token, person_uid=person, now=at).reason

    assert check() == "ok"
    assert check(token=None) == "no_session"
    assert check(token="x" * 200) == "no_session"
    assert check(token="unknown") == "unknown_session"
    other = svc.create_app(session, actor="a", app_id="media", hostname=OTHER_HOST)
    assert check(app=other) == "other_app"
    assert check(person="u2") == "other_person"
    assert check(at=now + timedelta(seconds=1801)) == "idle"
    assert check(at=now + timedelta(seconds=28801)) == "expired"
    lock.reauth_seconds = 60
    assert check(at=now + timedelta(seconds=61)) == "reauth"
    assert check(at=now + timedelta(seconds=30)) == "ok"
    lock.reauth_seconds = 0
    lock.generation = 1
    assert check() == "app_generation"
    lock.generation = 0
    session.execute(update(PasskeyCredential).values(status="revoked"))
    session.commit()
    assert check() == "credential_not_approved"
    session.execute(update(PasskeyIdentity).values(generation=2))
    session.commit()
    assert check() == "identity_generation"


async def test_touch_writes_at_most_once_a_minute(services, svc, session, lock, maya, cred):
    result = signed_in(services, session, lock, maya)
    row = result.row
    first = row.last_seen_at
    assert not svc.touch(session, lock, row, now=first + timedelta(seconds=30))
    assert svc.touch(session, lock, row, now=first + timedelta(seconds=61))
    later = fresh(session, AppSession, row.id).last_seen_at
    assert later == first + timedelta(seconds=61)
    assert svc.check_session(session, lock, result.token, person_uid="u1", now=later + timedelta(seconds=1700)).ok


# ------------------------------------------------------------------ revocation
async def test_revoke_by_id_token_and_filters(services, svc, session, lock, maya, cred):
    a = signed_in(services, session, lock, maya)
    b = signed_in(services, session, lock, maya)
    c = signed_in(services, session, lock, maya)
    assert svc.revoke_session(session, a.row.id, actor="alice")
    assert not svc.revoke_session(session, a.row.id, actor="alice")
    assert not svc.revoke_token(session, lock, None)
    assert not svc.revoke_token(session, lock, "x" * 200)
    other = svc.create_app(session, actor="a", app_id="media", hostname=OTHER_HOST)
    assert not svc.revoke_token(session, other, b.token)  # another application's cookie
    assert svc.revoke_token(session, lock, b.token)
    assert svc.sessions(session, person_uid="u1", app_id="lock") == [fresh(session, AppSession, c.row.id)]
    assert svc.sessions(session) and svc.sessions(session, app_id="media") == []
    assert svc.revoke_sessions(
        session, actor="alice", reason="admin", person_uid="u1", app_id="lock", credential_pk=cred.id, mac=MAC
    ) == [c.row.id]
    with pytest.raises(ValueError):
        svc.revoke_sessions(session, actor="alice", reason="admin")
    reasons = {e["id"]: e["reason"] for e in events(session, "app_session_revoked")}
    assert reasons == {a.row.id: "revoked", b.row.id: "signed_out", c.row.id: "admin"}
    assert len(audits(session, "app_session_revoked")) == 3


async def test_passkey_revocation_ends_its_sessions_only(services, svc, session, lock, maya, cred):
    stepup = services.passkeys.new_stepup(cred)
    second_auth = SoftAuthenticator()
    ceremony = services.passkeys.registration_options(session, maya, binding=NONCE, mac=MAC, kind_context=stepup)
    other = services.passkeys.finish_registration(
        session,
        maya,
        challenge_id=ceremony.challenge_id,
        binding=NONCE,
        response=second_auth.create(ceremony.options),
        name=None,
        ip=IP,
        mac=MAC,
        user_agent=None,
        kind_context=stepup,
    )
    services.passkeys.approve(session, other.id, actor="admin")
    first = signed_in(services, session, lock, maya)
    tx_id, _, _ = await fresh_code(svc, session, lock, cred)
    services.passkeys.revoke(session, cred.id, actor="admin", reason="lost")
    assert fresh(session, AppSession, first.row.id).revoke_reason == "passkey_revoked"
    assert fresh(session, AuthTransaction, tx_id).status == "cancelled"
    assert events(session, "app_session_revoked")[0]["id"] == first.row.id


async def test_device_hook_ends_sessions_from_that_mac(services, svc, session, lock, maya, cred):
    result = signed_in(services, session, lock, maya)
    tx_id, _, _ = await fresh_code(svc, session, lock, cred)
    svc.revoke_for_mac(session, "aa:bb:cc:00:00:99")
    session.commit()
    assert fresh(session, AppSession, result.row.id).revoked_at is None
    svc.revoke_for_mac(session, MAC)
    session.commit()
    assert fresh(session, AppSession, result.row.id).revoke_reason == "device_changed"
    assert fresh(session, AuthTransaction, tx_id).status == "cancelled"


async def test_purge_person_deletes_rows(services, svc, session, lock, maya, cred):
    svc.add_grant(session, "lock", "u1", actor="a")
    result = signed_in(services, session, lock, maya)
    svc.start_transaction(session, lock, return_to="/", person_uid="u1", ip=IP)
    session.add(Device(mac="aa:bb:cc:00:00:42", person_uid="u1", revoked=True))
    session.execute(update(Device).values(revoked=True))
    session.commit()
    assert services.devices.remove_person_if_orphaned(session, "u1", actor="admin")
    for model in (AppSession, AuthTransaction, AppGrant, PasskeyCredential, PasskeyIdentity, Person):
        assert session.exec(select(model)).all() == []
    (event,) = events(session, "app_session_revoked")
    assert event == {
        "id": result.row.id,
        "app_id": "lock",
        "person_uid": "u1",
        "person_name": "Maya Chen",
        "reason": "person_removed",
    }


async def test_event_for_a_person_without_a_row(svc, session):
    assert svc._event(session, "s", "lock", "ghost", "x")["person_name"] == ""


async def test_cleanup(services, svc, session, lock, maya, cred):
    old = signed_in(services, session, lock, maya)
    live = signed_in(services, session, lock, maya)
    revoked = signed_in(services, session, lock, maya)
    svc.revoke_session(session, revoked.row.id, actor="a")
    later = utcnow() + timedelta(seconds=28800) + timedelta(days=1, seconds=1)
    session.execute(update(AppSession).where(AppSession.id == live.row.id).values(expires_at=later + timedelta(hours=1)))
    session.execute(update(AppSession).where(AppSession.id == revoked.row.id).values(revoked_at=utcnow() - timedelta(days=2)))
    session.commit()
    svc.start_transaction(session, lock, return_to="/", person_uid="u1", ip=IP)
    assert svc.cleanup(session, now=later) == {"transactions": 4, "sessions": 2}
    assert [s.id for s in session.exec(select(AppSession)).all()] == [live.row.id]
    assert old.row.id


def test_lifetime_bounds_accept_the_minimums(svc, session):
    app = svc.create_app(
        session,
        actor="a",
        app_id="short",
        hostname="short.home.example",
        session_absolute_seconds=120,
        session_idle_seconds=120,
        reauth_seconds=60,
    )
    assert (app.session_absolute_seconds, app.session_idle_seconds, app.reauth_seconds) == (120, 120, 60)
    assert svc.update_app(session, "short", actor="a", reauth_seconds=0).reauth_seconds == 0


async def test_touch_interval_is_half_a_short_idle_lifetime(services, svc, session, lock, maya, cred):
    svc.update_app(session, "lock", actor="a", session_idle_seconds=120)
    lock = svc.get_app(session, "lock")
    row = signed_in(services, session, lock, maya).row
    first = row.last_seen_at
    assert svc.touch(session, lock, row, now=first + timedelta(seconds=60))  # min(60, 120 / 2)
    svc.update_app(session, "lock", actor="a", session_idle_seconds=300)
    lock = svc.get_app(session, "lock")
    second = fresh(session, AppSession, row.id).last_seen_at
    assert not svc.touch(session, lock, row, now=second + timedelta(seconds=59))
