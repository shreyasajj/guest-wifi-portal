import json
import logging
from datetime import timedelta

import pytest
from sqlalchemy import delete, update
from sqlmodel import select

from app import passkeys as passkeys_module
from app.events import publish_deferred
from app.models import (
    AccessLevel,
    AuditLog,
    Device,
    Event,
    LoginAttempt,
    PasskeyCredential,
    PasskeyIdentity,
    Person,
    WebAuthnChallenge,
    iso,
    utcnow,
)
from app.passkeys import OPEN_ASSERTIONS_MAX, PasskeyError, RateLimited, clean_name, default_name, ua_hint

from ..webauthn_fake import SoftAuthenticator, SoftKey, b64e

MAC = "aa:bb:cc:00:00:01"
MAC2 = "aa:bb:cc:00:00:02"
IP = "10.0.20.50"
UA = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X)"
NONCE = "browser-nonce-1"


@pytest.fixture
def settings(settings):
    settings.secret_key = "s" * 40
    settings.public_guest_url = "https://wifi.home.example"
    settings.public_admin_url = "https://admin.home.example/"
    settings.forward_auth_untrusted_networks = "10.0.20.0/24"
    return settings


@pytest.fixture
def svc(services):
    return services.passkeys


@pytest.fixture
def hook_calls(svc):
    calls = []
    svc.on_sessions_revoke = lambda session, person_uid, *, credential_pk, reason: calls.append(
        (person_uid, credential_pk, reason)
    )
    return calls


def add_person(session, uid="u1", name="Maya Chen"):
    person = Person(contact_uid=uid, display_name=name, access_level=AccessLevel.elevated.value)
    session.add(person)
    session.commit()
    return person


@pytest.fixture
def maya(session):
    return add_person(session)


@pytest.fixture
def auth():
    return SoftAuthenticator()


def register(svc, session, person, auth, *, nonce=NONCE, mac=MAC, kind_context=None, name=None, now=None, **create):
    ceremony = svc.registration_options(session, person, binding=nonce, mac=mac, kind_context=kind_context, now=now)
    response = auth.create(ceremony.options, **create)
    return svc.finish_registration(
        session,
        person,
        challenge_id=ceremony.challenge_id,
        binding=nonce,
        response=response,
        name=name,
        ip=IP,
        mac=mac,
        user_agent=UA,
        kind_context=kind_context,
        now=now,
    )


def assert_(svc, session, person, auth, *, purpose="stepup", nonce=NONCE, mac=MAC, tx=None, now=None, **get):
    ceremony = svc.assertion_options(session, person, binding=nonce, purpose=purpose, mac=mac, transaction_id=tx, now=now)
    return svc.finish_assertion(
        session,
        person,
        challenge_id=ceremony.challenge_id,
        binding=nonce,
        response=auth.get(ceremony.options, **get),
        purpose=purpose,
        mac=mac,
        transaction_id=tx,
        now=now,
    )


def approved(svc, session, person, auth, **kw):
    cred = register(svc, session, person, auth, **kw)
    return svc.approve(session, cred.id, actor="admin")


def stepped_up(svc, session, person, auth):
    return svc.new_stepup(assert_(svc, session, person, auth))


def events(session, type_):
    return [json.loads(e.payload_json) for e in session.exec(select(Event).where(Event.type == type_)).all()]


def audits(session, action):
    return session.exec(select(AuditLog).where(AuditLog.action == action)).all()


def fresh(session, cred):
    return session.get(PasskeyCredential, cred.id, populate_existing=True)


def ident(session, uid="u1"):
    return session.get(PasskeyIdentity, uid, populate_existing=True)


def reason(exc_info):
    return exc_info.value.reason


# ------------------------------------------------------------------ registration


def test_first_registration_is_pending_with_metadata_and_event(svc, session, maya, auth, opn):
    session.add(Device(mac=MAC, person_uid="u1", type="phone", nickname="Maya's phone"))
    session.commit()
    ceremony = svc.registration_options(session, maya, binding=NONCE, mac=MAC)
    assert ceremony.kind == "first"
    options = ceremony.options
    assert options["rp"] == {"id": "wifi.home.example", "name": "HomeNet"}
    assert options["authenticatorSelection"]["userVerification"] == "required"
    assert options["authenticatorSelection"]["residentKey"] == "preferred"
    assert options["attestation"] == "none"
    assert options["user"]["id"] == ident(session).user_handle  # never the contact uid
    assert options["timeout"] == 120000

    cred = svc.finish_registration(
        session,
        maya,
        challenge_id=ceremony.challenge_id,
        binding=NONCE,
        response=auth.create(options),
        name="  My\x00 phone\n ",
        ip=IP,
        mac=MAC,
        user_agent=UA,
    )
    assert cred.status == "pending" and cred.kind == "first" and cred.generation == 0
    assert cred.name == "My phone"
    assert len(cred.confirm_code) == 6 and cred.confirm_code.isdigit()
    assert cred.credential_id == b64e(auth.keys[0].credential_id)
    assert cred.transports == ["internal", "hybrid"]
    assert cred.device_type == "multi_device" and cred.backed_up
    assert cred.aaguid == "00000000-0000-0000-0000-000000000000"
    assert cred.request_mac == MAC and cred.request_ip == IP and cred.user_agent == UA
    assert cred.request_device_first_seen is not None
    assert cred.expires_at - cred.created_at == timedelta(seconds=259200)

    (payload,) = events(session, "passkey_requested")
    assert payload == {
        "id": cred.id,
        "person_uid": "u1",
        "person_name": "Maya Chen",
        "credential_name": "My phone",
        "kind": "first",
        "created_at": iso(cred.created_at),
        "expires_at": iso(cred.expires_at),
        "device_hint": "Maya's phone",
        "admin_url": f"https://admin.home.example/admin/passkeys/{cred.id}",
    }
    (entry,) = audits(session, "passkey_requested")
    assert entry.target == cred.id and entry.detail["person_uid"] == "u1"


def test_no_secrets_in_events_audit_or_logs(svc, session, maya, auth, caplog):
    caplog.set_level(logging.DEBUG)
    cred = register(svc, session, maya, auth)
    svc.approve(session, cred.id, actor="admin")
    assert_(svc, session, maya, auth)
    challenges = [c.challenge for c in session.exec(select(WebAuthnChallenge)).all()]
    secrets_ = [cred.confirm_code, cred.credential_id, cred.public_key, *challenges]
    stored = " ".join(e.payload_json for e in session.exec(select(Event)).all())
    stored += " ".join(a.detail_json + (a.target or "") for a in session.exec(select(AuditLog)).all())
    for secret in secrets_:
        assert secret not in stored
        assert secret not in caplog.text


def test_default_name_and_device_hint_without_a_known_device(svc, session, maya, auth):
    cred = register(svc, session, maya, auth)
    assert cred.name == "Passkey on iPhone"
    assert cred.request_device_first_seen is None
    assert events(session, "passkey_requested")[0]["device_hint"] == "iPhone"
    cred.user_agent = "curl/8"
    assert svc.device_hint(session, cred) == "Unknown device"
    cred.request_mac = None
    assert svc.device_hint(session, cred) == "Unknown device"


def test_admin_url_empty_without_public_admin_url(svc, settings):
    settings.public_admin_url = ""
    assert svc.admin_url("abc") == ""


def test_person_name_of_unknown_person_is_empty(svc, session):
    assert svc._person_name(session, "nobody") == ""


@pytest.mark.parametrize(
    "create, why",
    [
        ({"origin": "https://evil.example"}, "wrong origin"),
        ({"rp_id": "evil.example"}, "wrong rp id"),
        ({"user_verified": False}, "no user verification"),
        ({"challenge": b64e(b"x" * 32)}, "wrong challenge"),
    ],
)
def test_registration_rejects_bad_responses(svc, session, maya, auth, create, why):
    with pytest.raises(PasskeyError) as exc:
        register(svc, session, maya, auth, **create)
    assert reason(exc) == "verification_failed", why
    assert session.exec(select(PasskeyCredential)).all() == []


def test_registration_rejects_malformed_response(svc, session, maya):
    ceremony = svc.registration_options(session, maya, binding=NONCE, mac=MAC)
    with pytest.raises(PasskeyError) as exc:
        svc.finish_registration(
            session,
            maya,
            challenge_id=ceremony.challenge_id,
            binding=NONCE,
            response="{not json",
            name=None,
            ip=IP,
            mac=MAC,
            user_agent=UA,
        )
    assert reason(exc) == "verification_failed"


def finish(svc, session, person, ceremony, auth, *, nonce=NONCE, challenge_id=None, now=None):
    return svc.finish_registration(
        session,
        person,
        challenge_id=challenge_id or ceremony.challenge_id,
        binding=nonce,
        response=auth.create(ceremony.options),
        name=None,
        ip=IP,
        mac=MAC,
        user_agent=UA,
        now=now,
    )


def test_challenge_is_single_use_even_after_a_failure(svc, session, maya, auth):
    ceremony = svc.registration_options(session, maya, binding=NONCE, mac=MAC)
    with pytest.raises(PasskeyError):
        svc.finish_registration(
            session,
            maya,
            challenge_id=ceremony.challenge_id,
            binding=NONCE,
            response=auth.create(ceremony.options, origin="https://evil.example"),
            name=None,
            ip=IP,
            mac=MAC,
            user_agent=UA,
        )
    with pytest.raises(PasskeyError) as exc:
        finish(svc, session, maya, ceremony, auth)
    assert reason(exc) == "challenge_invalid"


def test_challenge_reuse_after_success(svc, session, maya, auth):
    ceremony = svc.registration_options(session, maya, binding=NONCE, mac=MAC)
    finish(svc, session, maya, ceremony, auth)
    with pytest.raises(PasskeyError) as exc:
        finish(svc, session, maya, ceremony, auth)
    assert reason(exc) == "challenge_invalid"


def test_expired_challenge(svc, session, maya, auth):
    t0 = utcnow()
    ceremony = svc.registration_options(session, maya, binding=NONCE, mac=MAC, now=t0)
    with pytest.raises(PasskeyError) as exc:
        finish(svc, session, maya, ceremony, auth, now=t0 + timedelta(seconds=120))
    assert reason(exc) == "challenge_invalid"


def test_unknown_challenge(svc, session, maya, auth):
    ceremony = svc.registration_options(session, maya, binding=NONCE, mac=MAC)
    with pytest.raises(PasskeyError) as exc:
        finish(svc, session, maya, ceremony, auth, challenge_id="nope")
    assert reason(exc) == "challenge_invalid"


def test_wrong_binding_burns_the_challenge(svc, session, maya, auth):
    ceremony = svc.registration_options(session, maya, binding=NONCE, mac=MAC)
    with pytest.raises(PasskeyError) as exc:
        finish(svc, session, maya, ceremony, auth, nonce="other-browser")
    assert reason(exc) == "challenge_invalid"
    with pytest.raises(PasskeyError):
        finish(svc, session, maya, ceremony, auth)


def test_challenge_of_another_person(svc, session, maya, auth):
    other = add_person(session, "u2", "Sam")
    ceremony = svc.registration_options(session, other, binding=NONCE, mac=MAC)
    with pytest.raises(PasskeyError) as exc:
        finish(svc, session, maya, ceremony, auth)
    assert reason(exc) == "challenge_invalid"


def test_binding_is_required(svc, session, maya, auth):
    with pytest.raises(PasskeyError) as exc:
        svc.registration_options(session, maya, binding="", mac=MAC)
    assert reason(exc) == "no_binding"


def test_disabled_refuses_every_ceremony(svc, session, maya, settings):
    settings.forward_auth_untrusted_networks = ""
    for call in (
        lambda: svc.registration_options(session, maya, binding=NONCE, mac=MAC),
        lambda: svc.finish_registration(
            session, maya, challenge_id="x", binding=NONCE, response={}, name=None, ip=IP, mac=MAC, user_agent=UA
        ),
        lambda: svc.assertion_options(session, maya, binding=NONCE, purpose="stepup", mac=MAC),
        lambda: svc.finish_assertion(session, maya, challenge_id="x", binding=NONCE, response={}, purpose="stepup", mac=MAC),
    ):
        with pytest.raises(PasskeyError) as exc:
            call()
        assert reason(exc) == "disabled"


def test_duplicate_credential_id_is_rejected(svc, session, maya, auth):
    key = SoftKey()
    register(svc, session, maya, auth, key=key)
    other = add_person(session, "u2", "Sam")
    with pytest.raises(PasskeyError) as exc:
        register(svc, session, other, SoftAuthenticator(), key=key)
    assert reason(exc) == "duplicate"
    assert len(session.exec(select(PasskeyCredential)).all()) == 1


def test_pending_limit(svc, session, maya, auth):
    register(svc, session, maya, auth)
    with pytest.raises(PasskeyError) as exc:
        svc.registration_options(session, maya, binding=NONCE, mac=MAC)
    assert reason(exc) == "pending_limit"


def test_exclude_credentials_lists_pending_and_approved(svc, session, maya, auth, settings):
    settings.passkey_max_pending = 2
    cred = register(svc, session, maya, auth)
    ceremony = svc.registration_options(session, maya, binding=NONCE, mac=MAC)
    assert [c["id"] for c in ceremony.options["excludeCredentials"]] == [cred.credential_id]


def test_pending_limit_is_rechecked_at_finish(svc, session, maya, auth):
    first = svc.registration_options(session, maya, binding=NONCE, mac=MAC)
    second = svc.registration_options(session, maya, binding="nonce-2", mac=MAC)
    finish(svc, session, maya, first, auth)
    with pytest.raises(PasskeyError) as exc:
        finish(svc, session, maya, second, auth, nonce="nonce-2")
    assert reason(exc) == "pending_limit"


def test_limit_per_person(svc, session, maya, auth, settings):
    settings.passkey_max_per_person = 2
    approved(svc, session, maya, auth)
    approved(svc, session, maya, auth, kind_context=stepped_up(svc, session, maya, auth))
    with pytest.raises(PasskeyError) as exc:
        svc.registration_options(session, maya, binding=NONCE, mac=MAC, kind_context=stepped_up(svc, session, maya, auth))
    assert reason(exc) == "limit_reached"


def test_pending_past_its_deadline_does_not_count(svc, session, maya, auth):
    t0 = utcnow()
    register(svc, session, maya, auth, now=t0)
    later = t0 + timedelta(seconds=259200)
    assert svc.state(session, "u1", now=later).state == "none"
    assert svc.registration_options(session, maya, binding=NONCE, mac=MAC, now=later).kind == "first"


# ------------------------------------------------------------------ kinds and state


def test_states_none_pending_approved_locked(svc, session, maya, auth, hook_calls):
    assert svc.state(session, "u1").state == "none"
    svc.identity(session, "u1")
    assert svc.state(session, "u1").state == "none"
    cred = register(svc, session, maya, auth)
    state = svc.state(session, "u1")
    assert state.state == "pending" and state.pending.id == cred.id and state.confirm_code is None
    assert svc.state(session, "u1", created_here="other").confirm_code is None
    assert svc.state(session, "u1", created_here=cred.id).confirm_code == cred.confirm_code
    svc.approve(session, cred.id, actor="admin")
    state = svc.state(session, "u1")
    assert state.state == "approved" and [c.id for c in state.approved] == [cred.id] and state.pending is None
    svc.revoke(session, cred.id, actor="admin", reason="lost phone")
    assert svc.state(session, "u1").state == "locked"
    assert ident(session).established


def test_locked_person_must_contact_the_admin(svc, session, maya, auth, hook_calls):
    cred = approved(svc, session, maya, auth)
    svc.revoke(session, cred.id, actor="admin", reason="lost")
    with pytest.raises(PasskeyError) as exc:
        svc.registration_options(session, maya, binding=NONCE, mac=MAC)
    assert reason(exc) == "contact_admin"


def test_additional_requires_a_valid_stepup(svc, session, maya, auth):
    first = approved(svc, session, maya, auth)
    with pytest.raises(PasskeyError) as exc:
        svc.registration_options(session, maya, binding=NONCE, mac=MAC)
    assert reason(exc) == "stepup_required"
    stepup = stepped_up(svc, session, maya, auth)
    cred = register(svc, session, maya, auth, kind_context=stepup)
    assert cred.kind == "additional"
    assert first.kind == "first"


def test_additional_stepup_is_rechecked_at_finish(svc, session, maya, auth):
    approved(svc, session, maya, auth)
    ceremony = svc.registration_options(session, maya, binding=NONCE, mac=MAC, kind_context=stepped_up(svc, session, maya, auth))
    with pytest.raises(PasskeyError) as exc:
        finish(svc, session, maya, ceremony, auth)  # no step-up passed at finish
    assert reason(exc) == "stepup_required"


def test_stepup_validation(svc, session, maya, auth, settings, hook_calls):
    cred = approved(svc, session, maya, auth)
    t0 = utcnow()
    good = svc.new_stepup(cred, t0)
    assert svc.stepup_valid(session, "u1", good, t0 + timedelta(seconds=299))
    assert not svc.stepup_valid(session, "u1", good, t0 + timedelta(seconds=300))  # too old
    assert not svc.stepup_valid(session, "u1", good, t0 - timedelta(seconds=5))  # from the future
    assert not svc.stepup_valid(session, "u2", good, t0)  # another person
    assert not svc.stepup_valid(session, "u1", {**good, "generation": 1}, t0)
    assert not svc.stepup_valid(session, "u1", {**good, "credential_pk": "nope"}, t0)
    assert not svc.stepup_valid(session, "u1", {**good, "at": "garbage"}, t0)
    assert not svc.stepup_valid(session, "u1", {**good, "at": "2026-01-01T00:00:00"}, t0)  # no time zone
    assert not svc.stepup_valid(session, "u1", {"person_uid": "u1"}, t0)
    assert not svc.stepup_valid(session, "u1", None, t0)
    assert not svc.stepup_valid(session, "u1", "string", t0)
    svc.revoke(session, cred.id, actor="admin", reason="x")
    assert not svc.stepup_valid(session, "u1", good, t0)


def test_stepup_with_credential_of_another_person(svc, session, maya, auth):
    cred = approved(svc, session, maya, auth)
    add_person(session, "u2", "Sam")
    svc.identity(session, "u2")
    forged = {**svc.new_stepup(cred), "person_uid": "u2"}
    assert not svc.stepup_valid(session, "u2", forged)


def test_replacement_kind_after_reset(svc, session, maya, auth, hook_calls):
    approved(svc, session, maya, auth)
    svc.reset(session, "u1", actor="admin")
    cred = register(svc, session, maya, auth)
    assert cred.kind == "replacement" and cred.generation == 1


# ------------------------------------------------------------------ lifecycle


def test_approve(svc, session, maya, auth):
    cred = register(svc, session, maya, auth)
    out = svc.approve(session, cred.id, actor="alice")
    assert out.status == "approved" and out.decided_by == "alice" and out.decided_at is not None
    assert ident(session).established
    (payload,) = events(session, "passkey_approved")
    assert payload == {
        "id": cred.id,
        "person_uid": "u1",
        "person_name": "Maya Chen",
        "credential_name": cred.name,
        "kind": "first",
        "status": "approved",
        "decided_by": "alice",
    }
    assert audits(session, "passkey_approved")[0].actor == "alice"


@pytest.mark.parametrize("first, second", [("approve", "deny"), ("deny", "approve"), ("approve", "approve"), ("deny", "deny")])
def test_first_decision_wins(svc, session, maya, auth, first, second):
    cred = register(svc, session, maya, auth)
    getattr(svc, first)(session, cred.id, actor="a")
    with pytest.raises(PasskeyError) as exc:
        getattr(svc, second)(session, cred.id, actor="b")
    assert reason(exc) == "not_pending"
    assert fresh(session, cred).decided_by == "a"


def test_deny(svc, session, maya, auth):
    cred = register(svc, session, maya, auth)
    out = svc.deny(session, cred.id, actor="alice")
    assert out.status == "denied"
    assert not ident(session).established
    assert events(session, "passkey_denied")[0]["status"] == "denied"
    assert audits(session, "passkey_denied")[0].target == cred.id


def test_cancel_own_request_only(svc, session, maya, auth):
    cred = register(svc, session, maya, auth)
    with pytest.raises(PasskeyError) as exc:
        svc.cancel(session, cred.id, "u2")
    assert reason(exc) == "not_pending"
    out = svc.cancel(session, cred.id, "u1")
    assert out.status == "cancelled" and out.decided_by == "guest"
    assert events(session, "passkey_cancelled")[0]["id"] == cred.id
    with pytest.raises(PasskeyError):
        svc.approve(session, cred.id, actor="admin")


def test_revoke(svc, session, maya, auth, hook_calls):
    cred = approved(svc, session, maya, auth)
    out = svc.revoke(session, cred.id, actor="alice", reason="lost\nphone")
    assert out.status == "revoked" and out.revoke_reason == "lost phone" and out.revoked_at is not None
    assert (out.decided_by, out.revoked_by) == ("admin", "alice")  # the approver is kept
    assert events(session, "passkey_revoked")[0]["decided_by"] == "alice"  # the event names who revoked it
    assert hook_calls == [("u1", cred.id, "passkey_revoked")]
    assert events(session, "passkey_revoked")[0]["status"] == "revoked"
    assert ident(session).established
    with pytest.raises(PasskeyError) as exc:
        svc.revoke(session, cred.id, actor="alice", reason="again")
    assert reason(exc) == "not_approved"
    assert svc.revoke(session, approved_again(svc, session, maya), actor="a", reason="").revoke_reason == "revoked"


def approved_again(svc, session, person):
    """An approved credential for a person who already has one revoked: needs an admin reset first."""
    svc.reset(session, person.contact_uid, actor="admin")
    return approved(svc, session, person, SoftAuthenticator()).id


def test_revoke_without_hook_set(svc, session, maya, auth):
    cred = approved(svc, session, maya, auth)
    svc.on_sessions_revoke = None  # build_services sets the protected application service's hook
    assert svc.revoke(session, cred.id, actor="a", reason="x").status == "revoked"


def test_forbidden_transitions(svc, session, maya, auth, hook_calls):
    pending = register(svc, session, maya, auth)
    with pytest.raises(PasskeyError) as exc:
        svc.revoke(session, pending.id, actor="a", reason="x")  # pending -> revoked only by a reset
    assert reason(exc) == "not_approved"
    svc.deny(session, pending.id, actor="a")
    for call in (
        lambda: svc.approve(session, pending.id, actor="a"),
        lambda: svc.deny(session, pending.id, actor="a"),
        lambda: svc.cancel(session, pending.id, "u1"),
        lambda: svc.revoke(session, pending.id, actor="a", reason="x"),
    ):
        with pytest.raises(PasskeyError):
            call()
    assert fresh(session, pending).status == "denied"


@pytest.mark.parametrize("call", ["approve", "deny", "revoke", "cancel", "rename"])
def test_unknown_credential(svc, session, call):
    kwargs = {
        "approve": {"actor": "a"},
        "deny": {"actor": "a"},
        "revoke": {"actor": "a", "reason": "x"},
        "rename": {"actor": "a", "name": "x"},
    }.get(call)
    with pytest.raises(PasskeyError) as exc:
        if call == "cancel":
            svc.cancel(session, "nope", "u1")
        else:
            getattr(svc, call)(session, "nope", **kwargs)
    assert reason(exc) == "not_found"


def test_approve_after_its_deadline_loses(svc, session, maya, auth):
    t0 = utcnow()
    cred = register(svc, session, maya, auth, now=t0)
    with pytest.raises(PasskeyError) as exc:
        svc.approve(session, cred.id, actor="a", now=t0 + timedelta(seconds=259200))
    assert reason(exc) == "not_pending"


def test_approve_of_an_older_generation_loses(svc, session, maya, auth):
    cred = register(svc, session, maya, auth)
    session.execute(update(PasskeyIdentity).values(generation=PasskeyIdentity.generation + 1))
    session.commit()
    with pytest.raises(PasskeyError) as exc:
        svc.approve(session, cred.id, actor="a")
    assert reason(exc) == "not_pending"
    assert fresh(session, cred).status == "pending" and not ident(session).established


def test_approving_a_first_cancels_sibling_firsts(svc, session, maya, auth, settings):
    settings.passkey_max_pending = 3
    a = register(svc, session, maya, auth)
    b = register(svc, session, maya, auth, nonce="n2")
    c = register(svc, session, maya, auth, nonce="n3")
    svc.approve(session, b.id, actor="admin")
    assert [fresh(session, x).status for x in (a, b, c)] == ["cancelled", "approved", "cancelled"]
    assert fresh(session, a).decided_by == "system"
    assert sorted(p["id"] for p in events(session, "passkey_cancelled")) == sorted([a.id, c.id])
    assert len(audits(session, "passkey_cancelled")) == 2


def test_approving_an_additional_keeps_other_pending(svc, session, maya, auth, settings):
    settings.passkey_max_pending = 2
    approved(svc, session, maya, auth)
    stepup = stepped_up(svc, session, maya, auth)
    x = register(svc, session, maya, auth, kind_context=stepup)
    y = register(svc, session, maya, auth, kind_context=stepup, nonce="n2")
    svc.approve(session, x.id, actor="admin")
    assert fresh(session, y).status == "pending"


def test_rename(svc, session, maya, auth, hook_calls):
    cred = register(svc, session, maya, auth)
    assert svc.rename(session, cred.id, name=" Work\tlaptop ", actor="alice").name == "Work laptop"
    (entry,) = audits(session, "passkey_renamed")
    assert entry.detail["to"] == "Work laptop" and entry.actor == "alice"
    with pytest.raises(PasskeyError) as exc:
        svc.rename(session, cred.id, name="\x00 ", actor="alice")
    assert reason(exc) == "invalid_name"
    svc.deny(session, cred.id, actor="a")
    with pytest.raises(PasskeyError) as exc:
        svc.rename(session, cred.id, name="x", actor="alice")
    assert reason(exc) == "not_live"


def test_expire_due(svc, session, maya, auth):
    t0 = utcnow()
    cred = register(svc, session, maya, auth, now=t0)
    assert svc.expire_due(session, now=t0 + timedelta(seconds=259199)) == []
    assert svc.expire_due(session, now=t0 + timedelta(seconds=259200)) == [cred.id]
    got = fresh(session, cred)
    assert got.status == "expired" and got.decided_by == "system"
    assert events(session, "passkey_expired")[0]["status"] == "expired"
    assert audits(session, "passkey_expired")[0].target == cred.id
    assert svc.expire_due(session, now=t0 + timedelta(days=5)) == []
    with pytest.raises(PasskeyError):
        svc.approve(session, cred.id, actor="admin")


def test_expire_due_deletes_old_challenges(svc, session, maya, auth):
    t0 = utcnow()
    svc.registration_options(session, maya, binding=NONCE, mac=MAC, now=t0)
    svc.expire_due(session, now=t0 + timedelta(hours=1))
    assert len(session.exec(select(WebAuthnChallenge)).all()) == 1
    svc.expire_due(session, now=t0 + timedelta(hours=1, seconds=121))
    assert session.exec(select(WebAuthnChallenge)).all() == []


def test_expire_due_deletes_used_challenges_an_hour_after_use(svc, session, maya, auth, settings):
    settings.passkey_challenge_seconds = 86400  # still unexpired when the cleanup runs
    approved(svc, session, maya, auth)
    session.execute(delete(WebAuthnChallenge))
    session.commit()
    t0 = utcnow()
    used = svc.assertion_options(session, maya, binding=NONCE, purpose="stepup", mac=MAC, now=t0)
    unused = svc.assertion_options(session, maya, binding=NONCE, purpose="stepup", mac=MAC, now=t0)
    session.execute(update(WebAuthnChallenge).where(WebAuthnChallenge.id == used.challenge_id).values(consumed_at=t0))
    session.commit()
    svc.expire_due(session, now=t0 + timedelta(minutes=59))
    assert len(session.exec(select(WebAuthnChallenge)).all()) == 2
    svc.expire_due(session, now=t0 + timedelta(minutes=61))
    session.expire_all()
    assert [c.id for c in session.exec(select(WebAuthnChallenge)).all()] == [unused.challenge_id]


def test_open_assertion_challenges_are_capped_per_person(svc, session, maya, auth):
    cred = approved(svc, session, maya, auth)
    session.execute(delete(WebAuthnChallenge))
    session.commit()
    t0 = utcnow()
    reg = svc.registration_options(session, maya, binding=NONCE, mac=MAC, kind_context=svc.new_stepup(cred), now=t0)

    def open_ids():
        session.expire_all()
        return {c.id for c in session.exec(select(WebAuthnChallenge).where(WebAuthnChallenge.consumed_at.is_(None))).all()}

    def options(i, now):
        purpose, tx = ("stepup", None) if i % 2 else ("login", "tx")
        return svc.assertion_options(session, maya, binding=NONCE, purpose=purpose, transaction_id=tx, mac=MAC, now=now)

    def finish(ceremony, now):
        return svc.finish_assertion(
            session, maya, challenge_id=ceremony.challenge_id, binding=NONCE, response=auth.get(ceremony.options),
            purpose="stepup", mac=MAC, now=now,
        )  # fmt: skip

    issued = [options(i, t0 + timedelta(seconds=i)) for i in range(12)]
    # Never refused; only the newest OPEN_ASSERTIONS_MAX stay open, and registration challenges are untouched.
    assert open_ids() == {c.challenge_id for c in issued[-OPEN_ASSERTIONS_MAX:]} | {reg.challenge_id}
    assert len(session.exec(select(WebAuthnChallenge)).all()) == 13  # retired rows wait for the cleanup
    assert finish(issued[-1], t0 + timedelta(seconds=13)).id == cred.id
    with pytest.raises(PasskeyError):
        finish(issued[1], t0 + timedelta(seconds=13))  # retired: already used
    # Expired challenges don't count against the cap.
    later = t0 + timedelta(hours=2)
    fresh_ids = {options(1, later).challenge_id for _ in range(OPEN_ASSERTIONS_MAX)}
    assert fresh_ids <= open_ids()


# ------------------------------------------------------------------ reset


def test_reset_semantics(svc, session, maya, auth, settings, hook_calls):
    settings.passkey_max_pending = 2
    a = approved(svc, session, maya, auth)
    stepup = stepped_up(svc, session, maya, auth)
    b = register(svc, session, maya, auth, kind_context=stepup)
    open_challenge = svc.assertion_options(session, maya, binding=NONCE, purpose="stepup", mac=MAC)
    before = ident(session)
    handle, generation = before.user_handle, before.generation

    assert svc.reset(session, "u1", actor="alice") == 2

    after = ident(session)
    assert after.generation == generation + 1 and not after.established and after.reset_count == 1
    assert after.user_handle != handle
    assert [fresh(session, x).status for x in (a, b)] == ["revoked", "revoked"]
    assert fresh(session, a).revoke_reason == "reset"
    assert [(fresh(session, x).decided_by, fresh(session, x).revoked_by) for x in (a, b)] == [("admin", "alice"), (None, "alice")]
    assert session.get(WebAuthnChallenge, open_challenge.challenge_id, populate_existing=True).consumed_at is not None
    assert hook_calls == [("u1", None, "passkeys_reset")]
    assert events(session, "passkeys_reset") == [
        {"person_uid": "u1", "person_name": "Maya Chen", "revoked": 2, "decided_by": "alice"}
    ]
    assert len(events(session, "passkey_revoked")) == 2
    assert audits(session, "passkeys_reset")[0].detail["generation"] == 1
    assert svc.state(session, "u1").state == "none"
    assert not svc.stepup_valid(session, "u1", stepup)
    with pytest.raises(PasskeyError) as exc:
        svc.assertion_options(session, maya, binding=NONCE, purpose="stepup", mac=MAC)
    assert reason(exc) == "no_credential"


def test_reset_without_identity_and_unknown_person(svc, session, maya):
    assert svc.reset(session, "u1", actor="a") == 0
    assert ident(session).generation == 1
    with pytest.raises(PasskeyError) as exc:
        svc.reset(session, "nobody", actor="a")
    assert reason(exc) == "not_found"


def test_finish_after_a_reset_between_options_and_finish(svc, session, maya, auth):
    ceremony = svc.registration_options(session, maya, binding=NONCE, mac=MAC)
    svc.reset(session, "u1", actor="a")
    with pytest.raises(PasskeyError) as exc:
        finish(svc, session, maya, ceremony, auth)
    assert reason(exc) == "challenge_invalid"


def test_finish_when_reset_lands_during_verification(svc, session, maya, auth, monkeypatch, services):
    ceremony = svc.registration_options(session, maya, binding=NONCE, mac=MAC)
    real = passkeys_module.verify_registration_response

    def verify_then_reset(**kwargs):
        from app.db import session_scope

        with session_scope() as other:
            services.passkeys.reset(other, "u1", actor="a")
        return real(**kwargs)

    monkeypatch.setattr(passkeys_module, "verify_registration_response", verify_then_reset)
    with pytest.raises(PasskeyError) as exc:
        finish(svc, session, maya, ceremony, auth)
    assert reason(exc) == "challenge_invalid"
    assert session.exec(select(PasskeyCredential)).all() == []


# ------------------------------------------------------------------ assertion


def test_login_assertion_bound_to_transaction(svc, session, maya, auth):
    cred = approved(svc, session, maya, auth)
    ceremony = svc.assertion_options(session, maya, binding=NONCE, purpose="login", mac=MAC, transaction_id="tx-1")
    assert ceremony.options["userVerification"] == "required"
    assert [c["id"] for c in ceremony.options["allowCredentials"]] == [cred.credential_id]
    response = auth.get(ceremony.options)
    with pytest.raises(PasskeyError) as exc:
        svc.finish_assertion(
            session,
            maya,
            challenge_id=ceremony.challenge_id,
            binding=NONCE,
            response=response,
            purpose="login",
            mac=MAC,
            transaction_id="tx-2",
        )
    assert reason(exc) == "challenge_invalid"
    out = assert_(svc, session, maya, auth, purpose="login", tx="tx-1")
    assert out.id == cred.id and out.last_used_at is not None
    assert audits(session, "passkey_login")[0].target == cred.id
    assert "tx-1" not in audits(session, "passkey_login")[0].detail_json


def test_stepup_assertion_is_audited(svc, session, maya, auth):
    approved(svc, session, maya, auth)
    assert_(svc, session, maya, auth)
    assert len(audits(session, "passkey_stepup")) == 1


@pytest.mark.parametrize("purpose, tx", [("login", None), ("stepup", "tx-1"), ("register", None), ("other", "tx-1")])
def test_bad_purpose(svc, session, maya, auth, purpose, tx):
    approved(svc, session, maya, auth)
    with pytest.raises(PasskeyError) as exc:
        svc.assertion_options(session, maya, binding=NONCE, purpose=purpose, mac=MAC, transaction_id=tx)
    assert reason(exc) == "bad_purpose"
    with pytest.raises(PasskeyError) as exc:
        svc.finish_assertion(
            session, maya, challenge_id="x", binding=NONCE, response={}, purpose=purpose, mac=MAC, transaction_id=tx
        )
    assert reason(exc) == "bad_purpose"


def test_register_challenge_cannot_be_used_for_assertion(svc, session, maya, auth):
    approved(svc, session, maya, auth)
    ceremony = svc.registration_options(session, maya, binding=NONCE, mac=MAC, kind_context=stepped_up(svc, session, maya, auth))
    with pytest.raises(PasskeyError) as exc:
        svc.finish_assertion(
            session,
            maya,
            challenge_id=ceremony.challenge_id,
            binding=NONCE,
            response=auth.get(ceremony.options),
            purpose="stepup",
            mac=MAC,
        )
    assert reason(exc) == "challenge_invalid"


@pytest.mark.parametrize(
    "get, expected",
    [
        ({"origin": "https://evil.example"}, "verification_failed"),
        ({"rp_id": "evil.example"}, "verification_failed"),
        ({"user_verified": False}, "verification_failed"),
        ({"challenge": b64e(b"y" * 32)}, "verification_failed"),
        ({"user_handle": b"someone else"}, "credential_invalid"),
    ],
)
def test_assertion_rejects_bad_responses(svc, session, maya, auth, get, expected):
    cred = approved(svc, session, maya, auth)
    with pytest.raises(PasskeyError) as exc:
        assert_(svc, session, maya, auth, **get)
    assert reason(exc) == expected
    (entry,) = audits(session, "passkey_login_failed")
    assert entry.target == cred.id and entry.detail["reason"] == expected
    attempt = session.exec(select(LoginAttempt)).all()[-1]
    assert attempt.reason == "passkey_auth_failed" and attempt.mac == MAC


def test_assertion_without_user_handle_is_fine(svc, session, maya, auth):
    approved(svc, session, maya, auth)
    assert assert_(svc, session, maya, auth, omit_user_handle=True)


def test_assertion_with_bad_signature(svc, session, maya, auth):
    approved(svc, session, maya, auth)
    ceremony = svc.assertion_options(session, maya, binding=NONCE, purpose="stepup", mac=MAC)
    response = auth.get(ceremony.options)
    response["response"]["signature"] = auth.get(ceremony.options, challenge=b64e(b"z" * 32))["response"]["signature"]
    with pytest.raises(PasskeyError) as exc:
        svc.finish_assertion(
            session, maya, challenge_id=ceremony.challenge_id, binding=NONCE, response=response, purpose="stepup", mac=MAC
        )
    assert reason(exc) == "verification_failed"


def test_assertion_with_malformed_response(svc, session, maya, auth):
    approved(svc, session, maya, auth)
    ceremony = svc.assertion_options(session, maya, binding=NONCE, purpose="stepup", mac=MAC)
    with pytest.raises(PasskeyError) as exc:
        svc.finish_assertion(
            session, maya, challenge_id=ceremony.challenge_id, binding=NONCE, response={"id": 1}, purpose="stepup", mac=MAC
        )
    assert reason(exc) == "verification_failed"
    assert audits(session, "passkey_login_failed")[0].target is None


def test_assertion_options_need_an_approved_credential(svc, session, maya, auth):
    with pytest.raises(PasskeyError) as exc:
        svc.assertion_options(session, maya, binding=NONCE, purpose="stepup", mac=MAC)
    assert reason(exc) == "no_credential"
    register(svc, session, maya, auth)
    with pytest.raises(PasskeyError):
        svc.assertion_options(session, maya, binding=NONCE, purpose="stepup", mac=MAC)


def test_credential_of_another_person_cannot_assert(svc, session, maya, auth):
    approved(svc, session, maya, auth)
    sam = add_person(session, "u2", "Sam")
    approved(svc, session, sam, SoftAuthenticator())
    ceremony = svc.assertion_options(session, sam, binding=NONCE, purpose="stepup", mac=MAC)
    with pytest.raises(PasskeyError) as exc:
        svc.finish_assertion(
            session,
            sam,
            challenge_id=ceremony.challenge_id,
            binding=NONCE,
            response=auth.get(ceremony.options),  # Maya's key
            purpose="stepup",
            mac=MAC,
        )
    assert reason(exc) == "credential_invalid"
    assert audits(session, "passkey_login_failed")[0].target is None  # never names another person's handle


@pytest.mark.parametrize("status", ["pending", "denied", "expired", "cancelled", "revoked"])
def test_only_approved_credentials_assert(svc, session, maya, settings, status):
    main, extra = SoftAuthenticator(), SoftAuthenticator()
    approved(svc, session, maya, main)
    cred = register(svc, session, maya, extra, kind_context=stepped_up(svc, session, maya, main))
    session.execute(update(PasskeyCredential).where(PasskeyCredential.id == cred.id).values(status=status))
    session.commit()
    with pytest.raises(PasskeyError) as exc:
        assert_(svc, session, maya, extra)
    assert reason(exc) == "credential_invalid"
    assert audits(session, "passkey_login_failed")[0].target == cred.id


def test_counter_both_zero_is_accepted_repeatedly(svc, session, maya, auth):
    cred = approved(svc, session, maya, auth)
    assert_(svc, session, maya, auth)
    assert_(svc, session, maya, auth)
    assert fresh(session, cred).sign_count == 0


def test_counter_increasing_is_stored_and_regression_rejected(svc, session, maya):
    auth = SoftAuthenticator(counter_step=1)
    cred = approved(svc, session, maya, auth)
    assert_(svc, session, maya, auth)
    assert_(svc, session, maya, auth)
    assert fresh(session, cred).sign_count == 2
    for replayed in (2, 1, 0):
        with pytest.raises(PasskeyError) as exc:
            assert_(svc, session, maya, auth, sign_count=replayed)
        assert reason(exc) == "counter_regression"
    regressions = audits(session, "passkey_counter_regression")
    assert len(regressions) == 3 and all(r.needs_review for r in regressions)
    assert regressions[0].detail == {"person_uid": "u1", "stored": 2, "received": 2, "mac": MAC}
    assert fresh(session, cred).status == "approved" and fresh(session, cred).sign_count == 2


def test_counter_regression_needs_a_valid_signature(svc, session, maya):
    auth = SoftAuthenticator(counter_step=1)
    approved(svc, session, maya, auth)
    assert_(svc, session, maya, auth)
    with pytest.raises(PasskeyError) as exc:
        assert_(svc, session, maya, auth, sign_count=0, origin="https://evil.example")
    assert reason(exc) == "verification_failed"
    assert audits(session, "passkey_counter_regression") == []


def test_credential_revoked_during_verification(svc, session, maya, auth, monkeypatch):
    cred = approved(svc, session, maya, auth)
    real = passkeys_module.verify_authentication_response

    def verify_then_revoke(**kwargs):
        from app.db import session_scope

        with session_scope() as other:
            svc.revoke(other, cred.id, actor="a", reason="x")
        return real(**kwargs)

    monkeypatch.setattr(passkeys_module, "verify_authentication_response", verify_then_revoke)
    with pytest.raises(PasskeyError) as exc:
        assert_(svc, session, maya, auth)
    assert reason(exc) == "credential_invalid"
    assert fresh(session, cred).last_used_at is None


# ------------------------------------------------------------------ rate limits


def test_enrollment_rate_limit_per_person(svc, session, maya, auth, settings):
    t0 = utcnow()
    for i in range(5):
        svc.registration_options(session, maya, binding=NONCE, mac=f"aa:bb:cc:00:01:0{i}", now=t0 + timedelta(minutes=i))
    with pytest.raises(RateLimited) as exc:
        svc.registration_options(session, maya, binding=NONCE, mac=MAC2, now=t0 + timedelta(minutes=10))
    assert exc.value.retry_after == 50 * 60
    assert svc.registration_options(session, maya, binding=NONCE, mac=MAC2, now=t0 + timedelta(minutes=60))


def test_enrollment_rate_limit_per_mac(svc, session, auth, settings):
    t0 = utcnow()
    for i in range(5):
        person = add_person(session, f"p{i}", f"P{i}")
        svc.registration_options(session, person, binding=NONCE, mac=MAC, now=t0)
    other = add_person(session, "p9", "P9")
    with pytest.raises(RateLimited) as exc:
        svc.registration_options(session, other, binding=NONCE, mac=MAC, now=t0 + timedelta(seconds=1))
    assert exc.value.reason == "rate_limited" and exc.value.retry_after == 3599
    assert svc.registration_options(session, other, binding=NONCE, mac=MAC2, now=t0)


def test_assertion_failure_rate_limit_per_mac(svc, session, maya, auth, settings, services):
    settings.passkey_auth_max_failures = 2
    approved(svc, session, maya, auth)
    t0 = utcnow()
    for _ in range(2):
        with pytest.raises(PasskeyError):
            assert_(svc, session, maya, auth, now=t0, origin="https://evil.example")
    with pytest.raises(RateLimited) as exc:
        svc.assertion_options(session, maya, binding=NONCE, purpose="stepup", mac=MAC, now=t0)
    assert exc.value.retry_after == 600
    with pytest.raises(RateLimited):
        svc.finish_assertion(session, maya, challenge_id="x", binding=NONCE, response={}, purpose="stepup", mac=MAC, now=t0)
    assert svc.auth_retry_after(session, MAC2, t0) == 0
    assert assert_(svc, session, maya, auth, mac=MAC2, now=t0)
    assert assert_(svc, session, maya, auth, now=t0 + timedelta(seconds=600))
    # The guest sign-in limiter ignores passkey rows.
    assert services.limiter.retry_after(session, IP, MAC, t0) == 0


# ------------------------------------------------------------------ disqualification and purge


def test_on_person_disqualified(svc, session, maya, auth, settings, hook_calls):
    settings.passkey_max_pending = 2
    main = approved(svc, session, maya, auth)
    pending = register(svc, session, maya, SoftAuthenticator(), kind_context=stepped_up(svc, session, maya, auth))
    open_challenge = svc.assertion_options(session, maya, binding=NONCE, purpose="stepup", mac=MAC)
    assert svc.on_person_disqualified(session, "u1") == [pending.id]
    assert fresh(session, pending).status == "cancelled"
    assert fresh(session, main).status == "approved"
    assert session.get(WebAuthnChallenge, open_challenge.challenge_id, populate_existing=True).consumed_at is not None
    assert hook_calls == [("u1", None, "person_disqualified")]
    assert events(session, "passkey_cancelled")[0]["id"] == pending.id
    assert audits(session, "passkey_cancelled")[0].detail["reason"] == "person no longer elevated"


def test_on_person_disqualified_joined_leaves_the_commit_to_the_caller(svc, session, maya, auth):
    cred = register(svc, session, maya, auth)
    maya.access_level = AccessLevel.standard.value
    session.add(maya)
    session.flush()  # the caller's demotion, not committed yet
    assert svc.on_person_disqualified(session, "u1", join=True) == [cred.id]
    assert events(session, "passkey_cancelled") == []  # published by the caller after its commit
    session.rollback()  # the caller fails: both roll back, and the queued event is dropped
    assert session.get(Person, "u1", populate_existing=True).access_level == "elevated"
    assert fresh(session, cred).status == "pending"
    publish_deferred(svc.bus, session)
    assert events(session, "passkey_cancelled") == []


def test_on_person_disqualified_joined_then_committed_by_the_caller(svc, session, maya, auth):
    cred = register(svc, session, maya, auth)
    maya.access_level = AccessLevel.standard.value
    session.add(maya)
    session.flush()
    svc.on_person_disqualified(session, "u1", join=True)
    session.commit()
    publish_deferred(svc.bus, session)
    assert session.get(Person, "u1", populate_existing=True).access_level == "standard"
    assert fresh(session, cred).status == "cancelled"
    assert [e["id"] for e in events(session, "passkey_cancelled")] == [cred.id]


def test_on_person_disqualified_join_without_open_transaction_commits_and_publishes(svc, session, maya, auth):
    cred = register(svc, session, maya, auth)
    assert svc.on_person_disqualified(session, "u1", join=True) == [cred.id]
    assert [e["id"] for e in events(session, "passkey_cancelled")] == [cred.id]


def test_on_person_disqualified_refuses_an_open_transaction_unless_joined(svc, session, maya):
    maya.access_level = AccessLevel.standard.value
    session.add(maya)
    session.flush()
    with pytest.raises(RuntimeError):
        svc.on_person_disqualified(session, "u1")


@pytest.mark.parametrize("change", ["blocked", "standard", "unknown", "removed"])
def test_approve_refuses_a_person_who_is_not_elevated(svc, session, maya, auth, change):
    cred = register(svc, session, maya, auth)
    if change == "blocked":
        maya.blocked = True
    elif change == "standard":
        maya.access_level = AccessLevel.standard.value
    elif change == "unknown":
        maya.access_level = "superuser"
    if change == "removed":
        session.connection().exec_driver_sql("PRAGMA foreign_keys=OFF")
        session.delete(maya)
    else:
        session.add(maya)
    session.commit()
    with pytest.raises(PasskeyError) as exc:
        svc.approve(session, cred.id, actor="admin")
    assert reason(exc) == "person_ineligible"
    assert fresh(session, cred).status == "pending"
    assert events(session, "passkey_approved") == []


def test_person_removal_purges_passkey_rows(svc, services, session, maya, auth, hook_calls):
    session.add(Device(mac=MAC, person_uid="u1", revoked=True))
    session.commit()
    approved(svc, session, maya, auth)
    svc.assertion_options(session, maya, binding=NONCE, purpose="stepup", mac=MAC)
    assert services.devices.remove_person_if_orphaned(session, "u1", actor="admin")
    for model in (PasskeyIdentity, PasskeyCredential, WebAuthnChallenge, Person, Device):
        assert session.exec(select(model)).all() == []
    assert hook_calls == [("u1", None, "person_removed")]
    # A recreated person starts with nothing.
    again = add_person(session)
    assert svc.state(session, "u1").state == "none"
    assert svc.registration_options(session, again, binding=NONCE, mac=MAC2).kind == "first"


def test_person_purgers_run_in_order_before_the_person_row(services, session, maya):
    session.add(Device(mac=MAC, person_uid="u1", revoked=True))
    session.commit()
    seen = []
    services.devices.person_purgers.insert(0, lambda s, uid: seen.append(("first", s.get(Person, uid) is not None)))
    assert services.devices.remove_person_if_orphaned(session, "u1", actor="admin")
    assert seen == [("first", True)]


# ------------------------------------------------------------------ helpers


def test_name_helpers():
    assert clean_name("a" * 80) == "a" * 60
    assert clean_name(None) == ""
    assert clean_name(" \u200bTab\tand\u202e  spaces ") == "Tab and spaces"
    assert default_name("Mozilla/5.0 (Linux; Android 15)") == "Passkey on Android"
    assert default_name(None) == "Passkey"
    assert ua_hint("Mozilla/5.0 (Macintosh; Intel Mac OS X)") == "Mac"
    assert ua_hint("Mozilla/5.0 (Windows NT 10.0)") == "Windows"
    assert ua_hint("Mozilla/5.0 (X11; CrOS x86_64)") == "ChromeOS"
    assert ua_hint("Mozilla/5.0 (iPad; CPU OS 17)") == "iPad"
    assert ua_hint("Mozilla/5.0 (X11; Linux x86_64)") == "Linux"


def test_registration_limit_is_counted_under_the_write_lock(svc, session, maya, auth, settings, monkeypatch):
    """The per-person limit check, the challenge row and the attempt row are one write transaction."""
    seen = []
    original = svc._enroll_retry_after

    def spy(s, *args):
        seen.append(s.connection().connection.driver_connection.in_transaction)
        return original(s, *args)

    monkeypatch.setattr(svc, "_enroll_retry_after", spy)
    settings.passkey_enroll_max_per_hour = 1
    svc.registration_options(session, maya, binding=NONCE, mac=MAC)
    with pytest.raises(RateLimited):
        svc.registration_options(session, maya, binding=NONCE, mac=MAC2)
    assert seen == [True, True]
    assert len(session.exec(select(WebAuthnChallenge)).all()) == 1


def test_remove_person_if_orphaned_takes_no_write_lock_when_nothing_to_do(services, session, maya, monkeypatch):
    session.add(Device(mac=MAC, person_uid="u1"))
    session.commit()
    calls = []
    monkeypatch.setattr("app.devices.immediate", lambda *a, **k: calls.append(1))
    assert not services.devices.remove_person_if_orphaned(session, "u1", actor="admin")
    assert not services.devices.remove_person_if_orphaned(session, "nobody", actor="admin")
    assert calls == []


def test_remove_person_if_orphaned_rechecks_under_the_lock(services, session, maya, monkeypatch):
    session.add(Device(mac=MAC, person_uid="u1", revoked=True))
    session.commit()
    checks = iter([True, False])  # a device came back between the read and the lock
    monkeypatch.setattr(services.devices, "_orphaned", lambda *a, **k: next(checks))
    assert not services.devices.remove_person_if_orphaned(session, "u1", actor="admin")
    assert session.get(Person, "u1") is not None
