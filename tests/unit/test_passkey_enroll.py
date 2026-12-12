"""/passkeys*: the enrollment prompt, the manage page, registration, step-up and cancel."""

from __future__ import annotations

from datetime import timedelta

import pytest
from sqlalchemy import update
from sqlmodel import select

from app.models import AccessLevel, AuditLog, DeviceType, PasskeyCredential, PasskeyStatus, Person, utcnow
from app.routes.passkeys import PK_CREATED, PK_DISMISSED, PK_STEPUP, last_outcome, tx_of

from ..conftest import GUEST_IP, GUEST_MAC
from ..passkey_flow import (
    APP_HOST,
    GUEST_HOST,
    MAYA,
    SAM,
    SAM_IP,
    SAM_MAC,
    Flow,
    approved_passkey,
    configure,
    elevated_person,
)
from ..webauthn_fake import SoftAuthenticator, SoftKey

TX = "t" * 43


@pytest.fixture
def settings(settings):
    configure(settings)
    return settings


@pytest.fixture
async def maya(services, session, opn):
    services.neighbors.ttl = 0
    return await elevated_person(services, session, opn=opn)


@pytest.fixture
def flow(app, maya):
    f = Flow(app)
    yield f
    f.close()


def creds(session, uid="u1"):
    session.expire_all()
    return list(session.exec(select(PasskeyCredential).where(PasskeyCredential.person_uid == uid)).all())


def register_ok(flow, session, **kw):
    r = flow.register(**kw)
    assert r.status_code == 200, r.text
    return creds(session)[-1]


def force(session, pk, **values):
    session.execute(update(PasskeyCredential).where(PasskeyCredential.id == pk).values(**values))
    session.commit()


async def boom(*_a, **_k):
    raise RuntimeError("neighbor table down")


# ------------------------------------------------------------------ small helpers
def test_tx_shape():
    assert tx_of(TX) == TX and tx_of("short") is None and tx_of(None) is None and tx_of("a/b" + "c" * 20) is None
    assert tx_of(["x"]) is None


def test_last_outcome(session, services, maya):
    assert last_outcome(session, "u1", 0) is None
    cred = approved_passkey(services, session, maya)[0]
    assert last_outcome(session, "u1", cred.generation) is None  # approved
    services.passkeys.revoke(session, cred.id, actor="admin", reason="x")
    assert last_outcome(session, "u1", cred.generation) is None  # revoked: not an "outcome"
    for status, expected in (("denied", "denied"), ("cancelled", "cancelled"), ("expired", "expired")):
        force(session, cred.id, status=status)
        assert last_outcome(session, "u1", cred.generation) == expected
    force(session, cred.id, status="pending", expires_at=utcnow() - timedelta(seconds=1))
    assert last_outcome(session, "u1", cred.generation) == "expired"  # the sweeper hasn't run yet
    force(session, cred.id, status="pending", expires_at=utcnow() + timedelta(hours=1))
    assert last_outcome(session, "u1", cred.generation) is None


# ------------------------------------------------------------------ host, switch, eligibility
GETS = ["/passkeys", "/passkeys/status"]
POSTS = [
    "/passkeys/register/options",
    "/passkeys/register/verify",
    "/passkeys/auth/options",
    "/passkeys/auth/verify",
    "/passkeys/later",
    "/passkeys/abc/cancel",
]


@pytest.mark.parametrize("path", GETS + POSTS)
async def test_only_on_the_guest_host(flow, path):
    method = "get" if path in GETS else "post"
    assert getattr(flow.browser, method)(f"https://{APP_HOST}{path}", follow_redirects=False).status_code == 404
    other = getattr(flow.browser, method)(f"https://{GUEST_HOST}{path}", headers={"Host": "x.example"}, follow_redirects=False)
    assert other.status_code == 404


async def test_disabled_means_not_available_and_404(flow, settings):
    settings.secret_key = "short"
    page = flow.manage()
    assert page.status_code == 503 and "available right now" in page.text
    assert flow.get(f"https://{GUEST_HOST}/passkeys/status").status_code == 404
    for path in POSTS:
        assert flow.browser.post(f"https://{GUEST_HOST}{path}", json={}).status_code == 404, path


@pytest.fixture
async def standard(app, services, session, opn):
    """A registered device whose person is a standard guest."""
    services.neighbors.ttl = 0
    await services.devices.register(
        session, contact=MAYA, mac=GUEST_MAC, ip=GUEST_IP, device_type=DeviceType.phone, nickname=None, user_agent=None
    )
    opn.add_arp(GUEST_IP, GUEST_MAC)
    f = Flow(app)
    yield f
    f.close()


def assert_refused(flow, *, sam_cred=None):
    page = flow.manage()
    assert page.status_code == 403 and "available from this device" in page.text and "passkey" not in page.text.lower()
    assert flow.get(f"https://{GUEST_HOST}/passkeys/status").status_code == 403
    for path in [p for p in POSTS if "cancel" not in p] + [f"/passkeys/{sam_cred or 'abc'}/cancel"]:
        assert flow.post(path).status_code == 403, path


async def test_standard_guest_gets_403_everywhere_and_no_prompt(standard):
    assert_refused(standard)
    assert "passkey" not in standard.get(f"https://{GUEST_HOST}/").text.lower()


async def test_unknown_device_and_blocked_person_get_403(flow, services, session, maya, opn):
    stranger = Flow(flow.app, ip="10.0.20.99")  # not in ARP: unknown device
    assert_refused(stranger)
    stranger.close()
    await services.devices.revoke_person(session, session.get(Person, "u1"), actor="admin")
    assert_refused(flow)


async def test_outside_the_guest_networks_gets_403(flow, settings):
    settings.forward_auth_untrusted_networks = "10.9.0.0/24"
    assert_refused(flow)


async def test_neighbor_failure_is_503_never_a_page(flow, services, monkeypatch):
    monkeypatch.setattr(services.neighbors, "mac_for", boom)
    assert flow.manage().status_code == 503
    assert flow.get(f"https://{GUEST_HOST}/passkeys/status").status_code == 503
    for path in POSTS:
        assert flow.post(path).status_code == 503, path


# ------------------------------------------------------------------ the prompt on the portal pages
async def test_elevated_guest_sees_the_prompt_and_can_skip(flow):
    home = flow.get(f"https://{GUEST_HOST}/")
    assert home.status_code == 200
    assert (
        "Set up a passkey to securely access additional household services using Face ID, fingerprint, or your device PIN."
        in home.text
    )
    assert "Set up passkey" in home.text and "Maybe later" in home.text
    token = flow.token()
    later = flow.post_json("/passkeys/later", {}, token)
    assert later.status_code == 303 and later.headers["location"] == "/"
    assert flow.session_data()[PK_DISMISSED] is True
    again = flow.get(f"https://{GUEST_HOST}/").text
    assert "Maybe later" not in again and "Manage passkeys" in again
    assert flow.manage().status_code == 200  # revisiting later still works


async def test_prompt_shows_status_instead_once_there_is_a_request(flow, services, session, maya):
    cred = register_ok(flow, session)
    home = flow.get(f"https://{GUEST_HOST}/").text
    assert "waiting for the administrator" in home and "Manage passkeys" in home and "Maybe later" not in home
    services.passkeys.approve(session, cred.id, actor="admin")
    home = flow.get(f"https://{GUEST_HOST}/").text
    assert "Passkey set up." in home and "Maybe later" not in home
    services.passkeys.revoke(session, cred.id, actor="admin", reason="lost")
    home = flow.get(f"https://{GUEST_HOST}/").text
    assert "need the administrator" in home and "Set up passkey" not in home


async def test_no_prompt_when_off_or_on_another_host_or_when_lookup_fails(flow, settings, services, monkeypatch):
    assert "Manage passkeys" not in flow.get(f"https://{APP_HOST}/").text
    monkeypatch.setattr(services.neighbors, "mac_for", boom)
    assert "passkey" not in flow.get(f"https://{GUEST_HOST}/").text.lower()
    monkeypatch.undo()
    settings.secret_key = "short"
    assert "passkey" not in flow.get(f"https://{GUEST_HOST}/").text.lower()


# ------------------------------------------------------------------ registration
async def test_first_registration_is_pending_and_remembered_in_this_browser(flow, services, session):
    page = flow.manage()
    assert page.status_code == 200 and "Set up passkey" in page.text and page.headers["cache-control"] == "no-store"
    assert "data-pk-register" in page.text and "<script>" not in page.text
    done = flow.register(name="Maya's phone")
    assert done.status_code == 200 and done.json() == {"next": "/passkeys"}
    [cred] = creds(session)
    assert cred.status == "pending" and cred.kind == "first" and cred.name == "Maya's phone"
    assert flow.session_data()[PK_CREATED] == cred.id
    waiting = flow.manage()
    assert "waiting for the administrator" in waiting.text and cred.confirm_code in waiting.text
    assert 'data-pk-poll="/passkeys/status"' in waiting.text and "Cancel this request" in waiting.text
    assert flow.get(f"https://{GUEST_HOST}/passkeys/status").json()["state"] == "pending"
    assert cred.credential_id not in waiting.text and cred.public_key not in waiting.text
    # A second request while one is pending is refused with a plain message.
    again = flow.register()
    assert again.status_code == 409 and "already waiting" in again.json()["error"]


async def test_enrollment_with_tx_keeps_the_transaction_and_returns_to_sign_in(flow, services, session):
    done = flow.register(tx=TX)
    assert done.json() == {"next": f"/passkeys?tx={TX}"}
    cred = creds(session)[0]
    services.passkeys.approve(session, cred.id, actor="admin")
    back = flow.manage(tx=TX)
    assert back.status_code == 303 and back.headers["location"] == f"/auth/passkey?tx={TX}"
    # A malformed tx is dropped, never echoed.
    odd = flow.manage(tx="<script>x</script>")
    assert odd.status_code == 200 and "<script>x" not in odd.text


async def test_the_page_carries_a_valid_tx_into_the_register_button(flow):
    page = flow.manage(tx=TX)
    assert f'data-pk-tx="{TX}"' in page.text
    assert "data-pk-tx" not in flow.manage(tx="bad tx").text


async def test_a_bad_registration_response_is_refused(flow, session):
    r = flow.register(origin="https://evil.example")
    assert r.status_code == 403 and creds(session) == []
    assert PK_CREATED not in flow.session_data()


async def test_registration_options_need_this_browsers_nonce_and_csrf(flow):
    assert flow.browser.post(f"https://{GUEST_HOST}/passkeys/register/options", json={}).status_code == 403  # no CSRF
    options = flow.post("/passkeys/register/options").json()
    other = Flow(flow.app)
    response = flow.auth.create(options["options"])
    r = other.post("/passkeys/register/verify", {"challenge_id": options["challenge_id"], "response": response})
    other.close()
    assert r.status_code == 403  # another browser's nonce can't finish this ceremony


async def test_enroll_rate_limit_answers_429(flow, settings):
    settings.passkey_enroll_max_per_hour = 1
    assert flow.post("/passkeys/register/options").status_code == 200
    limited = flow.post("/passkeys/register/options")
    assert limited.status_code == 429 and limited.json()["retry_after"] > 0


async def test_registration_exception_is_503(flow, services, monkeypatch):
    def fail(*_a, **_k):
        raise RuntimeError("db")

    monkeypatch.setattr(services.passkeys, "registration_options", fail)
    assert flow.post("/passkeys/register/options").status_code == 503
    monkeypatch.undo()
    options = flow.post("/passkeys/register/options").json()
    monkeypatch.setattr(services.passkeys, "finish_registration", fail)
    response = flow.auth.create(options["options"])
    r = flow.post("/passkeys/register/verify", {"challenge_id": options["challenge_id"], "response": response})
    assert r.status_code == 503


async def test_a_non_object_body_is_refused(flow):
    r = flow.browser.post(
        f"https://{GUEST_HOST}/passkeys/register/verify",
        content="[1]",
        headers={"X-CSRF-Token": flow.token(), "Content-Type": "application/json"},
    )
    assert r.status_code == 403


async def test_locked_person_is_sent_to_the_administrator(flow, services, session, maya):
    cred = approved_passkey(services, session, maya)[0]
    services.passkeys.revoke(session, cred.id, actor="admin", reason="lost")
    page = flow.manage()
    assert page.status_code == 200 and "contact the administrator" in page.text and "data-pk-register" not in page.text
    refused = flow.register()
    assert refused.status_code == 403 and "Contact the administrator" in refused.json()["error"]
    assert flow.get(f"https://{GUEST_HOST}/passkeys/status").json()["state"] == "locked"


# ------------------------------------------------------------------ outcomes
@pytest.mark.parametrize("status, text", [("denied", "not approved"), ("expired", "expired"), ("cancelled", "cancelled")])
async def test_last_outcome_is_shown_and_a_new_request_is_allowed(flow, session, status, text):
    cred = register_ok(flow, session)
    force(session, cred.id, status=status)
    page = flow.manage()
    assert text in page.text and "data-pk-register" in page.text
    assert flow.get(f"https://{GUEST_HOST}/passkeys/status").json()["state"] == status
    assert flow.register(auth=SoftAuthenticator()).status_code == 200


async def test_pending_past_its_deadline_reads_as_expired(flow, session):
    cred = register_ok(flow, session)
    force(session, cred.id, expires_at=utcnow() - timedelta(seconds=1))
    assert flow.get(f"https://{GUEST_HOST}/passkeys/status").json()["state"] == "expired"


# ------------------------------------------------------------------ step-up and additional passkeys
@pytest.fixture
def approved(flow, services, session, maya):
    cred, flow.auth = approved_passkey(services, session, maya)
    return cred


async def test_approved_person_sees_only_the_state_until_stepping_up(flow, approved):
    page = flow.manage()
    assert "Passkey set up." in page.text and "data-pk-stepup" in page.text
    assert "Add another passkey" not in page.text and "pk-list" not in page.text
    assert "contact the administrator" in page.text
    refused = flow.register(auth=SoftAuthenticator())
    assert refused.status_code == 403 and refused.json()["stepup"] is True


async def test_stepup_unlocks_details_and_additional_registration_stays_pending(flow, services, session, approved):
    done = flow.stepup()
    assert done.status_code == 200 and done.json() == {"next": "/passkeys"}
    assert flow.session_data()[PK_STEPUP]["credential_pk"] == approved.id
    page = flow.manage()
    assert "pk-list" in page.text and "Add another passkey" in page.text and "Approved" in page.text
    second = SoftAuthenticator()
    assert flow.register(auth=second, name="Laptop").status_code == 200
    kinds = {c.name: (c.kind, c.status) for c in creds(session)}
    assert kinds["Laptop"] == ("additional", "pending")
    # The existing passkey cannot approve it, and the pending one cannot sign in.
    assert services.passkeys.state(session, "u1").approved[0].id == approved.id
    page = flow.manage().text
    assert "Waiting for approval" in page and "Cancel this request" in page
    assert flow.get(f"https://{GUEST_HOST}/passkeys/status").json()["state"] == "approved"
    audit = [a.action for a in session.exec(select(AuditLog)).all()]
    assert "passkey_stepup" in audit and "passkey_requested" in audit


async def test_stepup_must_be_fresh_current_and_the_same_person(flow, services, session, maya, approved, opn):
    flow.stepup()
    ok = flow.session_data()[PK_STEPUP]
    # An old step-up is not honoured, at options or at finish.
    for age in (flow.app.state.services.settings.passkey_stepup_seconds + 5,):
        old = dict(ok, at=(utcnow() - timedelta(seconds=age)).isoformat())
        flow.set_session(**{PK_STEPUP: old})
        assert flow.register(auth=SoftAuthenticator()).status_code == 403
        assert "data-pk-stepup" in flow.manage().text
    # A step-up for another person, another generation, or a revoked credential is refused.
    for forged in (dict(ok, person_uid="u2"), dict(ok, generation=ok["generation"] + 1), "junk", {"at": "x"}):
        flow.set_session(**{PK_STEPUP: forged})
        assert flow.register(auth=SoftAuthenticator()).status_code == 403
    flow.set_session(**{PK_STEPUP: ok})
    services.passkeys.revoke(session, approved.id, actor="admin", reason="x")
    assert flow.register(auth=SoftAuthenticator()).status_code == 403
    assert "data-pk-register" not in flow.manage().text


async def test_stepup_is_also_checked_at_finish(flow, session, approved):
    flow.stepup()
    options = flow.post("/passkeys/register/options").json()
    flow.set_session(**{PK_STEPUP: None})
    response = SoftAuthenticator().create(options["options"])
    r = flow.post("/passkeys/register/verify", {"challenge_id": options["challenge_id"], "response": response})
    assert r.status_code == 403 and len(creds(session)) == 1


async def test_stepup_needs_an_approved_passkey_and_a_good_assertion(flow, services, session, maya):
    assert flow.post("/passkeys/auth/options").status_code == 403  # no passkey: nothing to step up with
    flow.auth = approved_passkey(services, session, maya)[1]
    bad = flow.stepup(user_verified=False)
    assert bad.status_code == 403 and PK_STEPUP not in flow.session_data()
    flow.auth = SoftAuthenticator(keys=[SoftKey()])  # a key the portal has never seen
    assert flow.stepup().status_code == 403
    assert PK_STEPUP not in flow.session_data()


async def test_stepup_rate_limit_and_failure_modes(flow, services, session, maya, monkeypatch):
    flow.auth = approved_passkey(services, session, maya)[1]
    for _ in range(services.settings.passkey_auth_max_failures):
        flow.stepup(user_verified=False)
    assert flow.post("/passkeys/auth/options").status_code == 429


async def test_stepup_exceptions_are_503(flow, services, session, maya, monkeypatch):
    approved_passkey(services, session, maya)

    def fail(*_a, **_k):
        raise RuntimeError("db")

    monkeypatch.setattr(services.passkeys, "assertion_options", fail)
    assert flow.post("/passkeys/auth/options").status_code == 503
    monkeypatch.undo()
    monkeypatch.setattr(services.passkeys, "finish_assertion", fail)
    assert flow.post("/passkeys/auth/verify", {"challenge_id": "x", "response": {}}).status_code == 503


async def test_the_limit_of_passkeys_is_explained(flow, services, session, approved, settings):
    settings.passkey_max_per_person = 1
    flow.stepup()
    r = flow.register(auth=SoftAuthenticator())
    assert r.status_code == 409 and "number of passkeys" in r.json()["error"]


# ------------------------------------------------------------------ confirm code and cancel
async def test_another_browser_of_the_same_person_never_sees_the_code(flow, app, session, maya):
    cred = register_ok(flow, session)
    second = Flow(app)  # same person, a different browser
    page = second.manage()
    assert "A passkey request from another device is waiting. If that was not you, tell the administrator." in page.text
    assert cred.confirm_code not in page.text and "Cancel this request" not in page.text
    assert second.get(f"https://{GUEST_HOST}/passkeys/status").json()["state"] == "pending"
    assert cred.confirm_code not in second.get(f"https://{GUEST_HOST}/passkeys/status").text
    # ... and it can't cancel it either.
    assert second.post(f"/passkeys/{cred.id}/cancel").status_code == 403
    assert creds(session)[0].status == "pending"
    second.close()


async def test_cancel_from_the_creating_browser_and_when_stepped_up(flow, app, services, session, approved):
    flow.stepup()
    flow.register(auth=SoftAuthenticator(), name="Tablet")
    tablet = next(c for c in creds(session) if c.name == "Tablet")
    # Stepped-up browser (no pk_created) may cancel; so may the creating browser without a step-up.
    keeper = Flow(app)
    keeper.set_session(**{PK_CREATED: tablet.id})
    page = keeper.manage()
    assert "data-pk-stepup" in page.text and "/cancel" in page.text
    r = keeper.post(f"/passkeys/{tablet.id}/cancel")
    assert r.status_code == 303 and r.headers["location"] == "/passkeys"
    assert next(c for c in creds(session) if c.name == "Tablet").status == "cancelled"
    # Cancelling again is harmless.
    assert keeper.post(f"/passkeys/{tablet.id}/cancel").status_code == 303
    keeper.close()
    flow.register(auth=SoftAuthenticator(), name="Watch")
    watch = next(c for c in creds(session) if c.name == "Watch")
    assert flow.post(f"/passkeys/{watch.id}/cancel").status_code == 303
    assert next(c for c in creds(session) if c.name == "Watch").status == "cancelled"
    assert [a.action for a in session.exec(select(AuditLog)).all()].count("passkey_cancelled") == 2


async def test_cancel_by_the_creating_browser_alone(flow, session):
    cred = register_ok(flow, session)
    assert flow.post(f"/passkeys/{cred.id}/cancel").status_code == 303
    assert creds(session)[0].status == PasskeyStatus.cancelled.value
    assert "cancelled" in flow.manage().text


async def test_cancel_refused_without_step_up_or_creation_and_for_unknown_ids(flow, app, session, services, maya):
    cred = register_ok(flow, session)
    flow.set_session(**{PK_CREATED: "someone-elses-handle"})
    assert flow.post(f"/passkeys/{cred.id}/cancel").status_code == 403
    flow.set_session(**{PK_CREATED: None})
    assert flow.post(f"/passkeys/{cred.id}/cancel").status_code == 403
    assert flow.post("/passkeys/unknown/cancel").status_code == 403
    assert creds(session)[0].status == "pending"


async def test_cancel_exception_and_dismiss_exception_are_503(flow, services, session, monkeypatch):
    cred = register_ok(flow, session)

    def fail(*_a, **_k):
        raise RuntimeError("db")

    monkeypatch.setattr(services.passkeys, "cancel", fail)
    assert flow.post(f"/passkeys/{cred.id}/cancel").status_code == 503
    monkeypatch.undo()
    monkeypatch.setattr(services.neighbors, "mac_for", boom)
    assert flow.post("/passkeys/later").status_code == 503


async def test_a_person_cannot_see_cancel_or_use_anothers_credentials(flow, app, services, session, opn, maya):
    cred, flow.auth = approved_passkey(services, session, maya)
    sam = await elevated_person(services, session, SAM, SAM_MAC, SAM_IP, opn=opn)
    other = Flow(app, ip=SAM_IP)
    page = other.manage()
    assert page.status_code == 200 and "Approved" not in page.text and "Set up passkey" in page.text
    # Maya's handle, Maya's step-up cookie replayed in Sam's browser: nothing.
    flow.stepup()
    other.set_session(**{PK_STEPUP: flow.session_data()[PK_STEPUP], PK_CREATED: cred.id})
    assert other.post(f"/passkeys/{cred.id}/cancel").status_code == 403
    assert "pk-list" not in other.manage().text
    assert other.register().status_code == 200  # Sam gets his own first passkey, never Maya's additional kind
    assert [c.kind for c in creds(session, "u2")] == ["first"]
    assert other.post("/passkeys/auth/options").status_code == 403  # Sam has no approved passkey
    assert sam.contact_uid == "u2"
    other.close()


async def test_auto_approve_never_approves_a_passkey(flow, services, session, maya):
    await services.approvals.set_auto_approve(session, seconds=3600, kinds=None, actor="admin")
    cred = register_ok(flow, session)
    assert cred.status == "pending"
    assert cred.decided_by is None


async def test_denied_and_expired_cannot_sign_in(flow, services, session):
    cred = register_ok(flow, session)
    services.passkeys.deny(session, cred.id, actor="admin")
    assert flow.stepup().status_code == 403
    assert flow.get(f"https://{GUEST_HOST}/passkeys/status").json()["state"] == "denied"


async def test_demoted_person_loses_the_passkey_pages(flow, services, session, maya):
    services.devices.set_access_level(session, session.get(Person, "u1"), AccessLevel.standard, actor="admin")
    assert flow.manage().status_code == 403


# ------------------------------------------------------------------ an additional request's block
OTHER_DEVICE = "A passkey request from another device is waiting. If that was not you, tell the administrator."


async def test_additional_request_shows_its_code_only_where_it_was_made(flow, app, services, session, approved):
    flow.stepup()
    assert flow.register(auth=SoftAuthenticator(), name="Laptop").status_code == 200
    extra = next(c for c in creds(session) if c.name == "Laptop")
    mine = flow.manage().text
    assert extra.confirm_code in mine and "Your new passkey is waiting for the administrator." in mine
    assert 'data-pk-poll="/passkeys/status"' in mine and 'data-pk-state="approved"' in mine and "Passkey set up." in mine
    status = flow.get(f"https://{GUEST_HOST}/passkeys/status").json()
    assert status == {"state": "approved", "pending": True}
    for stepped in (False, True):
        other = Flow(app, auth=flow.auth)
        if stepped:
            other.auth = SoftAuthenticator(keys=[flow.auth.keys[0]])  # the same passkey, another browser
            assert other.stepup().status_code == 200
        seen = other.manage().text
        assert OTHER_DEVICE in seen and extra.confirm_code not in seen
        other.close()
    services.passkeys.approve(session, extra.id, actor="admin")
    after = flow.manage().text
    assert extra.confirm_code not in after and "waiting for the administrator" not in after and "data-pk-poll" not in after
    assert flow.get(f"https://{GUEST_HOST}/passkeys/status").json() == {"state": "approved", "pending": False}


async def test_additional_request_block_disappears_when_denied(flow, services, session, approved):
    flow.stepup()
    flow.register(auth=SoftAuthenticator(), name="Laptop")
    extra = next(c for c in creds(session) if c.name == "Laptop")
    services.passkeys.deny(session, extra.id, actor="admin")
    after = flow.manage().text
    assert extra.confirm_code not in after and "waiting for the administrator" not in after and "data-pk-poll" not in after


async def test_a_step_up_does_not_survive_a_reset(flow, services, session, maya, approved):
    assert flow.stepup().status_code == 200
    old = flow.session_data()[PK_STEPUP]
    assert "pk-list" in flow.manage().text
    services.passkeys.reset(session, "u1", actor="admin")
    # The new generation gets its own approved passkey; the old step-up is refused everywhere.
    flow.auth = approved_passkey(services, session, maya)[1]
    assert "pk-list" not in flow.manage().text
    refused = flow.register(auth=SoftAuthenticator())
    assert refused.status_code == 403 and refused.json()["stepup"] is True
    fresh = flow.stepup()
    assert fresh.status_code == 200
    options = flow.post("/passkeys/register/options").json()
    flow.set_session(**{PK_STEPUP: old})
    response = SoftAuthenticator().create(options["options"])
    r = flow.post("/passkeys/register/verify", {"challenge_id": options["challenge_id"], "response": response})
    assert r.status_code == 403 and r.json()["stepup"] is True
    assert [c.status for c in creds(session) if c.status == "pending"] == []
