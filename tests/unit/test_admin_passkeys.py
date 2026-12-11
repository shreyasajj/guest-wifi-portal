"""Admin passkey pages: the deep link and its sign-in return path, the request card, approve / deny, a
person's passkeys, rename, revoke, sessions and Reset Passkeys (with recent admin sign-in)."""

from __future__ import annotations

import html
import time
from datetime import timedelta

import pytest
from argon2 import PasswordHasher
from fastapi.testclient import TestClient
from sqlmodel import select

from app.models import AccessLevel, Device, PasskeyCredential, utcnow
from app.security import safe_admin_next

from ..conftest import ADMIN_IP, csrf
from ..passkey_flow import GUEST_HOST, SAM, SAM_IP, SAM_MAC, configure, elevated_person, make_app
from ..webauthn_fake import SoftAuthenticator
from .test_admin_routes import FakeOAuth, FakeOIDC


@pytest.fixture
def settings(settings):
    configure(settings)
    return settings


@pytest.fixture
def admin(app, settings):
    settings.admin_password_hash = PasswordHasher().hash("admin-test-password")
    with TestClient(app, base_url="https://admin.home.example", client=(ADMIN_IP, 1)) as client:
        sign_in(client, settings)
        yield client


def sign_in(client, settings, next_url=""):
    page = client.get("/admin/login")
    return client.post(
        "/admin/login",
        data={
            "username": settings.admin_username,
            "password": "admin-test-password",
            "csrf_token": csrf(page.text),
            "next": next_url,
        },
        follow_redirects=False,
    )


def post(client, path, **data):
    token = client.get("/admin").text.split('"X-CSRF-Token": "')[1].split('"')[0]
    return client.post(path, data=data, headers={"X-CSRF-Token": token})


def texts(response) -> str:
    """The response's text with HTML entities decoded."""
    return html.unescape(response.text)


async def request_for(services, session, opn, *, contact=None, mac=None, ip=None, approve=False, ua=None):
    """A pending passkey request from an elevated person's registered phone."""
    from ..passkey_flow import GUEST_IP, GUEST_MAC, MAYA, NONCE

    contact = contact or MAYA
    mac, ip = mac or GUEST_MAC, ip or GUEST_IP
    person = await elevated_person(services, session, contact, mac, ip, opn=opn)
    auth = SoftAuthenticator()
    ceremony = services.passkeys.registration_options(session, person, binding=NONCE, mac=mac)
    cred = services.passkeys.finish_registration(
        session,
        person,
        challenge_id=ceremony.challenge_id,
        binding=NONCE,
        response=auth.create(ceremony.options),
        name="Maya's phone",
        ip=ip,
        mac=mac,
        user_agent=ua or "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0)",
    )
    if approve:
        cred = services.passkeys.approve(session, cred.id, actor="admin")
    return person, cred, auth


# ------------------------------------------------------------ sign-in return
@pytest.mark.parametrize(
    "value",
    [None, "", "/", "/admin", "//evil.example/", "https://evil.example/", "/adminx/y", "/admin/login", "/admin/logout",
     "/admin/oidc/login", "/admin/a\\b", "/admin/a\nb", "/admin/a\x7fb", "/admin/" + "a" * 300,
     "/admin/../api/status", "/admin/..//x", "/admin/./x", "/admin/x/..", "/admin/%2e%2e/x", "/admin/%2E%2E/api/status",
     "/admin/%252e%252e/x", "/admin/%5C/x", "/admin/%0A/x", "/admin/%6Cogin", "/admin%2F..%2Fapi"],
)  # fmt: skip
def test_next_is_refused(value):
    assert safe_admin_next(value) == ""


@pytest.mark.parametrize(
    "value", ["/admin/passkeys/abc", "/admin/people/u1/passkeys", "/admin/apps?x=1", "/admin/apps?next=/../x", "/admin/.x/..y"]
)
def test_next_is_accepted(value):
    assert safe_admin_next(value) == value


def test_deep_link_signs_in_and_comes_back(app, settings):
    settings.admin_password_hash = PasswordHasher().hash("admin-test-password")
    with TestClient(app, base_url="https://admin.home.example", client=(ADMIN_IP, 1)) as client:
        r = client.get("/admin/passkeys/abc123", follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"] == "/admin/login?next=/admin/passkeys/abc123"
        login = client.get(r.headers["location"])
        assert 'name="next" value="/admin/passkeys/abc123"' in login.text and "Sign in to continue" in login.text
        wrong = client.post(
            "/admin/login",
            data={"username": "admin", "password": "no", "csrf_token": csrf(login.text), "next": "/admin/passkeys/abc123"},
            follow_redirects=False,
        )
        assert wrong.headers["location"] == "/admin/login?error=Wrong+username+or+password&next=/admin/passkeys/abc123"
        ok = sign_in(client, settings, "/admin/passkeys/abc123")
        assert ok.headers["location"] == "/admin/passkeys/abc123"
        assert client.get("/admin/passkeys/abc123").status_code == 404  # unknown id, but signed in


def test_other_pages_keep_the_plain_redirect_and_next_is_never_an_open_redirect(app, settings):
    settings.admin_password_hash = PasswordHasher().hash("admin-test-password")
    with TestClient(app, base_url="https://admin.home.example", client=(ADMIN_IP, 1)) as client:
        assert client.get("/admin/people", follow_redirects=False).headers["location"] == "/admin/login"
        assert client.get("/admin/passkeys/x", headers={"HX-Request": "true"}).headers["hx-redirect"] == "/admin/login"
        for evil in ("https://evil.example/", "//evil.example", "/admin/../x\\y"):
            assert sign_in(client, settings, evil).headers["location"] == "/admin"
            assert "next=" not in client.get(f"/admin/login?next={evil}").text.split("action=")[0]
        for _ in range(5):
            client.post(
                "/admin/login", data={"username": "admin", "password": "x", "csrf_token": csrf(client.get("/admin/login").text)}
            )
        blocked = sign_in(client, settings, "/admin/apps")
        assert "Too+many+attempts" in blocked.headers["location"] and blocked.headers["location"].endswith("next=/admin/apps")


def test_oidc_sign_in_returns_to_the_deep_link(app, settings):
    settings.oidc_issuer, settings.oidc_client_id, settings.oidc_client_secret = "https://idp.example", "id", "secret"
    app.state.oauth = FakeOAuth(FakeOIDC({"userinfo": {"sub": "s1"}}, {"preferred_username": "maya"}))
    with TestClient(app, base_url="https://admin.home.example", client=(ADMIN_IP, 1)) as client:
        assert "oidc/login?next=/admin/passkeys/abc" in client.get("/admin/login?next=/admin/passkeys/abc").text
        client.get("/admin/oidc/login?next=/admin/passkeys/abc", follow_redirects=False)
        done = client.get("/admin/oidc/callback", follow_redirects=False)
        assert done.headers["location"] == "/admin/passkeys/abc"
        client.get("/admin/oidc/login?next=https://evil.example", follow_redirects=False)
        assert client.get("/admin/oidc/callback", follow_redirects=False).headers["location"] == "/admin"


# --------------------------------------------------------------- the request
async def test_request_card_shows_what_the_admin_needs_before_approving(admin, services, session, opn):
    _person, cred, _ = await request_for(services, session, opn)
    page = admin.get(f"/admin/passkeys/{cred.id}")
    assert page.status_code == 200
    body = page.text
    for needle in (
        "Maya Chen",
        "first",
        cred.confirm_code,
        "Maya&#39;s phone",
        "iPhone",
        "Their tracked phone",
        "First registered",
        "expires",
        "the code only shows that the request came from the screen displaying it".capitalize(),
        "channel you start yourself",
        'hx-post="/admin/passkeys/' + cred.id + '/approve"',
    ):
        assert needle in body, needle
    assert "registered less than" in body  # registered moments ago -> the new-device warning
    assert admin.get(f"/admin/passkeys/{cred.id}/card").status_code == 200


async def test_new_device_warning_depends_on_the_configured_window(admin, services, session, opn, settings):
    _, cred, _ = await request_for(services, session, opn)
    session.exec(select(PasskeyCredential))
    cred.request_device_first_seen = utcnow() - timedelta(days=3)
    session.add(cred)
    session.commit()
    assert "registered less than" not in admin.get(f"/admin/passkeys/{cred.id}").text
    settings.passkey_new_device_warning_seconds = 7200
    cred.request_device_first_seen = utcnow() - timedelta(minutes=5)
    session.add(cred)
    session.commit()
    assert "less than 2 hours before" in admin.get(f"/admin/passkeys/{cred.id}").text
    settings.passkey_new_device_warning_seconds = 1800
    assert "less than 1 hour before" in admin.get(f"/admin/passkeys/{cred.id}").text


async def test_card_flags_a_device_of_someone_else_and_an_unknown_one(admin, services, session, opn):
    from ..passkey_flow import GUEST_MAC

    _person, cred, _ = await request_for(services, session, opn)
    await elevated_person(services, session, SAM, SAM_MAC, SAM_IP, opn=opn)
    device = session.exec(select(Device).where(Device.mac == GUEST_MAC)).one()
    device.person_uid = SAM.uid
    session.add(device)
    session.commit()
    assert "Registered to a different person" in admin.get(f"/admin/passkeys/{cred.id}").text
    session.delete(device)
    session.commit()
    page = admin.get(f"/admin/passkeys/{cred.id}").text
    assert "Not a registered device" in page and GUEST_MAC in page
    cred.request_mac = None
    cred.request_ip = None
    cred.request_device_first_seen = None
    session.add(cred)
    session.commit()
    page = admin.get(f"/admin/passkeys/{cred.id}").text
    assert "Not a registered device" in page and "First registered unknown" in page


async def test_card_for_a_phone_that_is_not_the_tracked_one(admin, services, session, opn):
    from ..passkey_flow import GUEST_MAC

    _, cred, _ = await request_for(services, session, opn)
    device = session.exec(select(Device).where(Device.mac == GUEST_MAC)).one()
    device.type = "other"
    session.add(device)
    session.commit()
    assert "Not their tracked phone" in admin.get(f"/admin/passkeys/{cred.id}").text


def test_unknown_request_is_a_404_page(admin):
    page = admin.get("/admin/passkeys/nope")
    assert page.status_code == 404 and "doesn't exist" in page.text
    assert "doesn't exist" in admin.get("/admin/passkeys/nope/card").text


async def test_approve_and_deny_show_the_result_and_the_final_state(admin, services, session, opn):
    _person, first, _ = await request_for(services, session, opn)
    done = post(admin, f"/admin/passkeys/{first.id}/approve")
    assert done.headers["x-result-status"] == "200" and "Approved Maya's phone" in texts(done) and "Maya Chen" in done.text
    final = admin.get(f"/admin/passkeys/{first.id}").text
    assert "approved" in final and "Decided" in final and "by admin" in final
    assert "hx-post" not in final.split("passkey-card")[1].split("All passkeys")[0]  # no buttons any more
    # A second decision on the same request loses, and says why. It is never retried.
    again = post(admin, f"/admin/passkeys/{first.id}/approve")
    assert "can't be decided any more" in texts(again) and "It is approved" in texts(again)
    assert "can't be decided any more" in texts(post(admin, f"/admin/passkeys/{first.id}/deny"))


async def test_deny(admin, services, session, opn):
    _, cred, _ = await request_for(services, session, opn)
    assert "Denied Maya's phone for Maya Chen" in texts(post(admin, f"/admin/passkeys/{cred.id}/deny"))
    session.expire_all()
    assert session.get(PasskeyCredential, cred.id).status == "denied"
    assert "denied" in admin.get(f"/admin/passkeys/{cred.id}").text


async def test_approve_refusals_are_shown_with_the_services_reason(admin, services, session, opn):
    person, cred, _ = await request_for(services, session, opn)
    services.devices.set_access_level(session, person, AccessLevel.standard, actor="a")
    session.expire_all()
    # Demotion cancelled the request; the service's reason is shown.
    assert "blocked or no longer has elevated access" in texts(post(admin, f"/admin/passkeys/{cred.id}/approve"))
    assert "That request no longer exists" in texts(post(admin, "/admin/passkeys/nope/approve"))
    assert "That request no longer exists" in texts(post(admin, "/admin/passkeys/nope/deny"))


async def test_approve_of_a_person_who_lost_elevation_after_the_check(admin, services, session, opn, monkeypatch):
    person, cred, _ = await request_for(services, session, opn)
    # Race: the person is demoted between the card and the click, without the cancel hook having run.
    session.exec(select(PasskeyCredential))
    person.access_level = AccessLevel.standard.value
    session.add(person)
    session.commit()
    answer = post(admin, f"/admin/passkeys/{cred.id}/approve")
    assert "blocked or no longer has elevated access" in answer.text
    session.expire_all()
    assert session.get(PasskeyCredential, cred.id).status == "pending"


async def test_an_expired_request_cannot_be_approved(admin, services, session, opn):
    _, cred, _ = await request_for(services, session, opn)
    cred.expires_at = utcnow() - timedelta(minutes=1)
    session.add(cred)
    session.commit()
    page = admin.get(f"/admin/passkeys/{cred.id}").text
    assert "expired" in page and "/approve" not in page
    refusal = texts(post(admin, f"/admin/passkeys/{cred.id}/approve"))
    assert "can't be decided any more" in refusal and "It has expired" in refusal


# ---------------------------------------------------------- dashboard + badge
async def test_dashboard_block_and_badge_count_passkey_requests(admin, services, session, opn):
    assert "Passkey requests" in admin.get("/admin").text  # passkeys are enabled
    assert "No passkey requests are waiting" in admin.get("/admin/partials/passkeys").text
    assert 'data-count="0"' in admin.get("/admin/partials/badge").text
    _, cred, _ = await request_for(services, session, opn)
    block = admin.get("/admin/partials/passkeys").text
    for needle in ("Maya Chen", "first", cred.confirm_code, f"/admin/passkeys/{cred.id}", "New device", "Deny"):
        assert needle in block, needle
    assert 'data-count="1"' in admin.get("/admin/partials/badge").text


def test_dashboard_block_is_hidden_when_passkeys_are_off(app, settings):
    settings.secret_key = "short"
    settings.admin_password_hash = PasswordHasher().hash("admin-test-password")
    with TestClient(app, base_url="https://admin.home.example", client=(ADMIN_IP, 1)) as client:
        sign_in(client, settings)
        assert "Passkey requests" not in client.get("/admin").text


# ----------------------------------------------------------- a person's page
async def test_people_page_links_to_passkeys_with_a_waiting_count(admin, services, session, opn):
    _person, cred, _ = await request_for(services, session, opn)
    row = admin.get("/admin/partials/people").text
    assert "/admin/people/u1/passkeys" in row and "1 waiting" in row
    services.passkeys.approve(session, cred.id, actor="admin")
    assert "waiting" not in admin.get("/admin/partials/people").text
    assert "/admin/people/u1/passkeys" in admin.get("/admin/partials/people").text


async def test_person_page_lists_passkeys_sessions_and_history(app, admin, services, session, opn):
    from ..passkey_flow import Flow

    _person, cred, auth = await request_for(services, session, opn, approve=True)
    make_app(services, session)
    flow = Flow(app, auth=auth)
    assert flow.sign_in().status_code == 303
    page = admin.get("/admin/people/u1/passkeys")
    assert page.status_code == 200
    block = admin.get("/admin/people/u1/passkeys/block").text
    for needle in (
        "Maya Chen",
        "approved",
        "Maya&#39;s phone",
        "Self-reported; it does not identify a physical device",
        "Reported by the authenticator",
        "Lock",  # the application's name in the session row
        "Revoke all sessions",
        "Reset passkeys",
        "passkey approved",
        "passkey requested",
        "/admin/passkeys/" + cred.id + "/revoke",
        "/admin/passkeys/" + cred.id + "/rename",
    ):
        assert needle in block, needle
    flow.close()


async def test_person_page_for_an_unknown_person_and_a_locked_one(admin, services, session, opn):
    assert admin.get("/admin/people/nope/passkeys").status_code == 404
    assert "No such person" in admin.get("/admin/people/nope/passkeys/block").text
    _person, cred, _ = await request_for(services, session, opn, approve=True)
    post(admin, f"/admin/passkeys/{cred.id}/revoke")
    block = admin.get("/admin/people/u1/passkeys/block").text
    assert "locked" in block and "can't enrol a new one themselves" in block


async def test_person_page_for_a_person_without_passkeys_and_with_passkeys_off(app, settings, admin, services, session, opn):
    await elevated_person(services, session, opn=opn)
    block = admin.get("/admin/people/u1/passkeys/block").text
    assert "No passkeys registered" in block and "No signed-in application sessions" in block and "No passkey events" in block
    settings.secret_key = "short"
    assert "disabled in the portal" in admin.get("/admin/people/u1/passkeys/block").text


async def test_a_credential_of_every_status_renders(admin, services, session, opn):
    person, cred, _auth = await request_for(services, session, opn, approve=True)
    other = SoftAuthenticator()
    from ..passkey_flow import GUEST_MAC, NONCE

    stepup = services.passkeys.new_stepup(cred)
    ceremony = services.passkeys.registration_options(session, person, binding=NONCE, mac=GUEST_MAC, kind_context=stepup)
    services.passkeys.finish_registration(
        session,
        person,
        challenge_id=ceremony.challenge_id,
        binding=NONCE,
        response=other.create(ceremony.options),
        name=None,
        ip=None,
        mac=GUEST_MAC,
        user_agent=None,
        kind_context=stepup,
    )
    block = admin.get("/admin/people/u1/passkeys/block").text
    assert "pending" in block and "approved" in block and "additional" in block and "Review" in block


# ------------------------------------------------------- rename and revoke
async def test_approver_and_revoker_are_both_shown(admin, settings, services, session, opn):
    _person, cred, _ = await request_for(services, session, opn)
    services.passkeys.approve(session, cred.id, actor="bob")
    post(admin, f"/admin/passkeys/{cred.id}/revoke")
    block = admin.get("/admin/people/u1/passkeys/block").text
    assert "<th>Approved by</th><th>Revoked by</th>" in block and "Decided or revoked by" not in block
    assert '<td data-label="Approved by">bob</td>' in block
    assert f'<td data-label="Revoked by">{settings.admin_username}</td>' in block
    card = texts(admin.get(f"/admin/passkeys/{cred.id}"))
    assert " by bob" in card and f" by {settings.admin_username} (" in card


async def test_rename_and_revoke(admin, services, session, opn):
    _person, cred, _ = await request_for(services, session, opn, approve=True)
    assert "Renamed to Kitchen phone" in post(admin, f"/admin/passkeys/{cred.id}/rename", name="  Kitchen   phone ").text
    assert "Give the passkey a name" in post(admin, f"/admin/passkeys/{cred.id}/rename", name="   ").text
    assert "no longer exists" in post(admin, "/admin/passkeys/nope/rename", name="x").text
    assert "Revoked Kitchen phone" in post(admin, f"/admin/passkeys/{cred.id}/revoke").text
    assert "no longer approved" in post(admin, f"/admin/passkeys/{cred.id}/revoke").text
    assert "already decided" in post(admin, f"/admin/passkeys/{cred.id}/rename", name="again").text


# ------------------------------------------------------------------ sessions
async def test_session_revocation(app, admin, services, session, opn):
    from ..passkey_flow import Flow

    _person, _cred, auth = await request_for(services, session, opn, approve=True)
    make_app(services, session)
    flow = Flow(app, auth=auth)
    flow.sign_in()
    assert flow.verify().status_code == 200
    sid = services.protected.sessions(session, person_uid="u1")[0].id
    assert "Session revoked" in post(admin, f"/admin/sessions/{sid}/revoke").text
    assert "already ended" in post(admin, f"/admin/sessions/{sid}/revoke").text
    assert flow.verify().status_code == 302
    flow.sign_in()
    assert flow.verify().status_code == 200
    assert "Revoked 1 session(s)" in post(admin, "/admin/people/u1/sessions/revoke-all").text
    assert flow.verify().status_code == 302
    assert "Revoked 0 session(s)" in post(admin, "/admin/people/u1/sessions/revoke-all").text
    flow.close()


# --------------------------------------------------------------------- reset
async def test_reset_needs_a_recent_sign_in(app, settings, admin, services, session, opn):
    _person, _cred, _ = await request_for(services, session, opn, approve=True)
    settings.admin_sensitive_reauth_seconds = 60
    ok = post(admin, "/admin/people/u1/passkeys/reset")
    assert "Reset passkeys for Maya Chen: 1 passkey(s) revoked" in ok.text


async def test_reset_with_a_stale_login_goes_back_through_sign_in(app, settings, admin, services, session, opn, monkeypatch):
    _person, cred, _ = await request_for(services, session, opn, approve=True)
    settings.admin_sensitive_reauth_seconds = 60
    real = time.time
    monkeypatch.setattr("app.routes.admin_passkeys.time.time", lambda: real() + 3600)
    token = admin.get("/admin").text.split('"X-CSRF-Token": "')[1].split('"')[0]
    htmx = admin.post("/admin/people/u1/passkeys/reset", headers={"X-CSRF-Token": token, "HX-Request": "true"})
    assert htmx.status_code == 401 and htmx.headers["hx-redirect"] == "/admin/login?next=/admin/people/u1/passkeys"
    plain = admin.post("/admin/people/u1/passkeys/reset", headers={"X-CSRF-Token": token}, follow_redirects=False)
    assert plain.status_code == 303 and plain.headers["location"] == "/admin/login?next=/admin/people/u1/passkeys"
    session.expire_all()
    assert session.get(PasskeyCredential, cred.id).status == "approved"  # nothing happened
    assert "signed in within the last" in admin.get("/admin/people/u1/passkeys/block").text


async def test_reset_without_a_recorded_login_time_counts_as_old_unless_the_rule_is_off(
    app, settings, admin, services, session, opn
):
    _person, _cred, _ = await request_for(services, session, opn, approve=True)
    # A session from before the login time was recorded.
    import base64
    import json

    from itsdangerous import TimestampSigner

    signer = TimestampSigner(settings.secret_key)
    old = signer.sign(
        base64.b64encode(json.dumps({"admin": {"name": "admin", "via": "password"}, "csrf": "t" * 30}).encode())
    ).decode()
    admin.cookies.set("gw_session", old, domain="admin.home.example")
    settings.admin_sensitive_reauth_seconds = 900
    stale = admin.post("/admin/people/u1/passkeys/reset", headers={"X-CSRF-Token": "t" * 30}, follow_redirects=False)
    assert stale.status_code == 303 and stale.headers["location"].startswith("/admin/login?next=")
    settings.admin_sensitive_reauth_seconds = 0
    done = admin.post("/admin/people/u1/passkeys/reset", headers={"X-CSRF-Token": "t" * 30})
    assert "revoked" in done.text


@pytest.mark.parametrize("reauth, expected", [(900, {"prompt": "login", "max_age": 900}), (0, {"prompt": "login"})])
def test_oidc_sign_in_asks_the_provider_for_a_fresh_login(app, settings, reauth, expected):
    settings.admin_sensitive_reauth_seconds = reauth
    oidc = FakeOIDC()
    app.state.oauth = FakeOAuth(oidc)
    with TestClient(app, base_url="https://admin.home.example", client=(ADMIN_IP, 1)) as client:
        client.get("/admin/oidc/login", follow_redirects=False)
    assert oidc.params == expected


def oidc_admin(app, **id_token):
    """An admin browser signed in through OIDC whose (validated) ID token carries `id_token`'s claims."""
    app.state.oauth = FakeOAuth(FakeOIDC({"userinfo": {"sub": "s1", "preferred_username": "maya", **id_token}}))
    client = TestClient(app, base_url="https://admin.home.example", client=(ADMIN_IP, 1))
    assert client.get("/admin/oidc/callback", follow_redirects=False).headers["location"] == "/admin"
    return client


@pytest.mark.parametrize("auth_time_ago", [10, 0, -300])  # -300: a clock ahead of ours counts as now
async def test_reset_after_a_recent_oidc_sign_in(app, settings, services, session, opn, auth_time_ago):
    _person, cred, _ = await request_for(services, session, opn, approve=True)
    settings.admin_sensitive_reauth_seconds = 900
    with oidc_admin(app, auth_time=int(time.time()) - auth_time_ago) as client:
        assert "1 passkey(s) revoked" in post(client, "/admin/people/u1/passkeys/reset").text
    session.expire_all()
    assert session.get(PasskeyCredential, cred.id).status == "revoked"


async def test_reset_after_an_old_oidc_sign_in_goes_back_through_sign_in(app, settings, services, session, opn):
    """An identity provider session reused without a password: auth_time is old even though the portal
    session is new, so Reset is refused."""
    _person, cred, _ = await request_for(services, session, opn, approve=True)
    settings.admin_sensitive_reauth_seconds = 900
    with oidc_admin(app, auth_time=int(time.time()) - 3600) as client:
        r = post(client, "/admin/people/u1/passkeys/reset")
    assert r.history and r.history[0].headers["location"] == "/admin/login?next=/admin/people/u1/passkeys"
    session.expire_all()
    assert session.get(PasskeyCredential, cred.id).status == "approved"


@pytest.mark.parametrize("claims", [{}, {"auth_time": None}, {"auth_time": "1700000000"}, {"auth_time": True}])
async def test_reset_is_refused_when_the_provider_does_not_report_auth_time(app, settings, services, session, opn, claims):
    _person, cred, _ = await request_for(services, session, opn, approve=True)
    settings.admin_sensitive_reauth_seconds = 900
    with oidc_admin(app, **claims) as client:
        r = post(client, "/admin/people/u1/passkeys/reset")
        assert r.headers["x-result-status"] == "403"
        assert "identity provider did not report when you signed in" in texts(r)
        assert client.get("/admin").status_code == 200  # the rest of the admin pages still work
    session.expire_all()
    assert session.get(PasskeyCredential, cred.id).status == "approved"
    settings.admin_sensitive_reauth_seconds = 0  # the rule switched off: no sign-in time needed
    with oidc_admin(app, **claims) as client:
        assert "revoked" in post(client, "/admin/people/u1/passkeys/reset").text


def test_password_sign_in_records_the_time_of_the_password_check(app, settings, monkeypatch):
    monkeypatch.setattr("app.routes.admin.time.time", lambda: 1_800_000_000.5)
    settings.admin_password_hash = PasswordHasher().hash("admin-test-password")
    with TestClient(app, base_url="https://admin.home.example", client=(ADMIN_IP, 1)) as client:
        sign_in(client, settings)
        assert client.get("/admin").status_code == 200
        raw = client.cookies.get("gw_session")
    import base64
    import json

    data = json.loads(base64.b64decode(raw.split(".")[0]))
    assert data["admin"]["login_at"] == 1_800_000_000 and data["admin"]["via"] == "password"
    assert "login_time_unknown" not in data["admin"]


async def test_reset_unknown_person(admin):
    assert (
        admin.post(
            "/admin/people/nope/passkeys/reset",
            headers={"X-CSRF-Token": admin.get("/admin").text.split('"X-CSRF-Token": "')[1].split('"')[0]},
        ).headers["x-result-status"]
        == "404"
    )


async def test_csrf_is_required_on_every_post(admin, services, session, opn):
    _person, cred, _ = await request_for(services, session, opn, approve=True)
    for path in (
        f"/admin/passkeys/{cred.id}/approve",
        f"/admin/passkeys/{cred.id}/deny",
        f"/admin/passkeys/{cred.id}/revoke",
        f"/admin/passkeys/{cred.id}/rename",
        "/admin/people/u1/passkeys/reset",
        "/admin/people/u1/sessions/revoke-all",
        "/admin/sessions/x/revoke",
    ):
        assert admin.post(path, data={"name": "x"}).status_code == 403, path


def test_admin_pages_are_not_reachable_from_the_guest_network(app, settings):
    with TestClient(app, base_url=f"https://{GUEST_HOST}", client=("10.0.20.50", 1)) as guest:
        for path in ("/admin/passkeys/x", "/admin/people/u1/passkeys", "/admin/apps"):
            assert guest.get(path).status_code == 404, path
