"""Component journeys for verified elevated access: the guest portal, the admin dashboard, the passkey
service, /_guest_auth, /auth/passkey and /auth/verify working together. The tests play Traefik's part
by calling /auth/verify with forwarded headers from the trusted proxy, and the guest's browser with a
software authenticator."""

from __future__ import annotations

import json
from urllib.parse import parse_qs, urlsplit

import pytest
from argon2 import PasswordHasher
from fastapi.testclient import TestClient
from sqlmodel import select

from app.models import AppSession, AuditLog, AuthTransaction, Event, PasskeyCredential, Person

from ..conftest import ADMIN_IP, GUEST_IP, GUEST_MAC, csrf
from ..passkey_flow import (
    APP_HOST,
    GUEST_HOST,
    NONCE,
    OTHER_HOST,
    SAM,
    SAM_IP,
    SAM_MAC,
    Flow,
    configure,
    elevated_person,
)
from ..unit.test_flow import login
from ..webauthn_fake import SoftAuthenticator


@pytest.fixture
def settings(settings):
    configure(settings)
    return settings


@pytest.fixture
def admin(app, settings):
    settings.admin_password_hash = PasswordHasher().hash("admin-test-password")
    with TestClient(app, base_url="https://admin.home.example", client=(ADMIN_IP, 1)) as client:
        page = client.get("/admin/login")
        client.post(
            "/admin/login",
            data={"username": settings.admin_username, "password": "admin-test-password", "csrf_token": csrf(page.text)},
        )
        yield client


def admin_post(admin, path, **data):
    token = admin.get("/admin").text.split('"X-CSRF-Token": "')[1].split('"')[0]
    return admin.post(path, data=data, headers={"X-CSRF-Token": token})


@pytest.fixture
def portal(app, opn):
    """The guest's phone on the portal itself (signing in to the Wi-Fi)."""
    opn.add_arp(GUEST_IP, GUEST_MAC)
    with TestClient(app, base_url=f"https://{GUEST_HOST}", client=(GUEST_IP, 50000)) as c:
        yield c


def register_device(client, device_type="phone"):
    page = client.get("/device")
    return client.post("/device", data={"device_type": device_type, "nickname": "", "csrf_token": csrf(page.text)})


def enroll(services, session, person, auth, mac=GUEST_MAC):
    """What the /passkeys page (Task 3) does: register a passkey, which then waits for the admin."""
    ceremony = services.passkeys.registration_options(session, person, binding=NONCE, mac=mac)
    return services.passkeys.finish_registration(
        session,
        person,
        challenge_id=ceremony.challenge_id,
        binding=NONCE,
        response=auth.create(ceremony.options),
        name="Maya's phone",
        ip=GUEST_IP,
        mac=mac,
        user_agent=None,
    )


def event_types(session):
    session.expire_all()
    return [e.type for e in session.exec(select(Event).order_by(Event.id)).all()]


async def test_guest_from_wifi_sign_in_to_a_verified_application(app, portal, admin, dav, opn, services, session):
    services.neighbors.ttl = 0
    dav.add("u1", "Maya Chen", ["+14155550142"], "1991-04-12")
    services.protected.create_app(session, actor="admin", app_id="lock", name="Front door", hostname=APP_HOST)

    # Maya joins the Wi-Fi and is promoted to elevated in the dashboard.
    assert login(portal).headers["location"] == "/device"
    assert "All set!" in register_device(portal).text
    flow = Flow(app)
    assert flow.verify().status_code == 403  # standard guests can't reach the verified application
    assert "now has elevated access" in admin_post(admin, "/admin/people/u1/access", access_level="elevated").text

    # No passkey yet: the application sends her to sign in, which sends her to set one up.
    first = flow.verify(uri="/lovelace/door")
    assert first.status_code == 302
    start = flow.get(first.headers["location"])
    assert start.status_code == 302 and start.headers["location"].startswith(f"https://{GUEST_HOST}/auth/passkey?tx=")
    tx = flow.tx_from(start)
    assert "/passkeys?tx=" in flow.page(tx).text

    # She registers one; until the admin approves it the page waits.
    maya = session.get(Person, "u1")
    cred = enroll(services, session, maya, flow.auth)
    assert "waiting for the administrator" in flow.page(tx).text
    services.passkeys.approve(session, cred.id, actor="admin")
    assert "Continue with passkey" in flow.page(tx).text

    # Passkey ceremony -> callback -> back where she started, with a session.
    verified = flow.ceremony(tx)
    assert verified.status_code == 200
    callback = flow.get(verified.json()["redirect"])
    assert callback.status_code == 303 and callback.headers["location"] == f"https://{APP_HOST}/lovelace/door"
    ok = flow.verify(uri="/lovelace/door")
    assert ok.status_code == 200 and "x-guest-access" not in ok.headers and "x-guest-name" not in ok.headers
    assert (
        flow.verify(uri="/api/states", method="POST", **{"Sec-Fetch-Mode": "cors", "Sec-Fetch-Site": "same-origin"}).status_code
        == 200
    )

    # The admin blocks her: the session ends at once, and unblocking + re-promotion doesn't revive it.
    assert "Blocked Maya Chen" in admin_post(admin, "/admin/people/u1/block").text
    assert flow.verify().status_code == 403
    admin_post(admin, "/admin/people/u1/unblock")
    assert login(portal).headers["location"] == "/device"
    register_device(portal)
    assert flow.verify().status_code == 302

    types = event_types(session)
    assert types.index("app_session_started") < types.index("app_session_revoked")
    payloads = [json.loads(e.payload_json) for e in session.exec(select(Event)).all()]
    assert all("confirm_code" not in p for p in payloads)
    actions = {a.action for a in session.exec(select(AuditLog)).all()}
    assert {"app_created", "passkey_login", "app_session_started", "app_session_revoked"} <= actions
    flow.close()


@pytest.fixture
async def signed_in(app, services, session, opn):
    services.neighbors.ttl = 0
    maya = await elevated_person(services, session, opn=opn)
    auth = SoftAuthenticator()
    services.passkeys.approve(session, enroll(services, session, maya, auth).id, actor="admin")
    services.protected.create_app(session, actor="admin", app_id="lock", hostname=APP_HOST, session_idle_seconds=600)
    services.protected.create_app(session, actor="admin", app_id="media", hostname=OTHER_HOST)
    flow = Flow(app, auth=auth)
    assert flow.sign_in().status_code == 303
    yield flow
    flow.close()


async def test_sessions_codes_and_redirects_cannot_be_abused(app, signed_in, services, session, opn):
    flow = signed_in
    token = flow.cookie()

    # Application A's session is not valid for B.
    assert flow.verify(host=OTHER_HOST, app_id="media", cookie=token).status_code == 302

    # A session copied to a device of another person is refused.
    await elevated_person(services, session, SAM, SAM_MAC, SAM_IP, opn=opn)
    sam = Flow(app, ip=SAM_IP)
    assert sam.verify(cookie=token).status_code == 302

    # A forged X-Forwarded-For from an untrusted peer: no access.
    with TestClient(app, client=(SAM_IP, 1)) as direct:
        forged = direct.get(
            "/auth/verify?required_access=verified_elevated&app=lock",
            headers={"X-Forwarded-For": GUEST_IP, "X-Forwarded-Host": APP_HOST, "Cookie": f"{flow.cookie_name}={token}"},
        )
    assert forged.status_code == 403

    # API requests without a session get 401 and are never redirected or replayed.
    no_session = flow.verify(cookie="", method="POST", **{"Sec-Fetch-Mode": "cors", "Sec-Fetch-Site": "same-origin"})
    assert no_session.status_code == 401 and "location" not in no_session.headers

    # Forged return destinations collapse to "/".
    for rt in ("//evil.example/", "https://evil.example/", "/_guest_auth/callback"):
        start = flow.start(rt=rt)
        tx = session.get(AuthTransaction, flow.tx_from(start), populate_existing=True)
        assert tx.return_to == "/"

    # A code is single use; a stolen code is useless from another device or without the state cookie.
    start = flow.start()
    verified = flow.ceremony(flow.tx_from(start)).json()["redirect"]
    state = flow.browser.cookies.get("__Host-gwa_state", domain=APP_HOST)
    sam.browser.cookies.set("__Host-gwa_state", state, domain=APP_HOST)
    assert sam.get(verified).status_code == 403  # Sam's device, Maya's transaction: cancelled
    assert flow.get(verified).status_code == 403  # and now useless for Maya too
    sam.close()

    # Login CSRF: Maya's transaction link opened on Sam's device does not even prompt him.
    start = flow.start()
    sam = Flow(app, ip=SAM_IP)
    assert sam.page(flow.tx_from(start)).status_code == 403
    sam.close()


async def test_outside_networks_outages_and_disabled_passkeys_fail_closed(
    app, signed_in, services, session, settings, monkeypatch
):
    flow = signed_in
    services.protected.create_app(session, actor="admin", app_id="tv", hostname="tv.home.example", policy="elevated")
    lan = Flow(app, ip="192.168.1.10")
    assert lan.verify().status_code == 403  # no outside-network pass for verified
    assert lan.verify(host="tv.home.example", app_id="tv", access="elevated").status_code == 200
    lan.close()

    async def no_neighbors(ip):
        raise RuntimeError("OPNsense unreachable")

    monkeypatch.setattr(services.neighbors, "mac_for", no_neighbors)
    assert flow.verify().status_code == 503
    assert flow.start().status_code == 503
    monkeypatch.undo()

    def broken(*a, **k):
        raise RuntimeError("database is locked")

    monkeypatch.setattr(services.protected, "check_session", broken)
    assert flow.verify().status_code == 503
    monkeypatch.undo()

    settings.secret_key = "short"
    assert flow.verify().status_code == 503
    settings.secret_key = "s" * 40
    assert flow.verify().status_code == 200


async def test_lifecycle_events_end_sessions_for_good(app, signed_in, services, session, opn):
    flow = signed_in

    # Revoking the passkey ends its session; Maya is locked out until a reset.
    cred = session.exec(select(PasskeyCredential)).one()
    services.passkeys.revoke(session, cred.id, actor="admin", reason="phone lost")
    assert flow.verify().status_code == 302
    start = flow.start()
    assert "Ask the administrator" in flow.page(flow.tx_from(start)).text

    # After a reset she enrolls again, the admin approves, and she signs in once more.
    services.passkeys.reset(session, "u1", actor="admin")
    flow.auth = SoftAuthenticator()
    new = enroll(services, session, session.get(Person, "u1"), flow.auth)
    services.passkeys.approve(session, new.id, actor="admin")
    assert flow.sign_in().status_code == 303
    assert flow.verify().status_code == 200

    # Audience: a selected-audience application needs a grant; removing it ends the session.
    services.protected.update_app(session, "lock", actor="admin", audience="selected")
    assert flow.verify().status_code == 403
    services.protected.add_grant(session, "lock", "u1", actor="admin")
    assert flow.sign_in().status_code == 303 and flow.verify().status_code == 200
    services.protected.remove_grant(session, "lock", "u1", actor="admin")
    services.protected.add_grant(session, "lock", "u1", actor="admin")
    assert flow.verify().status_code == 302

    # Disabling the application ends every session; re-enabling doesn't bring them back.
    assert flow.sign_in().status_code == 303
    services.protected.update_app(session, "lock", actor="admin", enabled=False)
    assert flow.verify().status_code == 403
    services.protected.update_app(session, "lock", actor="admin", enabled=True)
    assert flow.verify().status_code == 302

    # Sign-out on the application host.
    assert flow.sign_in().status_code == 303
    flow.browser.post(f"https://{APP_HOST}/_guest_auth/logout")
    assert flow.verify().status_code == 302
    session.expire_all()
    reasons = {s.revoke_reason for s in session.exec(select(AppSession)).all()}
    assert {"passkey_revoked", "grant_removed", "signed_out"} <= reasons
    assert parse_qs(urlsplit(flow.start().headers["location"]).query)["tx"]
