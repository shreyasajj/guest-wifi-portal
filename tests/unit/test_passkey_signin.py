"""/auth/passkey* on the guest host: the state page, options and verify."""

from __future__ import annotations

import base64
import json
import re

import pytest
from itsdangerous import TimestampSigner
from sqlalchemy import update
from sqlmodel import select

from app.models import AccessLevel, AuditLog, AuthTransaction, Device, LoginAttempt, Person, ProtectedApp
from app.passkeys import AUTH_FAILED_REASON
from app.protected import SignInError
from app.routes.passkeys import PK_CREATED, PK_NONCE
from app.subject import identify

from ..conftest import GUEST_IP, GUEST_MAC
from ..passkey_flow import (
    APP_HOST,
    GUEST_HOST,
    NONCE,
    SAM,
    SAM_IP,
    SAM_MAC,
    Flow,
    approved_passkey,
    configure,
    elevated_person,
    make_app,
)
from ..webauthn_fake import SoftAuthenticator


@pytest.fixture
def settings(settings):
    configure(settings)
    return settings


@pytest.fixture
async def maya(services, session, opn):
    services.neighbors.ttl = 0
    return await elevated_person(services, session, opn=opn)


@pytest.fixture
def flow(app, services, session, maya):
    make_app(services, session)
    f = Flow(app)
    yield f
    f.close()


def started(flow) -> str:
    r = flow.start()
    assert r.status_code == 302
    return flow.tx_from(r)


def approve_for(flow, services, session, maya):
    flow.auth = approved_passkey(services, session, maya)[1]


# ------------------------------------------------------------------ host rule
@pytest.mark.parametrize(
    "method, path", [("get", "/auth/passkey"), ("post", "/auth/passkey/options"), ("post", "/auth/passkey/verify")]
)
async def test_only_on_the_guest_host(flow, method, path):
    r = getattr(flow.browser, method)(f"https://{APP_HOST}{path}", follow_redirects=False)
    assert r.status_code == 404
    r = getattr(flow.browser, method)(f"https://{GUEST_HOST}{path}", headers={"Host": "other.example"}, follow_redirects=False)
    assert r.status_code == 404


async def test_no_guest_url_means_not_found(flow, settings):
    settings.public_guest_url = ""
    assert flow.page("x").status_code == 404


# ------------------------------------------------------------------ the state page
async def test_approved_person_gets_continue(flow, services, session, maya):
    approve_for(flow, services, session, maya)
    tx = started(flow)
    page = flow.page(tx)
    assert page.status_code == 200 and "Continue with passkey" in page.text
    assert f'data-pk-tx="{tx}"' in page.text and "passkeys.js" in page.text
    assert "<script>" not in page.text and page.headers["cache-control"] == "no-store"
    assert page.headers["content-security-policy"].startswith("default-src 'self'")


async def test_person_without_passkey_is_sent_to_enrollment(flow):
    tx = started(flow)
    page = flow.page(tx)
    assert page.status_code == 200 and f'href="/passkeys?tx={tx}"' in page.text


def gw_session(settings, data: dict) -> str:
    """A signed gw_session cookie value, as the session middleware writes it."""
    return TimestampSigner(settings.secret_key).sign(base64.b64encode(json.dumps(data).encode())).decode()


async def test_pending_shows_waiting_and_code_only_in_the_requesting_browser(flow, services, session, maya, settings):
    svc = services.passkeys
    ceremony = svc.registration_options(session, maya, binding=NONCE, mac=GUEST_MAC)
    cred = svc.finish_registration(
        session,
        maya,
        challenge_id=ceremony.challenge_id,
        binding=NONCE,
        response=SoftAuthenticator().create(ceremony.options),
        name=None,
        ip=GUEST_IP,
        mac=GUEST_MAC,
        user_agent=None,
    )
    tx = started(flow)
    page = flow.page(tx)
    assert "waiting for the administrator" in page.text and "another device" in page.text
    assert cred.confirm_code not in page.text and 'data-pk-reload="15"' in page.text
    # The browser that created the request (Task 3 remembers it in gw_session) sees the code.
    flow.browser.cookies.set("gw_session", gw_session(settings, {PK_CREATED: cred.id, PK_NONCE: "n"}), domain=GUEST_HOST)
    page = flow.page(tx)
    assert cred.confirm_code in page.text and "another device" not in page.text


async def test_locked_person_is_told_to_ask_the_admin(flow, services, session, maya):
    cred, _ = approved_passkey(services, session, maya)
    services.passkeys.revoke(session, cred.id, actor="admin", reason="lost")
    page = flow.page(started(flow))
    assert page.status_code == 403 and "Ask the administrator" in page.text


async def test_unknown_or_used_transaction_is_denied(flow):
    for tx in ("", "unknown", "x" * 500):
        page = flow.page(tx)
        assert page.status_code == 403 and "isn" in page.text


async def test_someone_elses_transaction_is_denied(flow, app, services, session, opn):
    sam = await elevated_person(services, session, SAM, SAM_MAC, SAM_IP, opn=opn)
    approved_passkey(services, session, sam, mac=SAM_MAC)
    tx = started(flow)  # Maya's
    sam_browser = Flow(app, ip=SAM_IP)
    assert sam_browser.page(tx).status_code == 403
    sam_browser.close()


@pytest.mark.parametrize("change", ["standard", "blocked_device", "audience", "networks", "disabled", "outside"])
async def test_ineligible_subject_is_denied(flow, app, services, session, maya, change):
    tx = started(flow)
    if change == "standard":
        services.devices.set_access_level(session, maya, AccessLevel.standard, actor="a")
    elif change == "blocked_device":
        session.execute(update(Device).values(blocked=True))
        session.commit()
    elif change == "audience":
        services.protected.update_app(session, "lock", actor="a", audience="selected")
    elif change == "networks":
        services.protected.update_app(session, "lock", actor="a", allowed_networks="10.0.20.128/25")
    elif change == "disabled":
        session.execute(update(ProtectedApp).values(enabled=False))
        session.commit()
    browser = Flow(app, ip="192.168.1.30") if change == "outside" else flow
    assert browser.page(tx).status_code == 403


async def test_passkeys_disabled(flow, settings):
    settings.secret_key = "short"
    assert flow.page("x").status_code == 503
    page = flow.browser.get(f"https://{GUEST_HOST}/auth/passkey", params={"tx": "x"})
    assert "available" in page.text


async def test_page_fails_closed(flow, services, monkeypatch):
    tx = started(flow)

    async def down(ip):
        raise RuntimeError("opnsense down")

    monkeypatch.setattr(services.neighbors, "mac_for", down)
    assert flow.page(tx).status_code == 503


# ------------------------------------------------------------------ options and verify
async def test_sign_in_mints_a_code_and_returns_the_callback(flow, services, session, maya):
    approve_for(flow, services, session, maya)
    tx = started(flow)
    r = flow.ceremony(tx)
    assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
    redirect = r.json()["redirect"]
    assert re.fullmatch(rf"https://{APP_HOST}/_guest_auth/callback\?tx={re.escape(tx)}&code=[A-Za-z0-9_-]{{43}}", redirect)
    row = session.get(AuthTransaction, tx, populate_existing=True)
    assert row.status == "authenticated" and row.mac == GUEST_MAC
    assert [a.action for a in session.exec(select(AuditLog).where(AuditLog.action == "passkey_login")).all()] == ["passkey_login"]
    # A transaction mints one code: the page refuses now (no longer `started`).
    assert flow.page(tx).status_code == 403


async def test_csrf_is_required(flow, services, session, maya):
    approve_for(flow, services, session, maya)
    tx = started(flow)
    flow.page(tx)
    assert flow.post_json("/auth/passkey/options", {"tx": tx}, "wrong").status_code == 403
    assert flow.browser.post(f"https://{GUEST_HOST}/auth/passkey/verify", json={"tx": tx}).status_code == 403


async def test_options_refusals(flow, services, session, maya, monkeypatch):
    tx = started(flow)
    csrf = flow.csrf(_continue_page(flow, services, session, maya, tx))
    assert flow.post_json("/auth/passkey/options", {"tx": "unknown"}, csrf).json() == {
        "error": "Signing in with a passkey isn't possible from this device right now."
    }
    assert flow.post_json("/auth/passkey/options", ["not", "a", "dict"], csrf).status_code == 403
    r = flow.browser.post(
        f"https://{GUEST_HOST}/auth/passkey/options",
        content=b"{not json",
        headers={"X-CSRF-Token": csrf, "Content-Type": "application/json"},
    )
    assert r.status_code == 403
    monkeypatch.setattr(services.passkeys, "auth_retry_after", lambda *a, **k: 30)
    r = flow.post_json("/auth/passkey/options", {"tx": tx}, csrf)
    assert r.status_code == 429 and r.json()["retry_after"] == 30


def _continue_page(flow, services, session, maya, tx):
    flow.auth = approved_passkey(services, session, maya)[1]
    return flow.page(tx).text


async def test_verify_with_a_bad_assertion_is_refused_and_counted(flow, services, session, maya):
    approve_for(flow, services, session, maya)
    tx = started(flow)
    r = flow.ceremony(tx, origin="https://evil.example")
    assert r.status_code == 403
    assert session.get(AuthTransaction, tx, populate_existing=True).status == "started"
    assert session.exec(select(LoginAttempt).where(LoginAttempt.reason == AUTH_FAILED_REASON)).all()


async def test_verify_without_the_browser_binding_is_refused(flow, app, services, session, maya):
    approve_for(flow, services, session, maya)
    tx = started(flow)
    page = flow.page(tx)
    csrf = flow.csrf(page.text)
    body = flow.post_json("/auth/passkey/options", {"tx": tx}, csrf).json()
    response = flow.auth.get(body["options"])
    # Another browser of the same person (its own gw_session, its own nonce) can't finish this ceremony.
    other = Flow(app)
    other_csrf = other.csrf(other.page(tx).text)
    r = other.post_json(
        "/auth/passkey/verify", {"tx": tx, "challenge_id": body["challenge_id"], "response": response}, other_csrf
    )
    assert r.status_code == 403
    other.close()


async def test_verify_refused_when_the_transaction_changed(flow, services, session, maya, monkeypatch):
    approve_for(flow, services, session, maya)
    tx = started(flow)
    page = flow.page(tx)
    csrf = flow.csrf(page.text)
    body = flow.post_json("/auth/passkey/options", {"tx": tx}, csrf).json()

    def refuse(*a, **k):
        raise SignInError("device_not_eligible")

    monkeypatch.setattr(services.protected, "authenticate", refuse)
    r = flow.post_json(
        "/auth/passkey/verify", {"tx": tx, "challenge_id": body["challenge_id"], "response": flow.auth.get(body["options"])}, csrf
    )
    assert r.status_code == 403


@pytest.mark.parametrize("path", ["/auth/passkey/options", "/auth/passkey/verify"])
async def test_json_routes_when_disabled_or_broken(flow, services, session, maya, settings, monkeypatch, path):
    approve_for(flow, services, session, maya)
    tx = started(flow)
    csrf = flow.csrf(flow.page(tx).text)
    settings.secret_key = "short"
    assert flow.post_json(path, {"tx": tx}, csrf).status_code == 503
    settings.secret_key = "s" * 40

    async def down(ip):
        raise RuntimeError("opnsense down")

    monkeypatch.setattr(services.neighbors, "mac_for", down)
    assert flow.post_json(path, {"tx": tx}, csrf).status_code == 503


# ------------------------------------------------------------------ identification helper
async def test_identify(services, session, maya, opn):
    assert (await identify(services, session, "192.168.1.5")).reason == "outside_guest_networks"
    assert (await identify(services, session, "10.0.20.99")).reason == "unknown_device"
    subject = await identify(services, session, GUEST_IP)
    assert (
        subject.eligible and subject.mac == GUEST_MAC and subject.person.contact_uid == "u1" and subject.device.mac == GUEST_MAC
    )
    session.execute(update(Person).values(access_level="standard"))
    session.commit()
    assert (await identify(services, session, GUEST_IP)).reason == "insufficient_access"
