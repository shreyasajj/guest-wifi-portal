"""/_guest_auth/* on a protected application's host: start, callback, logout."""

from __future__ import annotations

import sqlite3
from urllib.parse import parse_qs, urlsplit

import pytest
from fastapi.testclient import TestClient
from sqlmodel import select

from app.models import AppSession, AuthTransaction, DeviceType, utcnow
from app.protected import digest

from ..conftest import GUEST_IP
from ..passkey_flow import (
    APP_HOST,
    OTHER_HOST,
    SAM,
    SAM_IP,
    SAM_MAC,
    Flow,
    approved_passkey,
    configure,
    elevated_person,
    make_app,
)


@pytest.fixture
def settings(settings):
    configure(settings)
    return settings


@pytest.fixture
async def world(app, services, session, opn):
    services.neighbors.ttl = 0
    maya = await elevated_person(services, session, opn=opn)
    _cred, auth = approved_passkey(services, session, maya)
    make_app(services, session)
    flow = Flow(app, auth=auth)
    yield flow
    flow.close()


def txs(session):
    session.expire_all()
    return session.exec(select(AuthTransaction)).all()


# ------------------------------------------------------------------ host rules
@pytest.mark.parametrize("path", ["/_guest_auth/start", "/_guest_auth/callback", "/_guest_auth/logout"])
async def test_only_on_an_enabled_verified_apps_host(world, services, session, path):
    assert world.get(f"https://unknown.home.example{path}").status_code == 404
    assert world.get(f"https://wifi.home.example{path}").status_code == 404  # the guest host
    services.protected.create_app(session, actor="a", app_id="media", hostname=OTHER_HOST, policy="elevated")
    assert world.get(f"https://{OTHER_HOST}{path}").status_code == 404  # not verified
    services.protected.update_app(session, "lock", actor="a", enabled=False)
    assert world.get(f"https://{APP_HOST}{path}").status_code == 404
    assert world.browser.post(f"https://{APP_HOST}/_guest_auth/logout").status_code == 404


async def test_host_header_decides_not_forwarded_host(world):
    r = world.get("https://unknown.home.example/_guest_auth/start", headers={"X-Forwarded-Host": APP_HOST})
    assert r.status_code == 404


async def test_untrusted_peer_gets_404(world, app):
    with TestClient(app, base_url=f"https://{APP_HOST}", client=(GUEST_IP, 1)) as direct:
        for path in ("/_guest_auth/start", "/_guest_auth/callback", "/_guest_auth/logout"):
            assert direct.get(path, follow_redirects=False).status_code == 404
        assert direct.post("/_guest_auth/logout").status_code == 404


# ------------------------------------------------------------------ start
async def test_start_creates_a_transaction_and_state_cookie(world, session):
    r = world.start(rt="/lovelace/0?kiosk")
    assert r.status_code == 302
    location = urlsplit(r.headers["location"])
    assert (location.scheme, location.netloc, location.path) == ("https", "wifi.home.example", "/auth/passkey")
    (tx,) = txs(session)
    assert parse_qs(location.query)["tx"] == [tx.id]
    assert (tx.return_to, tx.start_person_uid, tx.client_ip, tx.app_id) == ("/lovelace/0?kiosk", "u1", GUEST_IP, "lock")
    cookie = r.headers["set-cookie"]
    assert cookie.startswith("__Host-gwa_state=")
    for attr in ("HttpOnly", "Max-Age=600", "Path=/", "SameSite=lax", "Secure"):
        assert attr in cookie
    assert "Domain" not in cookie
    assert r.headers["cache-control"] == "no-store" and r.headers["referrer-policy"] == "no-referrer"
    assert "gw_session" not in cookie


@pytest.mark.parametrize("rt", ["//evil.example", "https://evil.example/", "/_guest_auth/start?rt=/x", "/a\\b"])
async def test_start_drops_forged_return_paths(world, session, rt):
    assert world.start(rt=rt).status_code == 302
    assert txs(session)[0].return_to == "/"


async def test_start_never_touches_gw_session(world):
    world.page("x")  # sets gw_session on the guest host
    gw = world.browser.cookies.get("gw_session", domain="wifi.home.example")
    assert gw
    r = world.get(f"https://{APP_HOST}/_guest_auth/start", cookies={"gw_session": gw})
    assert "gw_session" not in r.headers.get("set-cookie", "")


async def test_start_refuses_ineligible_devices(world, app, services, session, opn):
    await services.devices.register(
        session,
        contact=SAM,
        mac=SAM_MAC,
        ip=SAM_IP,
        device_type=DeviceType.phone,
        nickname=None,
        user_agent=None,
    )
    opn.add_arp(SAM_IP, SAM_MAC)
    sam = Flow(app, ip=SAM_IP)  # standard
    assert sam.start().status_code == 403
    unknown = Flow(app, ip="10.0.20.99")
    assert unknown.start().status_code == 403
    outside = Flow(app, ip="192.168.1.20")
    assert outside.start().status_code == 403
    services.protected.update_app(session, "lock", actor="a", audience="selected")
    assert world.start().status_code == 403
    services.protected.update_app(session, "lock", actor="a", audience="all", allowed_networks="10.0.20.128/25")
    assert world.start().status_code == 403
    assert txs(session) == []
    for f in (sam, unknown, outside):
        f.close()


async def test_start_when_passkeys_are_disabled(world, settings):
    settings.secret_key = "short"
    assert world.start().status_code == 503


async def test_start_is_rate_limited(world, monkeypatch, services):
    monkeypatch.setattr(services.protected, "start_retry_after", lambda *a, **k: 42)
    r = world.start()
    assert r.status_code == 429 and r.headers["retry-after"] == "42"


async def test_start_fails_closed(world, services, monkeypatch):
    async def down(ip):
        raise RuntimeError("opnsense down")

    monkeypatch.setattr(services.neighbors, "mac_for", down)
    assert world.start().status_code == 503


# ------------------------------------------------------------------ callback
async def test_callback_sets_the_session_cookie_and_returns(world, session):
    r = world.sign_in(rt="/lovelace/0?kiosk")
    assert r.status_code == 303 and r.headers["location"] == "https://lock.home.example/lovelace/0?kiosk"
    cookies = r.headers.get_list("set-cookie")
    session_cookie = next(c for c in cookies if c.startswith("__Host-gwa_session="))
    for attr in ("HttpOnly", "Max-Age=28800", "Path=/", "SameSite=lax", "Secure"):
        assert attr in session_cookie
    assert "Domain" not in session_cookie
    assert any(c.startswith("__Host-gwa_state=") and "Max-Age=0" in c for c in cookies)
    assert r.headers["referrer-policy"] == "no-referrer" and r.headers["cache-control"] == "no-store"
    assert not any("gw_session=" in c for c in cookies)
    assert world.browser.cookies.get("__Host-gwa_state", domain=APP_HOST) is None


async def authenticated(world):
    start = world.start()
    tx = world.tx_from(start)
    verified = world.ceremony(tx)
    assert verified.status_code == 200
    return tx, verified.json()["redirect"]


async def test_callback_without_state_cookie_is_refused(world, session):
    _tx, redirect = await authenticated(world)
    world.browser.cookies.delete("__Host-gwa_state", domain=APP_HOST)
    r = world.get(redirect)
    assert r.status_code == 403 and 'href="/"' in r.text
    assert txs(session)[0].status == "cancelled"
    assert session.exec(select(AppSession)).all() == []


async def test_callback_with_a_wrong_state_cookie_is_refused(world, session):
    _tx, redirect = await authenticated(world)
    world.browser.cookies.set("__Host-gwa_state", "forged", domain=APP_HOST)
    assert world.get(redirect).status_code == 403
    assert txs(session)[0].status == "cancelled"


async def test_code_reuse_is_refused(world, session):
    _tx, redirect = await authenticated(world)
    state = world.browser.cookies.get("__Host-gwa_state", domain=APP_HOST)
    assert world.get(redirect).status_code == 303
    world.browser.cookies.set("__Host-gwa_state", state, domain=APP_HOST)
    assert world.get(redirect).status_code == 403
    assert len(session.exec(select(AppSession)).all()) == 1


async def test_callback_for_another_host_is_refused(world, services, session):
    services.protected.create_app(session, actor="a", app_id="media", hostname=OTHER_HOST)
    _tx, redirect = await authenticated(world)
    other = redirect.replace(APP_HOST, OTHER_HOST)
    world.browser.cookies.set(
        "__Host-gwa_state", world.browser.cookies.get("__Host-gwa_state", domain=APP_HOST), domain=OTHER_HOST
    )
    assert world.get(other).status_code == 403
    assert txs(session)[0].status == "cancelled"


async def test_callback_from_another_persons_device_is_refused(world, app, services, session, opn):
    await elevated_person(services, session, SAM, SAM_MAC, SAM_IP, opn=opn)
    _tx, redirect = await authenticated(world)
    sam = Flow(app, ip=SAM_IP)
    sam.browser.cookies.set("__Host-gwa_state", world.browser.cookies.get("__Host-gwa_state", domain=APP_HOST), domain=APP_HOST)
    assert sam.get(redirect).status_code == 403
    sam.close()
    assert txs(session)[0].status == "cancelled"


async def test_callback_from_an_ineligible_device_is_refused(world, app, services, session):
    _tx, redirect = await authenticated(world)
    outsider = Flow(app, ip="10.0.20.99")
    assert outsider.get(redirect).status_code == 403
    outsider.close()
    assert txs(session)[0].status == "cancelled"


async def test_callback_outside_the_application_networks(world, services, session):
    _tx, redirect = await authenticated(world)
    services.protected.update_app(session, "lock", actor="a", allowed_networks="10.0.20.128/25")
    assert world.get(redirect).status_code == 403


async def test_callback_without_parameters(world):
    assert world.get(f"https://{APP_HOST}/_guest_auth/callback").status_code == 403


async def test_callback_when_passkeys_are_disabled(world, settings, session):
    _tx, redirect = await authenticated(world)
    settings.secret_key = "short"
    assert world.get(redirect).status_code == 503
    assert txs(session)[0].status == "cancelled"


async def test_callback_fails_closed(world, services, session, monkeypatch):
    _tx, redirect = await authenticated(world)

    def broken(*a, **k):
        raise sqlite3.OperationalError("disk I/O error")

    monkeypatch.setattr(services.protected, "complete_sign_in", broken)
    assert world.get(redirect).status_code == 503
    assert txs(session)[0].status == "cancelled"
    monkeypatch.setattr(services.protected, "cancel_transaction", broken)
    assert world.get(redirect).status_code == 503


async def test_callback_with_a_non_ascii_return_path(world, session):
    r = world.sign_in(rt="/\u20ac")  # sent as rt=/%E2%82%AC
    assert r.status_code == 303 and r.headers["location"] == "https://lock.home.example/%E2%82%AC"
    assert txs(session)[0].return_to == "/%E2%82%AC"
    bare = world.get(f"https://{APP_HOST}/_guest_auth/start?rt=%E2%82%AC")  # no leading slash
    assert bare.status_code == 302
    assert txs(session)[-1].return_to == "/"


async def test_raw_non_ascii_forwarded_uri_signs_in_and_returns_home(world, session):
    redirect = world.verify(**{"X-Forwarded-Uri": "/\u20ac".encode()})
    assert redirect.status_code == 302
    start = world.get(redirect.headers["location"])
    assert start.status_code == 302
    verified = world.ceremony(world.tx_from(start))
    done = world.get(verified.json()["redirect"])
    assert done.status_code == 303 and done.headers["location"].isascii()
    assert world.verify().status_code == 200


async def test_callback_that_cannot_build_its_answer_creates_no_session(world, session, monkeypatch):
    from app.routes import appauth

    _tx, redirect = await authenticated(world)

    def broken(request):
        raise UnicodeEncodeError("latin-1", "\u20ac", 0, 1, "ordinal not in range")

    monkeypatch.setattr(appauth, "_cookie_attrs", broken)
    r = world.get(redirect)
    assert r.status_code == 503 and "set-cookie" not in r.headers
    session.expire_all()
    assert session.exec(select(AppSession)).all() == []
    assert txs(session)[0].status == "cancelled"


async def test_callback_rotates_a_presented_session(world, session):
    world.sign_in()
    first = world.cookie()
    world.sign_in()
    assert world.cookie() != first
    rows = {r.token_hash: r for r in session.exec(select(AppSession)).all()}
    assert rows[digest(first)].revoke_reason == "rotated"


# ------------------------------------------------------------------ logout
async def test_logout_confirmation_and_revocation(world, session):
    world.sign_in()
    page = world.get(f"https://{APP_HOST}/_guest_auth/logout")
    assert page.status_code == 200 and 'method="post"' in page.text and "<script" not in page.text
    assert page.headers["referrer-policy"] == "no-referrer"
    r = world.browser.post(f"https://{APP_HOST}/_guest_auth/logout", follow_redirects=False)
    assert r.status_code == 200 and "signed out" in r.text
    assert any(c.startswith("__Host-gwa_session=") and "Max-Age=0" in c for c in r.headers.get_list("set-cookie"))
    session.expire_all()
    row = session.exec(select(AppSession)).one()
    assert row.revoke_reason == "signed_out" and row.revoked_at <= utcnow()
    assert world.verify().status_code == 302


async def test_logout_without_a_session(world):
    assert world.browser.post(f"https://{APP_HOST}/_guest_auth/logout").status_code == 200


async def test_logout_fails_closed(world, services, monkeypatch):
    def broken(*a, **k):
        raise sqlite3.OperationalError("disk I/O error")

    monkeypatch.setattr(services.protected, "revoke_token", broken)
    assert world.browser.post(f"https://{APP_HOST}/_guest_auth/logout").status_code == 503


async def test_insecure_development_cookie_names(world, settings):
    settings.session_cookie_secure = False
    r = world.start()
    assert r.headers["set-cookie"].startswith("gwa_state=") and "Secure" not in r.headers["set-cookie"]
