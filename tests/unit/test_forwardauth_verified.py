"""/auth/verify with `app=`: verified_elevated (design 5.4, 12.6, 12.8) and standard/elevated applications."""

from __future__ import annotations

import logging
import sqlite3
from datetime import timedelta
from urllib.parse import unquote

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import update
from sqlmodel import select
from starlette.requests import Request

from app.forwardauth import AuthQuery, InvalidRequiredAccess, parse_forward_auth
from app.models import AccessLevel, AppSession, Device, DeviceType, PasskeyCredential, Person, utcnow
from app.routes.forwardauth import fetch_site_denied, is_navigation, session_cookie_name, state_cookie_name

from ..conftest import GUEST_IP
from ..passkey_flow import (
    APP_HOST,
    MAYA,
    MAYA2_IP,
    MAYA2_MAC,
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
    """Maya (elevated, approved passkey) on GUEST_IP; application `lock` (verified)."""
    services.neighbors.ttl = 0
    maya = await elevated_person(services, session, opn=opn)
    _cred, auth = approved_passkey(services, session, maya)
    make_app(services, session)
    flow = Flow(app, auth=auth)
    yield flow
    flow.close()


# ------------------------------------------------------------------ parser
@pytest.mark.parametrize(
    "query, access, app_id",
    [
        ("", "standard", None),
        ("required_access=elevated", "elevated", None),
        ("required_access=verified_elevated&app=lock", "verified_elevated", "lock"),
        ("app=lock&required_access=elevated", "elevated", "lock"),
        ("app=lock", "standard", "lock"),
        ("app=a-1", "standard", "a-1"),
    ],
)
def test_parse_forward_auth(query, access, app_id):
    parsed = parse_forward_auth(query)
    assert (parsed.access, parsed.app_id) == (access, app_id)


@pytest.mark.parametrize(
    "query, message",
    [
        ("required_access=verified_elevated", "verified_elevated needs app"),
        ("required_access=verified_elevated&app=", "invalid app id"),
        ("app=Lock", "invalid app id"),
        ("app=-x", "invalid app id"),
        ("app=" + "a" * 64, "invalid app id"),
        ("app=a&app=b", "app given more than once"),
        ("required_access=elevated&required_access=elevated&app=a", "required_access given more than once"),
        ("required_access=admin&app=a", "unknown access level"),
        ("required_access=elevated&app=a&x=1", "unknown parameter"),
        ("app=a&x", "malformed query string"),
        ("required_access=elevated&required_access=standard", "required_access given more than once"),
        ("required_acess=elevated", "unknown parameter"),
    ],
)
def test_parse_forward_auth_rejects(query, message):
    with pytest.raises(InvalidRequiredAccess) as exc:
        parse_forward_auth(query)
    assert str(exc.value) == message


def test_auth_query_levels():
    assert AuthQuery("verified_elevated", "a").verified and AuthQuery("verified_elevated", "a").level.value == "elevated"
    assert not AuthQuery("standard").verified and AuthQuery("standard").level.value == "standard"


def test_cookie_names():
    assert (session_cookie_name(True), state_cookie_name(True)) == ("__Host-gwa_session", "__Host-gwa_state")
    assert (session_cookie_name(False), state_cookie_name(False)) == ("gwa_session", "gwa_state")


# ------------------------------------------------------------------ verified decision
async def test_no_session_navigation_redirects_to_start(world):
    r = world.verify(uri="/lovelace/0?a=1&b=/c")
    assert r.status_code == 302
    assert r.headers["location"] == "https://lock.home.example/_guest_auth/start?rt=%2Flovelace%2F0%3Fa%3D1%26b%3D%2Fc"
    assert r.headers["cache-control"] == "no-store"
    assert unquote(r.headers["location"].split("rt=")[1]) == "/lovelace/0?a=1&b=/c"


@pytest.mark.parametrize(
    "headers",
    [
        {"X-Forwarded-Method": "POST"},
        {"X-Forwarded-Method": "PUT", "Sec-Fetch-Site": "same-origin"},
        {"Sec-Fetch-Mode": "cors"},
        {"Sec-Fetch-Mode": None, "Accept": "application/json"},
        {"Sec-Fetch-Mode": None, "Accept": None},
        {"X-Forwarded-Method": None},
    ],
)
async def test_no_session_non_navigation_gets_401(world, headers):
    r = world.verify(**headers)
    assert r.status_code == 401 and "location" not in r.headers
    assert r.headers["cache-control"] == "no-store"


async def test_accept_html_counts_as_navigation_without_fetch_metadata(world):
    assert world.verify(**{"Sec-Fetch-Mode": None, "Accept": "text/html,application/xhtml+xml"}).status_code == 302


async def test_valid_session_allows(world, services, session, caplog):
    callback = world.sign_in()
    assert callback.status_code == 303
    r = world.verify()
    assert r.status_code == 200
    assert r.headers["x-guest-access"] == "verified_elevated" and r.headers["x-guest-name"] == "Maya%20Chen"
    assert world.verify(method="POST", **{"Sec-Fetch-Site": "same-origin"}).status_code == 200


@pytest.mark.parametrize(
    "method, site, mode, denied",
    [
        ("POST", "cross-site", "cors", True),
        ("POST", "same-site", "cors", True),
        ("DELETE", "same-origin", "cors", False),
        ("POST", "none", "navigate", False),
        ("GET", "cross-site", "cors", True),
        ("GET", "cross-site", "navigate", False),
        ("GET", "same-site", "cors", False),
        ("HEAD", "cross-site", "cors", False),
        ("OPTIONS", "cross-site", "cors", False),
    ],
)
async def test_fetch_metadata_denial(world, method, site, mode, denied):
    world.sign_in()
    r = world.verify(method=method, **{"Sec-Fetch-Site": site, "Sec-Fetch-Mode": mode})
    assert (r.status_code == 403) is denied
    if not denied:
        assert r.status_code == 200


def test_fetch_metadata_helpers_without_headers():
    def request(headers):
        return Request({"type": "http", "headers": [(k.lower().encode(), v.encode()) for k, v in headers.items()]})

    assert not fetch_site_denied(request({}))
    assert fetch_site_denied(request({"sec-fetch-site": "cross-site"}))  # no method: not safe
    assert is_navigation(request({"x-forwarded-method": "get", "sec-fetch-mode": "Navigate"}))


async def test_session_from_another_application_is_refused(world, services, session):
    services.protected.create_app(session, actor="a", app_id="media", hostname=OTHER_HOST)
    world.sign_in()
    token = world.cookie()
    r = world.verify(host=OTHER_HOST, app_id="media", cookie=token)
    assert r.status_code == 302 and r.headers["location"].startswith("https://media.home.example/")


async def test_session_from_another_persons_device_is_refused(world, app, services, session, opn):
    await elevated_person(services, session, SAM, SAM_MAC, SAM_IP, opn=opn)
    world.sign_in()
    token = world.cookie()
    sam = Flow(app, ip=SAM_IP)
    assert sam.verify(cookie=token).status_code == 302
    sam.close()
    assert world.verify().status_code == 200


async def test_session_works_from_another_device_of_the_same_person(world, app, services, session, opn):
    await services.devices.register(
        session, contact=MAYA, mac=MAYA2_MAC, ip=MAYA2_IP, device_type=DeviceType.other, nickname=None, user_agent=None
    )
    opn.add_arp(MAYA2_IP, MAYA2_MAC)
    world.sign_in()
    laptop = Flow(app, ip=MAYA2_IP)
    assert laptop.verify(cookie=world.cookie()).status_code == 200
    laptop.close()


@pytest.mark.parametrize("seconds, status", [(1700, 200), (1801, 302)])
async def test_idle_expiry(world, session, seconds, status):
    world.sign_in()
    session.execute(update(AppSession).values(last_seen_at=utcnow() - timedelta(seconds=seconds)))
    session.commit()
    assert world.verify().status_code == status


async def test_absolute_expiry(world, session):
    world.sign_in()
    session.execute(update(AppSession).values(expires_at=utcnow() - timedelta(seconds=1)))
    session.commit()
    assert world.verify().status_code == 302


async def test_reauth_window(world, services, session):
    services.protected.update_app(session, "lock", actor="a", reauth_seconds=300)
    world.sign_in()
    assert world.verify().status_code == 200
    session.execute(update(AppSession).values(authenticated_at=utcnow() - timedelta(seconds=301)))
    session.commit()
    assert world.verify().status_code == 302


async def test_last_seen_is_written_at_most_once_a_minute(world, session):
    world.sign_in()
    old = utcnow() - timedelta(seconds=120)
    session.execute(update(AppSession).values(last_seen_at=old))
    session.commit()
    assert world.verify().status_code == 200
    touched = session.exec(select(AppSession)).one()
    session.refresh(touched)
    assert touched.last_seen_at > old
    first = touched.last_seen_at
    assert world.verify().status_code == 200
    session.refresh(touched)
    assert touched.last_seen_at == first


async def test_failed_last_seen_write_still_allows(world, services, monkeypatch, caplog):
    world.sign_in()

    def broken(*a, **k):
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(services.protected, "touch", broken)
    r = world.verify()
    assert r.status_code == 200
    assert "could not record session use: OperationalError" in caplog.text


async def test_revoked_credential_session_is_refused(world, services, session):
    world.sign_in()
    cred = session.exec(select(PasskeyCredential)).one()
    services.passkeys.revoke(session, cred.id, actor="admin", reason="lost")
    assert world.verify().status_code == 302


# ------------------------------------------------------------------ configuration and device checks
async def test_misconfigured_middleware(world, services, session, caplog):
    caplog.set_level(logging.ERROR)
    world.sign_in()
    assert world.verify(app_id="nope").status_code == 403
    assert world.verify(access="elevated").status_code == 403  # 12.6: no downgrade through the address
    assert world.verify(access="standard").status_code == 403
    assert world.verify(host=OTHER_HOST).status_code == 403
    assert world.verify(host=None).status_code == 403
    assert world.verify(**{"X-Forwarded-Proto": "http"}).status_code == 403
    assert world.verify(**{"X-Forwarded-Proto": None}).status_code == 403
    errors = [r.getMessage() for r in caplog.records if r.levelno == logging.ERROR]
    assert len(errors) == 7 and all("misconfigured" in m for m in errors)
    assert any("no such application" in m for m in errors)
    assert any("X-Forwarded-Proto is not https" in m for m in errors)
    assert world.verify(host="LOCK.home.example:443", cookie=world.cookie()).status_code == 200  # port stripped, lower-cased


async def test_disabled_application_denies(world, services, session):
    world.sign_in()
    services.protected.update_app(session, "lock", actor="a", enabled=False)
    assert world.verify().status_code == 403
    services.protected.update_app(session, "lock", actor="a", enabled=True)
    assert world.verify().status_code == 302  # the generation changed: sign in again


async def test_passkeys_disabled_gives_503(world, settings):
    settings.secret_key = "short"
    assert world.verify().status_code == 503


async def test_outside_guest_networks_is_refused_for_verified_but_passes_elevated(world, services, session):
    services.protected.create_app(session, actor="a", app_id="media", hostname=OTHER_HOST, policy="elevated")
    lan = Flow(world.traefik.app, ip="192.168.1.10")
    assert lan.verify().status_code == 403
    r = lan.verify(host=OTHER_HOST, app_id="media", access="elevated")
    assert r.status_code == 200 and r.headers["x-guest-access"] == "outside-untrusted-networks"
    lan.close()


async def test_application_networks(world, services, session):
    services.protected.update_app(session, "lock", actor="a", allowed_networks="10.0.20.128/25")
    assert world.verify().status_code == 403


async def test_forged_forwarded_for_from_an_untrusted_peer(world, app):
    with TestClient(app, client=(GUEST_IP, 1234)) as direct:
        r = direct.get(
            "/auth/verify?required_access=verified_elevated&app=lock",
            headers={"X-Forwarded-For": GUEST_IP, "X-Forwarded-Host": APP_HOST, "X-Forwarded-Proto": "https"},
        )
    assert r.status_code == 403


async def test_spoofed_client_address_cannot_use_a_session(world, app):
    world.sign_in()
    token = world.cookie()
    other = Flow(app, ip="10.0.20.77")  # no neighbor entry
    r = other.verify(cookie=token)
    assert r.status_code == 403 and '<a href="https://wifi.home.example/">' in r.text
    other.close()


async def test_device_and_person_checks(world, services, session):
    world.sign_in()
    services.devices.set_access_level(session, session.get(Person, "u1"), AccessLevel.standard, actor="a")
    assert world.verify().status_code == 403


async def test_audience(world, services, session):
    services.protected.update_app(session, "lock", actor="a", audience="selected")
    assert world.verify().status_code == 403
    services.protected.add_grant(session, "lock", "u1", actor="a")
    assert world.verify().status_code == 302


async def test_neighbor_and_database_failures_give_503(world, services, monkeypatch):
    world.sign_in()

    async def no_neighbors(ip):
        raise RuntimeError("opnsense down")

    monkeypatch.setattr(services.neighbors, "mac_for", no_neighbors)
    assert world.verify().status_code == 503
    monkeypatch.undo()

    def broken(*a, **k):
        raise sqlite3.OperationalError("disk I/O error")

    monkeypatch.setattr(services.protected, "check_session", broken)
    assert world.verify().status_code == 503
    monkeypatch.setattr(services.protected, "get_app", broken)
    assert world.verify().status_code == 503


# ------------------------------------------------------------------ standard / elevated applications
async def test_elevated_application_adds_only_app_checks(world, services, session, app):
    services.protected.create_app(session, actor="a", app_id="media", hostname=OTHER_HOST, policy="elevated")
    r = world.verify(host=OTHER_HOST, app_id="media", access="elevated", cookie="")
    assert r.status_code == 200 and r.headers["x-guest-access"] == "elevated"
    assert r.headers["x-guest-name"] == "Maya%20Chen"
    services.protected.update_app(session, "media", actor="a", audience="selected")
    assert world.verify(host=OTHER_HOST, app_id="media", access="elevated").status_code == 403
    services.protected.add_grant(session, "media", "u1", actor="a")
    assert world.verify(host=OTHER_HOST, app_id="media", access="elevated").status_code == 200
    services.protected.update_app(session, "media", actor="a", allowed_networks="10.0.20.128/25")
    assert world.verify(host=OTHER_HOST, app_id="media", access="elevated").status_code == 403
    services.protected.update_app(session, "media", actor="a", enabled=False)
    assert world.verify(host=OTHER_HOST, app_id="media", access="elevated", **{"X-Forwarded-Proto": "http"}).status_code == 403


async def test_standard_application_with_an_ownerless_device(world, services, session, app, opn):
    services.protected.create_app(session, actor="a", app_id="media", hostname=OTHER_HOST, policy="standard")
    session.add(Device(mac="aa:bb:cc:00:00:55"))
    session.commit()
    opn.add_arp("10.0.20.55", "aa:bb:cc:00:00:55")
    guest = Flow(app, ip="10.0.20.55")
    r = guest.verify(host=OTHER_HOST, app_id="media", access="standard")
    assert r.status_code == 200 and r.headers["x-guest-access"] == "standard" and "x-guest-name" not in r.headers
    services.protected.update_app(session, "media", actor="a", audience="selected")
    assert guest.verify(host=OTHER_HOST, app_id="media", access="standard").status_code == 403
    unknown = Flow(app, ip="10.0.20.56")
    assert unknown.verify(host=OTHER_HOST, app_id="media", access="standard").status_code == 403
    guest.close()
    unknown.close()


async def test_insufficient_access_on_an_application_names_no_portal_link(world, services, session, app, opn):
    await services.devices.register(
        session, contact=SAM, mac=SAM_MAC, ip=SAM_IP, device_type=DeviceType.phone, nickname=None, user_agent=None
    )
    opn.add_arp(SAM_IP, SAM_MAC)
    sam = Flow(app, ip=SAM_IP)
    r = sam.verify()
    assert r.status_code == 403 and "wifi.home.example" not in r.text
    sam.close()


async def test_session_denial_is_logged_without_the_token(world, session, caplog):
    world.sign_in()
    token = world.cookie()
    session.execute(update(AppSession).values(expires_at=utcnow() - timedelta(seconds=1)))
    session.commit()
    caplog.set_level(logging.DEBUG)
    world.verify()
    assert "session_expired" in caplog.text and token not in caplog.text


async def test_vanished_device_after_the_decision_gives_503(world, monkeypatch, opn):
    from app.forwardauth import Decision
    from app.routes import forwardauth as route

    world.sign_in()
    # The decision allowed a MAC whose device row is gone by the time the owner is read.
    opn.add_arp("10.0.20.88", "aa:bb:cc:ff:ff:ff")
    monkeypatch.setattr(route, "decide", lambda session, mac, level: Decision(True, True, "ok", AccessLevel.elevated, "Ghost"))
    ghost = Flow(world.traefik.app, ip="10.0.20.88")
    assert ghost.verify(cookie=world.cookie()).status_code == 503
    ghost.close()


async def test_ownerless_device_on_a_verified_app_gives_503(world, monkeypatch, session):
    from app.forwardauth import Decision
    from app.routes import forwardauth as route

    world.sign_in()
    session.execute(update(Device).values(person_uid=None))
    session.commit()
    monkeypatch.setattr(route, "decide", lambda session, mac, level: Decision(True, True, "ok", AccessLevel.elevated, None))
    assert world.verify().status_code == 503


async def test_any_unexpected_error_in_the_application_branch_gives_503(world, monkeypatch, caplog):
    from app.routes import forwardauth as route

    world.sign_in()

    def boom(name):
        raise KeyError("unexpected")

    monkeypatch.setattr(route, "name_header", boom)
    assert world.verify().status_code == 503
    assert "application check failed, denying: KeyError" in caplog.text
