"""Traefik ForwardAuth (/auth/verify) with standard and person-level elevated access."""

from __future__ import annotations

import re
import sqlite3
from urllib.parse import unquote

import pytest
from fastapi.testclient import TestClient
from sqlmodel import select

from app.db import init_engine, session_scope
from app.forwardauth import InvalidRequiredAccess, parse_required_access
from app.matching import Contact
from app.models import AccessLevel, AuditLog, Device, DeviceType, Event, Person, UnidentifiedDevice
from app.opnsense import OPNsenseClient
from app.routes.forwardauth import name_header
from app.workers import run_reconcile

from ..conftest import ADMIN_IP, GUEST_IP, GUEST_MAC, PROXY_IP, TOKEN
from .test_blocking import MAYA, SAM, register
from .test_flow import login

OTHER_IP, OTHER_MAC = "10.0.20.51", "aa:bb:cc:00:00:02"
SAM_IP, SAM_MAC = "10.0.20.60", "aa:bb:cc:00:00:03"
GUEST_V6 = "2001:db8:20::50"
ACCESS_TOKEN = "access-admin-token"
STANDARD, ELEVATED = "/auth/verify?required_access=standard", "/auth/verify?required_access=elevated"


@pytest.fixture
def with_blocks(services, opn):
    services.settings.opnsense_blocked_alias_name = "GUEST_BLOCKED_MACS"
    services.access.blocked_client = OPNsenseClient(
        "https://opn.test", "k", "s", alias_name="GUEST_BLOCKED_MACS", transport=opn.transport()
    )
    return services


@pytest.fixture
def traefik(app, services, opn):
    """Requests as Traefik makes them: from the trusted proxy, X-Forwarded-For set to the client."""
    services.neighbors.ttl = 0
    services.settings.forward_auth_untrusted_networks = "10.0.20.0/24, 2001:db8:20::/64"  # the guest VLAN
    for ip, mac in ((GUEST_IP, GUEST_MAC), (OTHER_IP, OTHER_MAC), (SAM_IP, SAM_MAC)):
        opn.add_arp(ip, mac)
    with TestClient(app, client=(PROXY_IP, 40000)) as client:
        yield client


def check(client, path, ip=GUEST_IP, **headers):
    return client.get(path, headers={"X-Forwarded-For": ip, **headers}).status_code


def both(client, ip=GUEST_IP):
    return check(client, STANDARD, ip), check(client, ELEVATED, ip)


def set_level(services, session, uid, level):
    person = session.get(Person, uid)
    return services.devices.set_access_level(session, person, AccessLevel(level), actor="admin")


# ------------------------------------------------------------- parameter
@pytest.mark.parametrize(
    "query, level",
    [("", "standard"), ("required_access=standard", "standard"), ("required_access=elevated", "elevated")],
)
def test_required_access_parameter(query, level):
    assert parse_required_access(query) == AccessLevel(level)


@pytest.mark.parametrize(
    "query",
    [
        "required_access=admin",
        "required_access=Elevated",
        "required_access=",
        "required_access",
        "required_access=elevated&required_access=standard",
        "required_access=standard&required_access=standard",
        "required_acess=elevated",
        "required_access=elevated&x=1",
        "required_access=elevated&",
        "required_access=elevated;x=1",
    ],
)
def test_invalid_or_ambiguous_parameter_is_rejected(query):
    with pytest.raises(InvalidRequiredAccess):
        parse_required_access(query)


async def test_invalid_parameter_denies_even_an_elevated_device(traefik, services, session):
    await register(services, session)
    set_level(services, session, MAYA.uid, "elevated")
    for path in ("/auth/verify?required_access=admin", "/auth/verify?required_access=standard&required_access=elevated"):
        assert check(traefik, path) == 400
    assert check(traefik, "/auth/verify?required_access=admin", ip="192.168.1.10") == 400


# ------------------------------------------------------------ the matrix
async def test_unknown_device_is_denied(traefik):
    assert both(traefik) == (403, 403)
    assert both(traefik, "10.0.20.200") == (403, 403)  # no neighbor entry at all


async def test_standard_device(traefik, services, session):
    await register(services, session)
    assert both(traefik) == (200, 403)
    assert check(traefik, "/auth/verify") == 200  # no parameter: standard, as before


async def test_elevated_device(traefik, services, session):
    await register(services, session)
    set_level(services, session, MAYA.uid, "elevated")
    assert both(traefik) == (200, 200)


async def test_revoked_device_is_denied(traefik, services, session):
    device = await register(services, session)
    await register(services, session, OTHER_MAC, DeviceType.other)  # keeps the person
    set_level(services, session, MAYA.uid, "elevated")
    await services.devices.revoke_device(session, device, actor="admin")
    assert both(traefik) == (403, 403)
    assert both(traefik, OTHER_IP) == (200, 200)


async def test_blocked_device_is_denied(traefik, with_blocks, session):
    device = await register(with_blocks, session)
    set_level(with_blocks, session, MAYA.uid, "elevated")
    await with_blocks.devices.block_device(session, device, actor="admin")
    assert both(traefik) == (403, 403)


async def test_blocked_elevated_person_is_denied_on_every_device(traefik, with_blocks, session):
    await register(with_blocks, session)
    await register(with_blocks, session, OTHER_MAC, DeviceType.other)
    set_level(with_blocks, session, MAYA.uid, "elevated")
    await with_blocks.devices.revoke_person(session, session.get(Person, MAYA.uid), actor="admin")
    assert both(traefik) == (403, 403)
    assert both(traefik, OTHER_IP) == (403, 403)
    assert session.get(Person, MAYA.uid).access_level == "elevated"  # kept, but a block wins


async def test_device_blocked_by_hand_in_opnsense_is_denied(traefik, session):
    session.add(UnidentifiedDevice(mac=GUEST_MAC, sources="blocked"))
    session.commit()
    assert both(traefik) == (403, 403)


async def test_device_without_owner_never_gets_elevated(traefik, session):
    session.add(Device(mac=GUEST_MAC, person_uid=None))
    session.commit()
    assert both(traefik) == (200, 403)


async def test_clients_outside_the_untrusted_networks_pass_both_without_a_device(traefik):
    assert both(traefik, "192.168.1.10") == (200, 200)  # LAN
    assert both(traefik, "203.0.113.5") == (200, 200)  # anything not listed, the internet included


async def test_without_untrusted_networks_every_client_needs_a_device(traefik, services, session):
    services.settings.forward_auth_untrusted_networks = ""
    assert both(traefik, "192.168.1.10") == (403, 403)
    assert both(traefik, "203.0.113.5") == (403, 403)
    await register(services, session)
    assert both(traefik) == (200, 403)


async def test_unreadable_client_address_needs_a_device(traefik):
    assert both(traefik, "not-an-ip") == (403, 403)


# ----------------------------------------------------- inheritance, timing
async def test_all_devices_inherit_and_new_devices_too(traefik, services, session):
    await register(services, session)
    await register(services, session, OTHER_MAC, DeviceType.other)
    assert both(traefik, OTHER_IP) == (200, 403)
    set_level(services, session, MAYA.uid, "elevated")
    assert both(traefik) == (200, 200)
    assert both(traefik, OTHER_IP) == (200, 200)
    await register(services, session, SAM_MAC, DeviceType.other)  # Maya's third device, registered later
    assert both(traefik, SAM_IP) == (200, 200)


async def test_grant_and_revoke_apply_to_the_next_request(traefik, services, session):
    services.neighbors.ttl = 3600  # the neighbor table is cached; the decision must not be
    await register(services, session)
    assert both(traefik) == (200, 403)
    set_level(services, session, MAYA.uid, "elevated")
    assert both(traefik) == (200, 200)
    set_level(services, session, MAYA.uid, "standard")
    assert both(traefik) == (200, 403)  # losing elevated keeps standard


async def test_people_are_independent(traefik, services, session):
    await register(services, session)
    await register(services, session, SAM_MAC, contact=SAM)
    set_level(services, session, MAYA.uid, "elevated")
    assert both(traefik) == (200, 200)
    assert both(traefik, SAM_IP) == (200, 403)


# ------------------------------------------------------------- spoofing
async def test_direct_requests_from_a_guest_are_refused(app, services, session, opn):
    services.neighbors.ttl = 0
    opn.add_arp(GUEST_IP, GUEST_MAC)
    await register(services, session)
    set_level(services, session, MAYA.uid, "elevated")
    with TestClient(app, client=(SAM_IP, 1)) as guest:  # not through the proxy, claims to be Maya
        assert check(guest, ELEVATED) == 403
        assert check(guest, STANDARD) == 403


async def test_spoofed_forwarding_headers_cookies_and_parameters_are_ignored(traefik, services, session):
    await register(services, session)
    set_level(services, session, MAYA.uid, "elevated")
    await register(services, session, SAM_MAC, contact=SAM)
    # Sam prepends Maya's address and a LAN address: only the hop Traefik appended counts.
    assert check(traefik, ELEVATED, ip=f"{GUEST_IP}, 192.168.1.10, {SAM_IP}") == 403
    assert check(traefik, ELEVATED, ip=f"192.168.1.10, {SAM_IP}") == 403
    spoofed = {
        "X-Real-IP": GUEST_IP,
        "Forwarded": f"for={GUEST_IP}",
        "X-Forwarded-Uri": "/?required_access=standard",
        "X-Required-Access": "standard",
        "Cookie": "gw_session=forged; required_access=standard",
    }
    assert check(traefik, ELEVATED, ip=SAM_IP, **spoofed) == 403
    # The original request's query string never reaches the address Traefik calls.
    assert traefik.get(ELEVATED + "&required_access=standard", headers={"X-Forwarded-For": SAM_IP}).status_code == 400


async def test_missing_forwarded_for_or_only_proxies_is_denied(traefik, services, session):
    # the proxy (10.0.0.2) is outside the untrusted networks, yet a check about the proxy itself is refused
    assert traefik.get(STANDARD).status_code == 403
    assert check(traefik, STANDARD, ip=PROXY_IP) == 403


async def test_responses_are_not_cacheable_and_set_no_cookie(traefik, services, session):
    await register(services, session)
    for path in (STANDARD, ELEVATED):
        r = traefik.get(path, headers={"X-Forwarded-For": GUEST_IP})
        assert r.headers["cache-control"] == "no-store" and "set-cookie" not in r.headers


async def test_insufficient_access_is_403_with_message_and_no_portal_link(traefik, services, session):
    services.settings.public_guest_url = "https://wifi.home.example"
    await register(services, session)
    r = traefik.get(ELEVATED, headers={"X-Forwarded-For": GUEST_IP})
    assert r.status_code == 403 and "do not have permission" in r.text and "<a href" not in r.text
    assert "location" not in r.headers
    r = traefik.get(ELEVATED, headers={"X-Forwarded-For": "10.0.20.200"})
    assert r.status_code == 403 and "registered devices" in r.text
    assert re.findall(r'<a href="([^"]*)">', r.text) == ["https://wifi.home.example/"]
    assert "location" not in r.headers  # a link, never a redirect


@pytest.mark.parametrize("method", ["HEAD", "POST", "PUT", "DELETE", "OPTIONS"])
async def test_preserved_request_methods(traefik, services, session, method):
    await register(services, session)
    assert traefik.request(method, ELEVATED, headers={"X-Forwarded-For": GUEST_IP}).status_code == 403
    assert traefik.request(method, STANDARD, headers={"X-Forwarded-For": GUEST_IP}).status_code == 200


# ------------------------------------------------------------------ IPv6
async def test_ipv6_clients_are_found_through_ndp(traefik, services, session, opn):
    await register(services, session)
    set_level(services, session, MAYA.uid, "elevated")
    opn.ndp = [
        {"ip": GUEST_V6, "mac": GUEST_MAC, "intf": "vlan0.20", "manufacturer": "", "intf_description": "GUEST"},
        {"ip": "fe80::1%vlan0.20", "mac": SAM_MAC, "intf": "vlan0.20", "manufacturer": "", "intf_description": "GUEST"},
        {"ip": "2001:db8:20::99", "mac": SAM_MAC, "intf": "igb0", "manufacturer": "", "intf_description": "LAN"},
    ]
    assert both(traefik, GUEST_V6) == (200, 200)
    assert both(traefik, "2001:db8:20::99") == (403, 403)  # neighbor entry not on a guest interface
    assert both(traefik, f"::ffff:{GUEST_IP}") == (200, 200)  # IPv4-mapped
    assert both(traefik, "::ffff:10.0.20.200") == (403, 403)  # IPv4-mapped guest address stays untrusted


async def test_ipv6_outside_the_untrusted_networks_passes(traefik):
    assert both(traefik, "fd00:1::5") == (200, 200)


# ------------------------------------------------------------- failures
async def test_opnsense_failure_denies(traefik, services, session, opn):
    await register(services, session)
    opn.fail_next = 500
    r = traefik.get(STANDARD, headers={"X-Forwarded-For": GUEST_IP})
    assert r.status_code == 503
    assert check(traefik, STANDARD, ip="192.168.1.10") == 200  # outside the untrusted networks: no lookup


async def test_database_failure_denies(traefik, services, session, monkeypatch):
    await register(services, session)

    def broken(*_args, **_kwargs):
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr("app.routes.forwardauth.decide", broken)
    assert both(traefik) == (503, 503)


# ----------------------------------------------------- persistence rules
async def test_new_people_start_standard_and_guests_cannot_elevate_themselves(app, dav, opn, session):
    opn.add_arp(GUEST_IP, GUEST_MAC)
    dav.add("u1", "Maya Chen", ["+14155550142"], "1991-04-12")
    with TestClient(app, client=(GUEST_IP, 50000)) as guest:
        guest.cookies.set("access_level", "elevated")
        r = login(guest)
        assert r.status_code == 303
        page = guest.get("/device?access_level=elevated")
        token = page.text.split('name="csrf_token" value="')[1].split('"')[0]
        r = guest.post(
            "/device",
            data={"device_type": "phone", "csrf_token": token, "access_level": "elevated", "required_access": "elevated"},
            headers={"X-Access-Level": "elevated"},
        )
        assert r.status_code == 200
    session.expire_all()
    assert session.get(Person, "u1").access_level == "standard"


async def test_level_survives_contact_sync_registration_phone_swap_and_reconcile(services, session, dav):
    await register(services, session)
    set_level(services, session, MAYA.uid, "elevated")
    # a sign-in brings changed contact details from CardDAV
    await register(services, session, SAM_MAC, DeviceType.other, Contact("u1", "Maya C.", ["+14155550100"], ["m@x"]))
    result = await services.devices.register(  # phone replacement
        session,
        contact=MAYA,
        mac=OTHER_MAC,
        ip=None,
        device_type=DeviceType.phone,
        nickname=None,
        user_agent=None,
        replace_phone=True,
    )
    assert result.device.mac == OTHER_MAC
    await run_reconcile(services)
    session.expire_all()
    assert session.get(Person, "u1").access_level == "elevated"


async def test_forgotten_people_do_not_regain_elevated_access(services, session):
    device = await register(services, session)
    set_level(services, session, MAYA.uid, "elevated")
    await services.devices.revoke_device(session, device, actor="admin")  # last device: person removed
    assert session.get(Person, MAYA.uid) is None
    await register(services, session)
    assert session.get(Person, MAYA.uid).access_level == "standard"


async def test_changing_level_writes_nothing_to_opnsense(services, session, opn):
    await register(services, session)
    calls = len(opn.calls)
    set_level(services, session, MAYA.uid, "elevated")
    set_level(services, session, MAYA.uid, "standard")
    assert len(opn.calls) == calls


async def test_change_is_audited_and_published_once(services, session):
    await register(services, session)
    assert set_level(services, session, MAYA.uid, "elevated") == AccessLevel.standard
    assert set_level(services, session, MAYA.uid, "elevated") is None  # no-op: nothing logged
    rows = session.exec(select(AuditLog).where(AuditLog.action == "access_level_changed")).all()
    assert len(rows) == 1
    assert (rows[0].actor, rows[0].target, rows[0].at is not None) == ("admin", MAYA.uid, True)
    assert rows[0].detail == {"person": MAYA.uid, "name": "Maya Chen", "previous": "standard", "new": "elevated"}
    events = session.exec(select(Event).where(Event.type == "person_access_changed")).all()
    assert [e.as_dict()["data"]["access_level"] for e in events] == ["elevated"]


# -------------------------------------------------------------- migration
def test_migration_adds_standard_level_to_existing_people(tmp_path):
    path = tmp_path / "old.db"
    db = sqlite3.connect(path)
    db.executescript(
        """
        CREATE TABLE person (contact_uid VARCHAR PRIMARY KEY, display_name VARCHAR NOT NULL, phones_json VARCHAR NOT NULL,
            email VARCHAR, blocked BOOLEAN NOT NULL, blocked_at DATETIME, home BOOLEAN NOT NULL,
            home_changed_at DATETIME, created_at DATETIME NOT NULL);
        INSERT INTO person VALUES ('u1', 'Maya', '[]', NULL, 0, NULL, 0, NULL, '2026-01-01 00:00:00');
        """
    )
    db.commit()
    db.close()
    url = f"sqlite:///{path}"
    init_engine(url)
    init_engine(url)  # idempotent
    with session_scope() as session:
        assert session.get(Person, "u1").access_level == "standard"
        session.get(Person, "u1").access_level = "superuser"  # junk left by hand
        session.commit()
    init_engine(url)
    with session_scope() as session:
        assert session.get(Person, "u1").access_level == "standard"


# ------------------------------------------------------------ admin UI
def _uid_person(session, uid="u1", level="standard"):
    session.add(Person(contact_uid=uid, display_name="Maya Chen", access_level=level))
    session.commit()


def _admin_csrf(client):
    page = client.get("/admin/people")
    return page.text.split('"X-CSRF-Token": "')[1].split('"')[0]


async def test_admin_grants_and_revokes_with_csrf(admin_client, services, session):
    await register(services, session)
    token = _admin_csrf(admin_client)
    r = admin_client.post(f"/admin/people/{MAYA.uid}/access", data={"access_level": "elevated"}, headers={"X-CSRF-Token": token})
    assert r.status_code == 200 and "now has elevated access" in r.text and 'class="flash ok"' in r.text
    session.expire_all()
    assert session.get(Person, MAYA.uid).access_level == "elevated"
    audit_row = session.exec(select(AuditLog).where(AuditLog.action == "access_level_changed")).one()
    assert audit_row.actor == "admin"
    people = admin_client.get("/admin/partials/people?access=elevated").text
    assert "Maya Chen" in people and "Revoke elevated" in people and "hx-confirm" in people
    assert "Maya Chen" not in admin_client.get("/admin/partials/people?access=standard").text
    devices = admin_client.get("/admin/partials/devices").text
    assert "Elevated" in devices
    r = admin_client.post(f"/admin/people/{MAYA.uid}/access", data={"access_level": "standard"}, headers={"X-CSRF-Token": token})
    assert "now has standard access" in r.text


async def test_admin_access_change_rejects_bad_input(admin_client, services, session):
    await register(services, session)
    token = _admin_csrf(admin_client)
    r = admin_client.post(f"/admin/people/{MAYA.uid}/access", data={"access_level": "admin"}, headers={"X-CSRF-Token": token})
    assert r.headers["x-result-status"] == "400"
    r = admin_client.post("/admin/people/nobody/access", data={"access_level": "elevated"}, headers={"X-CSRF-Token": token})
    assert r.headers["x-result-status"] == "404"
    r = admin_client.post(f"/admin/people/{MAYA.uid}/access", data={"access_level": "elevated"})  # no CSRF token
    assert r.status_code == 403
    session.expire_all()
    assert session.get(Person, MAYA.uid).access_level == "standard"


async def test_admin_access_change_needs_admin_login_and_network(app, services, session):
    await register(services, session)
    with TestClient(app, client=(ADMIN_IP, 2)) as anonymous:
        r = anonymous.post(f"/admin/people/{MAYA.uid}/access", data={"access_level": "elevated"}, follow_redirects=False)
        assert r.status_code in (303, 403)
    with TestClient(app, client=(GUEST_IP, 3)) as guest:
        r = guest.post(f"/admin/people/{MAYA.uid}/access", data={"access_level": "elevated"})
        assert r.status_code == 404
    session.expire_all()
    assert session.get(Person, MAYA.uid).access_level == "standard"


# ------------------------------------------------------------------ API
async def test_api_reads_levels_but_ha_token_cannot_change_them(ha, services, session):
    await register(services, session)
    set_level(services, session, MAYA.uid, "elevated")
    assert ha.get("/api/people").json()[0]["access_level"] == "elevated"
    assert ha.get("/api/people").json()[0]["devices"][0]["access_level"] == "elevated"
    assert ha.get("/api/people?access_level=standard").json() == []
    assert ha.get(f"/api/people/{MAYA.uid}/access").json()["access_level"] == "elevated"
    assert ha.get("/api/devices").json()[0]["access_level"] == "elevated"
    r = ha.put(f"/api/people/{MAYA.uid}/access", json={"access_level": "standard"})
    assert r.status_code == 403
    session.expire_all()
    assert session.get(Person, MAYA.uid).access_level == "elevated"


async def test_api_access_admin_token_changes_levels(app, services, session):
    services.settings.api_access_admin_tokens = ACCESS_TOKEN
    await register(services, session)
    with TestClient(app, client=(ADMIN_IP, 5), headers={"Authorization": f"Bearer {ACCESS_TOKEN}"}) as client:
        r = client.put(f"/api/people/{MAYA.uid}/access", json={"access_level": "elevated"})
        assert r.status_code == 200 and r.json()["changed"] and r.json()["previous_access_level"] == "standard"
        assert client.put(f"/api/people/{MAYA.uid}/access", json={"access_level": "root"}).status_code == 422
        assert client.get("/api/status").status_code == 200
    with TestClient(app, client=(GUEST_IP, 6), headers={"Authorization": f"Bearer {ACCESS_TOKEN}"}) as outside:
        assert outside.put(f"/api/people/{MAYA.uid}/access", json={"access_level": "standard"}).status_code == 404
    with TestClient(app, client=(ADMIN_IP, 7), headers={"Authorization": f"Bearer {TOKEN}x"}) as wrong:
        assert wrong.put(f"/api/people/{MAYA.uid}/access", json={"access_level": "standard"}).status_code == 401
    session.expire_all()
    assert session.get(Person, MAYA.uid).access_level == "elevated"
    assert session.exec(select(AuditLog).where(AuditLog.action == "access_level_changed")).one().actor == "api_access_admin"


async def test_opnsense_outage_is_not_retried_on_every_check(traefik, services, session, opn):
    """During an outage, checks within the cache window fail fast instead of queueing behind OPNsense."""
    await register(services, session)
    services.neighbors.ttl = 5
    services.neighbors.forget()
    opn.fail_next = 500
    assert check(traefik, STANDARD) == 503
    arp_calls = sum(1 for _, path, _ in opn.calls if path == "diagnostics/interface/get_arp")
    assert check(traefik, STANDARD) == 503
    assert sum(1 for _, path, _ in opn.calls if path == "diagnostics/interface/get_arp") == arp_calls
    services.neighbors.forget()  # the window passes
    assert check(traefik, STANDARD) == 200


# ------------------------------------------------------------- edge cases
def test_unknown_stored_levels_count_as_standard():
    from app.models import access_level_of

    assert access_level_of("superuser") == AccessLevel.standard
    assert access_level_of(None) == AccessLevel.standard


async def test_stale_or_unreadable_neighbor_entries_are_ignored(traefik, services, session, opn):
    await register(services, session)
    opn.arp = [
        {"mac": GUEST_MAC, "ip": GUEST_IP, "intf": "vlan0.20", "expired": True},
        {"mac": SAM_MAC, "ip": "not-an-ip", "intf": "vlan0.20"},
    ]
    opn.ndp = [{"ip": "2001:db8:20::7"}, {"mac": SAM_MAC, "intf": "vlan0.20"}]
    assert both(traefik) == (403, 403)


async def test_malformed_ndp_answer_denies(traefik, services, session, opn):
    await register(services, session)
    opn.ndp = {"rows": []}
    assert both(traefik) == (503, 503)


async def test_device_whose_owner_row_is_missing_is_denied(traefik, services, session, settings):
    """Foreign keys normally prevent this; the check still fails closed if the row is gone."""
    path = settings.database_url.removeprefix("sqlite:///")
    db = sqlite3.connect(path)  # without PRAGMA foreign_keys
    db.execute(
        "INSERT INTO device (mac, person_uid, type, first_seen, online, blocked, revoked) "
        "VALUES (?, 'ghost', 'other', '2026-01-01 00:00:00', 0, 0, 0)",
        (GUEST_MAC,),
    )
    db.commit()
    db.close()
    assert both(traefik) == (403, 403)


async def test_admin_access_change_answers_no_change_and_failures(admin_client, services, session, monkeypatch):
    await register(services, session)
    token = _admin_csrf(admin_client)
    r = admin_client.post(f"/admin/people/{MAYA.uid}/access", data={"access_level": "standard"}, headers={"X-CSRF-Token": token})
    assert "already has standard access" in r.text

    def broken(*_a, **_k):
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr(services.devices, "set_access_level", broken)
    r = admin_client.post(f"/admin/people/{MAYA.uid}/access", data={"access_level": "elevated"}, headers={"X-CSRF-Token": token})
    assert r.headers["x-result-status"] == "502" and r.headers["x-error-reference"]


async def test_api_access_level_of_unknown_person(app, services, ha):
    services.settings.api_access_admin_tokens = ACCESS_TOKEN
    assert ha.get("/api/people/nobody/access").status_code == 404
    with TestClient(app, client=(ADMIN_IP, 8), headers={"Authorization": f"Bearer {ACCESS_TOKEN}"}) as client:
        assert client.put("/api/people/nobody/access", json={"access_level": "elevated"}).status_code == 404


# ------------------------------------------------------- the person's name
def name_of(client, path=STANDARD, ip=GUEST_IP):
    r = client.get(path, headers={"X-Forwarded-For": ip})
    return r.status_code, r.headers.get_list("x-guest-name")


async def test_allowed_device_gets_its_owners_name(traefik, services, session):
    await register(services, session)
    assert name_of(traefik) == (200, ["Maya%20Chen"])
    set_level(services, session, MAYA.uid, "elevated")
    assert name_of(traefik, ELEVATED) == (200, ["Maya%20Chen"])


async def test_no_name_on_a_denial_or_outside_the_untrusted_networks(traefik, services, session, opn):
    assert name_of(traefik) == (403, [])  # unknown device
    await register(services, session)
    assert name_of(traefik, ELEVATED) == (403, [])  # registered, but not enough access
    assert name_of(traefik, ip="192.168.1.10") == (200, [])  # LAN: no device was looked up
    opn.fail_next = 500
    assert name_of(traefik) == (503, [])


async def test_revoked_or_blocked_device_loses_its_name(traefik, with_blocks, session):
    device = await register(with_blocks, session)
    await register(with_blocks, session, OTHER_MAC, DeviceType.other)
    assert name_of(traefik) == (200, ["Maya%20Chen"])
    await with_blocks.devices.revoke_device(session, device, actor="admin")
    assert name_of(traefik) == (403, [])
    other = session.exec(select(Device).where(Device.mac == OTHER_MAC)).one()
    await with_blocks.devices.block_device(session, other, actor="admin")
    assert name_of(traefik, ip=OTHER_IP) == (403, [])


async def test_device_without_owner_or_name_gets_no_name(traefik, services, session):
    session.add(Device(mac=GUEST_MAC, person_uid=None, nickname="Maya's Phone"))
    session.add(Person(contact_uid="blank", display_name="  "))
    session.commit()
    session.add(Device(mac=OTHER_MAC, person_uid="blank", hostname="maya-iphone"))
    session.commit()
    assert name_of(traefik) == (200, [])  # never the device's own nickname or host name
    assert name_of(traefik, ip=OTHER_IP) == (200, [])


async def test_name_is_percent_encoded_utf8_and_bounded(traefik, services, session):
    await register(services, session, contact=Contact("u9", "Zoë  \n\u202e<b>Chen</b> " + "x" * 200, ["+14155550123"], []))
    status, [value] = name_of(traefik)
    assert status == 200 and re.fullmatch(r"(?:[A-Za-z0-9._~-]|%[0-9A-F]{2})+", value)
    name = unquote(value)
    assert name.startswith("Zoë \u202e<b>Chen</b> x") and len(name) == 100


def test_name_header_helper():
    assert name_header("Maya Chen") == {"X-Guest-Name": "Maya%20Chen"}
    assert name_header(None) == name_header("") == name_header(" \t\n") == {}
