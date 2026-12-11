"""`/auth/lookup`: a guest's name and access level for trusted apps holding a lookup token."""

from __future__ import annotations

import json
import logging
import sqlite3
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from sqlmodel import select
from starlette.requests import Request

from app.config import Settings
from app.matching import Contact
from app.models import Device, DeviceType, Person
from app.opnsense import OPNsenseClient
from app.security import hash_token, require_lookup_caller

from ..conftest import ADMIN_IP, GUEST_IP, GUEST_MAC, PROXY_IP, TOKEN
from .test_blocking import MAYA, register
from .test_forwardauth import GUEST_V6, OTHER_IP, OTHER_MAC, set_level

LOOKUP_TOKEN = "lookup-k3Jq0m5uYd1x8V2bN7cR4tW9zA6sE0h"
TV_IP = "192.168.1.30"


# ------------------------------------------------------------------ settings
def test_lookup_settings_are_off_by_default_and_parse_like_the_other_lists():
    st = Settings(_env_file=None)
    assert st.guest_lookup_tokens == st.guest_lookup_networks == ""
    assert st.guest_lookup_token_list == [] and st.guest_lookup_network_list == []
    st = Settings(
        _env_file=None, guest_lookup_tokens=f" a ,\nsha256:{'0' * 64}, ", guest_lookup_networks="192.168.1.30, fd00::/64"
    )
    assert st.guest_lookup_token_list == ["a", "sha256:" + "0" * 64]
    assert [str(n) for n in st.guest_lookup_network_list] == ["192.168.1.30/32", "fd00::/64"]


# ------------------------------------------------------------------ caller check
def _request(settings, peer=TV_IP, token=LOOKUP_TOKEN):
    headers = [(b"authorization", f"Bearer {token}".encode())] if token is not None else []
    app = SimpleNamespace(state=SimpleNamespace(services=SimpleNamespace(settings=settings)))
    scope = {"type": "http", "method": "GET", "path": "/auth/lookup", "headers": headers, "app": app}
    if peer is not None:
        scope["client"] = (peer, 40000)
    return Request(scope)


def _status(settings, **kwargs):
    try:
        require_lookup_caller(_request(settings, **kwargs))
    except HTTPException as exc:
        return exc.status_code, exc.headers
    return 200, None


@pytest.fixture
def lookup_settings():
    return Settings(_env_file=None, guest_lookup_tokens=LOOKUP_TOKEN, guest_lookup_networks=TV_IP + "/32")


def test_allowed_caller_passes(lookup_settings):
    assert _status(lookup_settings) == (200, None)


@pytest.mark.parametrize(
    "tokens, networks",
    [("", ""), (LOOKUP_TOKEN, ""), ("", TV_IP + "/32"), (" , ", TV_IP + "/32")],
)
def test_off_unless_both_settings_are_set(tokens, networks):
    st = Settings(_env_file=None, guest_lookup_tokens=tokens, guest_lookup_networks=networks)
    assert _status(st) == (404, None)
    assert _status(st, peer="10.0.20.50", token="wrong") == (404, None)  # off beats everything


def test_wrong_network_is_403_before_the_token_is_looked_at(lookup_settings):
    assert _status(lookup_settings, peer="10.0.20.50") == (403, None)
    assert _status(lookup_settings, peer="10.0.20.50", token="wrong") == (403, None)
    assert _status(lookup_settings, peer=None) == (403, None)  # no peer address at all


def test_ipv4_mapped_peer_counts_as_its_ipv4_address(lookup_settings):
    assert _status(lookup_settings, peer=f"::ffff:{TV_IP}") == (200, None)


@pytest.mark.parametrize("token", [None, "", "wrong", LOOKUP_TOKEN + "x", hash_token(LOOKUP_TOKEN)])
def test_missing_or_wrong_token_is_401(lookup_settings, token):
    assert _status(lookup_settings, token=token) == (401, {"WWW-Authenticate": "Bearer"})


def test_hashed_and_plain_entries(lookup_settings):
    other = "other-T0ken-zA6sE0hLpQfGiUoXyZ1x8V2bN7"
    lookup_settings.guest_lookup_tokens = f"{hash_token(LOOKUP_TOKEN)}, {other}"
    assert _status(lookup_settings) == (200, None)
    assert _status(lookup_settings, token=other) == (200, None)
    assert _status(lookup_settings, token=hash_token(LOOKUP_TOKEN))[0] == 401  # the hash itself opens nothing


# ------------------------------------------------------------------ the endpoint
@pytest.fixture
def tv(app, services, opn):
    """A trusted app asking from its own address with a lookup token, as Couchside does."""
    st = services.settings
    st.guest_lookup_tokens, st.guest_lookup_networks = hash_token(LOOKUP_TOKEN), TV_IP + "/32"
    st.forward_auth_untrusted_networks = "10.0.20.0/24, 2001:db8:20::/64"
    services.neighbors.ttl = 0
    for ip, mac in ((GUEST_IP, GUEST_MAC), (OTHER_IP, OTHER_MAC)):
        opn.add_arp(ip, mac)
    with TestClient(app, client=(TV_IP, 40000), headers={"Authorization": f"Bearer {LOOKUP_TOKEN}"}) as client:
        yield client


def ask(client, ip=GUEST_IP):
    r = client.get("/auth/lookup", params={"ip": ip})
    assert r.headers["cache-control"] == "no-store" and "set-cookie" not in r.headers
    return r.status_code, r.json()


DENIED = (200, {"allowed": False})


async def test_owner_standard_and_elevated(tv, services, session):
    await register(services, session)
    assert ask(tv) == (200, {"allowed": True, "access": "standard", "name": "Maya Chen"})
    set_level(services, session, MAYA.uid, "elevated")
    assert ask(tv) == (200, {"allowed": True, "access": "elevated", "name": "Maya Chen"})
    set_level(services, session, MAYA.uid, "standard")
    assert ask(tv) == (200, {"allowed": True, "access": "standard", "name": "Maya Chen"})


async def test_device_without_owner_or_with_a_blank_name(tv, services, session):
    session.add(Device(mac=GUEST_MAC, person_uid=None, nickname="Maya's Phone"))
    session.add(Person(contact_uid="blank", display_name="  "))
    session.commit()
    session.add(Device(mac=OTHER_MAC, person_uid="blank", hostname="maya-iphone"))
    session.commit()
    assert ask(tv) == (200, {"allowed": True, "access": "standard", "name": None})  # never the nickname
    assert ask(tv, OTHER_IP) == (200, {"allowed": True, "access": "standard", "name": None})


async def test_outside_the_untrusted_networks_makes_no_neighbor_lookup(tv, services, monkeypatch):
    async def no_lookup(_ip):
        raise AssertionError("neighbor lookup made")

    monkeypatch.setattr(services.neighbors, "mac_for", no_lookup)
    outside = (200, {"allowed": True, "access": "outside-untrusted-networks", "name": None})
    assert ask(tv, "192.168.1.10") == outside
    assert ask(tv, "fd00:1::5") == outside


async def test_unknown_device_is_denied_without_a_reason(tv):
    assert ask(tv) == DENIED
    assert ask(tv, "10.0.20.200") == DENIED  # no neighbor entry


async def test_without_untrusted_networks_every_address_needs_a_device(tv, services):
    services.settings.forward_auth_untrusted_networks = ""
    assert ask(tv, "192.168.1.10") == DENIED


async def test_revoked_and_blocked_devices_are_denied_without_a_reason(tv, services, session, opn):
    services.settings.opnsense_blocked_alias_name = "GUEST_BLOCKED_MACS"
    services.access.blocked_client = OPNsenseClient(
        "https://opn.test", "k", "s", alias_name="GUEST_BLOCKED_MACS", transport=opn.transport()
    )
    device = await register(services, session)
    await register(services, session, OTHER_MAC, DeviceType.other)
    set_level(services, session, MAYA.uid, "elevated")
    await services.devices.revoke_device(session, device, actor="admin")
    assert ask(tv) == DENIED
    assert ask(tv, OTHER_IP)[1]["allowed"] is True
    other = session.exec(select(Device).where(Device.mac == OTHER_MAC)).one()
    await services.devices.block_device(session, other, actor="admin")
    assert ask(tv, OTHER_IP) == DENIED


async def test_device_whose_owner_row_is_missing_is_denied(tv, settings):
    db = sqlite3.connect(settings.database_url.removeprefix("sqlite:///"))  # without PRAGMA foreign_keys
    db.execute(
        "INSERT INTO device (mac, person_uid, type, first_seen, online, blocked, revoked) "
        "VALUES (?, 'ghost', 'other', '2026-01-01 00:00:00', 0, 0, 0)",
        (GUEST_MAC,),
    )
    db.commit()
    db.close()
    assert ask(tv) == DENIED


@pytest.mark.parametrize(
    "query",
    [
        "",
        "?",
        "?ip=",
        "?ip",
        "?ip=notanaddress",
        f"?ip={GUEST_IP}&ip={GUEST_IP}",
        f"?ip={GUEST_IP}&x=1",
        f"?x=1&ip={GUEST_IP}",
        "?x=1",
        f"?IP={GUEST_IP}",
        f"?ip={GUEST_IP}&",
        "?ip=10.0.20.256",
        "?&&",
    ],
)
async def test_bad_or_missing_ip_and_extra_parameters_are_400(tv, services, session, query):
    await register(services, session)
    r = tv.get("/auth/lookup" + query)
    assert r.status_code == 400 and r.headers["cache-control"] == "no-store"
    assert r.json() == {"detail": "ip must be the only parameter, given once, as an IPv4 or IPv6 address"}


async def test_neighbor_lookup_failure_is_503(tv, services, session, opn):
    await register(services, session)
    opn.fail_next = 500
    assert ask(tv) == (503, {"detail": "unavailable"})


async def test_database_failure_is_503(tv, services, session, monkeypatch):
    await register(services, session)

    def broken(*_args, **_kwargs):
        raise sqlite3.OperationalError("database is locked")

    monkeypatch.setattr("app.routes.forwardauth.decide", broken)
    assert ask(tv) == (503, {"detail": "unavailable"})


async def test_only_get(tv):
    for method in ("POST", "PUT", "DELETE", "HEAD"):
        assert tv.request(method, "/auth/lookup", params={"ip": GUEST_IP}).status_code == 405


async def test_not_in_the_openapi_schema(app):
    assert "/auth/lookup" not in app.openapi()["paths"]


# ------------------------------------------------------- review focus
async def test_ipv4_mapped_and_zoned_addresses_are_read_as_verify_reads_them(tv, services, session, opn):
    await register(services, session)
    opn.ndp = [{"ip": GUEST_V6, "mac": GUEST_MAC, "intf": "vlan0.20", "manufacturer": "", "intf_description": "GUEST"}]
    maya = (200, {"allowed": True, "access": "standard", "name": "Maya Chen"})
    assert ask(tv, f"::ffff:{GUEST_IP}") == maya
    assert ask(tv, f"{GUEST_V6}%vlan0.20") == maya
    assert ask(tv, f"{GUEST_IP}%eth0") == maya  # the zone is dropped, the address stays untrusted
    assert ask(tv, "::ffff:10.0.20.200") == DENIED
    assert ask(tv, "fe80::1%eth0") == (200, {"allowed": True, "access": "outside-untrusted-networks", "name": None})


@pytest.mark.parametrize("tokens, networks", [(LOOKUP_TOKEN, ""), ("", TV_IP + "/32"), ("", "")])
async def test_endpoint_is_off_unless_both_settings_are_set(tv, services, session, tokens, networks):
    await register(services, session)
    services.settings.guest_lookup_tokens, services.settings.guest_lookup_networks = tokens, networks
    r = tv.get("/auth/lookup", params={"ip": GUEST_IP})
    assert (r.status_code, r.json(), r.headers["cache-control"]) == (404, {"detail": "Not Found"}, "no-store")


async def test_wrong_network_and_wrong_token_answers(tv, app, services, session):
    await register(services, session)
    services.settings.guest_lookup_networks = "192.168.1.31/32"
    r = tv.get("/auth/lookup", params={"ip": GUEST_IP})
    assert (r.status_code, r.json(), r.headers["cache-control"]) == (403, {"detail": "Forbidden"}, "no-store")
    services.settings.guest_lookup_networks = TV_IP + "/32"
    r = tv.get("/auth/lookup", params={"ip": GUEST_IP}, headers={"Authorization": "Bearer wrong"})
    assert (r.status_code, r.json()) == (401, {"detail": "invalid token"})
    assert r.headers["www-authenticate"] == "Bearer" and r.headers["cache-control"] == "no-store"
    with TestClient(app, client=(TV_IP, 2)) as no_token:
        assert no_token.get("/auth/lookup", params={"ip": GUEST_IP}).status_code == 401


async def test_api_tokens_and_lookup_tokens_open_only_their_own_door(tv, app, services, session):
    await register(services, session)
    services.settings.api_access_admin_tokens = "access-admin-token-zA6sE0hLpQfGiUoXyZ1"
    for api_token in (TOKEN, "access-admin-token-zA6sE0hLpQfGiUoXyZ1"):
        r = tv.get("/auth/lookup", params={"ip": GUEST_IP}, headers={"Authorization": f"Bearer {api_token}"})
        assert r.status_code == 401
    for client_ip in (TV_IP, ADMIN_IP):  # both inside ADMIN_ALLOWED_NETWORKS
        with TestClient(app, client=(client_ip, 3), headers={"Authorization": f"Bearer {LOOKUP_TOKEN}"}) as client:
            assert client.get("/api/status").status_code == 401
            assert client.get("/api/people").status_code == 401


async def test_network_check_uses_the_tcp_peer_never_forwarding_headers(app, tv, services, session):
    await register(services, session)
    set_level(services, session, MAYA.uid, "elevated")
    forged = {
        "Authorization": f"Bearer {LOOKUP_TOKEN}",
        "X-Forwarded-For": TV_IP,
        "X-Real-IP": TV_IP,
        "Forwarded": f"for={TV_IP}",
    }
    # Through Traefik (a trusted proxy that sets X-Forwarded-For): the peer is the proxy.
    with TestClient(app, client=(PROXY_IP, 4), headers=forged) as through_proxy:
        assert through_proxy.get("/auth/lookup", params={"ip": GUEST_IP}).status_code == 403
    # Straight from a guest claiming to be the TV.
    with TestClient(app, client=(GUEST_IP, 5), headers=forged) as guest:
        assert guest.get("/auth/lookup", params={"ip": GUEST_IP}).status_code == 403
    # From the TV, a forwarding header naming someone else changes nothing either.
    r = tv.get("/auth/lookup", params={"ip": GUEST_IP}, headers={"X-Forwarded-For": GUEST_IP})
    assert r.status_code == 200 and r.json()["access"] == "elevated"


async def test_names_with_quotes_newlines_and_emoji_are_valid_json(tv, services, session):
    weird = Contact("u9", 'Zoë "Z" \n O\'Brien\t\u202e🎉  ' + "x" * 200, ["+14155550123"], [])
    await register(services, session, contact=weird)
    r = tv.get("/auth/lookup", params={"ip": GUEST_IP})
    assert r.headers["content-type"] == "application/json"
    name = json.loads(r.content.decode("utf-8"))["name"]
    assert name.startswith('Zoë "Z" O\'Brien \u202e🎉 x') and len(name) == 100
    assert "\n" not in name and "\t" not in name and "  " not in name


async def test_the_name_is_never_logged(tv, services, session, opn, caplog, monkeypatch):
    caplog.set_level(logging.DEBUG)
    await register(services, session)
    caplog.clear()
    set_level(services, session, MAYA.uid, "elevated")
    assert ask(tv)[1]["name"] == "Maya Chen"
    assert ask(tv, "10.0.20.200") == DENIED
    opn.fail_next = 500
    assert ask(tv)[0] == 503

    def broken(*_args, **_kwargs):
        raise sqlite3.OperationalError("database is locked for Maya Chen")

    monkeypatch.setattr("app.routes.forwardauth.decide", broken)
    assert ask(tv)[0] == 503
    assert caplog.records  # the failures were logged, without the name
    assert "Maya" not in caplog.text and "Chen" not in caplog.text


async def test_revoke_and_grant_apply_to_the_next_lookup(tv, services, session):
    services.neighbors.ttl = 3600  # the neighbor table is cached; the answer must not be
    device = await register(services, session)
    await register(services, session, OTHER_MAC, DeviceType.other)
    assert ask(tv)[1]["access"] == "standard"
    set_level(services, session, MAYA.uid, "elevated")
    assert ask(tv)[1]["access"] == "elevated"
    await services.devices.revoke_device(session, device, actor="admin")
    assert ask(tv) == DENIED
    assert ask(tv, OTHER_IP)[1]["access"] == "elevated"
