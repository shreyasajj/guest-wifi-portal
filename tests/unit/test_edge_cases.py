"""Error paths and rarely taken branches of every module, so the whole app stays covered."""

from __future__ import annotations

import asyncio
import json
import runpy
import sys
from datetime import date, datetime, timedelta

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy.exc import OperationalError
from sqlmodel import select

from app import db as db_module
from app.approvals import AlreadyResolved, ApprovalService
from app.carddav import CardDAVClient, CardDAVError, parse_vcard, set_bday_in_vcard
from app.config import Settings, get_settings
from app.devices import PersonBlocked
from app.diagnostics import _safe_error, error_page, failure_response
from app.events import EventBus
from app.macs import is_randomized, normalize_mac
from app.main import app_factory, create_app
from app.matching import Birthday, Contact, normalize_phone
from app.models import ApprovalRequest, DecidedBy, Device, DeviceType, Event, Person, UnidentifiedDevice, iso, utcnow
from app.opnsense import ArpEntry, CPSession, Lease, OPNsenseClient, OPNsenseError, _epoch, parse_list_field
from app.security import _in_any, csrf_protect, resolve_client_ip
from app.services import build_services
from app.templating import _ago, _device_hint, _until
from app.views import approvals_view, people_view, sse_stream
from app.workers import ReconcilePlan, WorkerRunner, apply_presence, collect_sightings, run_reconcile

from ..conftest import GUEST_MAC, PROXY_IP, csrf
from ..fakes import BOOK, FakeOPNsense
from .test_flow import login

MAYA = Contact("u1", "Maya Chen", ["+14155550142"], [])
OTHER_MAC = "aa:bb:cc:00:00:02"
BDAY = date(1991, 4, 12)


def client(fake: FakeOPNsense, **kw) -> OPNsenseClient:
    return OPNsenseClient("https://opn.test", "k", "s", transport=fake.transport(), **kw)


def responder(handler) -> httpx.MockTransport:
    return httpx.MockTransport(handler)


async def register(services, session, mac=GUEST_MAC, kind=DeviceType.phone, contact=MAYA):
    result = await services.devices.register(
        session, contact=contact, mac=mac, ip="10.0.20.50", device_type=kind, nickname=None, user_agent=None
    )
    return result.device


# ------------------------------------------------------------- small helpers
def test_small_helpers():
    assert normalize_mac(None) is None and normalize_mac("") is None
    assert is_randomized("zz:00") is False and is_randomized("") is False
    assert iso(None) is None and iso(datetime(2026, 1, 2, 3, 4, 5)) == "2026-01-02T03:04:05Z"
    assert Birthday(1991, 4, 12).iso() == "1991-04-12" and Birthday(None, 4, 12).iso() == "--04-12"
    assert normalize_phone("123", "US") is None  # parses, but can't be a real number
    assert _in_any("not-an-ip", []) is False
    assert (
        resolve_client_ip(PROXY_IP, f"::ffff:{PROXY_IP}", [__import__("ipaddress").ip_network(PROXY_IP)]) == f"::ffff:{PROXY_IP}"
    )


def test_template_filters():
    now = utcnow()
    assert _ago(None) == "never" and _ago(now) == "just now"
    assert _ago(now - timedelta(minutes=5)) == "5 min ago"
    assert _ago(now - timedelta(hours=3)) == "3 h ago" and _ago(now - timedelta(days=2)) == "2 d ago"
    assert _until(None) == "" and _until(now - timedelta(seconds=1)) == "expired"
    assert _until(now + timedelta(seconds=125)) in ("2:05", "2:04")
    assert _device_hint(None) == "Unknown device" and _device_hint("Mozilla (iPhone; CPU)") == "iPhone"
    assert _device_hint("X11; CrOS x86_64") == "Chromebook"


def test_settings_properties():
    st = Settings(_env_file=None, oidc_allowed_groups="a, b", opnsense_verify_tls="no")
    assert st.oidc_group_list == ["a", "b"] and st.opnsense_verify is False
    assert Settings(_env_file=None, opnsense_verify_tls="/ca.pem").opnsense_verify == "/ca.pem"
    assert Settings(_env_file=None, opnsense_verify_tls="yes").opnsense_verify is True


def test_database_must_be_initialised(monkeypatch):
    monkeypatch.setattr(db_module, "_engine", None)
    with pytest.raises(RuntimeError):
        db_module.get_engine()


def test_hash_password_command(monkeypatch, capsys):
    runpy.run_module("app.hashpw")  # imported, not run: prints nothing
    assert capsys.readouterr().out == ""
    monkeypatch.setattr(sys, "argv", ["hashpw", "secret"])
    runpy.run_module("app.hashpw", run_name="__main__")
    assert capsys.readouterr().out.startswith("$argon2")
    answers = iter(["one", "two"])
    monkeypatch.setattr("getpass.getpass", lambda _prompt: next(answers))
    monkeypatch.setattr(sys, "argv", ["hashpw"])
    with pytest.raises(SystemExit, match="don't match"):
        runpy.run_module("app.hashpw", run_name="__main__")


def test_safe_error_describes_any_database_failure():
    assert _safe_error(OperationalError("SELECT 1", {}, Exception("strange"))).endswith("disk space.")


async def test_csrf_check_skips_safe_methods():
    class Req:
        method = "GET"

    assert await csrf_protect(Req()) is None


def test_event_bus_drops_a_subscriber_that_falls_behind(session):
    bus = EventBus()
    q = bus.subscribe()
    for _ in range(q.maxsize):
        q.put_nowait({})
    bus.publish(session, "device_updated", {})
    assert q not in bus._subscribers


# ------------------------------------------------------------------ app setup
def test_app_with_own_services_workers_and_oidc(settings, monkeypatch):
    settings.workers_enabled = True
    settings.oidc_issuer, settings.oidc_client_id = "https://auth.example.com", "portal"
    app = create_app(settings)
    assert app.state.oauth is not None
    with TestClient(app) as c:
        assert c.get("/healthz").json() == {"ok": True}


def test_app_factory_reads_the_environment(tmp_path, monkeypatch):
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{tmp_path / 'env.db'}")
    monkeypatch.setenv("WORKERS_ENABLED", "false")
    get_settings.cache_clear()
    try:
        assert app_factory().title == "Guest Wi-Fi Portal"
    finally:
        get_settings.cache_clear()


async def test_services_close_the_blocked_alias_client(settings):
    settings.opnsense_blocked_alias_name = "GUEST_BLOCKED_MACS"
    svc = build_services(settings)
    await svc.aclose()
    assert svc.access.blocked_client._http.is_closed


# ---------------------------------------------------------------- diagnostics
def test_error_pages_without_reference_and_for_the_api(app):
    from starlette.requests import Request

    def request(path, headers=()):
        scope = {"type": "http", "method": "GET", "path": path, "headers": list(headers), "query_string": b"", "app": app}
        return Request(scope)

    assert "X-Error-Reference" not in error_page(request("/x"), None).headers
    r = failure_response(request("/api/status"), RuntimeError("boom"))
    assert json.loads(r.body)["error_reference"] and "state" not in json.loads(r.body)


# --------------------------------------------------------------------- views
async def test_views_and_event_stream(session, services, monkeypatch):
    session.add(Device(mac=GUEST_MAC, person_uid=None))
    session.commit()
    assert people_view(session) == []
    assert approvals_view(session, None) == []

    class Req:
        """A client that disconnects after `polls` checks."""

        def __init__(self, polls):
            self.app = type("A", (), {"state": type("S", (), {"services": services})()})()
            self.polls = polls

        async def is_disconnected(self):
            self.polls -= 1
            return self.polls < 0

    real_wait_for = asyncio.wait_for
    monkeypatch.setattr(asyncio, "wait_for", lambda coro, timeout: real_wait_for(coro, 0.01))

    # Live: a ping while idle, then the event, then the client leaves.
    stream = sse_stream(Req(2), None)
    assert await stream.__anext__() == "retry: 5000\n\n"
    assert await stream.__anext__() == ": ping\n\n"
    services.bus.publish(session, "device_updated", {"n": 1})
    assert '"n": 1' in await stream.__anext__()
    assert [frame async for frame in stream] == []

    # Replay after Last-Event-ID 1: event 2 comes from the database and is not sent again live.
    replay = sse_stream(Req(2), "1")
    await replay.__anext__()
    services.bus.publish(session, "device_updated", {"n": 2})
    frames = [frame async for frame in replay if not frame.startswith(":")]  # pings aside
    assert len(frames) == 1 and '"n": 2' in frames[0]


# ----------------------------------------------------------------- approvals
async def test_same_names_are_listed_once(services, session, dav):
    req, _ = services.approvals.request(
        session,
        contacts=[Contact("u1", "Sam", []), Contact("u2", "Sam", [])],
        entered_birthday=BDAY,
        ip="10.0.20.50",
        mac=GUEST_MAC,
        user_agent=None,
    )
    assert req.contact_name == "Sam"


async def test_home_assistant_approve_without_saving_with_several_matches(services, session):
    req, _ = services.approvals.request(
        session,
        contacts=[Contact("u1", "Sam", []), Contact("u2", "Sam R.", [])],
        entered_birthday=BDAY,
        ip="",
        mac=GUEST_MAC,
        user_agent=None,
    )
    res = await services.approvals.resolve(session, req.id, "approve_no_save", by=DecidedBy.home_assistant)
    assert res.request.chosen_contact_uid == "u1" and res.note is None


async def test_lost_race_and_missing_carddav(services, session, dav, monkeypatch):
    dav.add("u1", "Sam", ["+14155550142"])
    req, _ = services.approvals.request(
        session, contacts=[Contact("u1", "Sam", [])], entered_birthday=BDAY, ip="", mac=GUEST_MAC, user_agent=None
    )
    monkeypatch.setattr(services.approvals, "_transition", lambda *a: False)
    with pytest.raises(AlreadyResolved):
        await services.approvals.resolve(session, req.id, "deny", by=DecidedBy.admin_ui)
    assert services.approvals.expire_due(session, now=utcnow() + timedelta(days=1)) == []
    monkeypatch.undo()

    no_carddav = ApprovalService(services.bus, None, ttl_seconds=600, cooldown_seconds=0)
    res = await no_carddav.resolve(session, req.id, "approve", by=DecidedBy.admin_ui)
    assert not res.birthday_saved and res.error


# ------------------------------------------------------------------- CardDAV
def test_vcard_parsing_edges():
    assert parse_vcard("not a vcard", "/x.vcf", None, "US") is None
    card = "BEGIN:VCARD\r\nVERSION:3.0\r\nUID:u9\r\nN:Chen;Maya;;;\r\nTEL:+14155550142\r\nTEL:(415) 555-0142\r\nEND:VCARD\r\n"
    contact = parse_vcard(card, "/x.vcf", None, "US")
    assert contact.display_name.strip() and contact.phones == ["+14155550142"]
    nameless = parse_vcard("BEGIN:VCARD\r\nVERSION:3.0\r\nUID:u8\r\nEND:VCARD\r\n", "/y.vcf", None, "US")
    assert nameless.display_name == "u8"
    with pytest.raises(CardDAVError):
        set_bday_in_vcard("BEGIN:VCARD\r\nUID:x\r\n", BDAY)


def carddav(handler) -> CardDAVClient:
    return CardDAVClient(f"https://cloud.test{BOOK}", "me", "pw", transport=responder(handler), cache_seconds=0)


def multistatus(*responses: str) -> httpx.Response:
    body = '<?xml version="1.0"?><d:multistatus xmlns:d="DAV:" xmlns:card="urn:ietf:params:xml:ns:carddav">'
    return httpx.Response(207, content=(body + "".join(responses) + "</d:multistatus>").encode())


async def test_carddav_read_errors():
    def down(request):
        raise httpx.ConnectError("refused")

    with pytest.raises(CardDAVError):
        await carddav(down).contacts()
    with pytest.raises(CardDAVError, match="REPORT 500"):
        await carddav(lambda r: httpx.Response(500)).contacts()
    with pytest.raises(CardDAVError, match="invalid REPORT"):
        await carddav(lambda r: httpx.Response(207, content=b"<oops")).contacts()

    skipped = multistatus(
        "<d:response><d:href>/a.vcf</d:href><d:propstat><d:prop/><d:status>HTTP/1.1 404 Not Found</d:status></d:propstat></d:response>",
        "<d:response><d:href>/b.vcf</d:href><d:propstat><d:prop/><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>",
        "<d:response><d:href>/c.vcf</d:href><d:propstat><d:prop><card:address-data>garbage</card:address-data>"
        "</d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>",
    )
    assert await carddav(lambda r: skipped).contacts() == []


async def test_carddav_write_errors(dav):
    dav.add("u1", "Maya", ["+14155550142"])
    client_ = CardDAVClient(f"https://cloud.test{BOOK}", "me", "pw", transport=dav.transport())
    with pytest.raises(CardDAVError, match="not found"):
        await client_.write_birthday("nobody", BDAY)

    def handler(request):
        if request.method == "REPORT":
            return dav.handle(request)
        if request.method == "GET":
            return httpx.Response(200, text=dav.text("u1"))  # no ETag header
        assert "If-Match" in request.headers  # the ETag from the REPORT is used instead
        return httpx.Response(500)

    with pytest.raises(CardDAVError, match="PUT"):
        await carddav(handler).write_birthday("u1", BDAY)

    def gone(request):
        return dav.handle(request) if request.method == "REPORT" else httpx.Response(404)

    with pytest.raises(CardDAVError, match="GET"):
        await carddav(gone).write_birthday("u1", BDAY)


async def test_put_without_any_etag(dav):
    dav.add("u1", "Maya", ["+14155550142"])
    seen = {}

    def handler(request):
        if request.method == "REPORT":
            return multistatus(
                f"<d:response><d:href>{BOOK}u1.vcf</d:href><d:propstat><d:prop><card:address-data>{dav.text('u1')}"
                "</card:address-data></d:prop><d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>"
            )
        if request.method == "GET":
            return httpx.Response(200, text=dav.text("u1"))
        seen["if-match"] = request.headers.get("If-Match")
        return httpx.Response(204)

    await carddav(handler).write_birthday("u1", BDAY)
    assert seen == {"if-match": None}


# ------------------------------------------------------------------ OPNsense
def test_opnsense_parsing_edges():
    assert parse_list_field(["a", 1]) == ["a", "1"] and parse_list_field(5) == []
    assert _epoch("1700000000") == 1700000000.0 and _epoch("last tuesday") is None


async def test_opnsense_response_errors():
    def bad(path_answers):
        def handler(request):
            path = request.url.path.removeprefix("/api/")
            for prefix, answer in path_answers.items():
                if path.startswith(prefix):
                    return answer
            return httpx.Response(404)

        return OPNsenseClient("https://opn.test", "k", "s", transport=responder(handler))

    with pytest.raises(OPNsenseError, match="invalid JSON"):
        await bad({"diagnostics": httpx.Response(200, text="<html>")}).get_arp()
    with pytest.raises(OPNsenseError, match="reconfigure failed"):
        await bad({"captiveportal/service": httpx.Response(200, json={"status": "error"})}).reconfigure_captiveportal()
    with pytest.raises(OPNsenseError, match="dropped_states"):
        await bad({"diagnostics/firewall": httpx.Response(200, json={})}).kill_states_for_ip("10.0.20.5")
    with pytest.raises(OPNsenseError, match="Applying firewall alias"):
        await bad({"firewall/alias/reconfigure": httpx.Response(200, json={"status": "failed"})}).reconfigure_alias()
    alias = bad(
        {
            "firewall/alias/get_alias_uuid": httpx.Response(200, json={"uuid": "u"}),
            "firewall/alias/get_item": httpx.Response(200, json={"alias": {"content": ""}}),
            "firewall/alias/set_item": httpx.Response(200, json={"result": "failed"}),
        }
    )
    with pytest.raises(OPNsenseError, match="setItem failed"):
        await alias.add_alias_macs(GUEST_MAC)
    with pytest.raises(ValueError):
        await bad({}).get_leases("dhcpd")


async def test_opnsense_skips_rows_it_cannot_use():
    fake = FakeOPNsense()
    fake.sessions = [{"sessionId": ""}, "junk", {"sessionId": "s1", "macAddress": GUEST_MAC, "ipAddress": "10.0.20.5"}]
    fake.arp = [{"ip": "10.0.20.9"}, {"mac": GUEST_MAC, "ip": "10.0.20.5", "intf": "vlan0.20"}]
    fake.leases["kea"] = [
        {"address": "10.0.20.9"},
        {"hwaddr": GUEST_MAC, "address": "10.0.20.5", "if": "igb0", "state": "0"},
        {"hwaddr": OTHER_MAC, "address": "10.0.20.6", "if": "vlan0.20", "state": "0", "expire": "1"},
    ]
    opn = client(fake)
    assert [s.session_id for s in await opn.list_sessions()] == ["s1"]
    assert [e.mac for e in await opn.get_arp()] == [GUEST_MAC]
    leases = await opn.get_leases("kea", ["vlan0.20"])
    assert [(lease.mac, lease.active) for lease in leases] == [(OTHER_MAC, False)]


async def test_access_controller_edges(services, opn):
    access = services.access
    access.use_alias = True
    assert "blocked-MAC alias" in access.blocking_notice
    await access.block()  # nothing to do
    access.blocked_client = client(opn, alias_name="GUEST_BLOCKED_MACS")
    assert access.blocking_notice is None
    await access.unblock(GUEST_MAC)  # not in the alias: only re-applies it
    await access.sync_blocks(set())  # nothing blocked: no states to clear
    opn.ndp = {"not": "a list"}
    opn.blocked_alias = []
    with pytest.raises(OPNsenseError, match="IPv6 neighbor"):
        await access.sync_blocks({GUEST_MAC})
    opn.ndp = [{"mac": GUEST_MAC, "ip": "fe80::1%vlan0.20"}, {"mac": GUEST_MAC, "ip": "2001:db8::5"}]
    await access.clear_blocked_states({GUEST_MAC})
    assert opn.killed_states == ["2001:db8::5"]


# ------------------------------------------------------------------- devices
async def test_block_saved_while_access_was_being_granted(services, session, monkeypatch):
    real_allow = services.access.allow

    async def allow_then_block(*macs):
        await real_allow(*macs)
        person = session.get(Person, MAYA.uid)
        person.blocked = True
        session.add(person)
        session.commit()

    monkeypatch.setattr(services.access, "allow", allow_then_block)
    with pytest.raises(PersonBlocked):
        await register(services, session)


async def test_device_service_edges(services, session, opn):
    phone = await register(services, session)
    laptop = await register(services, session, OTHER_MAC, DeviceType.other)
    await services.devices.revoke_device(session, laptop, actor="admin", publish=False, remove_orphan=False)
    assert services.devices.remove_person_if_orphaned(session, "nobody", actor="admin") is False

    # Blocking the laptop keeps Maya home: her phone is still tracked.
    laptop.revoked = False
    session.add(laptop)
    session.commit()
    await services.devices.block_device(session, laptop, actor="admin")
    assert session.get(Person, MAYA.uid) is not None

    # Deleting a blocked device that wasn't revoked yet revokes it and keeps the record.
    laptop.revoked = False
    session.add(laptop)
    session.commit()
    await services.devices.delete_device(session, laptop, actor="system", reason="removed")
    session.refresh(laptop)
    assert laptop.revoked and laptop.blocked
    await services.devices.delete_device(session, laptop, actor="system", reason="removed")  # already revoked
    assert phone.mac in opn.allowed


# -------------------------------------------------------------------- guest
def test_guest_input_validation(guest, dav):
    tok = csrf(guest.get("/").text)
    r = guest.post("/login", data={"phone": "4155550142", "birthday": "soon", "csrf_token": tok})
    assert r.status_code == 400 and "birth date" in r.text
    r = guest.post("/login", data={"phone": "12", "birthday": "1991-04-12", "csrf_token": tok})
    assert r.status_code == 400 and "valid phone" in r.text


def test_unknown_phone_is_not_refetched_too_often(guest, dav, services):
    services.settings.unknown_number_requests = False  # the rejection, not the name step, is under test
    services.carddav.min_refresh_seconds = 3600
    services.carddav.cache_seconds = 0
    login(guest)  # first load
    reports = dav.reports
    assert login(guest, phone="415 555 0100").status_code == 401
    assert dav.reports == reports + 1  # the cache was stale, but no forced second refresh


def test_guest_pages_without_a_session(guest):
    assert guest.get("/waiting", follow_redirects=False).headers["location"] == "/"
    assert guest.get("/waiting/status").json() == {"state": "failed", "next": "/failed"}
    assert guest.get("/device", follow_redirects=False).headers["location"] == "/"
    tok = csrf(guest.get("/").text)
    assert guest.post("/device", data={"csrf_token": tok}, follow_redirects=False).headers["location"] == "/"


def test_blocked_person_sees_the_sign_in_page(guest, dav, session):
    dav.add("u1", "Maya Chen", ["+14155550142"], "1991-04-12")
    login(guest)
    guest.post("/device", data={"device_type": "phone", "csrf_token": csrf(guest.get("/device").text)})
    person = session.get(Person, "u1")
    person.blocked = True
    session.add(person)
    session.commit()
    assert 'name="phone"' in guest.get("/").text


def test_verified_session_expires(guest, dav, monkeypatch):
    dav.add("u1", "Maya Chen", ["+14155550142"], "1991-04-12")
    login(guest)
    monkeypatch.setattr("app.routes.guest.VERIFY_TTL", -1)
    assert guest.get("/device", follow_redirects=False).headers["location"] == "/"


def test_device_flow_when_the_contact_or_device_changes(app, guest, dav, opn, services, session, monkeypatch):
    dav.add("u1", "Maya Chen", ["+14155550142"], "1991-04-12")
    login(guest)
    tok = csrf(guest.get("/device").text)

    # An unknown device type is stored as Other.
    real = services.carddav.get_by_uid

    async def down(uid):
        raise CardDAVError("down")

    # Nextcloud down and no local record yet: the error page.
    monkeypatch.setattr(services.carddav, "get_by_uid", down)
    assert guest.get("/device").status_code == 503

    # Contact deleted from Nextcloud and no local record: the error page.
    async def missing(uid):
        return None

    monkeypatch.setattr(services.carddav, "get_by_uid", missing)
    assert guest.get("/device").status_code == 503
    assert guest.post("/device", data={"device_type": "phone", "csrf_token": tok}).status_code == 503

    monkeypatch.setattr(services.carddav, "get_by_uid", real)
    r = guest.post("/device", data={"device_type": "fridge", "csrf_token": tok})
    assert "All set!" in r.text
    assert session.exec(select(Device)).one().type == "other"

    # Maya's second device: with a local record, Nextcloud being down or the contact being gone still works.
    opn.add_arp("10.0.20.51", OTHER_MAC)
    with TestClient(app, client=("10.0.20.51", 1)) as second:
        login(second)
        monkeypatch.setattr(services.carddav, "get_by_uid", down)
        assert second.get("/device").status_code == 200
        monkeypatch.setattr(services.carddav, "get_by_uid", missing)
        assert second.get("/device").status_code == 200

        # The device behind the IP changed since sign-in.
        opn.arp = [row for row in opn.arp if row["ip"] != "10.0.20.51"]
        opn.add_arp("10.0.20.51", "aa:bb:cc:00:00:03")
        r = second.post("/device", data={"device_type": "phone", "csrf_token": csrf(second.get("/device").text)})
        assert r.status_code == 400 and "connection changed" in r.text


def test_person_blocked_between_sign_in_and_device_page(guest, dav, session):
    dav.add("u1", "Maya Chen", ["+14155550142"], "1991-04-12")
    login(guest)
    tok = csrf(guest.get("/device").text)
    session.add(Person(contact_uid="u1", display_name="Maya Chen", blocked=True))
    session.commit()
    r = guest.post("/device", data={"device_type": "phone", "csrf_token": tok})
    assert r.status_code == 403 and "try again later" in r.text


# ---------------------------------------------------------------------- API
def test_api_status_and_unidentified(ha, session):
    session.add(UnidentifiedDevice(mac=OTHER_MAC, sources="zone"))
    session.commit()
    assert ha.get("/api/status").json()["unidentified"] == 1
    assert [u["mac"] for u in ha.get("/api/unidentified").json()] == [OTHER_MAC]


async def test_registering_an_unidentified_mac_clears_it(services, session):
    session.add(UnidentifiedDevice(mac=GUEST_MAC, sources="zone"))
    session.commit()
    await register(services, session)
    assert session.get(UnidentifiedDevice, GUEST_MAC) is None


def test_api_error_answers(ha, guest, dav, opn, session):
    assert ha.post("/api/approvals/nope/approve").status_code == 404
    dav.add("u1", "Sam", ["+14155550142"])
    login(guest)
    rid = ha.get("/api/approvals").json()[0]["request_id"]
    assert ha.post(f"/api/approvals/{rid}/approve", json={"contact_uid": "u9"}).status_code == 422
    assert ha.post("/api/devices/999/revoke").status_code == 404
    assert ha.post("/api/devices/not-a-mac/revoke").status_code == 404
    assert ha.post("/api/people/nobody/block").status_code == 404
    assert ha.post("/api/people/nobody/unblock").status_code == 404
    assert ha.get("/api/audit?limit=5").status_code == 200


def test_api_person_block_failure_and_unblock(ha, guest, dav, opn, session):
    dav.add("u1", "Maya Chen", ["+14155550142"], "1991-04-12")
    login(guest)
    guest.post("/device", data={"device_type": "other", "csrf_token": csrf(guest.get("/device").text)})
    device_id = session.exec(select(Device)).one().id
    assert ha.post(f"/api/devices/{device_id}/block").json()["blocked"] is True  # found by id
    assert ha.post(f"/api/devices/{device_id}/unblock").json()["blocked"] is False
    opn.fail_next = 500
    r = ha.post("/api/people/u1/block")
    assert r.status_code == 502 and r.headers["x-error-reference"]
    assert ha.post("/api/people/u1/unblock").json() == {"person_uid": "u1", "blocked": False}


# ------------------------------------------------------------------ workers
def test_sightings_edges():
    leases = [
        Lease(GUEST_MAC, "10.0.20.5", "vlan0.20", active=False, starts=None, ends=None),
        Lease(OTHER_MAC, "10.0.20.6", "vlan0.20", active=True, starts=None, ends=100.0),
    ]
    assert collect_sightings([], leases, now_epoch=0, recent_seconds=60, previous_lease_ends={}) == {}


def test_presence_edges(session, services):
    session.add(Device(mac=GUEST_MAC, online=True, last_seen=utcnow()))
    session.commit()
    from app.workers import Sighting

    apply_presence(session, services.bus, {GUEST_MAC: Sighting(None, "dhcp")}, now=utcnow(), grace_seconds=60)
    assert session.exec(select(Device)).one().online


async def test_presence_tick_lease_sources(services, opn, monkeypatch):
    runner = WorkerRunner(services)
    services.settings.dhcp_backend = "none"
    await runner.presence_tick()
    services.settings.dhcp_backend = "kea"
    opn.fail_next = None

    async def broken(*_a, **_k):
        raise OPNsenseError("leases down")

    monkeypatch.setattr(services.opn, "get_leases", broken)
    await runner.presence_tick()  # leases are optional; presence still runs


async def test_expiry_housekeeping_and_lifecycle(services, session):
    services.settings.mac_expiry_days = 1
    runner = WorkerRunner(services)
    session.add(Event(type="device_updated", at=utcnow() - timedelta(days=99)))
    session.commit()
    await runner.expiry_tick()
    await runner.housekeeping_tick()
    session.expire_all()
    assert session.exec(select(Event)).all() == []
    runner.start()
    await runner.stop()


async def test_reconcile_sessions_without_mac_and_alias_cleanup(services, session, opn):
    services.access.use_zone, services.access.use_alias = False, True
    opn.sessions = [{"sessionId": "s0", "ipAddress": "10.0.20.7"}]
    device = await register(services, session)
    device.revoked = True
    device.revoke_reason = "revoked"
    session.add(device)
    session.commit()
    opn.alias = [GUEST_MAC]
    plan = await run_reconcile(services)
    assert plan.remove == {GUEST_MAC} and opn.alias == []


async def test_reconcile_ignores_sessions_without_a_mac(services, opn):
    opn.sessions = [{"sessionId": "s0", "ipAddress": "10.0.20.7"}]
    plan = await run_reconcile(services)
    assert plan.unidentified == {} and plan.disconnect == []


async def test_reconcile_rechecks_devices_before_deleting(services, session, monkeypatch):
    blocked = await register(services, session)
    blocked.blocked = True
    session.add(blocked)
    session.commit()

    def plan(*_a, **_k):
        return ReconcilePlan(revoke={GUEST_MAC, "aa:bb:cc:00:00:99"})

    monkeypatch.setattr("app.workers.plan_reconcile", plan)
    await run_reconcile(services)  # neither a vanished nor a blocked device is deleted
    assert session.exec(select(Device)).one().mac == GUEST_MAC


def test_unused_types_are_constructible():
    assert ArpEntry("m", "i", "x", False).hostname == ""
    assert CPSession("s", None, "", "", {}).mac is None
    assert ApprovalRequest(expires_at=utcnow()).status == "pending"
