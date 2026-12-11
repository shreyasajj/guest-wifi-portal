"""A phone number that isn't in the contacts: name step, new_contact approval requests, the locked flow."""

from __future__ import annotations

import base64
import json
import sqlite3
from datetime import date, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import inspect, text
from sqlmodel import select

from app.approvals import AlreadyResolved, ApprovalService, ContactCreateFailed, request_payload
from app.carddav import CardDAVError, escape_text, new_vcard, parse_vcard
from app.db import init_engine
from app.events import EventBus
from app.matching import Contact
from app.models import ApprovalRequest, AuditLog, DecidedBy, Device, Event, LoginAttempt, Person, utcnow
from app.routes import guest as guest_routes

from ..conftest import GUEST_IP, GUEST_MAC, csrf
from .test_flow import _block_maya_with_her_phone, login

NEW_PHONE = "(415) 555-0199"
NEW_E164 = "+14155550199"
BDAY = "1993-06-30"


def to_name(c, phone=NEW_PHONE, birthday=BDAY):
    r = login(c, phone=phone, birthday=birthday)
    assert r.status_code == 303 and r.headers["location"] == "/name", r.text
    return r


def submit_name(c, first="Ana", last="Lima"):
    tok = csrf(c.get("/name").text)
    return c.post("/name", data={"first_name": first, "last_name": last, "csrf_token": tok}, follow_redirects=False)


def to_waiting(c, first="Ana", last="Lima"):
    to_name(c)
    r = submit_name(c, first, last)
    assert r.status_code == 303 and r.headers["location"] == "/waiting", r.text
    return r


def event_types(session) -> list[str]:
    session.expire_all()
    return [e.type for e in session.exec(select(Event).order_by(Event.id)).all()]


def where(c, path) -> str | None:
    r = c.get(path, follow_redirects=False)
    return r.headers.get("location") if r.status_code == 303 else None


def admin_resolve(admin_client, req_id, decision):
    tok = admin_client.get("/admin").text.split('"X-CSRF-Token": "')[1].split('"')[0]
    return admin_client.post(f"/admin/approvals/{req_id}/resolve", data={"decision": decision}, headers={"X-CSRF-Token": tok})


# ------------------------------------------------------------------ guest flow
def test_unknown_number_name_approve_creates_contact_and_registers(guest, ha, dav, opn, session):
    to_name(guest)
    page = guest.get("/name")
    assert "What's your name?" in page.text and "+1 415-555-0199" in page.text
    assert "Wrong number? Start over" in page.text
    assert session.exec(select(ApprovalRequest)).all() == []
    assert submit_name(guest, "  Ana ", "Lima ").headers["location"] == "/waiting"
    assert "Waiting for approval" in guest.get("/waiting").text
    assert guest.get("/waiting/status").json() == {"state": "pending"}

    pending = ha.get("/api/approvals").json()
    assert len(pending) == 1
    p = pending[0]
    assert (p["kind"], p["contact_name"], p["entered_phone"], p["entered_name"], p["contact_uids"]) == (
        "new_contact",
        "Ana Lima",
        NEW_E164,
        "Ana Lima",
        [],
    )
    assert "approval_requested" in event_types(session)

    res = ha.post(f"/api/approvals/{p['request_id']}/approve", json={"save_birthday": True})
    assert res.status_code == 200, res.text
    body = res.json()
    assert body["status"] == "approved" and body["decided_by"] == "home_assistant" and body["chosen_contact_uid"]
    uid = body["chosen_contact_uid"]
    assert dav.created == [f"/remote.php/dav/addressbooks/users/me/contacts/{uid}.vcf"]
    card = dav.text(uid)
    for line in ("VERSION:3.0", f"UID:{uid}", "FN:Ana Lima", "N:Lima;Ana;;;", f"TEL;TYPE=CELL:{NEW_E164}", f"BDAY:{BDAY}"):
        assert line in card
    assert "NOTE:Added by the guest Wi-Fi portal" in card

    created = session.exec(select(AuditLog).where(AuditLog.action == "carddav_contact_created")).one()
    assert created.target == uid and created.detail["request"] == p["request_id"]
    assert NEW_E164 not in created.detail_json and created.detail["phone"].endswith("0199")
    assert ha.post(f"/api/approvals/{p['request_id']}/deny").status_code == 409

    assert guest.get("/waiting/status").json() == {"state": "approved", "next": "/device"}
    page = guest.get("/device")
    assert "What kind of device is this?" in page.text
    r = guest.post("/device", data={"device_type": "phone", "csrf_token": csrf(page.text)})
    assert "All set!" in r.text and "Ana" in r.text
    assert opn.allowed == [GUEST_MAC]
    device = session.exec(select(Device)).one()
    assert device.person_uid == uid and session.get(Person, uid).display_name == "Ana Lima"
    assert "Welcome back" in guest.get("/").text


def test_unknown_number_counts_toward_the_rate_limit(guest, session):
    to_name(guest)
    attempt = session.exec(select(LoginAttempt).where(LoginAttempt.reason == "unknown_number")).one()
    assert not attempt.success
    guest.post("/start-over", data={"csrf_token": csrf(guest.get("/name").text)})
    for _ in range(4):
        to_name(guest)
        guest.post("/start-over", data={"csrf_token": csrf(guest.get("/name").text)})
    r = login(guest, phone=NEW_PHONE)
    assert r.status_code == 429 and "Too many attempts" in r.text


def test_deny_shows_failed_and_releases_the_lock(guest, ha, dav, session):
    to_waiting(guest)
    rid = ha.get("/api/approvals").json()[0]["request_id"]
    assert ha.post(f"/api/approvals/{rid}/deny").status_code == 200
    assert dav.created == []
    assert guest.get("/waiting/status").json() == {"state": "failed", "next": "/failed"}
    assert "connect, try again later." in guest.get("/failed").text
    assert 'name="phone"' in guest.get("/").text  # free to start again
    assert where(guest, "/waiting") == "/"


def test_expiry_fails_the_guest(guest, session):
    to_waiting(guest)
    req = session.exec(select(ApprovalRequest)).one()
    req.expires_at = utcnow() - timedelta(seconds=1)
    session.add(req)
    session.commit()
    assert guest.get("/waiting/status").json()["state"] == "failed"
    session.refresh(req)
    assert req.status == "expired"
    assert 'name="phone"' in guest.get("/").text


def test_start_over_clears_the_name_step(guest, session):
    to_name(guest)
    r = guest.post("/start-over", data={"csrf_token": csrf(guest.get("/name").text)}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/"
    assert 'name="phone"' in guest.get("/").text
    assert where(guest, "/name") == "/"
    assert session.exec(select(ApprovalRequest)).all() == []
    assert guest.post("/start-over", data={}).status_code == 403  # CSRF protected


def test_feature_off_keeps_the_generic_rejection(guest, services, session):
    services.settings.unknown_number_requests = False
    r = login(guest, phone=NEW_PHONE)
    assert r.status_code == 401 and "verify those details" in r.text
    assert where(guest, "/name") == "/"
    reasons = [a.reason for a in session.exec(select(LoginAttempt)).all()]
    assert reasons == ["reject_no_phone"]


def test_wrong_birthday_for_a_known_number_never_reaches_the_name_step(guest, dav, session):
    dav.add("u1", "Maya Chen", ["+14155550142"], "1991-04-12")
    r = login(guest, birthday="1990-01-01")
    assert r.status_code == 401 and "verify those details" in r.text
    assert where(guest, "/name") == "/"
    assert session.exec(select(ApprovalRequest)).all() == []


def test_blocked_device_never_reaches_the_name_step(guest, ha, dav, session):
    _block_maya_with_her_phone(guest, ha, dav)
    r = login(guest, phone=NEW_PHONE)
    assert r.status_code == 401 and "verify those details" in r.text
    assert where(guest, "/name") == "/"
    assert session.exec(select(ApprovalRequest)).all() == []


@pytest.mark.parametrize(
    ("first", "last"),
    [("", "Lima"), ("Ana", "   "), ("A" * 61, "Lima"), ("Ana\x07", "Lima"), ("Ana", "Li\nma"), ("Ana", "Li ma")],
)
def test_name_validation(guest, session, first, last):
    to_name(guest)
    r = submit_name(guest, first, last)
    assert r.status_code == 400 and "Enter your first and last name." in r.text
    assert session.exec(select(ApprovalRequest)).all() == []
    assert where(guest, "/") == "/name"  # still on the name step


def test_name_of_60_characters_is_accepted(guest, session):
    to_name(guest)
    assert submit_name(guest, "A" * 60, "B").headers["location"] == "/waiting"


def test_name_csrf_required(guest):
    to_name(guest)
    assert guest.post("/name", data={"first_name": "Ana", "last_name": "Lima"}).status_code == 403


def test_cooldown_after_denial_shows_countdown_on_name_page(guest, ha, session):
    to_waiting(guest)
    rid = ha.get("/api/approvals").json()[0]["request_id"]
    ha.post(f"/api/approvals/{rid}/deny")
    guest.get("/waiting/status")
    to_name(guest)
    r = submit_name(guest)
    assert r.status_code == 429 and "Please wait a few seconds and try again" in r.text and "data-countdown=" in r.text
    assert where(guest, "/") == "/name"
    reasons = [a.reason for a in session.exec(select(LoginAttempt)).all()]
    assert reasons[-1] == "approval_cooldown"


def test_pending_request_for_the_device_is_reused(app, guest, session):
    to_waiting(guest)
    with TestClient(app, client=(GUEST_IP, 50003)) as again:
        to_waiting(again, "Ana", "Lima")
    assert len(session.exec(select(ApprovalRequest)).all()) == 1
    assert event_types(session).count("approval_requested") == 1
    reasons = [a.reason for a in session.exec(select(LoginAttempt)).all()]
    assert "approval_reused" in reasons


def test_name_step_is_dropped_when_the_device_changes(guest, opn):
    to_name(guest)
    opn.arp = []
    opn.add_arp(GUEST_IP, "aa:bb:cc:00:00:99")
    assert where(guest, "/name") == "/"
    assert 'name="phone"' in guest.get("/").text


def test_name_step_expires(guest, monkeypatch):
    to_name(guest)
    monkeypatch.setattr(guest_routes, "VERIFY_TTL", -1)
    assert 'name="phone"' in guest.get("/").text  # stale step: the sign-in page, no redirect
    assert where(guest, "/name") == "/"


def test_name_post_without_the_step_goes_home(guest):
    tok = csrf(guest.get("/").text)
    r = guest.post("/name", data={"first_name": "Ana", "last_name": "Lima", "csrf_token": tok}, follow_redirects=False)
    assert r.headers["location"] == "/"


# ---------------------------------------------------------------- locked flow
GUEST_PAGES = ["/", "/name", "/waiting", "/device", "/failed"]


def session_csrf(c) -> str:
    raw = c.cookies["gw_session"].split(".")[0]
    return json.loads(base64.b64decode(raw + "=" * (-len(raw) % 4)))["csrf"]


def assert_held(c, step):
    for path in GUEST_PAGES:
        assert where(c, path) == (None if path == step else step), path
    tok = session_csrf(c)
    r = c.post("/login", data={"phone": NEW_PHONE, "birthday": BDAY, "csrf_token": tok}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == step
    # Never held: status polling, error page, captive portal API.
    assert c.get("/waiting/status", follow_redirects=False).status_code == 200
    assert c.get("/error", follow_redirects=False).status_code == 503
    assert c.get("/captive-portal", follow_redirects=False).status_code == 200


def test_lock_holds_the_guest_on_the_name_step(guest):
    to_name(guest)
    assert_held(guest, "/name")


def test_lock_holds_the_guest_on_the_waiting_step(guest):
    to_waiting(guest)
    assert_held(guest, "/waiting")
    assert where(guest, "/name") == "/waiting"


def test_lock_holds_the_guest_on_the_device_step(guest, dav):
    dav.add("u1", "Maya Chen", ["+14155550142"], "1991-04-12")
    assert login(guest).headers["location"] == "/device"
    assert_held(guest, "/device")


def test_lock_releases_after_failure(guest, ha):
    to_waiting(guest)
    rid = ha.get("/api/approvals").json()[0]["request_id"]
    ha.post(f"/api/approvals/{rid}/deny")
    assert where(guest, "/failed") == "/waiting"  # until the waiting page has seen the decision
    guest.get("/waiting/status")
    for path in ("/", "/failed"):
        assert where(guest, path) is None
    for path in ("/name", "/waiting", "/device"):
        assert where(guest, path) == "/"


def test_missing_request_releases_the_lock(guest, session):
    to_waiting(guest)
    for req in session.exec(select(ApprovalRequest)).all():
        session.delete(req)
    session.commit()
    assert guest.get("/waiting/status").json() == {"state": "failed", "next": "/failed"}
    assert where(guest, "/failed") is None


# --------------------------------------------------------- resolving (service)
def new_contact_request(services, session, mac=GUEST_MAC, now=None, phone=NEW_E164):
    return services.approvals.request_new_contact(
        session,
        first_name="Ana",
        last_name="Lima",
        phone=phone,
        entered_birthday=date(1993, 6, 30),
        ip=GUEST_IP,
        mac=mac,
        user_agent="iPhone",
        now=now,
    )


async def test_cooldown_and_reuse_for_new_contact_requests(services, session):
    from app.approvals import Cooldown

    t0 = utcnow()
    req, created = new_contact_request(services, session, now=t0)
    again, created_again = new_contact_request(services, session, now=t0 + timedelta(seconds=5))
    assert created and not created_again and again.id == req.id
    await services.approvals.resolve(session, req.id, "deny", by=DecidedBy.admin_ui, now=t0 + timedelta(seconds=6))
    with pytest.raises(Cooldown):
        new_contact_request(services, session, now=t0 + timedelta(seconds=10))
    _, created = new_contact_request(services, session, now=t0 + timedelta(seconds=21))
    assert created


async def test_approve_no_save_is_refused_for_new_contact(services, session, dav):
    req, _ = new_contact_request(services, session)
    with pytest.raises(ValueError):
        await services.approvals.resolve(session, req.id, "approve_no_save", by=DecidedBy.home_assistant)
    with pytest.raises(ValueError):
        await services.approvals.resolve(session, req.id, "approve", by=DecidedBy.admin_ui, contact_uid="u1")
    session.refresh(req)
    assert req.status == "pending" and dav.created == []


def test_approve_no_save_refused_over_api_and_admin(guest, ha, admin_client, session):
    to_waiting(guest)
    rid = ha.get("/api/approvals").json()[0]["request_id"]
    assert ha.post(f"/api/approvals/{rid}/approve", json={"save_birthday": False}).status_code == 422
    r = admin_resolve(admin_client, rid, "approve_no_save")
    assert "valid for this request" in r.text
    assert session.get(ApprovalRequest, rid).status == "pending"


async def test_contact_creation_failure_goes_back_to_pending_and_can_be_retried(services, session, dav):
    req, _ = new_contact_request(services, session)
    dav.create_status = 500
    with pytest.raises(ContactCreateFailed) as exc:
        await services.approvals.resolve(session, req.id, "approve", by=DecidedBy.admin_ui, actor="me")
    session.refresh(req)
    assert (req.status, req.decided_by, req.decided_at, req.chosen_contact_uid) == ("pending", None, None, None)
    failed = session.exec(select(AuditLog).where(AuditLog.action == "carddav_contact_create_failed")).one()
    assert failed.needs_review and failed.detail["error_reference"] == exc.value.reference
    diagnostic = session.exec(select(AuditLog).where(AuditLog.target == exc.value.reference)).one()
    assert diagnostic.detail["step"] == "Add the guest to your Nextcloud contacts"
    assert "approval_resolved" not in event_types(session)

    dav.create_status = None
    res = await services.approvals.resolve(session, req.id, "approve", by=DecidedBy.admin_ui, actor="me")
    assert res.contact_created and res.request.status == "approved" and len(dav.created) == 1
    assert event_types(session).count("approval_resolved") == 1


async def test_contact_creation_needs_carddav(session):
    approvals = ApprovalService(EventBus(), None)
    req, _ = approvals.request_new_contact(
        session,
        first_name="Ana",
        last_name="Lima",
        phone=NEW_E164,
        entered_birthday=date(1993, 6, 30),
        ip=GUEST_IP,
        mac=GUEST_MAC,
        user_agent=None,
    )
    with pytest.raises(ContactCreateFailed):
        await approvals.resolve(session, req.id, "approve", by=DecidedBy.home_assistant)


def test_contact_creation_failure_over_admin_and_api(guest, ha, admin_client, dav, session):
    to_waiting(guest)
    rid = ha.get("/api/approvals").json()[0]["request_id"]
    dav.create_status = 503
    r = admin_resolve(admin_client, rid, "approve")
    assert "add them to your contacts. Error reference:" in r.text and "still waiting; try again." in r.text
    assert r.headers["X-Result-Status"] == "502" and r.headers["X-Error-Reference"]
    r = ha.post(f"/api/approvals/{rid}/approve")
    assert r.status_code == 502 and r.headers["X-Error-Reference"] in r.json()["detail"]
    assert "503" not in r.json()["detail"]
    assert guest.get("/waiting/status").json() == {"state": "pending"}
    dav.create_status = None
    r = admin_resolve(admin_client, rid, "approve")
    assert "Approved and added to your contacts: Ana Lima." in r.text
    assert guest.get("/waiting/status").json()["state"] == "approved"


async def test_number_added_before_approval_creates_no_duplicate(services, session, dav):
    req, _ = new_contact_request(services, session)
    await services.carddav.contacts()  # cached without the number
    dav.add("u9", "Ana L", [NEW_E164])
    res = await services.approvals.resolve(session, req.id, "approve", by=DecidedBy.home_assistant)
    assert dav.created == [] and res.request.chosen_contact_uid == "u9" and not res.contact_created
    assert "already in your contacts" in res.note and res.request.note == res.note
    approved = session.exec(select(AuditLog).where(AuditLog.action == "approval_approved")).one()
    assert approved.needs_review


def test_number_added_before_approval_admin_flash(guest, ha, admin_client, dav):
    to_waiting(guest)
    rid = ha.get("/api/approvals").json()[0]["request_id"]
    dav.add("u9", "Ana L", [NEW_E164])
    r = admin_resolve(admin_client, rid, "approve")
    assert 'class="flash warn"' in r.text and "already in your contacts" in r.text


async def test_double_resolution_first_wins_for_new_contact(services, session, dav):
    req, _ = new_contact_request(services, session)
    await services.approvals.resolve(session, req.id, "approve", by=DecidedBy.home_assistant)
    with pytest.raises(AlreadyResolved) as exc:
        await services.approvals.resolve(session, req.id, "deny", by=DecidedBy.admin_ui)
    assert exc.value.status == "approved" and len(dav.created) == 1


async def test_payload_keys_for_both_kinds(services, session):
    req, _ = new_contact_request(services, session)
    payload = request_payload(req)
    assert (payload["kind"], payload["entered_phone"], payload["entered_name"]) == ("new_contact", NEW_E164, "Ana Lima")
    old, _ = services.approvals.request(
        session,
        contacts=[Contact("u1", "Sam", ["+14155550142"])],
        entered_birthday=date(1990, 1, 1),
        ip=GUEST_IP,
        mac="aa:bb:cc:00:00:02",
        user_agent=None,
    )
    payload = request_payload(old)
    assert (payload["kind"], payload["entered_phone"], payload["entered_name"]) == ("birthday", None, None)
    for key in ("request_id", "status", "contact_name", "contact_uids", "entered_birthday", "mac", "decided_by", "note"):
        assert key in payload
    requested = json.loads(session.exec(select(Event).where(Event.type == "approval_requested")).first().payload_json)
    assert requested["kind"] == "new_contact"


# ------------------------------------------------------------------- vCards
def test_vcard_escaping_round_trips():
    assert escape_text("a\\b,c;d\ne\r\nf\rg") == "a\\\\b\\,c\\;d\\ne\\nf\\ng"
    text_ = new_vcard("x-1", "Anne;Marie", "O'Brien, Jr.\\", "+14155550199", date(1993, 6, 30))
    assert "N:O'Brien\\, Jr.\\\\;Anne\\;Marie;;;" in text_
    contact = parse_vcard(text_, "x-1.vcf", None, "US")
    assert contact.display_name == "Anne;Marie O'Brien, Jr.\\"
    assert contact.phones == ["+14155550199"] and contact.birthday_raw == "1993-06-30" and contact.uid == "x-1"


async def test_create_contact_status_handling(services, dav):
    dav.create_status = 204
    uid = await services.carddav.create_contact("Ana", "Lima", NEW_E164, date(1993, 6, 30))
    assert uid
    dav.create_status = 412
    with pytest.raises(CardDAVError):
        await services.carddav.create_contact("Ana", "Lima", NEW_E164, date(1993, 6, 30))


# ------------------------------------------------------------------ database
def test_approval_columns_are_added_to_an_existing_database(tmp_path):
    path = tmp_path / "old.db"
    with sqlite3.connect(path) as conn:
        conn.execute(
            "CREATE TABLE approval_requests (id VARCHAR PRIMARY KEY, contact_uids_json VARCHAR, contact_name VARCHAR, "
            "entered_birthday VARCHAR, client_ip VARCHAR, mac VARCHAR, user_agent VARCHAR, created_at DATETIME, "
            "expires_at DATETIME, status VARCHAR, decided_by VARCHAR, decided_at DATETIME, chosen_contact_uid VARCHAR, "
            "note VARCHAR, error VARCHAR)"
        )
        conn.execute(
            "INSERT INTO approval_requests VALUES ('r1', '[\"u1\"]', 'Sam', '1990-01-01', '10.0.20.5', 'aa:bb:cc:00:00:05', "
            "NULL, '2026-01-01 00:00:00', '2026-01-01 00:10:00', 'denied', 'admin_ui', NULL, NULL, NULL, NULL)"
        )
    engine = init_engine(f"sqlite:///{path}")
    columns = {c["name"] for c in inspect(engine).get_columns("approval_requests")}
    assert {"kind", "entered_phone", "entered_first_name", "entered_last_name"} <= columns
    with engine.connect() as conn:
        assert conn.execute(text("SELECT kind, entered_phone FROM approval_requests")).one() == ("birthday", None)
    init_engine(f"sqlite:///{path}")  # idempotent


# ------------------------------------------------------------------ admin UI
def test_admin_partials_for_both_kinds(app, guest, ha, admin_client, dav, opn):
    to_waiting(guest)
    dav.add("u1", "Sam Rivera", ["+14155550142"])
    opn.add_arp("10.0.20.60", "aa:bb:cc:00:00:60")
    with TestClient(app, client=("10.0.20.60", 1)) as other:
        assert login(other).headers["location"] == "/waiting"
    html = admin_client.get("/admin/partials/pending").text
    assert "Not in contacts" in html and "Approve and add to contacts" in html and NEW_E164 in html
    assert "Ana Lima" in html and "1993-06-30" in html
    assert "Sam Rivera" in html and "No birthday on file" in html
    assert html.count("Approve without saving birthday") == 1  # only for the contact without a birthday

    for p in ha.get("/api/approvals").json():
        ha.post(f"/api/approvals/{p['request_id']}/approve")
    html = admin_client.get("/admin/partials/pending").text
    assert "Added to contacts" in html and "Recently decided" in html and "Sam Rivera" in html
    feed = admin_client.get("/admin/partials/feed").text
    assert "Ana Lima</b> is waiting for approval (not in contacts)" in feed
    assert "Ana Lima (not in contacts): approval approved via home assistant" in feed
    assert "Sam Rivera: approval approved via home assistant" in feed
    assert "numbers that aren" in admin_client.get("/admin").text


def test_admin_recently_decided_denied_new_contact(guest, ha, admin_client):
    to_waiting(guest)
    rid = ha.get("/api/approvals").json()[0]["request_id"]
    assert "Denied: Ana Lima." in admin_resolve(admin_client, rid, "deny").text
    html = admin_client.get("/admin/partials/pending").text
    assert "Not in contacts" in html and "denied" in html
