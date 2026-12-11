"""Auto-approve for a while: state, scopes, approving waiting requests, fallback, admin and API."""

from __future__ import annotations

import json
from datetime import date, timedelta

import pytest
from sqlmodel import select

from app.matching import Contact
from app.models import ApprovalRequest, AuditLog, Event, utcnow

from ..conftest import GUEST_IP, GUEST_MAC, csrf
from .test_flow import login
from .test_unknown_number import NEW_E164, new_contact_request, submit_name, to_name

BOTH = ["birthday", "new_contact"]


def events(session, type_):
    session.expire_all()
    return [json.loads(e.payload_json) for e in session.exec(select(Event).where(Event.type == type_)).all()]


def admin_post(client, path, **data):
    tok = client.get("/admin").text.split('"X-CSRF-Token": "')[1].split('"')[0]
    return client.post(path, data=data, headers={"X-CSRF-Token": tok})


async def turn_on(services, session, kinds=None, seconds=3600, now=None):
    return await services.approvals.set_auto_approve(session, seconds=seconds, kinds=kinds, actor="me", now=now)


def birthday_request(services, session, contacts, mac=GUEST_MAC, now=None):
    return services.approvals.request(
        session,
        contacts=contacts,
        entered_birthday=date(1991, 4, 12),
        ip=GUEST_IP,
        mac=mac,
        user_agent=None,
        now=now,
    )


# ------------------------------------------------------------------ service
def test_default_state_is_off_with_both_kinds(services, session):
    assert services.approvals.auto_approve_state(session) == {"active": False, "until": None, "kinds": BOTH}


async def test_turn_on_audits_and_publishes(services, session):
    now = utcnow().replace(microsecond=0)
    state, approved = await turn_on(services, session, kinds=["new_contact", "birthday", "birthday"], seconds=7200, now=now)
    assert state["active"] and state["kinds"] == BOTH and approved == 0
    assert state["until"] == (now + timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
    entry = session.exec(select(AuditLog).where(AuditLog.action == "auto_approve_enabled")).one()
    assert entry.actor == "me" and entry.detail == {"until": state["until"], "kinds": BOTH}
    assert events(session, "auto_approve_changed") == [state]
    assert services.approvals.auto_approve_state(session, now + timedelta(hours=1)) == state


async def test_window_runs_out_without_a_worker(services, session):
    now = utcnow()
    await turn_on(services, session, kinds=["birthday"], seconds=60, now=now)
    later = services.approvals.auto_approve_state(session, now + timedelta(seconds=60))
    assert later == {"active": False, "until": None, "kinds": ["birthday"]}


@pytest.mark.parametrize(("seconds", "kinds"), [(0, None), (-5, None), (720 * 3600 + 1, None), (60, []), (60, ["x"])])
async def test_invalid_duration_or_scope_is_refused(services, session, seconds, kinds):
    with pytest.raises(ValueError):
        await turn_on(services, session, kinds=kinds, seconds=seconds)
    assert not services.approvals.auto_approve_state(session)["active"]


async def test_cap_is_inclusive(services, session):
    state, _ = await turn_on(services, session, seconds=720 * 3600)
    assert state["active"]


async def test_turn_off(services, session):
    await turn_on(services, session, kinds=["new_contact"])
    state = services.approvals.clear_auto_approve(session, actor="me")
    assert state == {"active": False, "until": None, "kinds": ["new_contact"]}
    assert session.exec(select(AuditLog).where(AuditLog.action == "auto_approve_disabled")).one().actor == "me"
    assert events(session, "auto_approve_changed")[-1] == state
    # Already off: nothing to record.
    services.approvals.clear_auto_approve(session, actor="me")
    assert len(session.exec(select(AuditLog).where(AuditLog.action == "auto_approve_disabled")).all()) == 1
    assert len(events(session, "auto_approve_changed")) == 2


async def test_turning_on_approves_waiting_requests_in_scope(services, session, dav):
    dav.add("u1", "Sam", ["+14155550142"])
    expired, _ = new_contact_request(services, session, mac="aa:bb:cc:00:00:09", now=utcnow() - timedelta(hours=1))
    contact_req, _ = new_contact_request(services, session)
    bday_req, _ = birthday_request(services, session, [Contact("u1", "Sam", ["+14155550142"])], mac="aa:bb:cc:00:00:02")
    _, approved = await turn_on(services, session, kinds=["new_contact"])
    assert approved == 1
    for r in (expired, contact_req, bday_req):
        session.refresh(r)
    assert (contact_req.status, contact_req.decided_by) == ("approved", "auto_approve")
    assert bday_req.status == "pending"  # out of scope
    assert expired.status == "expired"
    assert len(dav.created) == 1

    _, approved = await turn_on(services, session)  # changing the scope replaces the setting
    session.refresh(bday_req)
    assert approved == 1 and bday_req.status == "approved" and "BDAY:1991-04-12" in dav.text("u1")


async def test_waiting_request_whose_contact_cannot_be_added_stays_pending(services, session, dav):
    req, _ = new_contact_request(services, session)
    dav.create_status = 500
    _, approved = await turn_on(services, session)
    session.refresh(req)
    assert approved == 0 and req.status == "pending"


async def test_new_request_auto_approved_publishes_no_request_event(services, session, dav):
    await turn_on(services, session)
    req, created = services.approvals.request_new_contact(
        session,
        first_name="Ana",
        last_name="Lima",
        phone=NEW_E164,
        entered_birthday=date(1993, 6, 30),
        ip=GUEST_IP,
        mac=GUEST_MAC,
        user_agent=None,
        announce=False,
    )
    assert await services.approvals.settle(session, req, created)
    assert events(session, "approval_requested") == []
    resolved = events(session, "approval_resolved")
    assert len(resolved) == 1 and resolved[0]["decided_by"] == "auto_approve" and resolved[0]["status"] == "approved"
    assert not await services.approvals.settle(session, req, False)  # a reused request is left alone


async def test_birthday_kind_with_several_contacts_uses_the_first(services, session, dav):
    dav.add("u1", "Sam", ["+14155550142"])
    dav.add("u2", "Sam (work)", ["+14155550142"])
    await turn_on(services, session, kinds=["birthday"])
    contacts = [Contact("u1", "Sam", ["+14155550142"]), Contact("u2", "Sam (work)", ["+14155550142"])]
    req, created = services.approvals.request(
        session,
        contacts=contacts,
        entered_birthday=date(1991, 4, 12),
        ip=GUEST_IP,
        mac=GUEST_MAC,
        user_agent=None,
        announce=False,
    )
    assert await services.approvals.settle(session, req, created)
    session.refresh(req)
    assert req.chosen_contact_uid == "u1" and "Verify which contact was updated" in req.note
    assert "BDAY:1991-04-12" in dav.text("u1") and "BDAY" not in dav.text("u2")


# --------------------------------------------------------------- guest flow
@pytest.mark.parametrize("kinds", [None, ["birthday"]])
async def test_guest_without_birthday_skips_waiting(guest, services, session, dav, kinds):
    dav.add("u1", "Sam Rivera", ["+14155550142"])
    await turn_on(services, session, kinds=kinds)
    r = login(guest)
    assert r.status_code == 303 and r.headers["location"] == "/device"
    assert "BDAY:1991-04-12" in dav.text("u1")
    assert events(session, "approval_requested") == []
    assert events(session, "approval_resolved")[0]["decided_by"] == "auto_approve"
    page = guest.get("/device")
    assert "Sam" in page.text
    r = guest.post("/device", data={"device_type": "phone", "csrf_token": csrf(page.text)})
    assert "All set!" in r.text


@pytest.mark.parametrize("kinds", [None, ["new_contact"]])
async def test_unknown_number_skips_waiting(guest, services, session, dav, opn, kinds):
    await turn_on(services, session, kinds=kinds)
    to_name(guest)
    r = submit_name(guest)
    assert r.status_code == 303 and r.headers["location"] == "/device"
    assert len(dav.created) == 1 and events(session, "approval_requested") == []
    page = guest.get("/device")
    assert "Ana" in page.text
    assert "All set!" in guest.post("/device", data={"device_type": "phone", "csrf_token": csrf(page.text)}).text
    assert opn.allowed == [GUEST_MAC]


async def test_out_of_scope_kind_waits_and_notifies(guest, services, session, dav):
    await turn_on(services, session, kinds=["birthday"])
    to_name(guest)
    assert submit_name(guest).headers["location"] == "/waiting"
    assert len(events(session, "approval_requested")) == 1 and dav.created == []


async def test_birthday_kind_out_of_scope_waits(guest, services, session, dav):
    dav.add("u1", "Sam Rivera", ["+14155550142"])
    await turn_on(services, session, kinds=["new_contact"])
    assert login(guest).headers["location"] == "/waiting"
    assert len(events(session, "approval_requested")) == 1


async def test_failed_auto_approval_falls_back_to_waiting(guest, services, session, dav):
    await turn_on(services, session)
    dav.create_status = 500
    to_name(guest)
    assert submit_name(guest).headers["location"] == "/waiting"
    req = session.exec(select(ApprovalRequest)).one()
    assert req.status == "pending" and req.decided_by is None
    requested = events(session, "approval_requested")
    assert len(requested) == 1 and requested[0]["request_id"] == req.id
    assert events(session, "approval_resolved") == []
    assert guest.get("/waiting/status").json() == {"state": "pending"}


# ------------------------------------------------------------------ admin
def test_admin_control_turn_on_change_and_off(admin_client, services, session):
    html = admin_client.get("/admin/partials/auto").text
    assert "Turn on" in html and "Auto-approve is on" not in html and "1 week" in html
    assert 'id="auto"' in admin_client.get("/admin").text

    r = admin_post(admin_client, "/admin/auto-approve", amount="1", unit="days", scope="new_contact")
    assert 'class="flash ok"' in r.text and "unknown numbers only" in r.text and r.headers["HX-Trigger"] == "refresh"
    state = services.approvals.auto_approve_state(session)
    assert state["active"] and state["kinds"] == ["new_contact"]
    html = admin_client.get("/admin/partials/auto").text
    assert "Auto-approve is on until" in html and "for unknown numbers only" in html and "left)" in html
    assert "Turn off" in html and 'value="new_contact" selected' in html

    admin_post(admin_client, "/admin/auto-approve", amount="2", unit="weeks", scope="birthday")
    html = admin_client.get("/admin/partials/auto").text
    assert "contacts without a birthday only" in html

    r = admin_post(admin_client, "/admin/auto-approve/off")
    assert "Auto-approve is off" in r.text
    assert not services.approvals.auto_approve_state(session)["active"]
    assert "Auto-approve is on" not in admin_client.get("/admin/partials/auto").text


def test_admin_turn_on_reports_waiting_requests_approved(guest, admin_client, dav):
    to_name(guest)
    submit_name(guest)
    r = admin_post(admin_client, "/admin/auto-approve", amount="1", unit="hours", scope="all")
    assert "Approved 1 waiting request(s)." in r.text and "everyone waiting" in r.text
    assert guest.get("/waiting/status").json()["state"] == "approved"


@pytest.mark.parametrize(
    "data",
    [
        {"amount": "1", "unit": "hours", "scope": "nobody"},
        {"amount": "1", "unit": "months", "scope": "all"},
        {"amount": "abc", "unit": "hours", "scope": "all"},
        {"amount": "0", "unit": "hours", "scope": "all"},
        {"amount": "31", "unit": "days", "scope": "all"},
    ],
)
def test_admin_rejects_bad_settings(admin_client, services, session, data):
    r = admin_post(admin_client, "/admin/auto-approve", **data)
    assert 'class="flash bad"' in r.text and r.headers["X-Result-Status"] == "400"
    assert not services.approvals.auto_approve_state(session)["active"]


def test_admin_feed_shows_changes(admin_client):
    admin_post(admin_client, "/admin/auto-approve", amount="1", unit="hours", scope="all")
    admin_post(admin_client, "/admin/auto-approve/off")
    feed = admin_client.get("/admin/partials/feed").text
    assert "Auto-approve turned on until" in feed and "Auto-approve turned off" in feed


# -------------------------------------------------------------------- API
def test_api_get_put_delete_and_snapshot(ha, session):
    assert ha.get("/api/auto-approve").json() == {"active": False, "until": None, "kinds": BOTH}
    assert ha.get("/api/snapshot").json()["auto_approve"] == {"active": False, "until": None, "kinds": BOTH}

    r = ha.put("/api/auto-approve", json={"seconds": 3600})
    assert r.status_code == 200 and r.json()["active"] and r.json()["kinds"] == BOTH and r.json()["until"].endswith("Z")
    r = ha.put("/api/auto-approve", json={"seconds": 600, "kinds": ["birthday"]})
    assert r.json()["kinds"] == ["birthday"]
    assert ha.get("/api/snapshot").json()["auto_approve"] == r.json()
    entry = session.exec(select(AuditLog).where(AuditLog.action == "auto_approve_enabled")).first()
    assert entry.actor == "home_assistant"

    r = ha.delete("/api/auto-approve")
    assert r.json() == {"active": False, "until": None, "kinds": ["birthday"]}


@pytest.mark.parametrize(
    "body", [{"seconds": 0}, {"seconds": 720 * 3600 + 1}, {"seconds": 60, "kinds": []}, {"seconds": 60, "kinds": ["x"]}, {}]
)
def test_api_rejects_bad_settings(ha, body):
    assert ha.put("/api/auto-approve", json=body).status_code == 422
    assert ha.get("/api/auto-approve").json()["active"] is False


def test_api_requires_token(app):
    from fastapi.testclient import TestClient

    from ..conftest import ADMIN_IP

    with TestClient(app, client=(ADMIN_IP, 1)) as c:
        assert c.get("/api/auto-approve").status_code == 401
        assert c.put("/api/auto-approve", json={"seconds": 60}).status_code == 401
        assert c.delete("/api/auto-approve").status_code == 401
