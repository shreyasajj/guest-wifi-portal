"""Component tests: whole guest lifecycles through every part of the portal working together.

Each test drives the real app (guest pages, admin pages, Home Assistant API) plus the background
workers (reconciler, presence) against the stateful OPNsense and CardDAV fakes, and checks that all
of them agree at each step. Single features are covered by the unit tests in tests/unit/."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from sqlmodel import select

from app.models import ApprovalRequest, AuditLog, Device, Event, Person
from app.workers import WorkerRunner, run_reconcile

from ..conftest import GUEST_IP, GUEST_MAC, csrf
from ..unit.test_flow import login

SECOND_IP, SECOND_MAC = "10.0.20.61", "aa:bb:cc:00:00:61"
HAND_MAC = "aa:bb:cc:00:00:77"


@pytest.fixture
def runner(services):
    services.settings.away_grace_seconds = 0  # away as soon as the phone is gone
    return WorkerRunner(services)


def register_device(client, device_type="phone", nickname=""):
    page = client.get("/device")
    return client.post("/device", data={"device_type": device_type, "nickname": nickname, "csrf_token": csrf(page.text)})


def admin_post(admin_client, path, **data):
    token = admin_client.get("/admin").text.split('"X-CSRF-Token": "')[1].split('"')[0]
    return admin_client.post(path, data=data, headers={"X-CSRF-Token": token})


def event_types(session) -> list[str]:
    session.expire_all()
    return [e.type for e in session.exec(select(Event).order_by(Event.id)).all()]


def audit_actions(session) -> set[str]:
    return {a.action for a in session.exec(select(AuditLog)).all()}


def shows_sign_in(client) -> bool:
    return 'name="phone"' in client.get("/").text


async def test_guest_lifecycle_sign_in_presence_and_revoke(guest, ha, admin_client, dav, opn, services, session, runner):
    dav.add("u1", "Maya Chen", ["+14155550142"], "1991-04-12", "maya@example.com")

    # Sign in on the phone.
    assert login(guest).headers["location"] == "/device"
    assert "All set!" in register_device(guest, nickname="Maya's phone").text
    assert opn.allowed == [GUEST_MAC]

    # The reconciler agrees with what sign-in wrote to OPNsense.
    plan = await run_reconcile(services)
    assert not plan.unidentified and not plan.revoke and not plan.readd
    assert ha.get("/api/unidentified").json() == []

    # The phone is on the network: online, and Maya is home.
    await runner.presence_tick()
    snapshot = ha.get("/api/snapshot").json()
    assert snapshot["status"]["guests_home"] == 1 and snapshot["status"]["devices_online"] == 1
    person = snapshot["people"][0]
    assert (person["name"], person["home"], person["email"], person["tracked_device_mac"]) == (
        "Maya Chen",
        True,
        "maya@example.com",
        GUEST_MAC,
    )
    assert "Welcome back" in guest.get("/").text

    # The phone leaves: offline and away.
    opn.arp = []
    await runner.presence_tick()
    status = ha.get("/api/status").json()
    assert status["guests_home"] == 0 and status["devices_online"] == 0

    # The admin revokes the phone in the dashboard: access, device and person are gone everywhere.
    device_id = ha.get("/api/devices").json()[0]["device_id"]
    assert 'class="flash ok"' in admin_post(admin_client, f"/admin/devices/{device_id}/revoke").text
    assert opn.allowed == []
    assert ha.get("/api/people").json() == [] and ha.get("/api/devices").json() == []
    opn.add_arp(GUEST_IP, GUEST_MAC)
    assert shows_sign_in(guest)

    types = event_types(session)
    for expected in ("new_device", "device_online", "person_home", "device_offline", "person_away", "device_revoked"):
        assert expected in types
    assert types.index("person_home") < types.index("person_away") < types.index("device_revoked")
    assert {"login_success", "device_registered", "device_revoked", "person_removed"} <= audit_actions(session)


async def test_approval_saves_birthday_so_the_next_device_signs_in_directly(app, guest, ha, dav, opn, session):
    dav.add("u1", "Sam Rivera", ["+14155550142"])  # no birthday on file

    assert login(guest).headers["location"] == "/waiting"
    request_id = ha.get("/api/approvals").json()[0]["request_id"]
    assert ha.post(f"/api/approvals/{request_id}/approve", json={"save_birthday": True}).status_code == 200
    assert guest.get("/waiting/status").json() == {"state": "approved", "next": "/device"}
    assert "All set!" in register_device(guest, "other").text

    # Sam's laptop: the birthday written to CardDAV lets it in without another approval.
    opn.add_arp(SECOND_IP, SECOND_MAC)
    with TestClient(app, client=(SECOND_IP, 2)) as laptop:
        assert login(laptop).headers["location"] == "/device"
        assert "All set!" in register_device(laptop, "phone").text

    assert len(session.exec(select(ApprovalRequest)).all()) == 1
    assert sorted(opn.allowed) == sorted([GUEST_MAC, SECOND_MAC])
    sam = ha.get("/api/people").json()[0]
    assert sam["tracked_device_mac"] == SECOND_MAC and len(sam["devices"]) == 2
    assert "BDAY:1991-04-12" in dav.text("u1")


async def test_block_survives_reconciling_and_unblock_lets_the_guest_back(
    guest, ha, admin_client, dav, opn, services, session, runner
):
    dav.add("u1", "Maya Chen", ["+14155550142"], "1991-04-12")
    login(guest)
    register_device(guest)
    await runner.presence_tick()
    assert ha.get("/api/status").json()["guests_home"] == 1

    # Blocked in the dashboard.
    assert "Blocked Maya Chen" in admin_post(admin_client, "/admin/people/u1/block").text
    assert opn.allowed == []
    assert shows_sign_in(guest)
    assert login(guest).status_code == 401  # generic refusal, no approval offered
    assert session.exec(select(ApprovalRequest)).all() == []
    for _ in range(2):
        await run_reconcile(services)
        await runner.presence_tick()
    session.expire_all()
    assert session.get(Person, "u1").blocked
    assert session.exec(select(Device)).one().revoked
    assert opn.allowed == []
    snapshot = ha.get("/api/snapshot").json()
    assert snapshot["people"] == [] and snapshot["status"]["guests_home"] == 0

    # Unblocked: she signs in again and is back on the network.
    assert "can sign in again" in admin_post(admin_client, "/admin/people/u1/unblock").text
    assert login(guest).headers["location"] == "/device"
    assert "All set!" in register_device(guest).text
    assert opn.allowed == [GUEST_MAC]
    await run_reconcile(services)
    assert [d["mac"] for d in ha.get("/api/devices").json()] == [GUEST_MAC]
    assert {"person_revoked", "person_unblocked"} <= audit_actions(session)


async def test_hand_edits_in_opnsense_flow_into_the_dashboard(guest, ha, admin_client, dav, opn, services, session):
    dav.add("u1", "Maya Chen", ["+14155550142"], "1991-04-12")
    login(guest)
    register_device(guest)

    # A MAC allowed by hand in OPNsense shows up as unidentified ...
    opn.allowed.append(HAND_MAC)
    await run_reconcile(services)
    assert [(u["mac"], u["sources"]) for u in ha.get("/api/unidentified").json()] == [(HAND_MAC, ["zone"])]

    # ... and the admin assigns it to Maya.
    result = admin_post(admin_client, f"/admin/unidentified/{HAND_MAC}/adopt", contact_uid="u1", device_type="other")
    assert f"Assigned {HAND_MAC} to Maya Chen" in result.text
    await run_reconcile(services)
    assert ha.get("/api/unidentified").json() == []
    assert sorted(d["mac"] for d in ha.get("/api/people").json()[0]["devices"]) == sorted([GUEST_MAC, HAND_MAC])

    # Maya's phone removed by hand: the reconciler forgets it, the person keeps the adopted device.
    opn.allowed.remove(GUEST_MAC)
    await run_reconcile(services)
    assert [d["mac"] for d in ha.get("/api/devices").json()] == [HAND_MAC]
    assert ha.get("/api/people").json()[0]["tracked_device_mac"] is None
    assert shows_sign_in(guest)
    assert {"unidentified_found", "device_adopted", "device_removed"} <= audit_actions(session)
