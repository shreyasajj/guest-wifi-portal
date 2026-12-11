"""A block revokes access and presence while retaining the local deny decision."""

import asyncio
import sqlite3
import warnings

import pytest
from sqlmodel import Session, select

from app.blocksync import apply_hand_edits
from app.db import init_engine
from app.devices import DeviceBlocked
from app.macs import normalize_mac
from app.matching import Contact
from app.models import AliasSnapshot, AuditLog, Device, DeviceType, Person, UnidentifiedDevice
from app.opnsense import AccessController, OPNsenseClient, OPNsenseError
from app.services import build_services
from app.views import devices_view, people_view, status_view
from app.workers import Sighting, apply_presence, run_reconcile

from ..conftest import GUEST_MAC, csrf
from .test_flow import login

A, B = GUEST_MAC, "aa:bb:cc:00:00:02"
C, X = "aa:bb:cc:00:00:03", "aa:bb:cc:00:00:99"
MAYA = Contact("u1", "Maya Chen", ["+14155550142"], [])
SAM = Contact("u2", "Sam Rivera", ["+14155550199"], [])


@pytest.fixture
def blocking(services, opn):
    services.settings.opnsense_blocked_alias_name = "GUEST_BLOCKED_MACS"
    services.access.blocked_client = OPNsenseClient(
        "https://opn.test", "k", "s", alias_name="GUEST_BLOCKED_MACS", transport=opn.transport()
    )
    return services


async def register(services, session, mac=A, kind=DeviceType.phone, contact=MAYA):
    result = await services.devices.register(
        session, contact=contact, mac=mac, ip="10.0.20.50", device_type=kind, nickname=None, user_agent=None
    )
    return result.device


@pytest.mark.parametrize("missing_action", ["revoke", "readd"])
async def test_blocked_device_survives_absence_from_opnsense(blocking, session, opn, missing_action):
    blocking.settings.missing_mac_action = missing_action
    device = await register(blocking, session)
    await blocking.devices.block_device(session, device, actor="admin")
    assert opn.allowed == [] and opn.blocked_alias == [A]
    for _ in range(2):
        await run_reconcile(blocking)
    session.expire_all()
    assert session.get(Device, device.id).blocked
    assert session.get(Person, "u1") is not None
    assert devices_view(session, include_revoked=False) == []
    assert people_view(session, include_blocked=False) == []
    assert status_view(session)["devices_online"] == 0
    assert status_view(session)["guests_home"] == 0
    assert opn.allowed == []


async def test_blocking_one_device_keeps_other_device_usable(blocking, session, opn):
    device = await register(blocking, session)
    other = await register(blocking, session, B, DeviceType.other)
    await blocking.devices.block_device(session, device, actor="admin")
    await run_reconcile(blocking)
    session.expire_all()
    assert opn.allowed == [B] and not session.get(Device, other.id).revoked
    assert [d["mac"] for d in devices_view(session, include_revoked=False)] == [B]
    assert [d["mac"] for d in people_view(session, include_blocked=False)[0]["devices"]] == [B]
    # Removing the last usable device must not delete the retained blocked one or its owner.
    opn.allowed = []
    await run_reconcile(blocking)
    session.expire_all()
    assert session.exec(select(Device)).one().mac == A
    assert session.get(Person, "u1") is not None


async def test_person_block_hides_all_devices_and_keeps_records(blocking, session, opn):
    await register(blocking, session)
    await register(blocking, session, B, DeviceType.other)
    person = session.get(Person, "u1")
    await blocking.devices.revoke_person(session, person, actor="admin")
    await run_reconcile(blocking)
    session.expire_all()
    assert session.get(Person, "u1").blocked
    assert len(session.exec(select(Device)).all()) == 2
    assert opn.allowed == [] and set(opn.blocked_alias) == {A, B}
    assert people_view(session, include_blocked=False) == []
    assert devices_view(session, include_revoked=False) == []


async def test_person_unblock_preserves_independent_device_block(blocking, session, opn):
    device = await register(blocking, session)
    await register(blocking, session, B, DeviceType.other)
    await blocking.devices.block_device(session, device, actor="admin")
    person = session.get(Person, "u1")
    await blocking.devices.revoke_person(session, person, actor="admin")
    await blocking.devices.unblock_person(session, person, actor="admin")
    assert not person.blocked and device.blocked
    assert opn.blocked_alias == [A] and opn.allowed == []
    with pytest.raises(DeviceBlocked):
        await register(blocking, session, A, contact=SAM)
    await register(blocking, session, B, DeviceType.other)
    assert opn.allowed == [B]


async def test_unblocking_device_does_not_override_person_block(blocking, session, opn):
    device = await register(blocking, session)
    await blocking.devices.block_device(session, device, actor="admin")
    await blocking.devices.revoke_person(session, session.get(Person, "u1"), actor="admin")
    await blocking.devices.unblock_device(session, device, actor="admin")
    assert not device.blocked and session.get(Person, "u1").blocked
    assert opn.blocked_alias == [A] and opn.allowed == []
    with pytest.raises(DeviceBlocked):
        await register(blocking, session)


async def test_enforcement_failure_retains_block_and_retries(blocking, session, opn, monkeypatch):
    device = await register(blocking, session)
    original = blocking.access.remove

    async def unavailable(*args):
        raise OPNsenseError("network unavailable")

    monkeypatch.setattr(blocking.access, "remove", unavailable)
    with pytest.raises(OPNsenseError):
        await blocking.devices.block_device(session, device, actor="admin")
    session.expire_all()
    assert session.get(Device, device.id).blocked
    assert people_view(session, include_blocked=False) == []
    monkeypatch.setattr(blocking.access, "remove", original)
    await run_reconcile(blocking)
    assert opn.allowed == [] and opn.blocked_alias == [A]
    assert session.get(Device, device.id) is not None


async def test_blocks_are_reenforced_if_manually_changed_in_opnsense(blocking, session, opn):
    device = await register(blocking, session)
    other = await register(blocking, session, B, DeviceType.other)
    await blocking.devices.block_device(session, device, actor="admin")
    await blocking.devices.block_device(session, other, actor="admin")
    await run_reconcile(blocking)
    opn.blocked_alias = []  # both blocks vanish at once: treated as a wipe, not as two unblocks
    opn.allowed = [A]
    opn.sessions = [{"sessionId": "s-a", "macAddress": A, "ipAddress": "10.0.20.50", "userName": ""}]
    await run_reconcile(blocking)
    assert opn.allowed == [] and opn.sessions == [] and opn.blocked_alias == [A, B]
    assert session.get(Device, device.id).blocked


async def test_block_clears_only_target_ipv4_and_ipv6_states(blocking, session, opn):
    device = await register(blocking, session)
    opn.add_arp("10.0.20.50", A)
    opn.add_arp("10.0.20.51", B)
    opn.ndp = [{"mac": A, "ip": "2001:db8::50", "intf": "vlan0.20"}, {"mac": B, "ip": "2001:db8::51", "intf": "vlan0.20"}]
    await blocking.devices.block_device(session, device, actor="admin")
    assert set(opn.killed_states) == {"10.0.20.50", "2001:db8::50"}


def test_blocked_device_cannot_sign_in_with_other_person(guest, dav, ha, session):
    dav.add("u1", "Maya", ["+14155550142"], "1991-04-12")
    login(guest)
    guest.post("/device", data={"device_type": "phone", "csrf_token": csrf(guest.get("/device").text)})
    assert ha.post(f"/api/devices/{A}/block").status_code == 200
    dav.add("u2", "Sam", ["+14155550199"], "1990-02-03")
    response = login(guest, phone="4155550199", birthday="1990-02-03")
    assert response.status_code == 401 and "verify those details" in response.text
    assert session.exec(select(Device)).one().person_uid == "u1"
    assert ha.get("/api/snapshot").json()["devices"] == []
    assert ha.get("/api/snapshot").json()["people"] == []
    assert ha.get("/api/people?include_blocked=true").json()[0]["devices"][0]["blocked"]
    assert ha.post(f"/api/devices/{A}/unblock").status_code == 200
    assert login(guest).headers["location"] == "/device"


def test_admin_can_block_and_unblock_device_without_deleting_it(guest, dav, admin_client, session, opn):
    dav.add("u1", "Maya", ["+14155550142"], "1991-04-12")
    login(guest)
    guest.post("/device", data={"device_type": "phone", "csrf_token": csrf(guest.get("/device").text)})
    device = session.exec(select(Device)).one()
    token = csrf(admin_client.get("/admin").text)
    response = admin_client.post(f"/admin/devices/{device.id}/block", data={"csrf_token": token})
    assert response.status_code == 200 and "Blocked" in response.text
    assert opn.allowed == []
    html = admin_client.get("/admin/partials/devices").text
    assert "Blocked" in html and "Unblock device" in html
    response = admin_client.post(f"/admin/devices/{device.id}/unblock", data={"csrf_token": token})
    assert "can sign in again" in response.text
    session.refresh(device)
    assert not device.blocked and device.revoked  # Unblocking does not silently reauthorize it.


def test_blocking_requires_csrf_and_admin_network(guest, admin_client):
    assert guest.post("/admin/devices/1/block").status_code in (403, 404)
    assert admin_client.post("/admin/devices/1/block").status_code == 403


async def test_presence_does_not_report_blocked_device_online(blocking, session, opn):
    from app.models import utcnow

    device = await register(blocking, session)
    await blocking.devices.block_device(session, device, actor="admin")
    emitted = apply_presence(session, blocking.bus, {A: Sighting("10.0.20.50", "arp")}, now=utcnow(), grace_seconds=0)
    assert "device_online" not in emitted and "person_home" not in emitted
    session.refresh(device)
    assert not device.online


def test_existing_database_gains_blocked_column_without_losing_devices(settings):
    database = settings.database_url.removeprefix("sqlite:///")
    with sqlite3.connect(database) as connection:
        connection.executescript("""
            CREATE TABLE device (
                id INTEGER PRIMARY KEY, mac VARCHAR NOT NULL, person_uid VARCHAR, type VARCHAR,
                nickname VARCHAR, hostname VARCHAR, user_agent VARCHAR, first_seen DATETIME,
                last_seen DATETIME, current_ip VARCHAR, online BOOLEAN, revoked BOOLEAN,
                revoked_at DATETIME, revoke_reason VARCHAR
            );
            INSERT INTO device (id,mac,type,online,revoked,first_seen)
            VALUES (1,'aa:bb:cc:00:00:01','phone',0,0,'2026-01-01 00:00:00');
        """)
    init_engine(settings.database_url)
    engine = init_engine(settings.database_url)  # Migration is idempotent across restarts.
    with Session(engine) as session:
        device = session.exec(select(Device)).one()
        assert device.mac == A and device.blocked is False


async def test_build_services_wires_dedicated_block_alias(settings, opn, dav):
    settings.opnsense_blocked_alias_name = "GUEST_BLOCKED_MACS"
    services = build_services(settings, opn_transport=opn.transport(), carddav_transport=dav.transport())
    assert services.access.blocked_client.alias_name == "GUEST_BLOCKED_MACS"
    await services.aclose()
    settings.opnsense_blocked_alias_name = settings.opnsense_alias_name
    with pytest.raises(ValueError, match="must differ"):
        build_services(settings)


async def test_internet_before_login_requires_deny_alias(services, session, opn):
    device = await register(services, session)
    services.access.use_alias = True
    with pytest.raises(OPNsenseError, match="Internet blocking requires"):
        await services.devices.block_device(session, device, actor="admin")
    assert device.blocked and device.revoked
    assert opn.allowed == []
    assert session.get(Person, "u1") is not None


async def test_reconciler_retries_alias_apply_after_failed_block(blocking, session, opn, monkeypatch):
    device = await register(blocking, session)
    original = blocking.access.blocked_client.reconfigure_alias

    async def unavailable():
        raise OPNsenseError("Alias configuration saved but apply failed")

    monkeypatch.setattr(blocking.access.blocked_client, "reconfigure_alias", unavailable)
    with pytest.raises(OPNsenseError):
        await blocking.devices.block_device(session, device, actor="admin")
    assert opn.blocked_alias == [A] and opn.allowed == [A]
    monkeypatch.setattr(blocking.access.blocked_client, "reconfigure_alias", original)
    await run_reconcile(blocking)
    assert opn.blocked_alias == [A] and opn.allowed == []


async def test_sign_in_cannot_overwrite_block_saved_during_network_grant(blocking, session, opn, monkeypatch):
    from app.db import session_scope

    await register(blocking, session)
    original = blocking.access.allow

    async def allow_then_block(*macs):
        await original(*macs)
        with session_scope() as other:
            device = other.exec(select(Device).where(Device.mac == A)).one()
            await blocking.devices.block_device(other, device, actor="admin")

    monkeypatch.setattr(blocking.access, "allow", allow_then_block)
    with pytest.raises(DeviceBlocked):
        await register(blocking, session)
    session.expire_all()
    assert session.exec(select(Device)).one().blocked
    assert opn.allowed == [] and opn.blocked_alias == [A]


# ------------------------------------------------- two-way sync of the blocked alias
@pytest.fixture
def alias_mode(blocking):
    """ACCESS_MODE=alias: no captive portal, access through GUEST_AUTH_MACS only."""
    blocking.settings.access_mode = "alias"
    blocking.access.use_zone, blocking.access.use_alias = False, True
    return blocking


def audits(session, action):
    session.expire_all()
    return session.exec(select(AuditLog).where(AuditLog.action == action)).all()


async def test_hand_added_block_marks_known_device_blocked(alias_mode, session, opn):
    device = await register(alias_mode, session)
    await run_reconcile(alias_mode)  # first sync stores the snapshot
    assert opn.alias == [A]
    opn.blocked_alias = [A.upper().replace(":", "-")]  # typed by hand, in another format
    await run_reconcile(alias_mode)
    session.expire_all()
    assert session.get(Device, device.id).blocked
    assert opn.alias == []
    assert [normalize_mac(m) for m in opn.blocked_alias] == [A]
    assert [a.actor for a in audits(session, "device_blocked")] == ["opnsense"]


async def test_hand_added_unknown_mac_is_tracked_as_blocked_unidentified(alias_mode, session, opn):
    await run_reconcile(alias_mode)
    opn.blocked_alias = [X]
    opn.alias = [X]
    await run_reconcile(alias_mode)
    session.expire_all()
    assert "blocked" in session.get(UnidentifiedDevice, X).sources.split(",")
    assert X not in opn.alias and opn.blocked_alias == [X]
    await run_reconcile(alias_mode)
    session.expire_all()
    assert session.get(UnidentifiedDevice, X).sources == "blocked"
    assert opn.blocked_alias == [X]


async def test_hand_removed_block_unblocks_device(alias_mode, session, opn):
    device = await register(alias_mode, session)
    await alias_mode.devices.block_device(session, device, actor="admin")
    await run_reconcile(alias_mode)
    opn.blocked_alias = []
    await run_reconcile(alias_mode)
    session.expire_all()
    assert not session.get(Device, device.id).blocked
    assert opn.blocked_alias == []
    assert [a.actor for a in audits(session, "device_unblocked")] == ["opnsense"]


async def test_hand_removed_unknown_block_forgets_it(alias_mode, session, opn):
    await run_reconcile(alias_mode)
    opn.blocked_alias = [X]
    await run_reconcile(alias_mode)
    opn.blocked_alias = []
    await run_reconcile(alias_mode)
    session.expire_all()
    assert session.get(UnidentifiedDevice, X) is None
    assert opn.blocked_alias == []


async def test_hand_removed_person_block_is_restored(alias_mode, session, opn):
    await register(alias_mode, session)
    await alias_mode.devices.revoke_person(session, session.get(Person, "u1"), actor="admin")
    await run_reconcile(alias_mode)
    opn.blocked_alias = []
    await run_reconcile(alias_mode)
    session.expire_all()
    assert opn.blocked_alias == [A]
    assert session.get(Person, "u1").blocked


async def test_mass_removal_restores_and_flags_review(alias_mode, session, opn):
    for mac in (A, B, C):
        await alias_mode.devices.block_device(session, await register(alias_mode, session, mac, DeviceType.other), actor="admin")
    await run_reconcile(alias_mode)
    opn.blocked_alias = []
    await run_reconcile(alias_mode)
    session.expire_all()
    assert sorted(opn.blocked_alias) == [A, B, C]
    assert all(d.blocked for d in session.exec(select(Device)).all())
    flagged = audits(session, "block_alias_restored")
    assert len(flagged) == 1 and flagged[0].needs_review


async def test_first_reconcile_without_snapshot_keeps_db_blocks(alias_mode, session, opn):
    device = await register(alias_mode, session)
    await alias_mode.devices.block_device(session, device, actor="admin")
    assert session.get(AliasSnapshot, "blocked") is None
    opn.blocked_alias = []
    await run_reconcile(alias_mode)
    session.expire_all()
    assert opn.blocked_alias == [A]
    assert session.get(Device, device.id).blocked
    assert session.get(AliasSnapshot, "blocked").macs == {A}


async def test_dashboard_block_during_reconcile_is_not_read_as_hand_removal(alias_mode, session, opn, monkeypatch):
    await register(alias_mode, session)
    other = await register(alias_mode, session, B, DeviceType.other)
    await run_reconcile(alias_mode)
    client = alias_mode.access.blocked_client
    original = client.get_alias_macs
    admin = []

    async def read_while_admin_blocks():
        macs = await original()
        if not admin:
            # The admin clicks Block while the reconciler holds the alias read: the DB commit lands
            # at once, the alias write waits for the block lock.
            admin.append(asyncio.create_task(alias_mode.devices.block_device(session, other, actor="admin")))
            await asyncio.sleep(0)
        return macs

    monkeypatch.setattr(client, "get_alias_macs", read_while_admin_blocks)
    await run_reconcile(alias_mode)
    await admin[0]
    monkeypatch.setattr(client, "get_alias_macs", original)
    await run_reconcile(alias_mode)
    session.expire_all()
    assert session.get(Device, other.id).blocked
    assert opn.blocked_alias == [B]


async def hand_block_unknown(services, opn, mac=X):
    await run_reconcile(services)
    opn.blocked_alias = [mac]
    await run_reconcile(services)


async def test_removing_blocked_unidentified_clears_alias(alias_mode, session, opn):
    await hand_block_unknown(alias_mode, opn)
    await alias_mode.devices.remove_unidentified(session, X, actor="admin")
    assert opn.blocked_alias == []  # right away, not at the next reconcile
    await run_reconcile(alias_mode)
    session.expire_all()
    assert opn.blocked_alias == []
    assert session.get(UnidentifiedDevice, X) is None


async def test_adopting_blocked_unidentified_keeps_it_blocked(alias_mode, session, opn):
    await hand_block_unknown(alias_mode, opn)
    await alias_mode.devices.adopt(session, mac=X, contact=MAYA, device_type=DeviceType.other, nickname=None, actor="admin")
    await run_reconcile(alias_mode)
    session.expire_all()
    device = session.exec(select(Device).where(Device.mac == X)).one()
    assert device.blocked
    assert X not in opn.alias and opn.blocked_alias == [X]
    assert session.get(UnidentifiedDevice, X) is None


def test_unidentified_page_marks_hand_blocked_macs(admin_client, session):
    session.add(UnidentifiedDevice(mac=X, sources="alias,blocked"))
    session.commit()
    html = admin_client.get("/admin/partials/unidentified").text
    assert '<span class="pill bad">Blocked in OPNsense</span>' in html
    assert '<span class="pill off">alias</span>' in html
    assert "from OPNsense, remove its block and disconnect it?" in html


async def block_three(services, session):
    for mac in (A, B, C):
        device = await register(services, session, mac, DeviceType.other)
        await services.devices.block_device(session, device, actor="admin")
    await run_reconcile(services)


def device_by_mac(session, mac):
    session.expire_all()
    return session.exec(select(Device).where(Device.mac == mac)).one()


async def test_guest_cannot_sign_in_on_a_mac_blocked_by_hand(alias_mode, session, opn):
    await hand_block_unknown(alias_mode, opn)
    with pytest.raises(DeviceBlocked):
        await register(alias_mode, session, X, DeviceType.other)
    await run_reconcile(alias_mode)
    assert opn.blocked_alias == [X] and X not in opn.alias


async def test_dashboard_unblocks_do_not_trip_the_wipe_guard(alias_mode, session, opn):
    await block_three(alias_mode, session)
    for mac in (A, B):
        await alias_mode.devices.unblock_device(session, device_by_mac(session, mac), actor="admin")
    await run_reconcile(alias_mode)
    assert audits(session, "block_alias_restored") == []
    assert opn.blocked_alias == [C]


async def test_hand_removal_next_to_a_dashboard_unblock_is_honoured(alias_mode, session, opn):
    await block_three(alias_mode, session)
    await alias_mode.devices.unblock_device(session, device_by_mac(session, A), actor="admin")
    opn.blocked_alias = [C]  # B removed by hand in OPNsense in the same interval
    await run_reconcile(alias_mode)
    assert not device_by_mac(session, B).blocked
    assert opn.blocked_alias == [C]


async def test_reblock_whose_enforcement_failed_is_not_undone(alias_mode, session, opn, monkeypatch):
    device = await register(alias_mode, session)
    await alias_mode.devices.block_device(session, device, actor="admin")
    await run_reconcile(alias_mode)
    await alias_mode.devices.unblock_device(session, device, actor="admin")
    client = alias_mode.access.blocked_client
    original = client.add_alias_macs

    async def unavailable(*macs):
        raise OPNsenseError("network unavailable")

    monkeypatch.setattr(client, "add_alias_macs", unavailable)
    with pytest.raises(OPNsenseError):
        await alias_mode.devices.block_device(session, device, actor="admin")
    monkeypatch.setattr(client, "add_alias_macs", original)
    await run_reconcile(alias_mode)
    assert device_by_mac(session, A).blocked
    assert opn.blocked_alias == [A]


async def test_snapshot_is_saved_even_when_clearing_states_fails(alias_mode, session, opn, monkeypatch):
    device = await register(alias_mode, session)
    await alias_mode.devices.block_device(session, device, actor="admin")

    async def unavailable(macs):
        raise OPNsenseError("kill_states not permitted")

    monkeypatch.setattr(alias_mode.access, "clear_blocked_states", unavailable)
    with pytest.raises(OPNsenseError):
        await run_reconcile(alias_mode)
    session.expire_all()
    assert session.get(AliasSnapshot, "blocked").macs == {A}


async def test_remove_unidentified_survives_a_concurrent_reconcile(alias_mode, session, opn, monkeypatch):
    await hand_block_unknown(alias_mode, opn)
    session.get(UnidentifiedDevice, X)  # the admin's request has the row loaded
    original = alias_mode.access.unblock

    async def unblock_while_reconciler_runs(*macs):
        await original(*macs)
        from app.db import session_scope

        with session_scope() as other:  # the reconciler forgets the row in its own session
            other.delete(other.get(UnidentifiedDevice, X))
            other.commit()

    monkeypatch.setattr(alias_mode.access, "unblock", unblock_while_reconciler_runs)
    with warnings.catch_warnings():
        warnings.simplefilter("error")  # SQLAlchemy warns when it deletes a row that is already gone
        await alias_mode.devices.remove_unidentified(session, X, actor="admin")
    session.expire_all()
    assert session.get(UnidentifiedDevice, X) is None
    assert [a.actor for a in audits(session, "unidentified_removed")] == ["admin"]


async def test_malformed_entry_in_blocked_alias_is_skipped_and_reported_once(alias_mode, session, opn):
    device = await register(alias_mode, session)
    await run_reconcile(alias_mode)
    opn.blocked_alias = ["aa:bb:cc:00:00", A]  # a typo next to a real hand block
    await run_reconcile(alias_mode)
    await run_reconcile(alias_mode)
    session.expire_all()
    assert session.get(Device, device.id).blocked
    flagged = audits(session, "alias_entry_invalid")
    assert len(flagged) == 1 and flagged[0].needs_review and flagged[0].target == "aa:bb:cc:00:00"


async def test_malformed_entry_in_allowed_alias_does_not_stop_reconciling(alias_mode, session, opn):
    await register(alias_mode, session)
    opn.alias = [A, "not-a-mac", X]
    plan = await run_reconcile(alias_mode)
    assert X in plan.unidentified
    assert [a.target for a in audits(session, "alias_entry_invalid")] == ["not-a-mac"]


async def test_hand_removal_of_device_with_blocked_person_is_explained(alias_mode, session, opn):
    device = await register(alias_mode, session)
    await alias_mode.devices.block_device(session, device, actor="admin")
    await alias_mode.devices.revoke_person(session, session.get(Person, "u1"), actor="admin")
    await run_reconcile(alias_mode)
    opn.blocked_alias = []
    await run_reconcile(alias_mode)
    session.expire_all()
    assert not session.get(Device, device.id).blocked  # the device-level block is lifted
    assert opn.blocked_alias == [A]  # the person block keeps the MAC in the alias
    notes = audits(session, "person_block_reapplied")
    assert len(notes) == 1 and notes[0].detail["macs"] == [A]


async def test_failing_restore_is_reported_once(alias_mode, session, opn, monkeypatch):
    await block_three(alias_mode, session)
    opn.blocked_alias = []
    client = alias_mode.access.blocked_client
    original = client._write_alias_macs

    async def unavailable(macs):
        raise OPNsenseError("alias write refused")

    monkeypatch.setattr(client, "_write_alias_macs", unavailable)
    for _ in range(3):
        with pytest.raises(OPNsenseError):
            await run_reconcile(alias_mode)
    assert len(audits(session, "block_alias_restored")) == 1
    monkeypatch.setattr(client, "_write_alias_macs", original)
    await run_reconcile(alias_mode)
    assert sorted(opn.blocked_alias) == [A, B, C]
    opn.blocked_alias = []  # a new wipe after a successful restore is reported again
    await run_reconcile(alias_mode)
    assert len(audits(session, "block_alias_restored")) == 2


async def test_hand_block_of_a_mac_already_listed_as_unidentified(alias_mode, session, opn):
    opn.alias = [X]  # allowed by hand first: listed as unidentified from the alias
    await run_reconcile(alias_mode)
    assert session.get(UnidentifiedDevice, X).sources == "alias"
    opn.blocked_alias = [X]
    await run_reconcile(alias_mode)
    session.expire_all()
    assert session.get(UnidentifiedDevice, X).sources == "blocked"  # the block removed it from the allowed alias
    assert opn.alias == [] and opn.blocked_alias == [X]


async def test_hand_unblock_keeps_an_unknown_mac_seen_elsewhere(alias_mode, session, opn):
    await hand_block_unknown(alias_mode, opn)
    row = session.get(UnidentifiedDevice, X)
    row.sources = "alias,blocked"
    session.add(row)
    session.commit()
    opn.blocked_alias = []
    plan = await apply_hand_edits(alias_mode, session)
    assert plan.removed_unknown == {X}
    session.expire_all()
    assert session.get(UnidentifiedDevice, X).sources == "alias"


async def test_access_controller_without_a_snapshot_store(opn):
    access = AccessController(
        OPNsenseClient("https://opn.test", "k", "s", transport=opn.transport()),
        use_zone=True,
        use_alias=False,
        blocked_client=OPNsenseClient("https://opn.test", "k", "s", alias_name="GUEST_BLOCKED_MACS", transport=opn.transport()),
    )
    await access.block(A)
    assert opn.blocked_alias == [A]
    await access.unblock(A)
    assert opn.blocked_alias == []
    assert await access.sync_blocks({B}) == {B} and opn.blocked_alias == [B]
    assert await access.read_blocked_alias() == ({B}, None)
