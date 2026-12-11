"""ACCESS_MODE=alias: a block moves the MAC from the allowed alias to the blocked alias, and leaving
the allowed alias that way never deletes the device from the portal."""

import pytest
from sqlmodel import select

from app.models import Device, DeviceType, Person
from app.opnsense import OPNsenseClient
from app.workers import run_reconcile

from .test_blocking import MAYA, A, B, register


@pytest.fixture
def alias_mode(services, opn):
    services.settings.access_mode = "alias"
    services.settings.opnsense_blocked_alias_name = "GUEST_BLOCKED_MACS"
    services.access.use_zone, services.access.use_alias = False, True
    services.access.blocked_client = OPNsenseClient(
        "https://opn.test", "k", "s", alias_name="GUEST_BLOCKED_MACS", transport=opn.transport()
    )
    return services


def _device(session, mac):
    session.expire_all()
    return session.exec(select(Device).where(Device.mac == mac)).first()


@pytest.mark.parametrize("missing_action", ["revoke", "readd"])
async def test_dashboard_block_moves_mac_between_aliases(alias_mode, session, opn, missing_action):
    alias_mode.settings.missing_mac_action = missing_action
    device = await register(alias_mode, session)
    await run_reconcile(alias_mode)
    assert opn.alias == [A] and opn.blocked_alias == []
    await alias_mode.devices.block_device(session, device, actor="admin")
    assert opn.alias == [] and opn.blocked_alias == [A]
    for _ in range(3):
        await run_reconcile(alias_mode)
    assert opn.alias == [] and opn.blocked_alias == [A]
    assert _device(session, A).blocked and session.get(Person, MAYA.uid) is not None


@pytest.mark.parametrize("missing_action", ["revoke", "readd"])
async def test_hand_added_block_is_moved_out_of_the_allowed_alias(alias_mode, session, opn, missing_action):
    alias_mode.settings.missing_mac_action = missing_action
    await register(alias_mode, session)
    await run_reconcile(alias_mode)
    opn.blocked_alias = [A]  # added by hand, still in the allowed alias
    await run_reconcile(alias_mode)
    assert opn.alias == [] and opn.blocked_alias == [A]
    await run_reconcile(alias_mode)
    assert _device(session, A).blocked and opn.alias == [] and opn.blocked_alias == [A]


@pytest.mark.parametrize("missing_action", ["revoke", "readd"])
async def test_hand_move_between_aliases_blocks_instead_of_deleting(alias_mode, session, opn, missing_action):
    alias_mode.settings.missing_mac_action = missing_action
    await register(alias_mode, session)
    await register(alias_mode, session, B, DeviceType.other)
    await run_reconcile(alias_mode)
    opn.alias.remove(A)
    opn.blocked_alias = [A]
    await run_reconcile(alias_mode)
    await run_reconcile(alias_mode)
    assert _device(session, A) is not None and _device(session, A).blocked
    assert opn.alias == [B] and opn.blocked_alias == [A]


@pytest.mark.parametrize("missing_action", ["revoke", "readd"])
async def test_hand_move_before_the_first_sync_blocks_instead_of_deleting(alias_mode, session, opn, missing_action):
    """No snapshot of the blocked alias yet (first run after an upgrade)."""
    alias_mode.settings.missing_mac_action = missing_action
    await register(alias_mode, session)
    opn.alias = []
    opn.blocked_alias = [A]
    await run_reconcile(alias_mode)
    await run_reconcile(alias_mode)
    assert _device(session, A) is not None and _device(session, A).blocked
    assert opn.alias == [] and opn.blocked_alias == [A]


async def test_unblock_keeps_the_device_and_sign_in_puts_it_back(alias_mode, session, opn):
    """An unblock does not grant access back by itself (see README); the device is kept, and signing in
    again moves it back into the allowed alias."""
    device = await register(alias_mode, session)
    await run_reconcile(alias_mode)
    await alias_mode.devices.block_device(session, device, actor="admin")
    opn.blocked_alias = []  # removed by hand in OPNsense
    for _ in range(2):
        await run_reconcile(alias_mode)
    d = _device(session, A)
    assert d is not None and not d.blocked and d.revoked
    assert opn.alias == [] and opn.blocked_alias == []
    await register(alias_mode, session)
    for _ in range(2):
        await run_reconcile(alias_mode)
    d = _device(session, A)
    assert not d.blocked and not d.revoked
    assert opn.alias == [A] and opn.blocked_alias == []
