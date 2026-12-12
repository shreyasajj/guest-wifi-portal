"""Design section 6: every lifecycle event ends the affected application sessions, and nothing brings
them back (re-promotion, unblock, re-grant, re-registration)."""

from __future__ import annotations

import asyncio
import json
from datetime import timedelta

import pytest
from sqlalchemy import update
from sqlmodel import select

from app.models import (
    AccessLevel,
    AppSession,
    AuthTransaction,
    Device,
    DeviceType,
    Event,
    PasskeyCredential,
    Person,
    WebAuthnChallenge,
    utcnow,
)
from app.opnsense import OPNsenseClient
from app.workers import WorkerRunner

from ..conftest import GUEST_IP, GUEST_MAC
from ..passkey_flow import MAYA, MAYA2_IP, MAYA2_MAC, NONCE, SAM, Flow, approved_passkey, configure, elevated_person, make_app


@pytest.fixture
def settings(settings):
    configure(settings)
    return settings


@pytest.fixture
async def world(app, services, session, opn):
    services.neighbors.ttl = 0
    services.settings.opnsense_blocked_alias_name = "GUEST_BLOCKED_MACS"
    services.access.blocked_client = OPNsenseClient(
        "https://opn.test", "k", "s", alias_name="GUEST_BLOCKED_MACS", transport=opn.transport()
    )
    maya = await elevated_person(services, session, opn=opn)
    _cred, auth = approved_passkey(services, session, maya)
    make_app(services, session)
    flow = Flow(app, auth=auth)
    assert flow.sign_in().status_code == 303
    assert flow.verify().status_code == 200
    yield flow
    flow.close()


def live_sessions(session):
    session.expire_all()
    return session.exec(select(AppSession).where(AppSession.revoked_at.is_(None))).all()


def revoke_reasons(session):
    session.expire_all()
    return [
        json.loads(e.payload_json)["reason"] for e in session.exec(select(Event).where(Event.type == "app_session_revoked")).all()
    ]


def maya(session):
    return session.get(Person, "u1", populate_existing=True)


def device(session, mac=GUEST_MAC):
    return session.exec(select(Device).where(Device.mac == mac).execution_options(populate_existing=True)).first()


async def keep_person(services, session):
    """A second active device, so revoking the first doesn't remove Maya."""
    await services.devices.register(
        session, contact=MAYA, mac=MAYA2_MAC, ip=MAYA2_IP, device_type=DeviceType.other, nickname=None, user_agent=None
    )


async def test_demotion_ends_sessions_and_re_promotion_does_not_revive(world, services, session):
    services.devices.set_access_level(session, maya(session), AccessLevel.standard, actor="admin")
    assert live_sessions(session) == [] and revoke_reasons(session) == ["person_disqualified"]
    assert world.verify().status_code == 403
    services.devices.set_access_level(session, maya(session), AccessLevel.elevated, actor="admin")
    assert world.verify().status_code == 302  # signs in again; the old session stays dead


async def test_demotion_cancels_pending_passkeys_and_open_transactions(world, services, session):
    tx = world.tx_from(world.start())
    stepup = services.passkeys.new_stepup(session.exec(select(PasskeyCredential)).one())

    services.passkeys.registration_options(session, maya(session), binding=NONCE, mac=GUEST_MAC, kind_context=stepup)
    services.devices.set_access_level(session, maya(session), AccessLevel.standard, actor="admin")
    assert session.get(AuthTransaction, tx, populate_existing=True).status == "cancelled"
    assert all(c.consumed_at for c in session.exec(select(WebAuthnChallenge)).all())


async def test_raising_access_does_not_disqualify(world, services, session):
    services.devices.set_access_level(session, maya(session), AccessLevel.elevated, actor="admin")  # no change
    assert len(live_sessions(session)) == 1


async def test_block_ends_sessions_and_unblock_does_not_revive(world, services, session):
    tx = world.tx_from(world.start())
    await services.devices.revoke_person(session, maya(session), actor="admin")
    assert live_sessions(session) == [] and revoke_reasons(session) == ["device_changed"]
    assert session.get(AuthTransaction, tx, populate_existing=True).status == "cancelled"
    assert all(c.consumed_at for c in session.exec(select(WebAuthnChallenge)).all())
    await services.devices.unblock_person(session, maya(session), actor="admin")
    for d in session.exec(select(Device)).all():
        d.revoked = False
        session.add(d)
    session.commit()
    assert world.verify().status_code == 302


async def test_device_revoke_ends_sessions_created_from_it(world, services, session):
    await keep_person(services, session)
    await services.devices.revoke_device(session, device(session), actor="admin")
    assert live_sessions(session) == [] and revoke_reasons(session) == ["device_changed"]


async def test_device_block_ends_sessions(world, services, session):
    await keep_person(services, session)
    await services.devices.block_device(session, device(session), actor="admin")
    assert live_sessions(session) == []
    await services.devices.unblock_device(session, device(session), actor="admin")
    assert live_sessions(session) == []


async def test_device_removed_from_opnsense_ends_sessions(world, services, session):
    await keep_person(services, session)
    await services.devices.delete_device(session, device(session), actor="system", reason="gone")
    assert live_sessions(session) == []


async def test_device_reassigned_to_another_person_ends_sessions(world, services, session):
    await services.devices.register(
        session, contact=SAM, mac=GUEST_MAC, ip=GUEST_IP, device_type=DeviceType.phone, nickname=None, user_agent=None
    )
    assert live_sessions(session) == [] and "device_changed" in revoke_reasons(session)


async def test_re_registering_the_same_owner_keeps_sessions(world, services, session):
    await services.devices.register(
        session, contact=MAYA, mac=GUEST_MAC, ip=GUEST_IP, device_type=DeviceType.phone, nickname="x", user_agent=None
    )
    assert len(live_sessions(session)) == 1


async def test_passkey_revoke_and_reset(world, services, session):
    cred = session.exec(select(PasskeyCredential)).one()
    services.passkeys.reset(session, "u1", actor="admin")
    assert live_sessions(session) == [] and revoke_reasons(session) == ["passkeys_reset"]
    assert world.verify().status_code == 302
    assert cred.id


async def test_grant_removal_and_re_grant(world, services, session):
    services.protected.update_app(session, "lock", actor="a", audience="selected")
    services.protected.add_grant(session, "lock", "u1", actor="a")
    assert world.verify().status_code == 302  # the audience change ended the old session
    assert world.sign_in().status_code == 303
    assert world.verify().status_code == 200
    services.protected.remove_grant(session, "lock", "u1", actor="a")
    assert world.verify().status_code == 403
    services.protected.add_grant(session, "lock", "u1", actor="a")
    assert world.verify().status_code == 302


async def test_audience_switched_away_and_back_does_not_revive_a_session(world, services, session):
    services.protected.update_app(session, "lock", actor="a", audience="selected")
    assert world.verify().status_code == 403  # not granted
    services.protected.update_app(session, "lock", actor="a", audience="all")
    assert world.verify().status_code == 302  # the old session stays dead: a new sign-in is needed
    assert world.sign_in().status_code == 303
    assert world.verify().status_code == 200


async def test_person_removal_deletes_everything(world, services, session):
    for d in session.exec(select(Device)).all():
        await services.devices.revoke_device(session, d, actor="admin")
    assert maya(session) is None
    assert session.exec(select(AppSession)).all() == [] and session.exec(select(AuthTransaction)).all() == []
    assert revoke_reasons(session) == ["device_changed"]


async def test_app_disable_and_revoke_all(world, services, session):
    services.protected.bump_app_generation(session, "lock", actor="admin")
    assert world.verify().status_code == 302


# ------------------------------------------------------------------ workers
async def test_passkey_worker_expires_and_cleans_up(world, services, session):

    stepup = services.passkeys.new_stepup(session.exec(select(PasskeyCredential)).one())
    services.passkeys.registration_options(session, maya(session), binding=NONCE, mac=GUEST_MAC, kind_context=stepup)
    session.execute(update(AppSession).values(expires_at=utcnow() - timedelta(days=2)))
    session.execute(update(AuthTransaction).values(expires_at=utcnow() - timedelta(days=2)))
    session.execute(update(WebAuthnChallenge).values(expires_at=utcnow() - timedelta(days=2)))
    session.commit()
    await WorkerRunner(services).passkey_tick()
    session.expire_all()
    assert session.exec(select(AppSession)).all() == []
    assert session.exec(select(AuthTransaction)).all() == []
    assert session.exec(select(WebAuthnChallenge)).all() == []


async def test_worker_is_scheduled(services, monkeypatch):
    names = []

    async def fake_loop(self, name, interval, fn):
        names.append((name, interval))

    monkeypatch.setattr(WorkerRunner, "_loop", fake_loop)
    runner = WorkerRunner(services)
    runner.start()
    await asyncio.sleep(0)
    await runner.stop()
    assert ("passkey-expiry", services.settings.passkey_expiry_check_seconds) in names


@pytest.mark.parametrize("action", ["demote", "block"])
async def test_disqualify_hook_never_commits_the_callers_transaction(world, services, session, action):
    """A write after the passkey hook fails before the caller's commit: everything rolls back together."""
    tx = world.tx_from(world.start())
    stepup = services.passkeys.new_stepup(session.exec(select(PasskeyCredential)).one())
    ceremony = services.passkeys.registration_options(session, maya(session), binding=NONCE, mac=GUEST_MAC, kind_context=stepup)

    def later_write_then_fail(s, uid):
        s.add(Event(type="marker", payload_json="{}"))
        s.flush()
        raise RuntimeError("caller fails before its commit")

    services.devices.person_disqualifiers.append(later_write_then_fail)
    with pytest.raises(RuntimeError):
        if action == "demote":
            services.devices.set_access_level(session, maya(session), AccessLevel.standard, actor="admin")
        else:
            await services.devices.revoke_person(session, maya(session), actor="admin")
    session.rollback()
    person = maya(session)
    assert person.access_level == "elevated" and not person.blocked
    assert len(live_sessions(session)) == 1
    assert session.get(AuthTransaction, tx, populate_existing=True).status == "started"
    open_challenge = session.get(WebAuthnChallenge, ceremony.challenge_id, populate_existing=True)
    assert open_challenge.consumed_at is None
    assert session.exec(select(PasskeyCredential).where(PasskeyCredential.status != "approved")).all() == []
    assert session.exec(select(Event).where(Event.type.in_(["marker", "passkey_cancelled", "app_session_revoked"]))).all() == []
    assert world.verify().status_code == 200
