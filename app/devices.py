"""Device registration, the one-phone-per-person rule, revocation and adoption."""

from __future__ import annotations

import json
import logging
from collections.abc import Callable
from dataclasses import dataclass

from sqlmodel import Session, delete, select

from .blocksync import has_blocked_source
from .db import immediate, session_scope
from .diagnostics import set_step
from .events import EventBus, audit, publish_deferred
from .matching import Contact
from .models import AccessLevel, Device, DeviceType, Person, UnidentifiedDevice, access_level_of, iso, utcnow
from .opnsense import AccessController

log = logging.getLogger(__name__)


class PersonBlocked(Exception):
    pass


class DeviceBlocked(PersonBlocked):
    """This MAC is blocked directly or belongs to a blocked person."""

    def __init__(self, mac: str, owner: Person | None = None):
        super().__init__(mac)
        self.mac = mac
        self.owner = owner


def blocked_owner(session: Session, mac: str) -> Person | None:
    """The blocked person this MAC belongs to, if any. Blocking a person blocks all their devices:
    without this, their phone could get back on by signing in with someone else's details."""
    device = session.exec(select(Device).where(Device.mac == mac)).first()
    if device is None or not device.person_uid:
        return None
    owner = session.get(Person, device.person_uid)
    return owner if owner is not None and owner.blocked else None


def device_is_blocked(session: Session, mac: str, *, include_hand_blocks: bool = True) -> bool:
    """Blocked directly, through its person, or (an unknown MAC) added to the blocked alias by hand."""
    device = session.exec(select(Device).where(Device.mac == mac)).first()
    if bool(device and device.blocked) or blocked_owner(session, mac) is not None:
        return True
    unknown = session.get(UnidentifiedDevice, mac) if include_hand_blocks else None
    return bool(unknown and has_blocked_source(unknown))


@dataclass
class PhoneConflict:
    """The person already has a tracked phone; the guest must confirm replacement."""

    existing: Device


@dataclass
class Registered:
    device: Device
    demoted: Device | None = None


def device_payload(d: Device, person: Person | None = None) -> dict:
    return {
        "device_id": d.id,
        "mac": d.mac,
        "type": d.type,
        "nickname": d.nickname,
        "label": d.label,
        "person_uid": d.person_uid,
        "person_name": person.display_name if person else None,
        # Inherited from the owner; a device without one is standard.
        "access_level": access_level_of(person.access_level).value if person else AccessLevel.standard.value,
        "online": d.online and not d.blocked and not (person and person.blocked),
        "blocked": d.blocked or bool(person and person.blocked),
        "revoked": d.revoked,
        "current_ip": d.current_ip,
        "first_seen": iso(d.first_seen) if d.first_seen else None,
        "last_seen": iso(d.last_seen) if d.last_seen else None,
    }


def upsert_person(session: Session, contact: Contact) -> Person:
    p = session.get(Person, contact.uid)
    if not p:
        p = Person(contact_uid=contact.uid)
    p.display_name = contact.display_name
    p.phones_json = json.dumps(contact.phones)
    p.email = contact.emails[0] if contact.emails else None
    session.add(p)
    session.commit()
    session.refresh(p)
    return p


def tracked_phone(session: Session, person_uid: str) -> Device | None:
    return session.exec(
        select(Device).where(Device.person_uid == person_uid, Device.type == DeviceType.phone.value, Device.revoked == False)
    ).first()


class DeviceService:
    def __init__(self, bus: EventBus, access: AccessController):
        self.bus = bus
        self.access = access
        # Called as purger(session, person_uid) inside remove_person_if_orphaned's transaction, in list
        # order, before the person row is deleted; they delete the person's rows in other tables and must
        # not commit. A purger whose rows reference another purger's rows goes before it.
        self.person_purgers: list[Callable[[Session, str], None]] = []
        # Called as disqualifier(session, person_uid) when a person stops being elevated (demoted or
        # blocked), inside the transaction that saves the change; they must not commit.
        self.person_disqualifiers: list[Callable[[Session, str], object]] = []
        # Called as retirer(session, mac) when a device is revoked, blocked, removed or given to another
        # person, inside the transaction that saves the change; they must not commit.
        self.device_retirers: list[Callable[[Session, str], None]] = []

    def _retire(self, session: Session, mac: str) -> None:
        for retire in self.device_retirers:
            retire(session, mac)

    def _disqualify(self, session: Session, person_uid: str) -> None:
        for disqualify in self.person_disqualifiers:
            disqualify(session, person_uid)

    async def register(
        self,
        session: Session,
        *,
        contact: Contact,
        mac: str,
        ip: str | None,
        device_type: DeviceType,
        nickname: str | None,
        user_agent: str | None,
        replace_phone: bool = False,
        actor: str = "guest",
        adopting_hand_block: bool = False,
    ) -> Registered | PhoneConflict:
        """`adopting_hand_block`: an admin adopts a MAC blocked by hand in OPNsense; `adopt` blocks the
        new device right after, so the hand block must not refuse the registration."""
        set_step("Check device ownership and save contact")
        owner = blocked_owner(session, mac)
        include_hand_blocks = not adopting_hand_block
        if device_is_blocked(session, mac, include_hand_blocks=include_hand_blocks):
            raise DeviceBlocked(mac, owner)
        person = upsert_person(session, contact)
        if person.blocked:
            raise PersonBlocked(person.contact_uid)

        demoted = None
        if device_type == DeviceType.phone:
            existing = tracked_phone(session, person.contact_uid)
            if existing and existing.mac != mac:
                if not replace_phone:
                    return PhoneConflict(existing)
                existing.type = DeviceType.other.value
                session.add(existing)
                demoted = existing
                audit(
                    session,
                    "phone_demoted",
                    actor=actor,
                    target=existing.mac,
                    detail={"person": person.contact_uid, "replaced_by": mac},
                    commit=False,
                )

        # Grant access first: if OPNsense fails, nothing is half-saved.
        set_step("Grant network access in OPNsense")
        await self.access.allow(mac)

        # A block can be saved while the network call is in flight. Read it in a fresh
        # session so a verified browser cannot reauthorize a newly blocked device/person.
        with session_scope() as check:
            blocked_device = device_is_blocked(check, mac, include_hand_blocks=include_hand_blocks)
            blocked_person = check.get(Person, contact.uid)
            person_blocked = bool(blocked_person and blocked_person.blocked)
        if blocked_device or person_blocked:
            await self.access.block(mac)
            if blocked_device:
                raise DeviceBlocked(mac)
            raise PersonBlocked(contact.uid)

        set_step("Save registered device")
        now = utcnow()
        device = session.exec(select(Device).where(Device.mac == mac)).first()
        is_new = device is None
        if is_new:
            device = Device(mac=mac, first_seen=now)
        previous_owner = device.person_uid
        if previous_owner and previous_owner != person.contact_uid:
            self._retire(session, mac)  # sessions created from this device end with the old owner
        device.person_uid = person.contact_uid
        device.type = device_type.value
        device.nickname = (nickname or "").strip()[:60] or device.nickname
        device.user_agent = (user_agent or "")[:300] or device.user_agent
        device.current_ip = ip or device.current_ip
        device.last_seen = now
        device.revoked = False
        device.revoked_at = None
        device.revoke_reason = None
        session.add(device)
        unknown = session.get(UnidentifiedDevice, mac)
        if unknown:
            session.delete(unknown)
        session.commit()
        session.refresh(device)

        set_step("Record registration and publish device event")
        audit(
            session,
            "device_registered",
            actor=actor,
            target=mac,
            detail={"person": person.contact_uid, "type": device.type, "ip": ip, "previous_owner": previous_owner, "new": is_new},
        )
        self.bus.publish(session, "new_device", device_payload(device, person))
        publish_deferred(self.bus, session)
        if demoted:
            session.refresh(demoted)
            self.bus.publish(session, "device_updated", device_payload(demoted, person))
        return Registered(device, demoted)

    async def revoke_device(
        self,
        session: Session,
        device: Device,
        *,
        actor: str,
        reason: str = "revoked",
        publish: bool = True,
        remove_orphan: bool = True,
    ) -> Device:
        """Revoke one device. If it was the owner's last active device, the owner is removed too
        (unless they are blocked: the block has to survive so they can't sign in again)."""
        set_step("Revoke network access in OPNsense")
        await self.access.remove(device.mac)
        set_step("Save revoked device")
        device.revoked = True
        device.revoked_at = utcnow()
        device.revoke_reason = reason
        device.online = False
        session.add(device)
        self._retire(session, device.mac)
        session.commit()
        publish_deferred(self.bus, session)
        session.refresh(device)
        audit(session, "device_revoked", actor=actor, target=device.mac, detail={"reason": reason})
        if publish:
            person = session.get(Person, device.person_uid) if device.person_uid else None
            self.bus.publish(session, "device_revoked", device_payload(device, person))
        if remove_orphan and device.person_uid:
            self.remove_person_if_orphaned(session, device.person_uid, actor=actor)
        return device

    @staticmethod
    def _orphaned(session: Session, person_uid: str, *, fresh: bool = False) -> bool:
        """The person exists, is not blocked and has no active (or blocked) device left."""
        options = {"populate_existing": True} if fresh else {}
        person = session.get(Person, person_uid, **options)
        if person is None or person.blocked:
            return False
        devices = session.exec(select(Device).where(Device.person_uid == person_uid).execution_options(**options)).all()
        return not any(not d.revoked or d.blocked for d in devices)

    def remove_person_if_orphaned(self, session: Session, person_uid: str, *, actor: str) -> bool:
        """Delete a person who has no active devices left, along with their revoked device rows.
        The audit log keeps the history. Signing in again recreates them from CardDAV. Their passkey (and
        other person_purgers') rows go in the same write transaction."""
        if not self._orphaned(session, person_uid):
            return False  # read-only: no write lock taken
        with immediate(session, join=True):
            # Again under the write lock: a device may have been registered in between.
            if not self._orphaned(session, person_uid, fresh=True):
                return False
            person = session.get(Person, person_uid)
            devices = session.exec(select(Device).where(Device.person_uid == person_uid)).all()
            for purge in self.person_purgers:
                purge(session, person_uid)
            for d in devices:
                session.delete(d)
            session.delete(person)
            session.commit()
        publish_deferred(self.bus, session)
        audit(
            session,
            "person_removed",
            actor=actor,
            target=person_uid,
            detail={"name": person.display_name, "reason": "no devices left", "devices": [d.mac for d in devices]},
        )
        self.bus.publish(session, "person_removed", {"person_uid": person_uid, "name": person.display_name})
        return True

    async def delete_device(self, session: Session, device: Device, *, actor: str, reason: str) -> None:
        """Forget a device removed in OPNsense; keep blocked ownership as a login deny record."""
        person = session.get(Person, device.person_uid) if device.person_uid else None
        if device.blocked or (person and person.blocked):
            if not device.revoked:
                await self.revoke_device(session, device, actor=actor, reason=reason)
            return

        set_step("Remove remaining network access and disconnect device")
        await self.access.remove(device.mac)
        payload = {**device_payload(device, person), "revoked": True, "online": False, "deleted": True}
        person_uid = device.person_uid
        mac = device.mac
        set_step("Delete device removed from OPNsense")
        self._retire(session, mac)
        session.delete(device)
        session.flush()
        person_removed = self.remove_person_if_orphaned(session, person_uid, actor=actor) if person_uid else False
        went_away = bool(person and not person_removed and person.home and not tracked_phone(session, person_uid))
        if went_away:
            person.home = False
            person.home_changed_at = utcnow()
            session.add(person)
        session.commit()
        publish_deferred(self.bus, session)
        audit(session, "device_removed", actor=actor, target=mac, detail={"person": person_uid, "reason": reason})
        # Existing consumers refresh their snapshot on device_revoked; deleted distinguishes removal.
        self.bus.publish(session, "device_revoked", payload)
        if went_away:
            self.bus.publish(
                session, "person_away", {"person_uid": person_uid, "name": person.display_name, "home": False, "device_mac": None}
            )

    async def revoke_person(self, session: Session, person: Person, *, actor: str) -> list[Device]:
        """Persist the block before network calls, so an outage cannot erase the decision."""
        devices = session.exec(select(Device).where(Device.person_uid == person.contact_uid)).all()
        person.blocked = True
        person.blocked_at = utcnow()
        person.home = False
        person.home_changed_at = utcnow()
        for device in devices:
            device.revoked = True
            device.revoked_at = utcnow()
            device.revoke_reason = "person blocked"
            device.online = False
            session.add(device)
            self._retire(session, device.mac)
        session.add(person)
        session.flush()  # the hooks join this transaction; the commit below is the only one
        self._disqualify(session, person.contact_uid)
        session.commit()
        publish_deferred(self.bus, session)
        audit(session, "person_revoked", actor=actor, target=person.contact_uid, detail={"devices": [d.mac for d in devices]})
        self.bus.publish(
            session,
            "person_revoked",
            {"person_uid": person.contact_uid, "name": person.display_name, "devices": [d.mac for d in devices], "blocked": True},
        )
        for device in devices:
            self.bus.publish(session, "device_revoked", device_payload(device, person))
        set_step("Enforce person block in OPNsense")
        await self.access.block(*(d.mac for d in devices))
        return list(devices)

    def set_access_level(self, session: Session, person: Person, level: AccessLevel, *, actor: str) -> AccessLevel | None:
        """Grant or revoke elevated access. Applies to all of the person's devices at their next ForwardAuth
        check; nothing is written to OPNsense. Returns the previous level, or None if it was already set."""
        session.refresh(person)
        previous = access_level_of(person.access_level)
        if previous == level and person.access_level == level.value:
            return None
        person.access_level = level.value
        session.add(person)
        if previous.satisfies(AccessLevel.elevated) and not level.satisfies(AccessLevel.elevated):
            session.flush()  # the hooks join this transaction; the commit below is the only one
            self._disqualify(session, person.contact_uid)
        session.commit()
        publish_deferred(self.bus, session)
        audit(
            session,
            "access_level_changed",
            actor=actor,
            target=person.contact_uid,
            detail={"person": person.contact_uid, "name": person.display_name, "previous": previous.value, "new": level.value},
        )
        self.bus.publish(
            session,
            "person_access_changed",
            {
                "person_uid": person.contact_uid,
                "name": person.display_name,
                "access_level": level.value,
                "previous_access_level": previous.value,
            },
        )
        return previous

    async def unblock_person(self, session: Session, person: Person, *, actor: str) -> None:
        person.blocked = False
        person.blocked_at = None
        session.add(person)
        session.commit()
        audit(session, "person_unblocked", actor=actor, target=person.contact_uid)
        self.bus.publish(session, "person_unblocked", {"person_uid": person.contact_uid, "name": person.display_name})
        devices = session.exec(select(Device).where(Device.person_uid == person.contact_uid, Device.blocked == False)).all()
        set_step("Remove person block from OPNsense")
        await self.access.unblock(*(device.mac for device in devices))

    async def block_device(self, session: Session, device: Device, *, actor: str) -> None:
        device.blocked = True
        device.revoked = True
        device.revoked_at = utcnow()
        device.revoke_reason = "device blocked"
        device.online = False
        person = session.get(Person, device.person_uid) if device.person_uid else None
        session.add(device)
        session.flush()
        if person and not tracked_phone(session, person.contact_uid):
            person.home = False
            person.home_changed_at = utcnow()
            session.add(person)
        self._retire(session, device.mac)
        session.commit()
        publish_deferred(self.bus, session)
        audit(session, "device_blocked", actor=actor, target=device.mac)
        self.bus.publish(session, "device_revoked", device_payload(device, person))
        set_step("Enforce device block in OPNsense")
        await self.access.block(device.mac)

    async def unblock_device(self, session: Session, device: Device, *, actor: str) -> None:
        device.blocked = False
        session.add(device)
        session.commit()
        person = session.get(Person, device.person_uid) if device.person_uid else None
        audit(session, "device_unblocked", actor=actor, target=device.mac)
        self.bus.publish(session, "device_updated", device_payload(device, person))
        if not (person and person.blocked):
            set_step("Remove device block from OPNsense")
            await self.access.unblock(device.mac)

    async def adopt(
        self, session: Session, *, mac: str, contact: Contact, device_type: DeviceType, nickname: str | None, actor: str
    ) -> Registered:
        """Assign an unidentified MAC to a person. Admin action: a phone replaces the old one.
        A MAC blocked by hand in OPNsense stays blocked once it has an owner."""
        unknown = session.get(UnidentifiedDevice, mac)
        was_blocked = bool(unknown and has_blocked_source(unknown))
        result = await self.register(
            session,
            contact=contact,
            mac=mac,
            ip=None,
            device_type=device_type,
            nickname=nickname,
            user_agent=None,
            replace_phone=True,
            actor=actor,
            adopting_hand_block=was_blocked,
        )
        assert isinstance(result, Registered)
        audit(session, "device_adopted", actor=actor, target=mac, detail={"person": contact.uid})
        if was_blocked:
            await self.block_device(session, result.device, actor=actor)
        return result

    async def remove_unidentified(self, session: Session, mac: str, *, actor: str) -> None:
        set_step("Remove unidentified device access in OPNsense")
        await self.access.remove(mac)
        row = session.get(UnidentifiedDevice, mac)
        if row and has_blocked_source(row):
            set_step("Remove unidentified device from the blocked alias")
            await self.access.unblock(mac)
        set_step("Remove unidentified device from the database")
        # The reconciler may have forgotten the row while the OPNsense calls ran.
        session.exec(delete(UnidentifiedDevice).where(UnidentifiedDevice.mac == mac))
        session.commit()
        audit(session, "unidentified_removed", actor=actor, target=mac)
