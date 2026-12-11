"""Read models shared by the admin UI and the REST API."""

from __future__ import annotations

import asyncio
import json
from collections.abc import AsyncIterator
from datetime import timedelta

from fastapi import Request
from sqlmodel import Session, col, select

from .approvals import request_payload
from .db import session_scope
from .devices import device_payload
from .models import (
    AccessLevel,
    ApprovalRequest,
    ApprovalStatus,
    Device,
    DeviceType,
    Event,
    PasskeyCredential,
    PasskeyStatus,
    Person,
    UnidentifiedDevice,
    access_level_of,
    iso,
    utcnow,
)


def people_view(session: Session, include_blocked: bool = True, access_level: AccessLevel | None = None) -> list[dict]:
    devices = session.exec(select(Device)).all()
    by_person: dict[str, list[Device]] = {}
    for d in devices:
        if d.person_uid:
            by_person.setdefault(d.person_uid, []).append(d)
    out = []
    for p in session.exec(select(Person).order_by(Person.display_name)).all():
        ds = by_person.get(p.contact_uid, [])
        if not include_blocked and (p.blocked or not any(not d.revoked and not d.blocked for d in ds)):
            continue
        level = access_level_of(p.access_level)
        if access_level is not None and level != access_level:
            continue
        phone = next((d for d in ds if d.type == DeviceType.phone.value and not d.revoked and not d.blocked), None)
        out.append(
            {
                "person_uid": p.contact_uid,
                "name": p.display_name,
                "phones": p.phones,
                "email": p.email,
                "blocked": p.blocked,
                "access_level": level.value,
                "home": p.home and not p.blocked and phone is not None,
                "home_changed_at": iso(p.home_changed_at) if p.home_changed_at else None,
                "tracked_device_mac": phone.mac if phone else None,
                "tracked_device_id": phone.id if phone else None,
                "devices": [
                    device_payload(d, p)
                    for d in sorted(ds, key=lambda d: (d.revoked, d.type != "phone", d.label))
                    if include_blocked or (not d.blocked and not d.revoked)
                ],
            }
        )
    return out


def devices_view(session: Session, include_revoked: bool = True) -> list[dict]:
    people = {p.contact_uid: p for p in session.exec(select(Person)).all()}
    q = select(Device).order_by(col(Device.revoked), col(Device.last_seen).desc())
    if not include_revoked:
        q = q.where(Device.revoked == False)
    return [
        device_payload(d, people.get(d.person_uid))
        for d in session.exec(q).all()
        if include_revoked or (not d.blocked and not (people.get(d.person_uid) and people[d.person_uid].blocked))
    ]


def unidentified_view(session: Session) -> list[dict]:
    return [
        {
            "mac": u.mac,
            "ip": u.ip,
            "sources": u.sources.split(",") if u.sources else [],
            "session_id": u.session_id,
            "first_seen": iso(u.first_seen),
            "last_seen": iso(u.last_seen),
        }
        for u in session.exec(select(UnidentifiedDevice).order_by(col(UnidentifiedDevice.first_seen).desc())).all()
    ]


def approvals_view(session: Session, status: str | None = "pending") -> list[dict]:
    q = select(ApprovalRequest).order_by(col(ApprovalRequest.created_at).desc()).limit(200)
    if status:
        q = q.where(ApprovalRequest.status == status)
    return [request_payload(r) for r in session.exec(q).all()]


def passkey_view(session: Session, passkeys, cred: PasskeyCredential) -> dict:
    """A passkey request as the API and Home Assistant see it. Deliberately without the confirm code, the
    WebAuthn credential id and the public key."""
    person = session.get(Person, cred.person_uid)
    return {
        "id": cred.id,
        "person_uid": cred.person_uid,
        "person_name": person.display_name if person else "",
        "credential_name": cred.name,
        "kind": cred.kind,
        "status": cred.status,
        "created_at": iso(cred.created_at),
        "expires_at": iso(cred.expires_at) if cred.expires_at else None,
        "admin_url": passkeys.admin_url(cred.id),
    }


def pending_passkeys(session: Session) -> list[PasskeyCredential]:
    """Requests waiting for an admin: pending and not past their deadline, oldest first."""
    return list(
        session.exec(
            select(PasskeyCredential)
            .where(PasskeyCredential.status == PasskeyStatus.pending.value, col(PasskeyCredential.expires_at) > utcnow())
            .order_by(col(PasskeyCredential.created_at))
        ).all()
    )


def passkeys_view(session: Session, passkeys, status: str = "pending") -> list[dict]:
    if status == PasskeyStatus.pending.value:
        rows = pending_passkeys(session)
    else:
        rows = list(
            session.exec(
                select(PasskeyCredential)
                .where(PasskeyCredential.status == status)
                .order_by(col(PasskeyCredential.created_at).desc())
                .limit(200)
            ).all()
        )
    return [passkey_view(session, passkeys, c) for c in rows]


KIND_TEXT = {
    "first": "This person's first passkey.",
    "additional": "An additional passkey; they already have an approved one.",
    "replacement": "A replacement: their earlier passkeys were reset or lost.",
}


def review_view(session: Session, st, cred: PasskeyCredential) -> dict:
    """What the admin needs to see before deciding on a request (design 12.1 and 12.2)."""
    person = session.get(Person, cred.person_uid)
    device = session.exec(select(Device).where(Device.mac == cred.request_mac)).first() if cred.request_mac else None
    own = device is not None and device.person_uid == cred.person_uid
    first_seen = cred.request_device_first_seen
    recent = first_seen is not None and cred.created_at - first_seen < timedelta(seconds=st.passkey_new_device_warning_seconds)
    return {
        "cred": cred,
        "person": person,
        "device": device,
        "own_device": own,
        "tracked_phone": own and device.type == "phone" and not device.revoked and not device.blocked,
        "first_seen": first_seen,
        "new_device": recent,
        "warning_hours": max(1, st.passkey_new_device_warning_seconds // 3600),
        "kind_text": KIND_TEXT.get(cred.kind, ""),
        "pending": cred.status == PasskeyStatus.pending.value,
        "open": cred.status == PasskeyStatus.pending.value and cred.expires_at is not None and cred.expires_at > utcnow(),
    }


def dashboard_requests(session: Session, st) -> list[dict]:
    """The pending passkey requests for the dashboard block."""
    return [review_view(session, st, c) for c in pending_passkeys(session)]


def status_view(session: Session) -> dict:
    people = session.exec(select(Person)).all()
    blocked_people = {person.contact_uid for person in people if person.blocked}
    devices = [
        d
        for d in session.exec(select(Device).where(Device.revoked == False, Device.blocked == False)).all()
        if d.person_uid not in blocked_people
    ]
    active_people = {d.person_uid for d in devices}
    return {
        "guests_home": sum(1 for p in people if p.home and not p.blocked and p.contact_uid in active_people),
        "guests_home_names": sorted(
            p.display_name for p in people if p.home and not p.blocked and p.contact_uid in active_people
        ),
        "people": sum(1 for person in people if not person.blocked and person.contact_uid in active_people),
        "devices": len(devices),
        "devices_online": sum(1 for d in devices if d.online),
        "unidentified": len(session.exec(select(UnidentifiedDevice)).all()),
        "pending_approvals": len(
            session.exec(select(ApprovalRequest).where(ApprovalRequest.status == ApprovalStatus.pending.value)).all()
        ),
    }


def _frame(ev: dict) -> str:
    return f"id: {ev['id']}\nevent: {ev['type']}\ndata: {json.dumps(ev)}\n\n"


async def sse_stream(request: Request, last_event_id: str | None) -> AsyncIterator[str]:
    bus = request.app.state.services.bus
    q = bus.subscribe()
    try:
        yield "retry: 5000\n\n"
        last = int(last_event_id) if last_event_id and last_event_id.isdigit() else None
        if last is not None:
            with session_scope() as s:
                for e in s.exec(select(Event).where(Event.id > last).order_by(col(Event.id)).limit(500)).all():
                    last = e.id
                    yield _frame(e.as_dict())
        while True:
            if await request.is_disconnected():
                break
            try:
                ev = await asyncio.wait_for(q.get(), timeout=15)
            except TimeoutError:
                yield ": ping\n\n"
                continue
            if last is not None and ev["id"] <= last:
                continue
            yield _frame(ev)
    finally:
        bus.unsubscribe(q)
