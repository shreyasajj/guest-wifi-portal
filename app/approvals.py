"""Approval-request state machine.

pending ──approve──────────▶ approved          (birthday: BDAY written to CardDAV;
        │                                        new_contact: a contact is created in CardDAV)
        ├─approve_no_save──▶ approved_no_save  (birthday only; CardDAV untouched)
        ├─deny─────────────▶ denied
        └─expires_at passed▶ expired

The first decision wins: transitions use `UPDATE ... WHERE status='pending'`. A new_contact approval
whose contact can't be created goes back to pending (`UPDATE ... WHERE status='approved'`), because
the guest can't be let in without a contact.

Auto-approve: while it is on, new requests of the kinds in scope are approved as they arrive.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import date, datetime, timedelta

from sqlalchemy import update
from sqlmodel import Session, col, select

from .carddav import CardDAVClient, CardDAVError
from .diagnostics import record_failure, set_step
from .events import EventBus, audit
from .matching import Contact, mask_phone
from .models import ApprovalKind, ApprovalRequest, ApprovalStatus, DecidedBy, Setting, iso, utcnow

DECISIONS = {
    "approve": ApprovalStatus.approved,
    "approve_no_save": ApprovalStatus.approved_no_save,
    "deny": ApprovalStatus.denied,
}


class Cooldown(Exception):
    def __init__(self, retry_after: int):
        super().__init__(f"retry in {retry_after}s")
        self.retry_after = retry_after


class AlreadyResolved(Exception):
    def __init__(self, status: str):
        super().__init__(f"request already {status}")
        self.status = status


class NotFound(Exception):
    pass


class ContactChoiceRequired(Exception):
    """Admin UI approve with several matched contacts must name one."""


class ContactCreateFailed(Exception):
    """Approving a new_contact request failed to add the contact; the request is pending again."""

    def __init__(self, reference: str):
        super().__init__(f"contact not created (error reference {reference})")
        self.reference = reference


@dataclass
class ResolveResult:
    request: ApprovalRequest
    birthday_saved: bool = False
    contact_created: bool = False
    note: str | None = None
    error: str | None = None


ALL_KINDS = [k.value for k in ApprovalKind]
AUTO_UNTIL = "auto_approve_until"
AUTO_KINDS = "auto_approve_kinds"
ALREADY_IN_CONTACTS = (
    "This number was already in your contacts when the request was approved; no contact was created. "
    "Check that the right person was let in."
)


def entered_name(req: ApprovalRequest) -> str | None:
    if not (req.entered_first_name or req.entered_last_name):
        return None
    return f"{req.entered_first_name or ''} {req.entered_last_name or ''}".strip()


def request_payload(req: ApprovalRequest) -> dict:
    return {
        "request_id": req.id,
        "kind": req.kind,
        "status": req.status,
        "contact_name": req.contact_name,
        "contact_uids": req.contact_uids,
        "entered_birthday": req.entered_birthday,
        "entered_phone": req.entered_phone,
        "entered_name": entered_name(req),
        "mac": req.mac,
        "client_ip": req.client_ip,
        "user_agent": req.user_agent,
        "created_at": iso(req.created_at),
        "expires_at": iso(req.expires_at),
        "decided_by": req.decided_by,
        "chosen_contact_uid": req.chosen_contact_uid,
        "note": req.note,
        "error": req.error,
    }


class ApprovalService:
    def __init__(
        self,
        bus: EventBus,
        carddav: CardDAVClient | None,
        *,
        ttl_seconds: int = 600,
        cooldown_seconds: int = 20,
        auto_approve_max_hours: int = 720,
    ):
        self.bus = bus
        self.carddav = carddav
        self.ttl = ttl_seconds
        self.cooldown = cooldown_seconds
        self.auto_approve_max_seconds = auto_approve_max_hours * 3600

    # ---------------------------------------------------------------- create
    def _open(self, session: Session, mac: str, now: datetime, req: ApprovalRequest) -> tuple[ApprovalRequest, bool]:
        """Reuse a pending request for the MAC, enforce the cooldown, else save req."""
        self.expire_due(session, now=now)

        pending = session.exec(
            select(ApprovalRequest)
            .where(ApprovalRequest.mac == mac, ApprovalRequest.status == ApprovalStatus.pending.value)
            .order_by(col(ApprovalRequest.created_at).desc())
        ).first()
        if pending:
            return pending, False

        last = session.exec(
            select(ApprovalRequest).where(ApprovalRequest.mac == mac).order_by(col(ApprovalRequest.created_at).desc())
        ).first()
        if last:
            elapsed = (now - last.created_at).total_seconds()
            if elapsed < self.cooldown:
                raise Cooldown(int(self.cooldown - elapsed + 0.999))

        req.created_at = now
        req.expires_at = now + timedelta(seconds=self.ttl)
        session.add(req)
        session.commit()
        session.refresh(req)
        detail = {
            "kind": req.kind,
            "contacts": req.contact_uids,
            "mac": mac,
            "ip": req.client_ip,
            "birthday": req.entered_birthday,
        }
        if req.kind == ApprovalKind.new_contact.value:
            detail.update(name=req.contact_name, phone=mask_phone(req.entered_phone))
        audit(session, "approval_requested", target=req.id, detail=detail)
        return req, True

    def announce(self, session: Session, req: ApprovalRequest) -> None:
        """Tell the admin page and Home Assistant (which notifies your phone) that someone is waiting."""
        self.bus.publish(session, "approval_requested", request_payload(req))

    def request(
        self,
        session: Session,
        *,
        contacts: list[Contact],
        entered_birthday: date,
        ip: str,
        mac: str,
        user_agent: str | None,
        now: datetime | None = None,
        announce: bool = True,
    ) -> tuple[ApprovalRequest, bool]:
        """A contact without a birthday. Return (request, created). Reuses a pending request for the MAC;
        enforces the cooldown. announce=False leaves approval_requested to settle()."""
        names = []
        for c in contacts:
            if c.display_name not in names:
                names.append(c.display_name)
        req = ApprovalRequest(
            kind=ApprovalKind.birthday.value,
            contact_uids_json=json.dumps([c.uid for c in contacts]),
            contact_name=" / ".join(names),
            entered_birthday=entered_birthday.isoformat(),
            client_ip=ip,
            mac=mac,
            user_agent=(user_agent or "")[:300],
            expires_at=utcnow(),
        )
        req, created = self._open(session, mac, now or utcnow(), req)
        if created and announce:
            self.announce(session, req)
        return req, created

    def request_new_contact(
        self,
        session: Session,
        *,
        first_name: str,
        last_name: str,
        phone: str,
        entered_birthday: date,
        ip: str,
        mac: str,
        user_agent: str | None,
        now: datetime | None = None,
        announce: bool = True,
    ) -> tuple[ApprovalRequest, bool]:
        """A number that isn't in the contacts. Same reuse and cooldown rules as request()."""
        req = ApprovalRequest(
            kind=ApprovalKind.new_contact.value,
            contact_uids_json="[]",
            contact_name=f"{first_name} {last_name}",
            entered_birthday=entered_birthday.isoformat(),
            entered_phone=phone,
            entered_first_name=first_name,
            entered_last_name=last_name,
            client_ip=ip,
            mac=mac,
            user_agent=(user_agent or "")[:300],
            expires_at=utcnow(),
        )
        req, created = self._open(session, mac, now or utcnow(), req)
        if created and announce:
            self.announce(session, req)
        return req, created

    async def settle(self, session: Session, req: ApprovalRequest, created: bool, now: datetime | None = None) -> bool:
        """After request(..., announce=False): approve a new request right away when auto-approve covers it,
        else announce it. True when the request is now approved."""
        if not created:
            return False
        state = self.auto_approve_state(session, now)
        if state["active"] and req.kind in state["kinds"]:
            try:
                await self.resolve(session, req.id, "approve", by=DecidedBy.auto_approve, now=now)
                return True
            except ContactCreateFailed:
                session.refresh(req)  # pending again: fall back to asking you
        self.announce(session, req)
        return False

    # --------------------------------------------------------------- resolve
    def _transition(
        self, session: Session, req_id: str, status: ApprovalStatus, by: str, contact_uid: str | None, now: datetime
    ) -> bool:
        res = session.execute(
            update(ApprovalRequest)
            .where(col(ApprovalRequest.id) == req_id, col(ApprovalRequest.status) == ApprovalStatus.pending.value)
            .values(status=status.value, decided_by=by, decided_at=now, chosen_contact_uid=contact_uid)
        )
        session.commit()
        return res.rowcount == 1

    async def resolve(
        self,
        session: Session,
        req_id: str,
        decision: str,
        *,
        by: DecidedBy,
        contact_uid: str | None = None,
        actor: str | None = None,
        now: datetime | None = None,
    ) -> ResolveResult:
        now = now or utcnow()
        if decision not in DECISIONS:
            raise ValueError(f"unknown decision {decision}")
        req = session.get(ApprovalRequest, req_id)
        if not req:
            raise NotFound(req_id)
        if req.status == ApprovalStatus.pending.value and req.expires_at <= now:
            self.expire_due(session, now=now)
            session.refresh(req)
        if req.status != ApprovalStatus.pending.value:
            raise AlreadyResolved(req.status)

        status = DECISIONS[decision]
        uids = req.contact_uids
        note = None
        new_contact = req.kind == ApprovalKind.new_contact.value
        if contact_uid and contact_uid not in uids:
            raise ValueError("contact_uid is not one of the matched contacts")
        if new_contact:
            if status == ApprovalStatus.approved_no_save:
                raise ValueError("a new contact can only be approved (and added) or denied")
        elif status != ApprovalStatus.denied and not contact_uid:
            if len(uids) == 1:
                contact_uid = uids[0]
            elif status == ApprovalStatus.approved and by == DecidedBy.admin_ui:
                raise ContactChoiceRequired()
            else:
                contact_uid = uids[0]
                if status == ApprovalStatus.approved:
                    note = (
                        f"Several contacts matched ({len(uids)}); birthday written to the first one "
                        f"({contact_uid}). Verify which contact was updated."
                    )

        if not self._transition(session, req_id, status, by.value, contact_uid, now):
            session.refresh(req)
            raise AlreadyResolved(req.status)

        session.refresh(req)
        result = ResolveResult(request=req, note=note)
        actor = actor or by.value

        if new_contact and status == ApprovalStatus.approved:
            contact_uid, note = await self._add_contact(session, req, actor, now)
            result.contact_created = note is None
            result.note = note
        elif status == ApprovalStatus.approved:
            set_step("Save approved birthday to Nextcloud")
            try:
                if not self.carddav:
                    raise CardDAVError("CardDAV not configured")
                await self.carddav.write_birthday(contact_uid, date.fromisoformat(req.entered_birthday))
                result.birthday_saved = True
                audit(
                    session,
                    "carddav_write",
                    actor=actor,
                    target=contact_uid,
                    detail={"request": req.id, "bday": req.entered_birthday},
                    needs_review=bool(note),
                )
            except CardDAVError as exc:
                reference = record_failure(exc, operation="Approve guest access", step="Save approved birthday to Nextcloud")
                result.error = (
                    f"Access granted, but saving the birthday to Nextcloud failed. Error reference: {reference}. See Errors."
                )
                audit(
                    session,
                    "carddav_write_failed",
                    actor=actor,
                    target=contact_uid,
                    detail={"request": req.id, "error_reference": reference},
                    needs_review=True,
                )

        if note or result.error or new_contact:
            req.note = note
            req.error = result.error
            req.chosen_contact_uid = contact_uid
            session.add(req)
            session.commit()
            session.refresh(req)

        audit(
            session,
            f"approval_{status.value}",
            actor=actor,
            target=req.id,
            detail={"contact_uid": contact_uid, "mac": req.mac, "decided_by": by.value, "note": note},
            needs_review=bool(note),
        )
        self.bus.publish(session, "approval_resolved", request_payload(req))
        return result

    async def _add_contact(self, session: Session, req: ApprovalRequest, actor: str, now: datetime) -> tuple[str, str | None]:
        """Add the approved guest to the address book. Returns (contact uid, note). If the number is in the
        contacts by now, that contact is used and nothing is created. On failure the request goes back to
        pending and ContactCreateFailed is raised."""
        step = "Add the guest to your Nextcloud contacts"
        set_step(step)
        try:
            if not self.carddav:
                raise CardDAVError("CardDAV not configured")
            existing = [c for c in await self.carddav.contacts(force=True) if req.entered_phone in c.phones]
            if existing:
                return existing[0].uid, ALREADY_IN_CONTACTS
            uid = await self.carddav.create_contact(
                req.entered_first_name or "",
                req.entered_last_name or "",
                req.entered_phone or "",
                date.fromisoformat(req.entered_birthday),
            )
        except CardDAVError as exc:
            reference = record_failure(exc, operation="Approve guest access", step=step)
            session.execute(
                update(ApprovalRequest)
                .where(col(ApprovalRequest.id) == req.id, col(ApprovalRequest.status) == ApprovalStatus.approved.value)
                .values(status=ApprovalStatus.pending.value, decided_by=None, decided_at=None, chosen_contact_uid=None)
            )
            session.commit()
            session.refresh(req)
            audit(
                session,
                "carddav_contact_create_failed",
                actor=actor,
                target=req.id,
                detail={"request": req.id, "error_reference": reference, "mac": req.mac},
                needs_review=True,
            )
            raise ContactCreateFailed(reference) from exc
        audit(
            session,
            "carddav_contact_created",
            actor=actor,
            target=uid,
            detail={"request": req.id, "name": req.contact_name, "phone": mask_phone(req.entered_phone)},
        )
        return uid, None

    # ----------------------------------------------------------- auto-approve
    def auto_approve_state(self, session: Session, now: datetime | None = None) -> dict:
        """{"active", "until", "kinds"}. A window that has run out counts as off; no worker is needed."""
        now = now or utcnow()
        until_row = session.get(Setting, AUTO_UNTIL)
        kinds_row = session.get(Setting, AUTO_KINDS)
        kinds = json.loads(kinds_row.value) if kinds_row and kinds_row.value else list(ALL_KINDS)
        until = datetime.fromisoformat(until_row.value) if until_row and until_row.value else None
        active = until is not None and until > now
        return {"active": active, "until": iso(until) if active else None, "kinds": kinds}

    def _put_setting(self, session: Session, key: str, value: str) -> None:
        row = session.get(Setting, key) or Setting(key=key)
        row.value = value
        session.add(row)

    async def set_auto_approve(
        self, session: Session, *, seconds: int, kinds: list[str] | None, actor: str, now: datetime | None = None
    ) -> tuple[dict, int]:
        """Turn auto-approve on (or replace its window and scope) and approve the requests already waiting
        that it covers. Returns (state, number approved). ValueError for a bad duration or scope."""
        now = now or utcnow()
        if seconds <= 0 or seconds > self.auto_approve_max_seconds:
            raise ValueError(f"duration must be between 1 second and {self.auto_approve_max_seconds // 3600} hours")
        chosen = set(ALL_KINDS if kinds is None else kinds)
        if not chosen or not chosen <= set(ALL_KINDS):
            raise ValueError("kinds must be one or more of " + ", ".join(ALL_KINDS))
        scope = [k for k in ALL_KINDS if k in chosen]
        until = now + timedelta(seconds=seconds)
        self._put_setting(session, AUTO_UNTIL, iso(until))
        self._put_setting(session, AUTO_KINDS, json.dumps(scope))
        session.commit()
        state = self.auto_approve_state(session, now)
        audit(session, "auto_approve_enabled", actor=actor, detail={"until": state["until"], "kinds": scope})
        self.bus.publish(session, "auto_approve_changed", state)

        approved = 0
        waiting = session.exec(
            select(ApprovalRequest)
            .where(ApprovalRequest.status == ApprovalStatus.pending.value, col(ApprovalRequest.kind).in_(scope))
            .order_by(col(ApprovalRequest.created_at))
        ).all()
        for req in waiting:
            try:
                await self.resolve(session, req.id, "approve", by=DecidedBy.auto_approve, now=now)
                approved += 1
            except (AlreadyResolved, ContactCreateFailed):
                continue  # decided meanwhile or expired; or still waiting, with the error recorded
        return state, approved

    def clear_auto_approve(self, session: Session, *, actor: str, now: datetime | None = None) -> dict:
        """Turn auto-approve off. The scope is kept for next time."""
        was_on = self.auto_approve_state(session, now)["active"]
        self._put_setting(session, AUTO_UNTIL, "")
        session.commit()
        state = self.auto_approve_state(session, now)
        if was_on:
            audit(session, "auto_approve_disabled", actor=actor, detail={"kinds": state["kinds"]})
            self.bus.publish(session, "auto_approve_changed", state)
        return state

    # ---------------------------------------------------------------- expiry
    def expire_due(self, session: Session, now: datetime | None = None) -> list[ApprovalRequest]:
        now = now or utcnow()
        due = session.exec(
            select(ApprovalRequest).where(
                ApprovalRequest.status == ApprovalStatus.pending.value, ApprovalRequest.expires_at <= now
            )
        ).all()
        expired = []
        for req in due:
            if self._transition(session, req.id, ApprovalStatus.expired, DecidedBy.system.value, None, now):
                session.refresh(req)
                expired.append(req)
                audit(session, "approval_expired", target=req.id, detail={"mac": req.mac})
                self.bus.publish(session, "approval_resolved", request_payload(req))
        return expired
