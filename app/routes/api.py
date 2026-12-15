"""REST API for Home Assistant (bearer token) + SSE event stream."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import StreamingResponse
from pydantic import BaseModel
from sqlmodel import Session, col, select

from ..approvals import AlreadyResolved, ContactCreateFailed, NotFound, request_payload
from ..db import get_session
from ..devices import device_payload
from ..diagnostics import record_failure
from ..macs import normalize_mac
from ..models import (
    AccessLevel,
    ApprovalKind,
    ApprovalRequest,
    AuditLog,
    DecidedBy,
    Device,
    PasskeyStatus,
    Person,
    access_level_of,
    iso,
)
from ..opnsense import OPNsenseError
from ..security import require_access_admin_token, require_api_token, token_is_access_admin
from ..views import approvals_view, devices_view, passkeys_view, people_view, sse_stream, status_view, unidentified_view

router = APIRouter(prefix="/api", dependencies=[Depends(require_api_token)])


def _svc(request: Request):
    return request.app.state.services


class AccessBody(BaseModel):
    access_level: AccessLevel


class ApproveBody(BaseModel):
    save_birthday: bool = True
    contact_uid: str | None = None


class AutoApproveBody(BaseModel):
    seconds: int
    kinds: list[ApprovalKind] | None = None  # default: both kinds


def _decided_by(actor: str) -> DecidedBy:
    return DecidedBy.home_assistant if actor == "home_assistant" else DecidedBy.admin_ui


@router.get("/status")
def status(session: Session = Depends(get_session)):
    return status_view(session)


@router.get("/token")
def token_info(request: Request):
    """What the caller's token may do, so a client only offers what will work."""
    return {"can_change_access": token_is_access_admin(request)}


@router.get("/people")
def people(include_blocked: bool = False, access_level: AccessLevel | None = None, session: Session = Depends(get_session)):
    return people_view(session, include_blocked=include_blocked, access_level=access_level)


@router.get("/people/{uid}/access")
def get_access_level(uid: str, session: Session = Depends(get_session)):
    p = session.get(Person, uid)
    if not p:
        raise HTTPException(404, "person not found")
    return {"person_uid": uid, "access_level": access_level_of(p.access_level).value, "blocked": p.blocked}


@router.put("/people/{uid}/access")
def set_access_level(
    uid: str,
    body: AccessBody,
    request: Request,
    actor: str = Depends(require_access_admin_token),
    session: Session = Depends(get_session),
):
    p = session.get(Person, uid)
    if not p:
        raise HTTPException(404, "person not found")
    previous = _svc(request).devices.set_access_level(session, p, body.access_level, actor=actor)
    return {
        "person_uid": uid,
        "access_level": body.access_level.value,
        "previous_access_level": (previous or body.access_level).value,
        "changed": previous is not None,
        "blocked": p.blocked,
    }


@router.get("/devices")
def devices(include_revoked: bool = False, session: Session = Depends(get_session)):
    return devices_view(session, include_revoked)


@router.get("/unidentified")
def unidentified(session: Session = Depends(get_session)):
    return unidentified_view(session)


@router.get("/approvals")
def approvals(status: str | None = "pending", session: Session = Depends(get_session)):
    return approvals_view(session, status or None)


@router.get("/passkeys")
def passkeys(request: Request, status: PasskeyStatus = PasskeyStatus.pending, session: Session = Depends(get_session)):
    """Passkey requests, read-only. There is deliberately no endpoint that approves, denies, revokes or
    resets a passkey: that happens only in the admin UI. No confirm code, credential id or key is returned."""
    return passkeys_view(session, _svc(request).passkeys, status.value)


@router.get("/snapshot")
def snapshot(request: Request, session: Session = Depends(get_session)):
    """Everything Home Assistant needs in one call (used by the polling fallback)."""
    svc = _svc(request)
    return {
        "arrival_minimum_away_seconds": svc.settings.arrival_minimum_away_seconds,
        "status": status_view(session),
        "people": people_view(session, include_blocked=False),
        "devices": devices_view(session, include_revoked=False),
        "unidentified": unidentified_view(session),
        "approvals": approvals_view(session, "pending"),
        "passkeys": {"pending": passkeys_view(session, svc.passkeys, "pending")},
        "auto_approve": svc.approvals.auto_approve_state(session),
    }


@router.get("/auto-approve")
def get_auto_approve(request: Request, session: Session = Depends(get_session)):
    return _svc(request).approvals.auto_approve_state(session)


@router.put("/auto-approve")
async def put_auto_approve(
    body: AutoApproveBody, request: Request, actor: str = Depends(require_api_token), session: Session = Depends(get_session)
):
    kinds = [k.value for k in body.kinds] if body.kinds is not None else None
    try:
        state, _ = await _svc(request).approvals.set_auto_approve(session, seconds=body.seconds, kinds=kinds, actor=actor)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    return state


@router.delete("/auto-approve")
def delete_auto_approve(request: Request, actor: str = Depends(require_api_token), session: Session = Depends(get_session)):
    return _svc(request).approvals.clear_auto_approve(session, actor=actor)


async def _resolve(request, session, req_id, decision, actor, contact_uid=None):
    # API tokens decide as Home Assistant, which never has to pick a contact: with several matches the
    # birthday goes to the first one and the audit log flags it for review.
    try:
        res = await _svc(request).approvals.resolve(
            session, req_id, decision, by=_decided_by(actor), contact_uid=contact_uid, actor=actor
        )
    except NotFound:
        raise HTTPException(404, "request not found")
    except AlreadyResolved:
        session.expire_all()
        raise HTTPException(409, f"already {session.get(ApprovalRequest, req_id).status}")
    except ValueError:
        raise HTTPException(422, "invalid decision or contact_uid for this request")
    except ContactCreateFailed as exc:
        raise HTTPException(
            502,
            f"Couldn't add the guest to your contacts. Error reference: {exc.reference}. The request is still pending.",
            headers={"X-Error-Reference": exc.reference},
        ) from exc
    return {**request_payload(res.request), "birthday_saved": res.birthday_saved, "error": res.error, "note": res.note}


@router.post("/approvals/{req_id}/approve")
async def approve(
    req_id: str,
    request: Request,
    body: ApproveBody | None = None,
    actor: str = Depends(require_api_token),
    session: Session = Depends(get_session),
):
    body = body or ApproveBody()
    return await _resolve(
        request, session, req_id, "approve" if body.save_birthday else "approve_no_save", actor, body.contact_uid
    )


@router.post("/approvals/{req_id}/deny")
async def deny(req_id: str, request: Request, actor: str = Depends(require_api_token), session: Session = Depends(get_session)):
    return await _resolve(request, session, req_id, "deny", actor)


def _device(session: Session, ref: str) -> Device:
    d = session.get(Device, int(ref)) if ref.isdigit() else None
    if not d:
        mac = normalize_mac(ref)
        d = session.exec(select(Device).where(Device.mac == mac)).first() if mac else None
    if not d:
        raise HTTPException(404, "device not found")
    return d


@router.post("/devices/{ref}/revoke")
async def revoke_device(
    ref: str, request: Request, actor: str = Depends(require_api_token), session: Session = Depends(get_session)
):
    d = _device(session, ref)
    try:
        await _svc(request).devices.revoke_device(session, d, actor=actor)
    except OPNsenseError as exc:
        session.rollback()
        reference = record_failure(exc, request=request)
        raise HTTPException(
            502,
            f"OPNsense request failed. Error reference: {reference}. See admin Errors.",
            headers={"X-Error-Reference": reference},
        ) from exc
    return device_payload(d)


@router.post("/people/{uid}/revoke")
@router.post("/people/{uid}/block")
async def revoke_person(
    uid: str, request: Request, actor: str = Depends(require_api_token), session: Session = Depends(get_session)
):
    p = session.get(Person, uid)
    if not p:
        raise HTTPException(404, "person not found")
    try:
        devs = await _svc(request).devices.revoke_person(session, p, actor=actor)
    except OPNsenseError as exc:
        session.rollback()
        reference = record_failure(exc, request=request)
        raise HTTPException(
            502,
            f"OPNsense request failed. Error reference: {reference}. See admin Errors.",
            headers={"X-Error-Reference": reference},
        ) from exc
    return {
        "person_uid": uid,
        "revoked_devices": [d.mac for d in devs],
        "blocked": True,
        "network_setup_notice": _svc(request).access.blocking_notice,
    }


@router.post("/devices/{ref}/block")
async def block_device(
    ref: str, request: Request, actor: str = Depends(require_api_token), session: Session = Depends(get_session)
):
    device = _device(session, ref)
    await _svc(request).devices.block_device(session, device, actor=actor)
    return {**device_payload(device), "network_setup_notice": _svc(request).access.blocking_notice}


@router.post("/devices/{ref}/unblock")
async def unblock_device(
    ref: str, request: Request, actor: str = Depends(require_api_token), session: Session = Depends(get_session)
):
    device = _device(session, ref)
    await _svc(request).devices.unblock_device(session, device, actor=actor)
    person = session.get(Person, device.person_uid) if device.person_uid else None
    return device_payload(device, person)


@router.post("/people/{uid}/unblock")
async def unblock_person(
    uid: str, request: Request, actor: str = Depends(require_api_token), session: Session = Depends(get_session)
):
    p = session.get(Person, uid)
    if not p:
        raise HTTPException(404, "person not found")
    await _svc(request).devices.unblock_person(session, p, actor=actor)
    return {"person_uid": uid, "blocked": False}


@router.get("/audit")
def audit_log(limit: int = 100, session: Session = Depends(get_session)):
    rows = session.exec(select(AuditLog).order_by(col(AuditLog.at).desc()).limit(min(limit, 1000))).all()
    return [
        {
            "at": iso(r.at),
            "actor": r.actor,
            "action": r.action,
            "target": r.target,
            "detail": r.detail,
            "needs_review": r.needs_review,
        }
        for r in rows
    ]


@router.get("/events")
async def events(request: Request, since: str | None = None):
    return StreamingResponse(
        sse_stream(request, request.headers.get("last-event-id") or since),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"},
    )
