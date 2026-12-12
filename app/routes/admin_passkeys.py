"""Admin: passkey requests (approve, deny), a person's passkeys and application sessions, rename, revoke and
Reset Passkeys. Approving, denying, revoking and resetting a passkey is possible only here, behind the admin
sign-in; nothing under /api can do it."""

from __future__ import annotations

import time

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import HTMLResponse, RedirectResponse, Response
from sqlmodel import Session, col, or_, select

from ..db import get_session
from ..models import AuditLog, PasskeyCredential, PasskeyStatus, Person, ProtectedApp
from ..passkeys import PasskeyError
from ..security import csrf_protect, require_admin_network
from ..templating import templates
from ..views import review_view
from .admin import _flash, _page, _svc, login_url, require_admin

router = APIRouter(prefix="/admin", dependencies=[Depends(require_admin_network)])

# What the service refused, in words for the admin. The decision is never retried.
REFUSED = {
    "not_found": "That request no longer exists.",
    "person_ineligible": "This person is blocked or no longer has elevated access, so the request can't be approved.",
    "not_approved": "That passkey is no longer approved, so there is nothing to revoke.",
    "not_live": "That passkey was already decided and can't be renamed.",
    "invalid_name": "Give the passkey a name.",
}


def refused(exc: PasskeyError, session: Session, pk: str) -> HTMLResponse:
    """The service said no (expired, reset, lost a race, person no longer elevated). Show its reason."""
    if exc.reason == "not_pending":
        row = session.exec(select(PasskeyCredential.status).where(col(PasskeyCredential.id) == pk)).first()
        status = row or "removed"
        state = " It has expired." if status == PasskeyStatus.pending.value else f" It is {status}."
        return _flash(
            "warn", "That request can't be decided any more: it expired, was reset, or someone decided it first." + state
        )
    return _flash("warn", REFUSED.get(exc.reason, "The request was refused."))


def _credential(session: Session, pk: str) -> PasskeyCredential | None:
    return session.get(PasskeyCredential, pk, populate_existing=True)


# ----------------------------------------------------------- the request
@router.get("/passkeys/{pk}")
async def passkey_page(pk: str, request: Request, admin: dict = Depends(require_admin), session: Session = Depends(get_session)):
    cred = _credential(session, pk)
    ctx = review_view(session, _svc(request).settings, cred) if cred else {"cred": None}
    response = _page(request, "admin/passkey.html", admin, "dashboard", pk=pk, **ctx)
    response.status_code = 200 if cred else 404
    return response


@router.get("/passkeys/{pk}/card")
async def passkey_card(pk: str, request: Request, admin: dict = Depends(require_admin), session: Session = Depends(get_session)):
    cred = _credential(session, pk)
    ctx = review_view(session, _svc(request).settings, cred) if cred else {"cred": None}
    return templates.TemplateResponse(request, "admin/_passkey_card.html", {"admin": admin, "pk": pk, **ctx})


@router.post("/passkeys/{pk}/approve", dependencies=[Depends(csrf_protect)])
async def approve(pk: str, request: Request, admin: dict = Depends(require_admin), session: Session = Depends(get_session)):
    try:
        cred = _svc(request).passkeys.approve(session, pk, actor=admin["name"])
    except PasskeyError as exc:
        return refused(exc, session, pk)
    return _flash("ok", f"Approved {cred.name}. {_person_name(session, cred)} can now sign in to applications with it.")


@router.post("/passkeys/{pk}/deny", dependencies=[Depends(csrf_protect)])
async def deny(pk: str, request: Request, admin: dict = Depends(require_admin), session: Session = Depends(get_session)):
    try:
        cred = _svc(request).passkeys.deny(session, pk, actor=admin["name"])
    except PasskeyError as exc:
        return refused(exc, session, pk)
    return _flash("ok", f"Denied {cred.name} for {_person_name(session, cred)}.")


@router.post("/passkeys/{pk}/revoke", dependencies=[Depends(csrf_protect)])
async def revoke(pk: str, request: Request, admin: dict = Depends(require_admin), session: Session = Depends(get_session)):
    try:
        cred = _svc(request).passkeys.revoke(session, pk, actor=admin["name"], reason="revoked by admin")
    except PasskeyError as exc:
        return refused(exc, session, pk)
    return _flash("ok", f"Revoked {cred.name}. Its application sessions ended.")


@router.post("/passkeys/{pk}/rename", dependencies=[Depends(csrf_protect)])
async def rename(
    pk: str,
    request: Request,
    name: str = Form(""),
    admin: dict = Depends(require_admin),
    session: Session = Depends(get_session),
):
    try:
        cred = _svc(request).passkeys.rename(session, pk, name=name, actor=admin["name"])
    except PasskeyError as exc:
        return refused(exc, session, pk)
    return _flash("ok", f"Renamed to {cred.name}.")


def _person_name(session: Session, cred: PasskeyCredential) -> str:
    person = session.get(Person, cred.person_uid)
    return person.display_name if person else "The person"


# ----------------------------------------------------- a person's passkeys
def person_view(session: Session, request: Request, uid: str) -> dict | None:
    svc = _svc(request)
    person = session.get(Person, uid)
    if person is None:
        return None
    creds = list(
        session.exec(
            select(PasskeyCredential)
            .where(PasskeyCredential.person_uid == uid)
            .order_by(col(PasskeyCredential.created_at).desc())
        ).all()
    )
    ids = [c.id for c in creds]
    history = session.exec(
        select(AuditLog)
        .where(
            col(AuditLog.action).like("passkey%"),
            or_(col(AuditLog.target).in_(ids), col(AuditLog.target) == uid),
        )
        .order_by(col(AuditLog.id).desc())
        .limit(20)
    ).all()
    apps = {a.app_id: a for a in session.exec(select(ProtectedApp)).all()}
    names = {c.id: c.name for c in creds}
    return {
        "person": person,
        "state": svc.passkeys.state(session, uid).state,
        "enabled": svc.settings.passkeys_enabled,
        "creds": creds,
        "history": history,
        "sessions": svc.protected.sessions(session, person_uid=uid),
        "apps": apps,
        "cred_names": names,
        "reauth_seconds": svc.settings.admin_sensitive_reauth_seconds,
    }


@router.get("/people/{uid}/passkeys")
async def person_page(uid: str, request: Request, admin: dict = Depends(require_admin), session: Session = Depends(get_session)):
    ctx = person_view(session, request, uid)
    response = _page(request, "admin/person_passkeys.html", admin, "people", uid=uid, found=ctx is not None, **(ctx or {}))
    response.status_code = 200 if ctx else 404
    return response


@router.get("/people/{uid}/passkeys/block")
async def person_block(uid: str, request: Request, admin: dict = Depends(require_admin), session: Session = Depends(get_session)):
    ctx = person_view(session, request, uid)
    return templates.TemplateResponse(
        request, "admin/_person_passkeys.html", {"admin": admin, "uid": uid, **(ctx or {"person": None})}
    )


AUTH_TIME_UNKNOWN = (
    "Reset needs a recent sign-in, but your identity provider did not report when you signed in (no auth_time "
    "in the ID token), so it can't be checked. Configure it to send auth_time and honour prompt=login and max_age, "
    "or sign in with the admin password."
)


def recent_login(request: Request, admin: dict) -> bool:
    """True when the admin signed in within ADMIN_SENSITIVE_REAUTH_SECONDS (0 = no requirement). A session
    without a recorded sign-in time counts as old."""
    limit = _svc(request).settings.admin_sensitive_reauth_seconds
    return limit <= 0 or time.time() - admin.get("login_at", 0) <= limit


def sign_in_again(request: Request, back_to: str) -> Response:
    url = login_url(back_to)
    if request.headers.get("hx-request"):
        return Response(status_code=401, headers={"HX-Redirect": url})
    return RedirectResponse(url, status_code=303)


@router.post("/people/{uid}/passkeys/reset", dependencies=[Depends(csrf_protect)])
async def reset(uid: str, request: Request, admin: dict = Depends(require_admin), session: Session = Depends(get_session)):
    if not recent_login(request, admin):
        if admin.get("login_time_unknown"):
            return _flash("bad", AUTH_TIME_UNKNOWN, 403)
        return sign_in_again(request, f"/admin/people/{uid}/passkeys")
    person = session.get(Person, uid)
    if person is None:
        return _flash("bad", "Person not found.", 404)
    count = _svc(request).passkeys.reset(session, uid, actor=admin["name"])
    return _flash(
        "ok",
        f"Reset passkeys for {person.display_name}: {count} passkey(s) revoked and their sign-ins ended. "
        "Their next passkey will need your approval. Wi-Fi and elevated access are unchanged.",
    )


# ---------------------------------------------------------------- sessions
@router.post("/sessions/{sid}/revoke", dependencies=[Depends(csrf_protect)])
async def revoke_session(
    sid: str, request: Request, admin: dict = Depends(require_admin), session: Session = Depends(get_session)
):
    if not _svc(request).protected.revoke_session(session, sid, actor=admin["name"], reason="revoked by admin"):
        return _flash("warn", "That session had already ended.")
    return _flash("ok", "Session revoked.")


@router.post("/people/{uid}/sessions/revoke-all", dependencies=[Depends(csrf_protect)])
async def revoke_person_sessions(
    uid: str, request: Request, admin: dict = Depends(require_admin), session: Session = Depends(get_session)
):
    done = _svc(request).protected.revoke_sessions(session, actor=admin["name"], reason="revoked by admin", person_uid=uid)
    return _flash("ok", f"Revoked {len(done)} session(s).")
