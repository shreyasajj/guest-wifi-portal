"""Admin UI: login (password or OIDC), dashboard, people, devices, unidentified, audit."""

from __future__ import annotations

import hmac
import html
import logging
import time
from urllib.parse import quote

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, RedirectResponse, StreamingResponse
from sqlmodel import Session, col, func, select

from ..approvals import AlreadyResolved, ContactChoiceRequired, ContactCreateFailed, NotFound
from ..carddav import CardDAVError
from ..db import get_session
from ..devices import DeviceBlocked, PersonBlocked, blocked_owner
from ..diagnostics import ERROR_ACTION, ErrorState, record_failure, set_step, state_filter
from ..events import audit
from ..macs import normalize_mac
from ..matching import Contact
from ..models import (
    AccessLevel,
    ApprovalKind,
    ApprovalRequest,
    AuditLog,
    DecidedBy,
    Device,
    DeviceType,
    Event,
    PasskeyCredential,
    PasskeyStatus,
    Person,
    utcnow,
)
from ..opnsense import OPNsenseError
from ..security import client_ip, csrf_protect, current_admin, require_admin_network, safe_admin_next
from ..templating import templates
from ..views import dashboard_requests, pending_passkeys, people_view, sse_stream, status_view, unidentified_view

log = logging.getLogger(__name__)

router = APIRouter(prefix="/admin", dependencies=[Depends(require_admin_network)])
_ph = PasswordHasher()


class NeedsLogin(Exception):
    pass


def require_admin(request: Request) -> dict:
    admin = current_admin(request)
    if not admin:
        raise NeedsLogin()
    return admin


def _svc(request: Request):
    return request.app.state.services


def _page(request: Request, name: str, admin: dict, active: str, **ctx):
    set_step("Render admin page")
    return templates.TemplateResponse(
        request, name, {"admin": admin, "active": active, "blocking_notice": _svc(request).access.blocking_notice, **ctx}
    )


def _flash(kind: str, message: str, status: int = 200) -> HTMLResponse:
    """Flash message for htmx. Always HTTP 200: htmx doesn't swap error responses by default."""
    resp = HTMLResponse(f'<div class="flash {kind}" role="status">{html.escape(message)}</div>')
    resp.headers["X-Result-Status"] = str(status)
    resp.headers["HX-Trigger"] = "refresh"
    return resp


def _backend_failure(request: Request, session: Session, exc: Exception, message: str) -> HTMLResponse:
    session.rollback()
    reference = record_failure(exc, request=request)
    response = _flash("bad", f"{message} Error reference: {reference}. See Errors for the failed step.", 502)
    response.headers["X-Error-Reference"] = reference
    return response


async def _contacts_for_picker(request: Request) -> list[Contact]:
    set_step("Load contacts for the device owner picker")
    try:
        return sorted(await _svc(request).carddav.contacts(), key=lambda c: c.display_name.lower())
    except CardDAVError as exc:
        record_failure(exc, request=request)
        return []


def login_url(next_url: str = "", error: str = "") -> str:
    """The sign-in page, remembering where to return to (only ever a safe /admin/ path)."""
    params = []
    if error:
        params.append("error=" + quote(error, safe="").replace("%20", "+"))
    if next_url := safe_admin_next(next_url):
        params.append("next=" + quote(next_url, safe="/"))
    return "/admin/login" + ("?" + "&".join(params) if params else "")


def signed_in(request: Request, name: str, *, login_at: int | None = None, **extra) -> None:
    """Start the admin session. `login_at` (default: now) is what ADMIN_SENSITIVE_REAUTH_SECONDS is
    measured from."""
    request.session.clear()
    request.session["admin"] = {"name": name, **extra, "login_at": int(time.time()) if login_at is None else login_at}


def oidc_auth_time(id_token: dict) -> int | None:
    """When the identity provider says the admin actually signed in: the ID token's `auth_time` (checked
    by Authlib with the token's signature), never later than now. None when the token has no usable value."""
    value = id_token.get("auth_time")
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return min(int(value), int(time.time()))


# ------------------------------------------------------------------ auth
@router.get("/login")
async def login_page(request: Request):
    st = _svc(request).settings
    return templates.TemplateResponse(
        request,
        "admin/login.html",
        {
            "oidc": st.oidc_enabled,
            "oidc_label": st.oidc_label,
            "password": bool(st.admin_password_hash),
            "error": request.query_params.get("error"),
            "next": safe_admin_next(request.query_params.get("next")),
        },
    )


@router.post("/login", dependencies=[Depends(csrf_protect)])
async def login_submit(
    request: Request,
    username: str = Form(""),
    password: str = Form(""),
    next: str = Form(""),
    session: Session = Depends(get_session),
):
    svc = _svc(request)
    st = svc.settings
    key = "admin:" + client_ip(request)
    wait = svc.limiter.retry_after(session, key, None)
    if wait:
        return RedirectResponse(login_url(next, f"Too many attempts. Try again in {wait}s"), status_code=303)
    ok = False
    if st.admin_password_hash and hmac.compare_digest(username.strip(), st.admin_username):
        try:
            ok = _ph.verify(st.admin_password_hash, password)
        except (VerificationError, InvalidHashError):
            ok = False
    svc.limiter.record(session, key, None, ok, "admin_login" if ok else "admin_login_failed")
    audit(
        session,
        "admin_login" if ok else "admin_login_failed",
        actor=username or "?",
        detail={"ip": client_ip(request), "via": "password"},
    )
    if not ok:
        return RedirectResponse(login_url(next, "Wrong username or password"), status_code=303)
    signed_in(request, username, via="password")
    return RedirectResponse(safe_admin_next(next) or "/admin", status_code=303)


@router.get("/oidc/login")
async def oidc_login(request: Request):
    oauth = getattr(request.app.state, "oauth", None)
    if not oauth:
        raise HTTPException(404)
    st = _svc(request).settings
    request.session["admin_next"] = safe_admin_next(request.query_params.get("next"))
    redirect_uri = (
        (st.public_admin_url.rstrip("/") + "/admin/oidc/callback")
        if st.public_admin_url
        else str(request.url_for("oidc_callback"))
    )
    # Always ask for a real sign-in: an existing identity provider session must not count as a fresh one
    # for ADMIN_SENSITIVE_REAUTH_SECONDS. The callback takes the sign-in time from the ID token's auth_time.
    extra = {"prompt": "login"}
    if st.admin_sensitive_reauth_seconds > 0:
        extra["max_age"] = st.admin_sensitive_reauth_seconds
    return await oauth.oidc.authorize_redirect(request, redirect_uri, **extra)


@router.get("/oidc/callback", name="oidc_callback")
async def oidc_callback(request: Request, session: Session = Depends(get_session)):
    oauth = getattr(request.app.state, "oauth", None)
    if not oauth:
        raise HTTPException(404)
    st = _svc(request).settings
    set_step("Complete identity provider sign-in")
    try:
        token = await oauth.oidc.authorize_access_token(request)
        claims = dict(token.get("userinfo") or {})
        auth_time = oidc_auth_time(claims)  # from the validated ID token, before userinfo can add anything
        try:
            claims.update(await oauth.oidc.userinfo(token=token))
        except Exception:  # noqa: BLE001 - userinfo is optional when the ID token has the claims
            log.debug("OIDC userinfo unavailable; using ID token claims")
    except Exception as exc:  # noqa: BLE001
        reference = record_failure(exc, request=request)
        return RedirectResponse(f"/admin/login?error=Sign-in+failed.+Error+reference:+{reference}", status_code=303)
    groups = claims.get("groups") or []
    if isinstance(groups, str):
        groups = [groups]
    allowed = st.oidc_group_list
    name = claims.get("preferred_username") or claims.get("name") or claims.get("email") or claims.get("sub")
    if allowed and not set(groups) & set(allowed):
        audit(session, "admin_login_failed", actor=name, detail={"via": "oidc", "reason": "group", "groups": groups})
        return RedirectResponse("/admin/login?error=Your+account+isn%27t+allowed+here", status_code=303)
    next_url = safe_admin_next(request.session.get("admin_next"))
    if auth_time is None:
        # Unknown sign-in time: counts as old, so sensitive actions are refused (see recent_login).
        signed_in(request, name, via="oidc", sub=claims.get("sub"), login_at=0, login_time_unknown=True)
    else:
        signed_in(request, name, via="oidc", sub=claims.get("sub"), login_at=auth_time)
    audit(
        session,
        "admin_login",
        actor=name,
        detail={"via": "oidc", "ip": client_ip(request), "auth_time_reported": auth_time is not None},
    )
    return RedirectResponse(next_url or "/admin", status_code=303)


@router.post("/logout", dependencies=[Depends(csrf_protect)])
async def logout(request: Request):
    request.session.clear()
    return RedirectResponse("/admin/login", status_code=303)


# ----------------------------------------------------------------- pages
@router.get("")
async def dashboard(request: Request, admin: dict = Depends(require_admin), session: Session = Depends(get_session)):
    set_step("Read recent error diagnostics")
    show_passkeys = _svc(request).settings.passkeys_enabled or bool(pending_passkeys(session))
    return _page(request, "admin/dashboard.html", admin, "dashboard", show_passkeys=show_passkeys, **_error_summary(session))


@router.get("/people")
async def people(request: Request, admin: dict = Depends(require_admin)):
    return _page(request, "admin/people.html", admin, "people")


@router.get("/devices")
async def devices(request: Request, admin: dict = Depends(require_admin)):
    return _page(request, "admin/devices.html", admin, "devices")


@router.get("/unidentified")
async def unidentified(request: Request, admin: dict = Depends(require_admin)):
    return _page(request, "admin/unidentified.html", admin, "unidentified")


@router.get("/audit")
async def audit_page(
    request: Request,
    page: int = 1,
    review: int = 0,
    admin: dict = Depends(require_admin),
    session: Session = Depends(get_session),
):
    per = 50
    q = select(AuditLog)
    if review:
        q = q.where(AuditLog.needs_review == True)
    total = session.exec(select(func.count()).select_from(q.subquery())).one()
    rows = session.exec(q.order_by(col(AuditLog.at).desc()).offset((page - 1) * per).limit(per)).all()
    return _page(
        request,
        "admin/audit.html",
        admin,
        "audit",
        rows=rows,
        page=page,
        pages=max(1, -(-total // per)),
        review=review,
        total=total,
    )


def _error_counts(session: Session) -> dict[str, int]:
    return {
        state: session.exec(
            select(func.count()).select_from(AuditLog).where(AuditLog.action == ERROR_ACTION, state_filter(state))
        ).one()
        for state in ErrorState.ALL
    }


def _error_summary(session: Session, per_state: int = 5) -> dict:
    """The dashboard's errors: what needs attention now and what can wait, newest first."""

    def newest(state: str) -> list[AuditLog]:
        query = select(AuditLog).where(AuditLog.action == ERROR_ACTION, state_filter(state))
        return list(session.exec(query.order_by(col(AuditLog.id).desc()).limit(per_state)).all())

    return {"counts": _error_counts(session), "now": newest(ErrorState.NOW), "later": newest(ErrorState.LATER)}


@router.get("/errors")
async def errors_page(
    request: Request,
    page: int = Query(1, ge=1),
    ref: str = "",
    state: str = "",
    admin: dict = Depends(require_admin),
    session: Session = Depends(get_session),
):
    set_step("Read error diagnostics")
    query = select(AuditLog).where(AuditLog.action == ERROR_ACTION)
    if ref:
        query = query.where(AuditLog.target == ref.strip().upper())
    state = state if state in ErrorState.ALL else ""
    if state:
        query = query.where(state_filter(state))
    total = session.exec(select(func.count()).select_from(query.subquery())).one()
    errors = session.exec(query.order_by(col(AuditLog.id).desc()).offset((page - 1) * 50).limit(50)).all()
    return _page(
        request,
        "admin/errors.html",
        admin,
        "errors",
        errors=errors,
        total=total,
        page=page,
        pages=max(1, -(-total // 50)),
        ref=ref,
        state=state,
        counts=_error_counts(session),
    )


@router.post("/errors/{ref}/review", dependencies=[Depends(csrf_protect)])
async def review_error(ref: str, request: Request, admin: dict = Depends(require_admin), session: Session = Depends(get_session)):
    row = session.exec(select(AuditLog).where(AuditLog.action == ERROR_ACTION, AuditLog.target == ref.upper())).first()
    if not row:
        return _flash("bad", "Error not found.", 404)
    if row.resolved_at is not None:
        return _flash("warn", f"Error {row.target} no longer needs attention.")
    try:
        row.resolved_at, row.resolved_by = utcnow(), admin["name"]
        session.add(row)
        session.commit()
    except Exception as exc:  # noqa: BLE001 - report any save failure with a reference
        return _backend_failure(request, session, exc, "Couldn't mark the error reviewed.")
    return _flash("ok", f"Error {row.target} marked reviewed.")


# -------------------------------------------------------------- partials
@router.get("/partials/{name}")
async def partial(name: str, request: Request, admin: dict = Depends(require_admin), session: Session = Depends(get_session)):
    ctx: dict = {"admin": admin}
    if name == "pending":
        reqs = session.exec(
            select(ApprovalRequest).where(ApprovalRequest.status == "pending").order_by(col(ApprovalRequest.created_at))
        ).all()
        ctx["requests"] = reqs
        ctx["names"] = await _contact_names(request, {u for r in reqs for u in r.contact_uids})
        recent = session.exec(
            select(ApprovalRequest)
            .where(ApprovalRequest.status != "pending")
            .order_by(col(ApprovalRequest.decided_at).desc())
            .limit(5)
        ).all()
        ctx["recent"] = recent
    elif name == "auto":
        ctx["auto"] = _svc(request).approvals.auto_approve_state(session)
        ctx["scopes"] = AUTO_SCOPES
    elif name == "passkeys":
        ctx["requests"] = dashboard_requests(session, _svc(request).settings)
    elif name == "badge":
        ctx["count"] = status_view(session)["pending_approvals"] + len(pending_passkeys(session))
    elif name == "stats":
        ctx["s"] = status_view(session)
    elif name == "people":
        access = request.query_params.get("access", "")
        level = AccessLevel(access) if access in {a.value for a in AccessLevel} else None
        ctx["people"] = people_view(session, access_level=level)
        ctx["access_filter"] = level.value if level else ""
        ctx["passkey_counts"] = _passkey_counts(session)
    elif name == "devices":
        ctx["devices"] = session.exec(
            select(Device).order_by(col(Device.revoked), col(Device.online).desc(), col(Device.last_seen).desc())
        ).all()
        ctx["people"] = {p.contact_uid: p for p in session.exec(select(Person)).all()}
    elif name == "unidentified":
        ctx["rows"] = unidentified_view(session)
        ctx["contacts"] = await _contacts_for_picker(request)
    elif name == "feed":
        ctx["events"] = [e.as_dict() for e in session.exec(select(Event).order_by(col(Event.id).desc()).limit(25)).all()]
    elif name == "errors":
        ctx.update(_error_summary(session))
    else:
        raise HTTPException(404)
    return templates.TemplateResponse(request, f"admin/_{name}.html", ctx)


def _passkey_counts(session: Session) -> dict[str, dict[str, int]]:
    """Per person: how many passkeys are pending and approved (for the People page)."""
    counts: dict[str, dict[str, int]] = {}
    live = (PasskeyStatus.pending.value, PasskeyStatus.approved.value)
    rows = session.exec(
        select(PasskeyCredential.person_uid, PasskeyCredential.status).where(col(PasskeyCredential.status).in_(live))
    ).all()
    for uid, status in rows:
        counts.setdefault(uid, {"pending": 0, "approved": 0})[status] += 1
    return counts


async def _contact_names(request: Request, uids: set[str]) -> dict[str, Contact]:
    out = {}
    set_step("Load contact names for approval requests")
    try:
        for c in await _svc(request).carddav.contacts():
            if c.uid in uids:
                out[c.uid] = c
    except CardDAVError as exc:
        record_failure(exc, request=request)
    return out


# --------------------------------------------------------------- actions
# Auto-approve scopes offered on the dashboard: form value -> (kinds, label).
AUTO_SCOPES = {
    "all": ([k.value for k in ApprovalKind], "everyone waiting"),
    "new_contact": ([ApprovalKind.new_contact.value], "unknown numbers only"),
    "birthday": ([ApprovalKind.birthday.value], "contacts without a birthday only"),
}
AUTO_UNITS = {"hours": 3600, "days": 86400, "weeks": 604800}


@router.post("/auto-approve", dependencies=[Depends(csrf_protect)])
async def auto_approve_on(
    request: Request,
    amount: str = Form("1"),
    unit: str = Form("hours"),
    scope: str = Form("all"),
    admin: dict = Depends(require_admin),
    session: Session = Depends(get_session),
):
    approvals = _svc(request).approvals
    if scope not in AUTO_SCOPES or unit not in AUTO_UNITS or not amount.strip().isdigit():
        return _flash("bad", "Choose how long and for whom auto-approve should be on.", 400)
    kinds, label = AUTO_SCOPES[scope]
    try:
        state, approved = await approvals.set_auto_approve(
            session, seconds=int(amount) * AUTO_UNITS[unit], kinds=kinds, actor=admin["name"]
        )
    except ValueError:
        hours = approvals.auto_approve_max_seconds // 3600
        return _flash("bad", f"Auto-approve can be on for at least 1 hour and at most {hours} hours.", 400)
    waiting = f" Approved {approved} waiting request(s)." if approved else ""
    return _flash("ok", f"Auto-approve is on for {label} until {state['until'].replace('T', ' ').rstrip('Z')} UTC.{waiting}")


@router.post("/auto-approve/off", dependencies=[Depends(csrf_protect)])
async def auto_approve_off(request: Request, admin: dict = Depends(require_admin), session: Session = Depends(get_session)):
    _svc(request).approvals.clear_auto_approve(session, actor=admin["name"])
    return _flash("ok", "Auto-approve is off. New requests wait for you again.")


@router.post("/approvals/{req_id}/resolve", dependencies=[Depends(csrf_protect)])
async def resolve(
    req_id: str,
    request: Request,
    decision: str = Form(...),
    contact_uid: str = Form(""),
    admin: dict = Depends(require_admin),
    session: Session = Depends(get_session),
):
    try:
        res = await _svc(request).approvals.resolve(
            session, req_id, decision, by=DecidedBy.admin_ui, contact_uid=contact_uid or None, actor=admin["name"]
        )
    except ContactChoiceRequired:
        return _flash("warn", "Several contacts matched. Pick which one gets the birthday.", 200)
    except ContactCreateFailed as exc:
        response = _flash(
            "bad",
            f"Couldn't add them to your contacts. Error reference: {exc.reference}. They are still waiting; try again.",
            502,
        )
        response.headers["X-Error-Reference"] = exc.reference
        return response
    except AlreadyResolved:
        session.expire_all()
        status = session.get(ApprovalRequest, req_id).status
        return _flash("warn", f"Already handled ({status.replace('_', ' ')}).")
    except NotFound:
        return _flash("bad", "That request no longer exists.")
    except ValueError:
        return _flash("bad", "That decision or contact isn't valid for this request.")
    if res.error:
        return _flash("warn", res.error)
    if res.request.kind == ApprovalKind.new_contact.value and res.request.status == "approved":
        if res.note:
            return _flash("warn", f"Approved: {res.request.contact_name}. {res.note}")
        return _flash("ok", f"Approved and added to your contacts: {res.request.contact_name}.")
    word = {"approved": "Approved and birthday saved", "approved_no_save": "Approved (birthday not saved)", "denied": "Denied"}[
        res.request.status
    ]
    return _flash("ok", f"{word}: {res.request.contact_name}.")


@router.post("/devices/{device_id}/revoke", dependencies=[Depends(csrf_protect)])
async def revoke_device(
    device_id: int, request: Request, admin: dict = Depends(require_admin), session: Session = Depends(get_session)
):
    d = session.get(Device, device_id)
    if not d:
        return _flash("bad", "Device not found.", 404)
    try:
        await _svc(request).devices.revoke_device(session, d, actor=admin["name"])
    except OPNsenseError as exc:
        return _backend_failure(request, session, exc, "OPNsense request failed.")
    return _flash("ok", f"Revoked {d.label} ({d.mac}).")


@router.post("/devices/{device_id}/edit", dependencies=[Depends(csrf_protect)])
async def edit_device(
    device_id: int,
    request: Request,
    device_type: str = Form(...),
    nickname: str = Form(""),
    admin: dict = Depends(require_admin),
    session: Session = Depends(get_session),
):
    d = session.get(Device, device_id)
    if not d:
        return _flash("bad", "Device not found.", 404)
    try:
        dtype = DeviceType(device_type)
    except ValueError:
        return _flash("bad", "Unknown device type.", 400)
    if dtype == DeviceType.phone and d.person_uid:
        for other in session.exec(
            select(Device).where(Device.person_uid == d.person_uid, Device.type == "phone", Device.id != d.id)
        ).all():
            other.type = DeviceType.other.value
            session.add(other)
            audit(session, "phone_demoted", actor=admin["name"], target=other.mac, commit=False)
    d.type = dtype.value
    d.nickname = nickname.strip()[:60] or None
    session.add(d)
    session.commit()
    audit(session, "device_edited", actor=admin["name"], target=d.mac, detail={"type": d.type, "nickname": d.nickname})
    _svc(request).bus.publish(session, "device_updated", {"device_id": d.id, "mac": d.mac, "type": d.type})
    return _flash("ok", f"Saved {d.label}.")


@router.post("/people/{uid}/revoke", dependencies=[Depends(csrf_protect)])
@router.post("/people/{uid}/block", dependencies=[Depends(csrf_protect)])
async def revoke_person(
    uid: str, request: Request, admin: dict = Depends(require_admin), session: Session = Depends(get_session)
):
    p = session.get(Person, uid)
    if not p:
        return _flash("bad", "Person not found.", 404)
    try:
        devs = await _svc(request).devices.revoke_person(session, p, actor=admin["name"])
    except OPNsenseError as exc:
        return _backend_failure(request, session, exc, "Person block saved, but OPNsense enforcement failed. It will be retried.")
    notice = _svc(request).access.blocking_notice
    return _flash("warn" if notice else "ok", f"Blocked {p.display_name} and their {len(devs)} device(s). " + (notice or ""))


@router.post("/devices/{device_id}/block", dependencies=[Depends(csrf_protect)])
async def block_device(
    device_id: int, request: Request, admin: dict = Depends(require_admin), session: Session = Depends(get_session)
):
    device = session.get(Device, device_id)
    if not device:
        return _flash("bad", "Device not found.", 404)
    try:
        await _svc(request).devices.block_device(session, device, actor=admin["name"])
    except OPNsenseError as exc:
        return _backend_failure(request, session, exc, "Device block saved, but OPNsense enforcement failed. It will be retried.")
    notice = _svc(request).access.blocking_notice
    return _flash("warn" if notice else "ok", f"Blocked {device.label}. " + (notice or ""))


@router.post("/devices/{device_id}/unblock", dependencies=[Depends(csrf_protect)])
async def unblock_device(
    device_id: int, request: Request, admin: dict = Depends(require_admin), session: Session = Depends(get_session)
):
    device = session.get(Device, device_id)
    if not device:
        return _flash("bad", "Device not found.", 404)
    try:
        await _svc(request).devices.unblock_device(session, device, actor=admin["name"])
    except OPNsenseError as exc:
        return _backend_failure(request, session, exc, "Unblock saved, but updating OPNsense failed. It will be retried.")
    owner = blocked_owner(session, device.mac)
    return _flash(
        "warn" if owner else "ok",
        "Device block removed. " + ("The owner is still blocked." if owner else "This device can sign in again."),
    )


@router.post("/people/{uid}/access", dependencies=[Depends(csrf_protect)])
async def set_access_level(
    uid: str,
    request: Request,
    access_level: str = Form(...),
    admin: dict = Depends(require_admin),
    session: Session = Depends(get_session),
):
    try:
        level = AccessLevel(access_level)
    except ValueError:
        return _flash("bad", "Unknown access level.", 400)
    p = session.get(Person, uid)
    if not p:
        return _flash("bad", "Person not found.", 404)
    try:
        previous = _svc(request).devices.set_access_level(session, p, level, actor=admin["name"])
    except Exception as exc:  # noqa: BLE001 - report any save failure with a reference
        return _backend_failure(request, session, exc, "Couldn't change the access level.")
    if previous is None:
        return _flash("warn", f"{p.display_name} already has {level.value} access.")
    note = " They stay blocked until you unblock them." if p.blocked else ""
    return _flash("ok", f"{p.display_name} now has {level.value} access on all their devices.{note}")


@router.post("/people/{uid}/unblock", dependencies=[Depends(csrf_protect)])
async def unblock_person(
    uid: str, request: Request, admin: dict = Depends(require_admin), session: Session = Depends(get_session)
):
    p = session.get(Person, uid)
    if not p:
        return _flash("bad", "Person not found.", 404)
    try:
        await _svc(request).devices.unblock_person(session, p, actor=admin["name"])
    except OPNsenseError as exc:
        return _backend_failure(request, session, exc, "Unblock saved, but updating OPNsense failed. It will be retried.")
    return _flash("ok", f"{p.display_name} can sign in again.")


@router.post("/unidentified/{mac}/adopt", dependencies=[Depends(csrf_protect)])
async def adopt(
    mac: str,
    request: Request,
    contact_uid: str = Form(...),
    device_type: str = Form("other"),
    nickname: str = Form(""),
    admin: dict = Depends(require_admin),
    session: Session = Depends(get_session),
):
    svc = _svc(request)
    mac_n = normalize_mac(mac)
    if not mac_n:
        return _flash("bad", "Invalid MAC.", 400)
    set_step("Load contact for device adoption")
    try:
        contact = await svc.carddav.get_by_uid(contact_uid)
    except CardDAVError as exc:
        return _backend_failure(request, session, exc, "Couldn't load contacts from Nextcloud.")
    if not contact:
        return _flash("bad", "Contact not found.", 404)
    try:
        dtype = DeviceType(device_type)
    except ValueError:
        dtype = DeviceType.other
    try:
        await svc.devices.adopt(session, mac=mac_n, contact=contact, device_type=dtype, nickname=nickname, actor=admin["name"])
    except DeviceBlocked:
        return _flash("bad", f"{mac_n} or its owner is blocked. Unblock them before assigning this device.", 409)
    except PersonBlocked:
        return _flash("bad", f"{contact.display_name} is blocked. Unblock them first.", 409)
    except OPNsenseError as exc:
        return _backend_failure(request, session, exc, "OPNsense request failed.")
    return _flash("ok", f"Assigned {mac_n} to {contact.display_name}.")


@router.post("/unidentified/{mac}/remove", dependencies=[Depends(csrf_protect)])
async def remove_unidentified(
    mac: str, request: Request, admin: dict = Depends(require_admin), session: Session = Depends(get_session)
):
    mac_n = normalize_mac(mac)
    if not mac_n:
        return _flash("bad", "Invalid MAC.", 400)
    try:
        await _svc(request).devices.remove_unidentified(session, mac_n, actor=admin["name"])
    except OPNsenseError as exc:
        return _backend_failure(request, session, exc, "OPNsense request failed.")
    return _flash("ok", f"Removed {mac_n}.")


# ---------------------------------------------------------------- events
@router.get("/events")
async def events(request: Request, admin: dict = Depends(require_admin)):
    return StreamingResponse(
        sse_stream(request, request.headers.get("last-event-id")),
        media_type="text/event-stream",
        headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"},
    )
