"""Guest login flow: phone + birthday -> (name, for an unknown number) -> (approval) -> device type -> done.

The flow is locked: a guest is held on the step they have to finish (see _current_step)."""

from __future__ import annotations

import re
import time
from datetime import date

import phonenumbers
from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import JSONResponse, RedirectResponse
from sqlmodel import Session, select

from .. import deviceguess
from ..approvals import ApprovalService, Cooldown
from ..carddav import CardDAVError
from ..db import get_session
from ..devices import PersonBlocked, blocked_owner, device_is_blocked
from ..diagnostics import error_page, failure_response, record_failure, set_step
from ..events import audit
from ..matching import Contact, Outcome, evaluate, mask_phone, normalize_phone
from ..models import ApprovalRequest, ApprovalStatus, Device, DeviceType, Person
from ..security import client_ip, csrf_protect
from ..templating import templates
from .passkeys import portal_prompt

router = APIRouter()

VERIFIED = "verified"
APPROVAL = "approval_id"
NEWCOMER = "newcomer"  # a number that isn't in the contacts, waiting for the guest's name
VERIFY_TTL = 15 * 60
_UNKNOWN = object()

GENERIC_REJECT = "We couldn't verify those details. Check them and try again."
NO_MAC = "We couldn't identify your device. Make sure you're connected to the guest Wi‑Fi, then reload this page."


def _svc(request: Request):
    return request.app.state.services


async def _lookup_mac(request: Request, ip: str) -> str | None:
    svc = _svc(request)
    set_step("Identify device from its IP address")
    return await svc.opn.mac_for_ip(ip, svc.settings.guest_interface_list or None)


def _render(request: Request, template: str, status: int = 200, **ctx):
    set_step("Render guest page")
    ctx.setdefault("today", date.today().isoformat())
    return templates.TemplateResponse(request, template, ctx, status_code=status)


def _login(request: Request, status: int = 200, **ctx):
    return _render(request, "guest/login.html", status, **ctx)


def _go(path: str) -> RedirectResponse:
    return RedirectResponse(path, status_code=303)


async def _newcomer(request: Request, mac=_UNKNOWN) -> dict | None:
    """The unknown-number step, if still valid: within VERIFY_TTL and on the same device. Else dropped."""
    n = request.session.get(NEWCOMER)
    if not n:
        return None
    if time.time() - n.get("at", 0) <= VERIFY_TTL:
        if mac is _UNKNOWN:
            mac = await _lookup_mac(request, client_ip(request))
        if mac and mac == n.get("mac"):
            return n
    request.session.pop(NEWCOMER, None)
    return None


async def _current_step(request: Request, mac=_UNKNOWN) -> str | None:
    """Where the guest has to be: waiting for a decision, entering their name, or choosing the device type."""
    if request.session.get(APPROVAL):
        return "/waiting"
    if await _newcomer(request, mac):
        return "/name"
    if _verified(request):
        return "/device"
    return None


async def _hold(request: Request, here: str, mac=_UNKNOWN) -> RedirectResponse | None:
    """Redirect to the current step, unless that is here. None when the guest may stay."""
    step = await _current_step(request, mac)
    return _go(step) if step and step != here else None


@router.get("/")
async def index(request: Request, session: Session = Depends(get_session)):
    ip = client_ip(request)
    mac = await _lookup_mac(request, ip)
    if any(request.session.get(k) for k in (APPROVAL, NEWCOMER, VERIFIED)):
        held = await _hold(request, "/", mac)
        if held:
            return held
        return _login(request)
    set_step("Check whether the device is already connected")
    if mac:
        device = session.exec(select(Device).where(Device.mac == mac, Device.revoked == False)).first()
        if device:
            person = session.get(Person, device.person_uid) if device.person_uid else None
            if not (person and person.blocked):
                return _render(
                    request,
                    "guest/done.html",
                    already=True,
                    device=device,
                    name=person.display_name.split(" ")[0] if person else None,
                    passkey=await portal_prompt(request, session),
                )
    return _login(request)


@router.get("/captive-portal")
async def captive_portal_api(request: Request, session: Session = Depends(get_session)):
    """RFC 8908 Captive Portal API. Point DHCP option 114 here so phones offer 'Sign in to network'."""
    mac = await _lookup_mac(request, client_ip(request))
    known = bool(mac and session.exec(select(Device).where(Device.mac == mac, Device.revoked == False)).first())
    portal = _svc(request).settings.public_guest_url.rstrip("/") or str(request.base_url).rstrip("/")
    return JSONResponse(
        {"captive": not known, "user-portal-url": portal + "/"},
        media_type="application/captive+json",
        headers={"Cache-Control": "no-store"},
    )


@router.post("/login", dependencies=[Depends(csrf_protect)])
async def login(request: Request, phone: str = Form(""), birthday: str = Form(""), session: Session = Depends(get_session)):
    svc = _svc(request)
    ip = client_ip(request)
    ua = request.headers.get("user-agent")
    form = {"phone": phone, "birthday": birthday}
    mac = await _lookup_mac(request, ip)
    held = await _hold(request, "/login", mac)
    if held:
        return held

    def log_attempt(success: bool, reason: str, **detail):
        svc.limiter.record(session, ip, mac, success, reason)
        audit(
            session,
            "login_success" if success else "login_attempt",
            actor="guest",
            target=mac or ip,
            detail={
                "ip": ip,
                "mac": mac,
                "reason": reason,
                "phone": mask_phone(normalize_phone(phone, svc.settings.phone_default_region)),
                **detail,
            },
        )

    if not mac:
        log_attempt(False, "no_mac")
        return failure_response(
            request, RuntimeError("No active guest-interface ARP entry matches the client IP"), status=400, message=NO_MAC
        )

    set_step("Check sign-in rate limit and device blocklist")
    retry = svc.limiter.retry_after(session, ip, mac)
    if retry:
        log_attempt(False, "rate_limited", retry_after=retry)
        return _login(request, 429, locked=retry, **form)

    owner = blocked_owner(session, mac)
    if device_is_blocked(session, mac):
        # Same generic message as a wrong birthday, and no approval request, so you aren't notified.
        log_attempt(False, "blocked_device", owner=owner.contact_uid if owner else None)
        return _login(request, 401, error=GENERIC_REJECT, **form)

    set_step("Validate sign-in details")
    try:
        entered = date.fromisoformat(birthday.strip())
    except ValueError:
        log_attempt(False, "invalid_input")
        return _login(request, 400, error="Enter your birth date.", **form)
    e164 = normalize_phone(phone, svc.settings.phone_default_region)
    if not e164:
        log_attempt(False, "invalid_input")
        return _login(request, 400, error="Enter a valid phone number.", **form)

    set_step("Load contacts from Nextcloud")
    contacts = await svc.carddav.contacts()
    set_step("Match phone number and birthday")
    result = evaluate(contacts, e164, entered)
    if result.outcome == Outcome.reject_no_phone:
        set_step("Refresh contacts from Nextcloud")
        fresh = await svc.carddav.refresh_if_allowed()
        if fresh is not None:
            set_step("Match phone number and birthday")
            result = evaluate(fresh, e164, entered)

    # Blocked people get the same generic rejection.
    uids = [c.uid for c in result.candidates]
    blocked = (
        {p.contact_uid for p in session.exec(select(Person).where(Person.contact_uid.in_(uids), Person.blocked == True)).all()}
        if uids
        else set()
    )

    if result.outcome == Outcome.success and result.matched.uid not in blocked:
        log_attempt(True, "success", contact=result.matched.uid)
        request.session[VERIFIED] = {"uid": result.matched.uid, "mac": mac, "at": time.time()}
        request.session.pop(APPROVAL, None)
        return _go("/device")

    if result.outcome == Outcome.needs_approval and not blocked:
        set_step("Create or reuse an approval request")
        try:
            req, created = svc.approvals.request(
                session, contacts=result.candidates, entered_birthday=entered, ip=ip, mac=mac, user_agent=ua, announce=False
            )
        except Cooldown as cd:
            log_attempt(False, "approval_cooldown", retry_after=cd.retry_after)
            return _login(request, 429, cooldown=cd.retry_after, **form)
        log_attempt(False, "approval_requested" if created else "approval_reused", request=req.id)
        return await _after_request(request, session, svc.approvals, req, created, mac)

    if result.outcome == Outcome.reject_no_phone and svc.settings.unknown_number_requests:
        # Counts as a failure, so the rate limit still stops anyone scanning for numbers.
        log_attempt(False, "unknown_number")
        request.session[NEWCOMER] = {"phone": e164, "birthday": entered.isoformat(), "mac": mac, "at": time.time()}
        return _go("/name")

    log_attempt(False, "blocked" if blocked else result.outcome.value)
    return _login(request, 401, error=GENERIC_REJECT, **form)


async def _after_request(
    request: Request, session: Session, approvals: ApprovalService, req, created: bool, mac: str
) -> RedirectResponse:
    """Auto-approved: straight on to the device step. Otherwise wait for your decision."""
    if await approvals.settle(session, req, created):
        request.session[VERIFIED] = {"uid": req.chosen_contact_uid, "mac": mac, "at": time.time(), "approval": req.id}
        return _go("/device")
    request.session[APPROVAL] = req.id
    return _go("/waiting")


_NAME_BAD = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")


def _clean_name(value: str) -> str | None:
    value = value.strip()
    return value if 1 <= len(value) <= 60 and not _NAME_BAD.search(value) else None


def _pretty_phone(e164: str) -> str:
    return phonenumbers.format_number(phonenumbers.parse(e164), phonenumbers.PhoneNumberFormat.INTERNATIONAL)


def _name_page(request: Request, newcomer: dict, status: int = 200, **ctx):
    return _render(request, "guest/name.html", status, phone=_pretty_phone(newcomer["phone"]), **ctx)


@router.get("/name")
async def name_form(request: Request):
    step = await _current_step(request)
    if step != "/name":
        return _go(step or "/")
    return _name_page(request, request.session[NEWCOMER])


@router.post("/name", dependencies=[Depends(csrf_protect)])
async def name_submit(
    request: Request, first_name: str = Form(""), last_name: str = Form(""), session: Session = Depends(get_session)
):
    svc = _svc(request)
    ip = client_ip(request)
    mac = await _lookup_mac(request, ip)
    step = await _current_step(request, mac)
    if step != "/name":
        return _go(step or "/")
    newcomer = request.session[NEWCOMER]
    form = {"first_name": first_name, "last_name": last_name}
    set_step("Validate the guest's name")
    first, last = _clean_name(first_name), _clean_name(last_name)
    if not first or not last:
        return _name_page(request, newcomer, 400, error="Enter your first and last name.", **form)

    def log_attempt(reason: str, **detail):
        svc.limiter.record(session, ip, mac, False, reason)
        audit(
            session,
            "login_attempt",
            actor="guest",
            target=mac,
            detail={"ip": ip, "mac": mac, "reason": reason, "phone": mask_phone(newcomer["phone"]), **detail},
        )

    set_step("Create or reuse an approval request")
    try:
        req, created = svc.approvals.request_new_contact(
            session,
            first_name=first,
            last_name=last,
            phone=newcomer["phone"],
            entered_birthday=date.fromisoformat(newcomer["birthday"]),
            ip=ip,
            mac=mac,
            user_agent=request.headers.get("user-agent"),
            announce=False,
        )
    except Cooldown as cd:
        log_attempt("approval_cooldown", retry_after=cd.retry_after)
        return _name_page(request, newcomer, 429, cooldown=cd.retry_after, **form)
    log_attempt("approval_requested" if created else "approval_reused", request=req.id)
    request.session.pop(NEWCOMER, None)
    return await _after_request(request, session, svc.approvals, req, created, mac)


@router.post("/start-over", dependencies=[Depends(csrf_protect)])
async def start_over(request: Request):
    request.session.pop(NEWCOMER, None)
    return _go("/")


@router.get("/waiting")
async def waiting(request: Request):
    step = await _current_step(request)
    if step != "/waiting":
        return _go(step or "/")
    return _render(request, "guest/waiting.html")


@router.get("/waiting/status")
async def waiting_status(request: Request, session: Session = Depends(get_session)):
    set_step("Read and update approval status")
    svc = _svc(request)
    req_id = request.session.get(APPROVAL)
    req = session.get(ApprovalRequest, req_id) if req_id else None
    if not req:
        request.session.pop(APPROVAL, None)
        return JSONResponse({"state": "failed", "next": "/failed"})
    if req.status == ApprovalStatus.pending.value:
        svc.approvals.expire_due(session)
        session.refresh(req)
    if req.status == ApprovalStatus.pending.value:
        return JSONResponse({"state": "pending"}, headers={"Cache-Control": "no-store"})
    request.session.pop(APPROVAL, None)
    if req.status in (ApprovalStatus.approved.value, ApprovalStatus.approved_no_save.value):
        request.session[VERIFIED] = {
            "uid": req.chosen_contact_uid or req.contact_uids[0],
            "mac": req.mac,
            "at": time.time(),
            "approval": req.id,
        }
        return JSONResponse({"state": "approved", "next": "/device"})
    return JSONResponse({"state": "failed", "next": "/failed"})


@router.get("/failed")
async def failed(request: Request):
    held = await _hold(request, "/failed")
    if held:
        return held
    return _render(request, "guest/message.html", heading="Sorry", message="Couldn't connect, try again later.")


@router.get("/error")
async def error(request: Request, ref: str = ""):
    reference = ref if re.fullmatch(r"[A-F0-9]{12}", ref) else None
    return error_page(request, reference)


def _verified(request: Request) -> dict | None:
    set_step("Read verified sign-in session")
    v = request.session.get(VERIFIED)
    if not v or time.time() - v.get("at", 0) > VERIFY_TTL:
        return None
    return v


async def _contact(request: Request, session: Session, uid: str) -> Contact | None:
    set_step("Load verified contact from Nextcloud")
    try:
        c = await _svc(request).carddav.get_by_uid(uid)
        if c:
            return c
    except CardDAVError as exc:
        p = session.get(Person, uid)
        if not p:
            raise
        record_failure(exc, request=request)
        return Contact(uid=p.contact_uid, display_name=p.display_name, phones=p.phones, emails=[p.email] if p.email else [])
    p = session.get(Person, uid)
    if p:
        return Contact(uid=p.contact_uid, display_name=p.display_name, phones=p.phones, emails=[p.email] if p.email else [])
    return None


@router.get("/device")
async def device_form(request: Request, session: Session = Depends(get_session)):
    step = await _current_step(request)
    if step != "/device":
        return _go(step or "/")
    v = _verified(request)
    c = await _contact(request, session, v["uid"])
    if not c:
        return failure_response(request, RuntimeError("Verified contact no longer exists in Nextcloud or the local database"))
    first = c.display_name.split(" ")[0]
    h = request.headers
    g = deviceguess.guess(h.get("user-agent"), h.get("sec-ch-ua-mobile"), h.get("sec-ch-ua-platform"))
    return _render(
        request,
        "guest/device.html",
        first_name=first,
        device_type=g.device_type.value,
        nickname=deviceguess.name(first, g.label),
        labels=deviceguess.labels(g),
    )


@router.post("/device", dependencies=[Depends(csrf_protect)])
async def device_submit(
    request: Request, device_type: str = Form("other"), nickname: str = Form(""), session: Session = Depends(get_session)
):
    svc = _svc(request)
    v = _verified(request)
    if not v:
        return RedirectResponse("/", status_code=303)
    try:
        dtype = DeviceType(device_type)
    except ValueError:
        dtype = DeviceType.other
    ip = client_ip(request)
    mac = await _lookup_mac(request, ip)
    set_step("Verify the device has not changed since sign-in")
    if mac != v["mac"]:
        request.session.pop(VERIFIED, None)
        return failure_response(
            request,
            RuntimeError("Client MAC no longer matches the verified session"),
            status=400,
            message="Your connection changed. Please sign in again from this device.",
        )
    contact = await _contact(request, session, v["uid"])
    if not contact:
        return failure_response(request, RuntimeError("Verified contact no longer exists in Nextcloud or the local database"))
    try:
        result = await svc.devices.register(
            session,
            contact=contact,
            mac=mac,
            ip=ip,
            device_type=dtype,
            nickname=nickname,
            user_agent=request.headers.get("user-agent"),
            replace_phone=True,
        )  # newest phone is the tracked one
    except PersonBlocked:
        request.session.pop(VERIFIED, None)
        return _render(request, "guest/message.html", 403, heading="Sorry", message="Couldn't connect, try again later.")
    request.session.pop(VERIFIED, None)
    return _render(
        request,
        "guest/done.html",
        device=result.device,
        name=contact.display_name.split(" ")[0],
        passkey=await portal_prompt(request, session),
    )
