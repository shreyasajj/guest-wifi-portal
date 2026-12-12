"""Passkey routes on the guest host: `/auth/passkey*`, the application sign-in (design 5.4), and the
guest's own `/passkeys*` enrollment and management pages (design 5.2, 5.3, 5.5).

Every route answers only when the request's `Host` is the guest host (host of PUBLIC_GUEST_URL), else
404 (design 12.7). The browser is bound by a random `pk_nonce` in the signed `gw_session` cookie; a
ceremony is accepted only from the browser that asked for its options. Guests see generic text only.

    GET  /auth/passkey?tx=      state page: continue with passkey / waiting / set one up / ask the admin
    POST /auth/passkey/options  (CSRF) login challenge for the transaction
    POST /auth/passkey/verify   (CSRF) verify, stamp the transaction, mint the code -> {"redirect": callback}

    GET  /passkeys                    manage page (state; details only after a step-up); ?tx= carries a sign-in
    GET  /passkeys/status             {"state": none|pending|approved|locked|denied|expired|cancelled}
    POST /passkeys/register/options   (CSRF) registration challenge (an additional passkey needs a step-up)
    POST /passkeys/register/verify    (CSRF) store the credential as pending, remember it in this browser
    POST /passkeys/auth/options       (CSRF) step-up challenge with an approved passkey
    POST /passkeys/auth/verify        (CSRF) verify, keep the step-up in this browser's session
    POST /passkeys/<id>/cancel        (CSRF) withdraw a pending request (stepped up, or the browser that made it)
    POST /passkeys/later              (CSRF) "Maybe later": remember in this browser, back to the portal

Only an eligible subject (a registered, unblocked person with elevated access on this device) may use them;
everyone else gets a 403 that never says why. Nothing here can approve, deny, revoke or reset a passkey.
"""

from __future__ import annotations

import hmac
import logging
import re
import secrets
from dataclasses import dataclass
from urllib.parse import quote, urlsplit

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse, RedirectResponse, Response
from sqlmodel import Session, col, select

from ..db import session_scope
from ..models import AppPolicy, AuthTransaction, ChallengePurpose, PasskeyCredential, PasskeyStatus, ProtectedApp, utcnow
from ..passkeys import PasskeyError, RateLimited
from ..protected import SignInError, hostname_of
from ..security import csrf_protect
from ..subject import Subject, identify_request
from ..templating import templates

log = logging.getLogger(__name__)

PK_NONCE = "pk_nonce"  # this browser's binding for passkey ceremonies (gw_session)
PK_CREATED = "pk_created"  # handle of the pending credential this browser registered (gw_session)
PK_STEPUP = "pk_stepup"  # {person_uid, generation, credential_pk, at} after a step-up assertion (gw_session)
PK_DISMISSED = "pk_dismissed"  # the guest chose "Maybe later" (gw_session)
TX_SHAPE = re.compile(r"[A-Za-z0-9_-]{16,128}")  # an opaque transaction id; /auth/passkey does the real checks
NO_STORE = {"Cache-Control": "no-store"}
NOT_POSSIBLE = "Signing in with a passkey isn't possible from this device right now."
UNAVAILABLE = "Passkeys aren't available right now. Try again in a moment."
RELOAD_SECONDS = 15


def on_guest_host(request: Request) -> bool:
    """Whether the request's `Host` header (never X-Forwarded-Host) is the guest host."""
    guest = hostname_of(urlsplit(request.app.state.services.settings.public_guest_url.strip()).netloc)
    return bool(guest) and hostname_of(request.headers.get("host")) == guest


def require_guest_host(request: Request) -> None:
    """Design 12.7: these routes exist only on the guest host."""
    if not on_guest_host(request):
        raise HTTPException(status_code=404)


def require_enabled(request: Request) -> None:
    """The POST endpoints of /passkeys don't exist while passkeys are off."""
    if not request.app.state.services.settings.passkeys_enabled:
        raise HTTPException(status_code=404)


router = APIRouter(dependencies=[Depends(require_guest_host)], include_in_schema=False)


def browser_nonce(request: Request) -> str:
    """This browser's passkey binding, created on first use."""
    nonce = request.session.get(PK_NONCE)
    if not nonce:
        nonce = request.session[PK_NONCE] = secrets.token_urlsafe(32)
    return nonce


class Denied(Exception):
    """Not this transaction, not this person, or not eligible: the generic denial."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


@dataclass
class SignInContext:
    tx: AuthTransaction
    app: ProtectedApp
    subject: Subject

    @property
    def person_uid(self) -> str:
        return self.subject.person.contact_uid


async def sign_in_context(request: Request, session: Session, tx_id: str | None) -> SignInContext:
    """The open transaction, its enabled verified application, and an eligible subject who is the person
    who started it, inside the application's networks and audience. Raises Denied otherwise."""
    svc = request.app.state.services
    tx = svc.protected.open_transaction(session, tx_id if isinstance(tx_id, str) else None)
    if tx is None:
        raise Denied("transaction")
    app = svc.protected.get_app(session, tx.app_id)
    if not app.enabled or app.policy != AppPolicy.verified_elevated.value:
        raise Denied("app_unavailable")
    subject = await identify_request(request, session)
    if not subject.eligible:
        raise Denied(f"device_{subject.reason}")
    if subject.person.contact_uid != tx.start_person_uid:
        raise Denied("other_person")
    if not svc.protected.in_app_networks(app, subject.ip):
        raise Denied("outside_app_networks")
    if not svc.protected.in_audience(session, app, subject.person.contact_uid):
        raise Denied("not_in_audience")
    return SignInContext(tx, app, subject)


def _page(request: Request, template: str, status: int = 200, **ctx) -> Response:
    response = templates.TemplateResponse(request, template, ctx, status_code=status)
    response.headers.update(NO_STORE)
    return response


def _message(request: Request, status: int, heading: str, message: str) -> Response:
    return _page(request, "guest/passkey_message.html", status, heading=heading, message=message)


@router.get("/auth/passkey")
async def sign_in_page(request: Request, tx: str = "") -> Response:
    svc = request.app.state.services
    if not svc.settings.passkeys_enabled:
        return _message(request, 503, "Not available", UNAVAILABLE)
    browser_nonce(request)
    try:
        with session_scope() as session:
            ctx = await sign_in_context(request, session, tx)
            state = svc.passkeys.state(session, ctx.person_uid, created_here=request.session.get(PK_CREATED))
    except Denied as exc:
        log.info("passkey sign-in page refused: %s", exc.reason)
        return _message(request, 403, "Sorry", NOT_POSSIBLE)
    except Exception as exc:  # noqa: BLE001 - a neighbor or database failure refuses
        log.warning("passkey sign-in page failed: %s", type(exc).__name__)
        return _message(request, 503, "Not available", UNAVAILABLE)
    app_name = ctx.app.name or ctx.app.app_id
    if state.state == "approved":
        return _page(request, "guest/passkey_continue.html", app_name=app_name, tx=ctx.tx.id)
    if state.state == "pending":
        return _page(
            request, "guest/passkey_pending.html", app_name=app_name, confirm_code=state.confirm_code, reload=RELOAD_SECONDS
        )
    if state.state == "none":
        return _page(request, "guest/passkey_enroll.html", app_name=app_name, setup_url=f"/passkeys?tx={quote(ctx.tx.id)}")
    return _message(
        request,
        403,
        "Ask the administrator",
        "Your passkeys were removed. Ask the network administrator to reset them, then set up a new one.",
    )


async def _body(request: Request) -> dict:
    try:
        body = await request.json()
    except ValueError:
        return {}
    return body if isinstance(body, dict) else {}


def _json(status: int, **payload) -> JSONResponse:
    return JSONResponse(payload, status_code=status, headers=NO_STORE)


def _refused(exc: Exception) -> JSONResponse:
    if isinstance(exc, RateLimited):
        return _json(429, error=f"Too many attempts. Try again in {exc.retry_after} seconds.", retry_after=exc.retry_after)
    reason = getattr(exc, "reason", type(exc).__name__)
    log.info("passkey sign-in refused: %s", reason)
    return _json(403, error=NOT_POSSIBLE)


@router.post("/auth/passkey/options", dependencies=[Depends(csrf_protect)])
async def sign_in_options(request: Request) -> Response:
    svc = request.app.state.services
    if not svc.settings.passkeys_enabled:
        return _json(503, error=UNAVAILABLE)
    body = await _body(request)
    try:
        with session_scope() as session:
            ctx = await sign_in_context(request, session, body.get("tx"))
            ceremony = svc.passkeys.assertion_options(
                session,
                ctx.subject.person,
                binding=request.session.get(PK_NONCE),
                purpose=ChallengePurpose.login.value,
                mac=ctx.subject.mac,
                transaction_id=ctx.tx.id,
            )
    except (Denied, PasskeyError) as exc:
        return _refused(exc)
    except Exception as exc:  # noqa: BLE001 - a neighbor or database failure refuses
        log.warning("passkey sign-in options failed: %s", type(exc).__name__)
        return _json(503, error=UNAVAILABLE)
    return _json(200, challenge_id=ceremony.challenge_id, options=ceremony.options)


@router.post("/auth/passkey/verify", dependencies=[Depends(csrf_protect)])
async def sign_in_verify(request: Request) -> Response:
    svc = request.app.state.services
    if not svc.settings.passkeys_enabled:
        return _json(503, error=UNAVAILABLE)
    body = await _body(request)
    try:
        with session_scope() as session:
            ctx = await sign_in_context(request, session, body.get("tx"))
            cred = svc.passkeys.finish_assertion(
                session,
                ctx.subject.person,
                challenge_id=str(body.get("challenge_id") or ""),
                binding=request.session.get(PK_NONCE),
                response=body.get("response"),
                purpose=ChallengePurpose.login.value,
                mac=ctx.subject.mac,
                transaction_id=ctx.tx.id,
            )
            code = svc.protected.authenticate(
                session, ctx.tx.id, app=ctx.app, person_uid=ctx.person_uid, credential_pk=cred.id, mac=ctx.subject.mac
            )
    except (Denied, PasskeyError, SignInError) as exc:
        return _refused(exc)
    except Exception as exc:  # noqa: BLE001 - a neighbor or database failure refuses
        log.warning("passkey sign-in failed: %s", type(exc).__name__)
        return _json(503, error=UNAVAILABLE)
    redirect = f"https://{ctx.app.hostname}/_guest_auth/callback?tx={quote(ctx.tx.id, safe='')}&code={quote(code, safe='')}"
    return _json(200, redirect=redirect)


# ====================================================================== the guest's own passkeys
FORBIDDEN = "This isn't available from this device."
STEPUP_FAILED = "That passkey didn't work. Try again."
CANT_SET_UP = "Setting up a passkey isn't possible from this device right now."
LOST_ACCESS = "If you can't use your passkey any more, contact the administrator. Guests can't reset passkeys themselves."
REFUSALS = {
    "contact_admin": (403, "Your passkeys were removed. Contact the administrator to reset them."),
    "stepup_required": (403, "Verify with one of your passkeys first."),
    "pending_limit": (409, "A passkey request is already waiting for the administrator."),
    "limit_reached": (409, "You have reached the number of passkeys allowed."),
}
OUTCOMES = {
    PasskeyStatus.denied.value: "denied",
    PasskeyStatus.expired.value: "expired",
    PasskeyStatus.cancelled.value: "cancelled",
}
OUTCOME_TEXT = {
    "denied": "Your last passkey request was not approved.",
    "expired": "Your last passkey request expired before it was approved.",
    "cancelled": "Your last passkey request was cancelled.",
}


def tx_of(value) -> str | None:
    """A transaction id of the right shape, else None. Never anything else goes into a URL."""
    return value if isinstance(value, str) and TX_SHAPE.fullmatch(value) else None


def _next(tx: str | None) -> str:
    return f"/passkeys?tx={quote(tx, safe='')}" if tx else "/passkeys"


async def eligible_subject(request: Request, session: Session) -> Subject:
    subject = await identify_request(request, session)
    if not subject.eligible:
        raise Denied(f"device_{subject.reason}")
    return subject


def last_outcome(session: Session, person_uid: str, generation: int, now=None) -> str | None:
    """How the person's most recent request ended (denied, expired or cancelled), else None."""
    now = now or utcnow()
    last = session.exec(
        select(PasskeyCredential)
        .where(PasskeyCredential.person_uid == person_uid, PasskeyCredential.generation == generation)
        .order_by(col(PasskeyCredential.created_at).desc())
        .limit(1)
        .execution_options(populate_existing=True)
    ).first()
    if last is None:
        return None
    if last.status == PasskeyStatus.pending.value and last.expires_at and last.expires_at <= now:
        return "expired"
    return OUTCOMES.get(last.status)


def credentials_of(session: Session, person_uid: str, generation: int) -> list[PasskeyCredential]:
    return list(
        session.exec(
            select(PasskeyCredential)
            .where(PasskeyCredential.person_uid == person_uid, PasskeyCredential.generation == generation)
            .order_by(col(PasskeyCredential.created_at).desc())
            .limit(20)
            .execution_options(populate_existing=True)
        ).all()
    )


async def portal_prompt(request: Request, session: Session) -> dict | None:
    """What the connected and success pages show about passkeys: None (no passkey UI at all: passkeys off,
    another host, standard guest, unknown or blocked device) or the state and whether "Maybe later" was chosen."""
    svc = request.app.state.services
    if not svc.settings.passkeys_enabled or not on_guest_host(request):
        return None
    try:
        subject = await identify_request(request, session)
        if not subject.eligible:
            return None
        state = svc.passkeys.state(session, subject.person.contact_uid, created_here=request.session.get(PK_CREATED))
    except Exception as exc:  # noqa: BLE001 - no passkey UI is the safe answer
        log.warning("passkey prompt skipped: %s", type(exc).__name__)
        return None
    return {"state": state.state, "dismissed": bool(request.session.get(PK_DISMISSED))}


def _forbidden_page(request: Request) -> Response:
    return _message(request, 403, "Sorry", FORBIDDEN)


@router.get("/passkeys")
async def manage_page(request: Request, tx: str = "") -> Response:
    svc = request.app.state.services
    if not svc.settings.passkeys_enabled:
        return _message(request, 503, "Not available", UNAVAILABLE)
    browser_nonce(request)
    tx_id = tx_of(tx)
    try:
        with session_scope() as session:
            subject = await eligible_subject(request, session)
            uid = subject.person.contact_uid
            state = svc.passkeys.state(session, uid, created_here=request.session.get(PK_CREATED))
            stepped = state.identity is not None and svc.passkeys.stepup_valid(session, uid, request.session.get(PK_STEPUP))
            generation = state.identity.generation if state.identity else 0
            outcome = last_outcome(session, uid, generation) if state.state in ("none", "locked") else None
            credentials = credentials_of(session, uid, generation) if stepped else []
            created_here = request.session.get(PK_CREATED) or ""
            pending_here = bool(state.pending and created_here and hmac.compare_digest(created_here, state.pending.id))
            view = {
                "state": state.state,
                "outcome": OUTCOME_TEXT.get(outcome) if outcome else None,
                "confirm_code": state.confirm_code,
                "pending_id": state.pending.id if state.pending else None,
                "pending_here": pending_here,
                "stepped": stepped,
                "credentials": credentials,
            }
    except Denied as exc:
        log.info("passkey page refused: %s", exc.reason)
        return _forbidden_page(request)
    except Exception as exc:  # noqa: BLE001 - a neighbor or database failure refuses
        log.warning("passkey page failed: %s", type(exc).__name__)
        return _message(request, 503, "Not available", UNAVAILABLE)
    if tx_id and state.state == "approved":
        return RedirectResponse("/auth/passkey?tx=" + quote(tx_id, safe=""), status_code=303)
    return _page(request, "guest/passkeys.html", tx=tx_id, lost_access=LOST_ACCESS, **view)


@router.get("/passkeys/status", dependencies=[Depends(require_enabled)])
async def status(request: Request) -> Response:
    svc = request.app.state.services
    try:
        with session_scope() as session:
            subject = await eligible_subject(request, session)
            uid = subject.person.contact_uid
            state = svc.passkeys.state(session, uid)
            outcome = last_outcome(session, uid, state.identity.generation) if state.state == "none" and state.identity else None
    except Denied:
        return _json(403, error=FORBIDDEN)
    except Exception as exc:  # noqa: BLE001
        log.warning("passkey status failed: %s", type(exc).__name__)
        return _json(503, error=UNAVAILABLE)
    return _json(200, state=outcome or state.state, pending=state.pending is not None)


def _ceremony_refusal(exc: Exception, fallback: str) -> JSONResponse:
    if isinstance(exc, RateLimited):
        return _json(429, error=f"Too many attempts. Try again in {exc.retry_after} seconds.", retry_after=exc.retry_after)
    reason = getattr(exc, "reason", type(exc).__name__)
    log.info("passkey request refused: %s", reason)
    status_code, text = REFUSALS.get(reason, (403, fallback)) if isinstance(exc, PasskeyError) else (403, FORBIDDEN)
    return _json(status_code, error=text, stepup=reason == "stepup_required")


@router.post("/passkeys/register/options", dependencies=[Depends(require_enabled), Depends(csrf_protect)])
async def register_options(request: Request) -> Response:
    svc = request.app.state.services
    try:
        with session_scope() as session:
            subject = await eligible_subject(request, session)
            ceremony = svc.passkeys.registration_options(
                session,
                subject.person,
                binding=browser_nonce(request),
                mac=subject.mac,
                kind_context=request.session.get(PK_STEPUP),
            )
    except (Denied, PasskeyError) as exc:
        return _ceremony_refusal(exc, CANT_SET_UP)
    except Exception as exc:  # noqa: BLE001 - a neighbor or database failure refuses
        log.warning("passkey registration options failed: %s", type(exc).__name__)
        return _json(503, error=UNAVAILABLE)
    return _json(200, challenge_id=ceremony.challenge_id, options=ceremony.options)


@router.post("/passkeys/register/verify", dependencies=[Depends(require_enabled), Depends(csrf_protect)])
async def register_verify(request: Request) -> Response:
    svc = request.app.state.services
    body = await _body(request)
    name = body.get("name")
    try:
        with session_scope() as session:
            subject = await eligible_subject(request, session)
            cred = svc.passkeys.finish_registration(
                session,
                subject.person,
                challenge_id=str(body.get("challenge_id") or ""),
                binding=request.session.get(PK_NONCE),
                response=body.get("response"),
                name=name if isinstance(name, str) else None,
                ip=subject.ip,
                mac=subject.mac,
                user_agent=request.headers.get("user-agent"),
                kind_context=request.session.get(PK_STEPUP),
            )
            pk = cred.id
    except (Denied, PasskeyError) as exc:
        return _ceremony_refusal(exc, CANT_SET_UP)
    except Exception as exc:  # noqa: BLE001 - a neighbor or database failure refuses
        log.warning("passkey registration failed: %s", type(exc).__name__)
        return _json(503, error=UNAVAILABLE)
    request.session[PK_CREATED] = pk
    return _json(200, next=_next(tx_of(body.get("tx"))))


@router.post("/passkeys/auth/options", dependencies=[Depends(require_enabled), Depends(csrf_protect)])
async def stepup_options(request: Request) -> Response:
    svc = request.app.state.services
    try:
        with session_scope() as session:
            subject = await eligible_subject(request, session)
            ceremony = svc.passkeys.assertion_options(
                session,
                subject.person,
                binding=browser_nonce(request),
                purpose=ChallengePurpose.stepup.value,
                mac=subject.mac,
            )
    except (Denied, PasskeyError) as exc:
        return _ceremony_refusal(exc, STEPUP_FAILED)
    except Exception as exc:  # noqa: BLE001 - a neighbor or database failure refuses
        log.warning("passkey step-up options failed: %s", type(exc).__name__)
        return _json(503, error=UNAVAILABLE)
    return _json(200, challenge_id=ceremony.challenge_id, options=ceremony.options)


@router.post("/passkeys/auth/verify", dependencies=[Depends(require_enabled), Depends(csrf_protect)])
async def stepup_verify(request: Request) -> Response:
    svc = request.app.state.services
    body = await _body(request)
    try:
        with session_scope() as session:
            subject = await eligible_subject(request, session)
            cred = svc.passkeys.finish_assertion(
                session,
                subject.person,
                challenge_id=str(body.get("challenge_id") or ""),
                binding=request.session.get(PK_NONCE),
                response=body.get("response"),
                purpose=ChallengePurpose.stepup.value,
                mac=subject.mac,
            )
            stepup = svc.passkeys.new_stepup(cred)
    except (Denied, PasskeyError) as exc:
        return _ceremony_refusal(exc, STEPUP_FAILED)
    except Exception as exc:  # noqa: BLE001 - a neighbor or database failure refuses
        log.warning("passkey step-up failed: %s", type(exc).__name__)
        return _json(503, error=UNAVAILABLE)
    request.session[PK_STEPUP] = stepup
    return _json(200, next="/passkeys")


@router.post("/passkeys/later", dependencies=[Depends(require_enabled), Depends(csrf_protect)])
async def later(request: Request) -> Response:
    try:
        with session_scope() as session:
            await eligible_subject(request, session)
    except Denied:
        return _forbidden_page(request)
    except Exception as exc:  # noqa: BLE001
        log.warning("passkey dismissal failed: %s", type(exc).__name__)
        return _message(request, 503, "Not available", UNAVAILABLE)
    request.session[PK_DISMISSED] = True
    return RedirectResponse("/", status_code=303)


@router.post("/passkeys/{credential_pk}/cancel", dependencies=[Depends(require_enabled), Depends(csrf_protect)])
async def cancel(request: Request, credential_pk: str) -> Response:
    svc = request.app.state.services
    try:
        with session_scope() as session:
            subject = await eligible_subject(request, session)
            uid = subject.person.contact_uid
            cred = session.get(PasskeyCredential, credential_pk, populate_existing=True)
            if cred is None or cred.person_uid != uid:
                raise Denied("not_yours")
            created_here = request.session.get(PK_CREATED)
            here = isinstance(created_here, str) and hmac.compare_digest(created_here, cred.id)
            if not (here or svc.passkeys.stepup_valid(session, uid, request.session.get(PK_STEPUP))):
                raise Denied("not_allowed")
            try:
                svc.passkeys.cancel(session, cred.id, uid)
            except PasskeyError as exc:  # already decided: nothing to cancel
                log.info("passkey cancel refused: %s", exc.reason)
    except Denied as exc:
        log.info("passkey cancel refused: %s", exc.reason)
        return _forbidden_page(request)
    except Exception as exc:  # noqa: BLE001
        log.warning("passkey cancel failed: %s", type(exc).__name__)
        return _message(request, 503, "Not available", UNAVAILABLE)
    return RedirectResponse("/passkeys", status_code=303)
