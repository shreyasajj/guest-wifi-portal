"""Passkey routes on the guest host. This module has `/auth/passkey*`, the application sign-in (design
5.4); the guest's own `/passkeys*` pages build on the same helpers.

Every route answers only when the request's `Host` is the guest host (host of PUBLIC_GUEST_URL), else
404 (design 12.7). The browser is bound by a random `pk_nonce` in the signed `gw_session` cookie; a
ceremony is accepted only from the browser that asked for its options. Guests see generic text only.

    GET  /auth/passkey?tx=      state page: continue with passkey / waiting / set one up / ask the admin
    POST /auth/passkey/options  (CSRF) login challenge for the transaction
    POST /auth/passkey/verify   (CSRF) verify, stamp the transaction, mint the code -> {"redirect": callback}
"""

from __future__ import annotations

import logging
import secrets
from dataclasses import dataclass
from urllib.parse import quote, urlsplit

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse, Response
from sqlmodel import Session

from ..db import session_scope
from ..models import AppPolicy, AuthTransaction, ChallengePurpose, ProtectedApp
from ..passkeys import PasskeyError, RateLimited
from ..protected import SignInError, hostname_of
from ..security import csrf_protect
from ..subject import Subject, identify_request
from ..templating import templates

log = logging.getLogger(__name__)

PK_NONCE = "pk_nonce"  # this browser's binding for passkey ceremonies (gw_session)
PK_CREATED = "pk_created"  # handle of the pending credential this browser registered (gw_session)
NO_STORE = {"Cache-Control": "no-store"}
NOT_POSSIBLE = "Signing in with a passkey isn't possible from this device right now."
UNAVAILABLE = "Passkeys aren't available right now. Try again in a moment."
RELOAD_SECONDS = 15


def require_guest_host(request: Request) -> None:
    """Design 12.7: these routes exist only on the guest host (the `Host` header, never X-Forwarded-Host)."""
    guest = hostname_of(urlsplit(request.app.state.services.settings.public_guest_url.strip()).netloc)
    if not guest or hostname_of(request.headers.get("host")) != guest:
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
