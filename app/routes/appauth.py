"""`/_guest_auth/*`: the sign-in endpoints of a protected application, reached through its own host.

Traefik routes `Host(<app>) && PathPrefix(/_guest_auth/)` to the portal without the verified middleware.
These routes answer only a trusted proxy, and only when the `Host` header (never X-Forwarded-Host) is
the hostname of an enabled verified_elevated application; anything else is 404. They never read or write
the portal's `gw_session` cookie (the session middleware skips this prefix), send `Cache-Control:
no-store` and `Referrer-Policy: no-referrer`, and render self-contained pages (the application host
serves no portal assets).

    GET  start?rt=          transaction + state cookie -> 302 guest host /auth/passkey?tx=
    GET  callback?tx=&code= code + state cookie + device recheck -> session cookie -> 303 return path
    GET  logout             confirmation page
    POST logout             revoke the presented session, clear its cookie
"""

from __future__ import annotations

import contextlib
import html
import logging
from urllib.parse import quote

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, Response

from ..db import session_scope
from ..models import ProtectedApp
from ..protected import SignInError
from ..security import _in_any, client_ip
from ..subject import identify
from .forwardauth import session_cookie_name, state_cookie_name

log = logging.getLogger(__name__)

router = APIRouter(prefix="/_guest_auth", include_in_schema=False)

PREFIX = "/_guest_auth/"
HEADERS = {"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"}
NOT_ALLOWED = "You can't sign in to this service from this device."
FAILED = "Sign-in didn't work. Please start again."
UNAVAILABLE = "Sign-in isn't available right now. Try again in a moment."
TOO_MANY = "Too many sign-in attempts. Wait a few minutes and try again."


class _NotHere(Exception):
    """Not a trusted proxy, or not an enabled verified application's host: answer 404."""


def _page(status: int, title: str, body: str) -> HTMLResponse:
    page = (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f"<title>{html.escape(title)}</title></head>"
        '<body style="font-family:system-ui,sans-serif;max-width:32rem;margin:3rem auto;padding:0 1rem;line-height:1.5">'
        f'<h1 style="font-size:1.4rem">{html.escape(title)}</h1>{body}</body></html>'
    )
    return HTMLResponse(page, status_code=status, headers=dict(HEADERS))


def _message(status: int, title: str, text: str, *, again: bool = False) -> HTMLResponse:
    link = '<p><a href="/">Start again</a></p>' if again else ""
    return _page(status, title, f"<p>{html.escape(text)}</p>{link}")


def _cookie_attrs(request: Request) -> dict:
    secure = request.app.state.services.settings.session_cookie_secure
    return {"path": "/", "secure": secure, "httponly": True, "samesite": "lax"}


def _clear(request: Request, response: Response, name: str) -> None:
    response.delete_cookie(name, **_cookie_attrs(request))


def _app(request: Request, session) -> ProtectedApp:
    svc = request.app.state.services
    peer = request.client.host if request.client else ""
    if not _in_any(peer, svc.settings.trusted_proxy_networks):
        raise _NotHere
    app = svc.protected.app_for_host(session, request.headers.get("host", ""))
    if app is None:
        raise _NotHere
    return app


def _not_found() -> Response:
    return Response(status_code=404, headers=dict(HEADERS))


@router.get("/start")
async def start(request: Request, rt: str = "/") -> Response:
    svc = request.app.state.services
    st = svc.settings
    names = state_cookie_name(st.session_cookie_secure)
    ip = client_ip(request)
    try:
        with session_scope() as session:
            app = _app(request, session)
            if not st.passkeys_enabled:
                return _message(503, "Not available", UNAVAILABLE)
            retry = svc.protected.start_retry_after(session, ip)
            if retry:
                response = _message(429, "Please wait", TOO_MANY)
                response.headers["Retry-After"] = str(retry)
                return response
            subject = await identify(svc, session, ip)
            if (
                not subject.eligible
                or not svc.protected.in_app_networks(app, ip)
                or not svc.protected.in_audience(session, app, subject.person.contact_uid)
            ):
                log.info("guest auth: start for %s refused for %s: %s", app.app_id, ip, subject.reason)
                return _message(403, "Not available", NOT_ALLOWED)
            tx, state = svc.protected.start_transaction(session, app, return_to=rt, person_uid=subject.person.contact_uid, ip=ip)
    except _NotHere:
        return _not_found()
    except Exception as exc:  # noqa: BLE001 - a neighbor or database failure refuses
        log.warning("guest auth: start failed: %s", type(exc).__name__)
        return _message(503, "Not available", UNAVAILABLE)
    location = f"{st.public_guest_url.rstrip('/')}/auth/passkey?tx={quote(tx.id, safe='')}"
    response = Response(status_code=302, headers={**HEADERS, "Location": location})
    response.set_cookie(names, state, max_age=st.auth_transaction_seconds, **_cookie_attrs(request))
    return response


@router.get("/callback")
async def callback(request: Request, tx: str = "", code: str = "") -> Response:
    svc = request.app.state.services
    st = svc.settings
    state_name = state_cookie_name(st.session_cookie_secure)
    session_name = session_cookie_name(st.session_cookie_secure)
    ip = client_ip(request)
    try:
        with session_scope() as session:
            app = _app(request, session)
            if not st.passkeys_enabled:
                svc.protected.cancel_transaction(session, tx)
                return _message(503, "Not available", UNAVAILABLE)
            subject = await identify(svc, session, ip)
            if not subject.eligible or not svc.protected.in_app_networks(app, ip):
                raise SignInError(f"device_{subject.reason}" if not subject.eligible else "outside_app_networks")

            def respond(return_to: str, token: str) -> Response:
                # Built inside the sign-in transaction: if this fails, the session is never created.
                response = Response(status_code=303, headers={**HEADERS, "Location": f"https://{app.hostname}{return_to}"})
                response.set_cookie(session_name, token, max_age=app.session_absolute_seconds, **_cookie_attrs(request))
                _clear(request, response, state_name)
                return response

            signed_in = svc.protected.complete_sign_in(
                session,
                app,
                tx_id=tx,
                code=code,
                state=request.cookies.get(state_name),
                person_uid=subject.person.contact_uid,
                mac=subject.mac,
                ip=ip,
                user_agent=request.headers.get("user-agent"),
                presented_token=request.cookies.get(session_name),
                respond=respond,
            )
    except _NotHere:
        return _not_found()
    except SignInError as exc:
        with session_scope() as session:
            svc.protected.cancel_transaction(session, tx)
        log.info("guest auth: callback refused: %s", exc.reason)
        response = _message(403, "Sign-in failed", FAILED, again=True)
        _clear(request, response, state_name)
        return response
    except Exception as exc:  # noqa: BLE001 - a neighbor or database failure refuses
        log.warning("guest auth: callback failed: %s", type(exc).__name__)
        with contextlib.suppress(Exception), session_scope() as session:  # the database may be the problem
            svc.protected.cancel_transaction(session, tx)
        return _message(503, "Not available", UNAVAILABLE, again=True)
    return signed_in.response


LOGOUT_FORM = (
    '<p>Sign out of this service on this browser?</p><form method="post" action="/_guest_auth/logout">'
    '<button type="submit" style="font-size:1rem;padding:.5rem 1rem">Sign out</button></form>'
)


@router.get("/logout")
async def logout_page(request: Request) -> Response:
    try:
        with session_scope() as session:
            _app(request, session)
    except _NotHere:
        return _not_found()
    return _page(200, "Sign out", LOGOUT_FORM)


@router.post("/logout")
async def logout(request: Request) -> Response:
    svc = request.app.state.services
    name = session_cookie_name(svc.settings.session_cookie_secure)
    try:
        with session_scope() as session:
            app = _app(request, session)
            svc.protected.revoke_token(session, app, request.cookies.get(name))
    except _NotHere:
        return _not_found()
    except Exception as exc:  # noqa: BLE001
        log.warning("guest auth: sign-out failed: %s", type(exc).__name__)
        return _message(503, "Not available", UNAVAILABLE)
    response = _message(200, "Signed out", "You are signed out of this service on this browser.")
    _clear(request, response, name)
    return response
