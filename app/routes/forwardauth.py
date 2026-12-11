"""`/auth/verify`: the Traefik ForwardAuth endpoint (standard and elevated guest access).

The required level comes only from the query string of the address configured in the Traefik
middleware (`?required_access=standard|elevated`). Traefik builds the auth request from that address
as-is; the original request's path and query only reach us in X-Forwarded-Uri, which is ignored, as are
cookies, the session and every other client header except a trusted X-Forwarded-For.

An allowed device that has an owner also gets `X-Guest-Name`: the owner's display name, percent-encoded
UTF-8, so a trusted caller (Traefik with `authResponseHeaders`, or an app asking the way Traefik does)
can greet the person without asking for a name. It is display text and grants nothing; it is never sent
on a denial or to clients outside the untrusted networks (no device was identified there).
"""

from __future__ import annotations

import html
import logging
from urllib.parse import quote

from fastapi import APIRouter, Request
from fastapi.responses import HTMLResponse, PlainTextResponse, Response
from sqlmodel import select

from ..db import session_scope
from ..forwardauth import AuthQuery, InvalidRequiredAccess, decide, parse_forward_auth, parse_ip
from ..models import AppAudience, AppPolicy, Device
from ..protected import hostname_of
from ..security import _in_any, resolve_client_ip

log = logging.getLogger(__name__)

router = APIRouter()

NO_PERMISSION = (
    "Your device is registered, but you do not have permission to access this service. "
    "Contact the network administrator if you need additional access."
)
NOT_REGISTERED = "This service is only available to registered devices on the guest Wi-Fi."
UNAVAILABLE = "Access could not be checked right now. Try again in a moment."
METHODS = ["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"]
HEADERS = {"Cache-Control": "no-store"}
NAME_LIMIT = 100  # characters of the display name sent in X-Guest-Name


def name_header(name: str | None) -> dict[str, str]:
    """`X-Guest-Name` for an owner's display name: whitespace collapsed, at most NAME_LIMIT characters,
    percent-encoded UTF-8 (only ASCII letters, digits, `-._~` and `%XX`). Nothing for an empty name."""
    name = " ".join((name or "").split())[:NAME_LIMIT].strip()
    return {"X-Guest-Name": quote(name, safe="")} if name else {}


def needs_device(ip: str, untrusted) -> bool:
    """Clients in FORWARD_AUTH_UNTRUSTED_NETWORKS must be registered; everyone else passes. With no
    networks configured, or an address that can't be read, every client must be registered."""
    if not untrusted or parse_ip(ip) is None:
        return True
    return _in_any(ip, untrusted)


def _site(request: Request) -> str:
    """The site the guest asked for, for the log line only (never for the decision). Client-supplied."""
    host = request.headers.get("x-forwarded-host", "")
    return "".join(c for c in host if c.isprintable() and not c.isspace())[:100] or "-"


def _log_denial(request: Request, required: str, ip: str, mac: str | None, reason: str) -> None:
    if request.app.state.services.settings.forward_auth_log_denials:
        log.warning(
            "forward auth: denied %s access to %s for %s (mac %s): %s", required, _site(request), ip, mac or "unknown", reason
        )


def _deny(status: int, message: str, link: str = "") -> Response:
    extra = f'<p><a href="{html.escape(link)}">{html.escape(link)}</a></p>' if link else ""
    body = (
        '<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width">'
        f"<title>Access denied</title><body><p>{html.escape(message)}</p>{extra}</body></html>"
    )
    return HTMLResponse(body, status_code=status, headers=HEADERS)


@router.api_route("/auth/verify", methods=METHODS, include_in_schema=False)
async def verify(request: Request) -> Response:
    svc = request.app.state.services
    st = svc.settings
    peer = request.client.host if request.client else ""
    # Only the reverse proxy may ask, and it must say who the client is. Asked directly (or without
    # X-Forwarded-For), the "client" would be the proxy itself, which is outside the untrusted networks.
    xff = request.headers.get("x-forwarded-for")
    if not _in_any(peer, st.trusted_proxy_networks) or not xff:
        _log_denial(request, "-", peer or "-", None, "not_through_trusted_proxy")
        return _deny(403, NOT_REGISTERED)
    try:
        query = parse_forward_auth(request.url.query)
    except InvalidRequiredAccess as exc:
        log.error("forward auth: misconfigured middleware address (%s); denying", exc)
        return _deny(400, "Access check misconfigured. Contact the network administrator.")

    ip = resolve_client_ip(peer, xff, st.trusted_proxy_networks)
    if _in_any(ip, st.trusted_proxy_networks):
        # Every hop is a proxy: no client to identify. A proxy is never trusted on its own behalf.
        _log_denial(request, query.access, ip, None, "no_client_address")
        return _deny(403, NOT_REGISTERED)
    if query.app_id is not None:
        return await verify_app(request, query, ip)
    required = query.level
    if not needs_device(ip, st.forward_auth_untrusted):
        return PlainTextResponse("ok", headers={**HEADERS, "X-Guest-Access": "outside-untrusted-networks"})

    try:
        mac = await svc.neighbors.mac_for(ip)
    except Exception as exc:  # noqa: BLE001 - any lookup failure denies
        log.warning("forward auth: neighbor lookup failed, denying: %s", type(exc).__name__)
        return _deny(503, UNAVAILABLE)
    try:
        with session_scope() as session:
            decision = decide(session, mac, required)
    except Exception as exc:  # noqa: BLE001 - a database failure denies
        log.warning("forward auth: database check failed, denying: %s", type(exc).__name__)
        return _deny(503, UNAVAILABLE)

    if decision.allowed:
        headers = {**HEADERS, "X-Guest-Access": decision.level.value, **name_header(decision.name)}
        return PlainTextResponse("ok", headers=headers)
    _log_denial(request, required.value, ip, mac, decision.reason)
    if decision.registered:
        # Signing in again would not help, so no link to the portal.
        return _deny(403, NO_PERMISSION)
    return _deny(403, NOT_REGISTERED, st.public_guest_url.rstrip("/") + "/" if st.public_guest_url else "")


# ------------------------------------------------------------ protected applications
SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}
APP_UNAVAILABLE = "This service is not available. Contact the network administrator."
SIGN_IN_REQUIRED = "Sign-in required."


def session_cookie_name(secure: bool) -> str:
    """`__Host-gwa_session`; without the prefix only when cookies aren't Secure (development over http)."""
    return "__Host-gwa_session" if secure else "gwa_session"


def state_cookie_name(secure: bool) -> str:
    return "__Host-gwa_state" if secure else "gwa_state"


def is_navigation(request: Request) -> bool:
    """A top-level page load: forwarded method GET and Sec-Fetch-Mode navigate, or (no Sec-Fetch-Mode
    forwarded) an Accept header asking for HTML. Only chooses between a redirect and a 401."""
    h = request.headers
    if h.get("x-forwarded-method", "").upper() != "GET":
        return False
    mode = h.get("sec-fetch-mode")
    if mode is not None:
        return mode.lower() == "navigate"
    return "text/html" in h.get("accept", "").lower()


def fetch_site_denied(request: Request) -> bool:
    """Design 12.8 (only ever denies): a non-safe method from anything but same-origin/none, or a GET that
    isn't a navigation from another site."""
    site = request.headers.get("sec-fetch-site")
    if site is None:
        return False
    site = site.lower()
    method = request.headers.get("x-forwarded-method", "").upper()
    if method not in SAFE_METHODS:
        return site not in ("same-origin", "none")
    return method == "GET" and not is_navigation(request) and site == "cross-site"


def _misconfigured(request: Request, app_id: str, problem: str) -> Response:
    log.error("forward auth: middleware for application %s is misconfigured (%s); denying", app_id, problem)
    return _deny(403, APP_UNAVAILABLE)


async def verify_app(request: Request, query: AuthQuery, ip: str) -> Response:
    """Fail closed: any exception anywhere in the application branch is a 503."""
    try:
        return await _verify_app(request, query, ip)
    except Exception as exc:  # noqa: BLE001 - never allow on an unexpected error
        log.warning("forward auth: application check failed, denying: %s", type(exc).__name__)
        return _deny(503, UNAVAILABLE)


async def _verify_app(request: Request, query: AuthQuery, ip: str) -> Response:
    """`app=` given: design 5.4 (and 12.6, 12.8). For verified_elevated, in order: application, host and
    policy; https; passkeys enabled; fetch metadata; networks; device and person; audience; session;
    otherwise a redirect to sign in (navigations) or 401. For standard/elevated only the application's
    enabled, host, network and audience checks are added. Any exception denies."""
    svc = request.app.state.services
    st = svc.settings
    try:
        with session_scope() as session:
            app = svc.protected.get_app(session, query.app_id)
    except Exception as exc:  # noqa: BLE001 - a database failure denies
        log.warning("forward auth: database check failed, denying: %s", type(exc).__name__)
        return _deny(503, UNAVAILABLE)
    if app is None:
        return _misconfigured(request, query.app_id, "no such application")
    if app.policy != query.access:
        return _misconfigured(request, app.app_id, f"required_access {query.access} but the application's policy is {app.policy}")
    if hostname_of(request.headers.get("x-forwarded-host")) != app.hostname:
        return _misconfigured(request, app.app_id, f"forwarded host {_site(request)} is not {app.hostname}")
    if not app.enabled:
        _log_denial(request, query.access, ip, None, "app_disabled")
        return _deny(403, APP_UNAVAILABLE)
    verified = query.verified
    if verified:
        if request.headers.get("x-forwarded-proto", "").lower() != "https":
            return _misconfigured(request, app.app_id, "X-Forwarded-Proto is not https")
        if not st.passkeys_enabled:
            log.warning("forward auth: passkeys are disabled; denying verified access to %s", app.app_id)
            return _deny(503, UNAVAILABLE)
        if fetch_site_denied(request):
            _log_denial(request, query.access, ip, None, "cross_site_request")
            return _deny(403, NO_PERMISSION)
        if not svc.protected.in_app_networks(app, ip):
            _log_denial(request, query.access, ip, None, "outside_app_networks")
            return _deny(403, NOT_REGISTERED)
    else:
        if not svc.protected.app_networks_allow(app, ip):
            _log_denial(request, query.access, ip, None, "outside_app_networks")
            return _deny(403, NOT_REGISTERED)
        if not needs_device(ip, st.forward_auth_untrusted):
            return PlainTextResponse("ok", headers={**HEADERS, "X-Guest-Access": "outside-untrusted-networks"})

    try:
        mac = await svc.neighbors.mac_for(ip)
    except Exception as exc:  # noqa: BLE001 - any lookup failure denies
        log.warning("forward auth: neighbor lookup failed, denying: %s", type(exc).__name__)
        return _deny(503, UNAVAILABLE)
    cookie = request.cookies.get(session_cookie_name(st.session_cookie_secure))
    try:
        with session_scope() as session:
            decision = decide(session, mac, query.level)
            device = session.exec(select(Device).where(Device.mac == mac)).first() if decision.allowed else None
            if decision.allowed and (device is None or (verified and not device.person_uid)):
                raise LookupError("device or owner vanished after the decision")
            person_uid = device.person_uid if device else None
            # A device without an owner (allowed standard) is in an "all" audience and nothing else.
            in_audience = (
                svc.protected.in_audience(session, app, person_uid) if person_uid else app.audience == AppAudience.all.value
            )
            check = svc.protected.check_session(session, app, cookie, person_uid=person_uid) if verified and person_uid else None
    except Exception as exc:  # noqa: BLE001 - a database failure denies
        log.warning("forward auth: database check failed, denying: %s", type(exc).__name__)
        return _deny(503, UNAVAILABLE)

    if not decision.allowed:
        _log_denial(request, query.access, ip, mac, decision.reason)
        if decision.registered:
            return _deny(403, NO_PERMISSION)
        return _deny(403, NOT_REGISTERED, st.public_guest_url.rstrip("/") + "/" if st.public_guest_url else "")
    if not in_audience:
        _log_denial(request, query.access, ip, mac, "not_in_audience")
        return _deny(403, NO_PERMISSION)
    if not verified:
        headers = {**HEADERS, "X-Guest-Access": decision.level.value, **name_header(decision.name)}
        return PlainTextResponse("ok", headers=headers)
    if check.ok:
        try:
            with session_scope() as session:
                svc.protected.touch(session, app, check.row)
        except Exception as exc:  # noqa: BLE001 - a failed bookkeeping write never denies an allowed request
            log.warning("forward auth: could not record session use: %s", type(exc).__name__)
        headers = {**HEADERS, "X-Guest-Access": AppPolicy.verified_elevated.value, **name_header(decision.name)}
        return PlainTextResponse("ok", headers=headers)
    if check.row is not None:
        _log_denial(request, query.access, ip, mac, f"session_{check.reason}")
    if is_navigation(request):
        target = request.headers.get("x-forwarded-uri") or "/"
        location = f"https://{app.hostname}/_guest_auth/start?rt={quote(target, safe='')}"
        return Response(status_code=302, headers={**HEADERS, "Location": location})
    return PlainTextResponse(SIGN_IN_REQUIRED, status_code=401, headers=HEADERS)
