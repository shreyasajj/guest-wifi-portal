"""`/auth/verify`: the Traefik ForwardAuth endpoint (standard and elevated guest access), and
`/auth/lookup`: the same standard check for trusted apps, with the person's name and level.

The required level comes only from the query string of the address configured in the Traefik
middleware (`?required_access=standard|elevated`). Traefik builds the auth request from that address
as-is; the original request's path and query only reach us in X-Forwarded-Uri, which is ignored, as are
cookies, the session and every other client header except a trusted X-Forwarded-For.

The answer is allow (`200 ok`) or deny and says nothing about the person: no level, no name.
Trusted apps that need those ask `/auth/lookup` with a token from GUEST_LOOKUP_TOKENS, from an address in
GUEST_LOOKUP_NETWORKS. The name is never written to a log.
"""

from __future__ import annotations

import html
import logging
from urllib.parse import parse_qsl

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, Response

from ..db import session_scope
from ..forwardauth import InvalidRequiredAccess, decide, parse_ip, parse_required_access
from ..models import AccessLevel
from ..security import _in_any, require_lookup_caller, resolve_client_ip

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
BAD_LOOKUP_IP = "ip must be the only parameter, given once, as an IPv4 or IPv6 address"
NAME_LIMIT = 100  # characters of an owner's display name given out


def clean_name(name: str | None) -> str | None:
    """An owner's display name for display: whitespace collapsed, at most NAME_LIMIT characters,
    stripped. None for a missing or blank name."""
    return " ".join((name or "").split())[:NAME_LIMIT].strip() or None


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
        required = parse_required_access(request.url.query)
    except InvalidRequiredAccess as exc:
        log.error("forward auth: misconfigured middleware address (%s); denying", exc)
        return _deny(400, "Access check misconfigured. Contact the network administrator.")

    ip = resolve_client_ip(peer, xff, st.trusted_proxy_networks)
    if _in_any(ip, st.trusted_proxy_networks):
        # Every hop is a proxy: no client to identify. A proxy is never trusted on its own behalf.
        _log_denial(request, required.value, ip, None, "no_client_address")
        return _deny(403, NOT_REGISTERED)
    if not needs_device(ip, st.forward_auth_untrusted):
        return PlainTextResponse("ok", headers=HEADERS)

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
        return PlainTextResponse("ok", headers=HEADERS)
    _log_denial(request, required.value, ip, mac, decision.reason)
    if decision.registered:
        # Signing in again would not help, so no link to the portal.
        return _deny(403, NO_PERMISSION)
    return _deny(403, NOT_REGISTERED, st.public_guest_url.rstrip("/") + "/" if st.public_guest_url else "")


def _lookup_ip(query: str) -> str:
    """The `ip` of a lookup: the only parameter, exactly once, an IPv4 or IPv6 address, read as `parse_ip`
    reads it for verify (zone dropped, IPv4-mapped IPv6 as IPv4)."""
    try:
        pairs = parse_qsl(query, keep_blank_values=True, strict_parsing=True)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=BAD_LOOKUP_IP) from exc
    address = parse_ip(pairs[0][1]) if len(pairs) == 1 and pairs[0][0] == "ip" else None
    if address is None:
        raise HTTPException(status_code=400, detail=BAD_LOOKUP_IP)
    return str(address)


def _answer(body: dict, status: int = 200, headers: dict | None = None) -> JSONResponse:
    return JSONResponse(body, status_code=status, headers={**HEADERS, **(headers or {})})


@router.get("/auth/lookup", include_in_schema=False)
async def lookup(request: Request) -> Response:
    """Decides exactly as a standard /auth/verify check for `ip` does, and says who it is. Forwarding
    headers are never read: the caller names the address, and its token makes that trustworthy."""
    try:
        require_lookup_caller(request)
        ip = _lookup_ip(request.url.query)
    except HTTPException as exc:
        return _answer({"detail": exc.detail}, exc.status_code, exc.headers)

    svc = request.app.state.services
    if not needs_device(ip, svc.settings.forward_auth_untrusted):
        return _answer({"allowed": True, "access": "outside-untrusted-networks", "name": None})
    try:
        mac = await svc.neighbors.mac_for(ip)
    except Exception as exc:  # noqa: BLE001 - any lookup failure is "unavailable"
        log.warning("guest lookup: neighbor lookup failed: %s", type(exc).__name__)
        return _answer({"detail": "unavailable"}, 503)
    try:
        with session_scope() as session:
            decision = decide(session, mac, AccessLevel.standard)
    except Exception as exc:  # noqa: BLE001 - a database failure is "unavailable"
        log.warning("guest lookup: database check failed: %s", type(exc).__name__)
        return _answer({"detail": "unavailable"}, 503)

    if not decision.allowed:
        return _answer({"allowed": False})  # no reason given
    return _answer({"allowed": True, "access": decision.level.value, "name": clean_name(decision.name)})
