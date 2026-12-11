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

from ..db import session_scope
from ..forwardauth import InvalidRequiredAccess, decide, parse_ip, parse_required_access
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
