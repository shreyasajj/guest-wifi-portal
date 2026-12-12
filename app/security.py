"""Client IP resolution (trusted proxies), CSRF, admin network restriction, auth helpers."""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import secrets

from fastapi import HTTPException, Request

from .paths import clean_path

_CSRF_KEY = "csrf"


def _in_any(ip: str, networks) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if getattr(addr, "ipv4_mapped", None):
        addr = addr.ipv4_mapped
    return any(addr in n for n in networks)


def resolve_client_ip(peer: str, xff: str | None, trusted) -> str:
    """Use X-Forwarded-For only when the direct peer is a trusted proxy.

    Walk the header right-to-left, skipping trusted proxies; the first untrusted hop is the
    client. A guest can prepend fake entries, but they sit left of the real one and are ignored.
    """
    if not peer or not _in_any(peer, trusted) or not xff:
        return peer
    hops = [h.strip() for h in xff.split(",") if h.strip()]
    for hop in reversed(hops):
        if not _in_any(hop, trusted):
            return hop
    return hops[0] if hops else peer


def client_ip(request: Request) -> str:
    st = request.app.state.services.settings
    peer = request.client.host if request.client else ""
    return resolve_client_ip(peer, request.headers.get("x-forwarded-for"), st.trusted_proxy_networks)


def ip_in_admin_networks(request: Request) -> bool:
    return _in_any(client_ip(request), request.app.state.services.settings.admin_networks)


# ---------------------------------------------------------------- CSRF
def csrf_token(request: Request) -> str:
    tok = request.session.get(_CSRF_KEY)
    if not tok:
        tok = secrets.token_urlsafe(32)
        request.session[_CSRF_KEY] = tok
    return tok


async def csrf_protect(request: Request) -> None:
    if request.method in ("GET", "HEAD", "OPTIONS"):
        return
    expected = request.session.get(_CSRF_KEY)
    sent = request.headers.get("x-csrf-token")
    if not sent:
        form = await request.form()
        sent = form.get("csrf_token")
    if not expected or not sent or not hmac.compare_digest(str(sent), str(expected)):
        raise HTTPException(status_code=403, detail="CSRF check failed. Reload the page and try again.")


# ---------------------------------------------------------------- admin
def require_admin_network(request: Request) -> None:
    if not ip_in_admin_networks(request):
        raise HTTPException(status_code=404)


def current_admin(request: Request) -> dict | None:
    return request.session.get("admin")


NEXT_MAX = 300
NEXT_REFUSED = ("/admin/login", "/admin/logout", "/admin/oidc/")


def safe_admin_next(value: str | None) -> str:
    """Where to send an admin after signing in: only a same-origin path under /admin/ ("" otherwise).
    The path must already be in its final form: no "." or ".." segment and no double encoding, in the
    raw or the percent-decoded form, no backslash or control character, and both forms under /admin/.
    The sign-in pages themselves are refused so a link can't loop."""
    if not value or len(value) > NEXT_MAX:
        return ""
    parts = clean_path(value)
    if parts is None or not all(p.startswith("/admin/") and not p.startswith(NEXT_REFUSED) for p in parts):
        return ""
    # The same string, put back on its fixed prefix: what leaves here always starts with "/admin/".
    return "/admin/" + value[len("/admin/") :]


def _bearer(request: Request) -> str:
    auth = request.headers.get("authorization", "")
    return auth[7:].strip() if auth.lower().startswith("bearer ") else ""


HASH_PREFIX = "sha256:"


def hash_token(token: str) -> str:
    """The `sha256:<hex>` form of a token, for API_TOKENS, API_ACCESS_ADMIN_TOKENS and GUEST_LOOKUP_TOKENS
    (python -m app.hashtoken)."""
    return HASH_PREFIX + hashlib.sha256(token.encode()).hexdigest()


def _token_in(token: str, tokens: list[str]) -> bool:
    """Entries are either `sha256:<hex>` (only the hash is in .env) or the plain token. Tokens are long
    and random, so a plain SHA-256 is enough and costs nothing per request. Every entry is compared."""
    if not token:
        return False
    hashed = hash_token(token).encode()
    plain = token.encode()
    found = False
    for entry in tokens:
        if entry.lower().startswith(HASH_PREFIX):
            found |= hmac.compare_digest(hashed, entry.lower().encode())
        else:
            found |= hmac.compare_digest(plain, entry.encode())
    return found


def require_api_token(request: Request) -> str:
    """API_TOKENS, plus API_ACCESS_ADMIN_TOKENS (which may do everything an API token can)."""
    require_admin_network(request)
    st = request.app.state.services.settings
    token = _bearer(request)
    if _token_in(token, st.api_token_list) or _token_in(token, st.access_admin_token_list):
        return "home_assistant"
    raise HTTPException(status_code=401, detail="invalid token", headers={"WWW-Authenticate": "Bearer"})


def token_is_access_admin(request: Request) -> bool:
    return _token_in(_bearer(request), request.app.state.services.settings.access_admin_token_list)


def require_access_admin_token(request: Request) -> str:
    """Changing access levels needs a token from API_ACCESS_ADMIN_TOKENS; API_TOKENS are not enough."""
    require_api_token(request)
    if token_is_access_admin(request):
        return "api_access_admin"
    raise HTTPException(status_code=403, detail="this token may not change access levels")


def require_lookup_caller(request: Request) -> None:
    """/auth/lookup callers: off (404) unless GUEST_LOOKUP_TOKENS and GUEST_LOOKUP_NETWORKS are both set,
    then the TCP peer must be in those networks (403) and send one of those tokens (401). Forwarding
    headers are never read: a guest reaching this through the reverse proxy is the proxy's address."""
    st = request.app.state.services.settings
    tokens, networks = st.guest_lookup_token_list, st.guest_lookup_network_list
    if not tokens or not networks:
        raise HTTPException(status_code=404)
    if not _in_any(request.client.host if request.client else "", networks):
        raise HTTPException(status_code=403)
    if not _token_in(_bearer(request), tokens):
        raise HTTPException(status_code=401, detail="invalid token", headers={"WWW-Authenticate": "Bearer"})
