"""Traefik configuration for a protected application: file-provider YAML and Docker labels, plus warnings.

Pure functions. The portal never writes Traefik configuration anywhere; the admin copies the text into
their own setup. Deployment details (entry point, certificate resolver, service URLs, existing middleware
names) are `options`, with `<angle-bracket>` placeholders when the admin has not typed them in.

Every value that reaches the output is validated first (names and URLs against strict patterns, networks
parsed as CIDRs) and written as a double-quoted JSON string, which is also a valid YAML double-quoted
scalar, so no value can leave its scalar or its label."""

from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass, fields
from urllib.parse import urlsplit

from .config import Settings
from .models import ProtectedApp
from .protected import CALLBACK_PREFIX, HOSTNAME, SLUG, hostname_of

# The callback router must win over the application's own router whatever the application's rule length.
GUEST_AUTH_PRIORITY = 10000
AUTH_REQUEST_HEADERS = ["Cookie", "Accept", "User-Agent", "Sec-Fetch-Mode", "Sec-Fetch-Dest", "Sec-Fetch-Site"]
# The portal sends neither header. Listing them makes Traefik delete any copy a client sends, so a backend
# never sees a forged one.
AUTH_RESPONSE_HEADERS = ["X-Guest-Access", "X-Guest-Name"]

NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.@-]{0,62}")
URL = re.compile(r"https?://[A-Za-z0-9][A-Za-z0-9.-]{0,252}(?::[0-9]{1,5})?")
PATH = re.compile(r"/[A-Za-z0-9._~/-]{0,198}")
POLICIES = ("standard", "elevated", "verified_elevated")

# field -> (placeholder default, pattern); optional fields default to "" (not used).
PLACEHOLDERS = {
    "entrypoint": "<entrypoint>",
    "cert_resolver": "<cert-resolver>",
    "portal_url": "http://<portal-host>:<port>",
    "backend_url": "http://<backend-host>:<port>",
    "portal_service": "<portal-service>",
}
PATTERNS = {
    "entrypoint": NAME,
    "cert_resolver": NAME,
    "portal_url": URL,
    "backend_url": URL,
    "portal_service": NAME,
    "authelia_middleware": NAME,
    "allowlist_middleware": NAME,
    "path_prefix": PATH,
}
LABELS = {
    "entrypoint": "entry point",
    "cert_resolver": "certificate resolver",
    "portal_url": "portal URL, such as http://guest-portal:8000",
    "backend_url": "application backend URL, such as http://lock:8123",
    "portal_service": "portal service name",
    "authelia_middleware": "Authelia middleware name",
    "allowlist_middleware": "IP allowlist middleware name",
    "path_prefix": "path prefix, such as /lock",
}


class TraefikOptionError(ValueError):
    """A value typed into the generator that can't be used. `field` names it."""

    def __init__(self, field: str, message: str):
        super().__init__(f"{field}: {message}")
        self.field = field
        self.message = message


@dataclass(frozen=True)
class TraefikOptions:
    """Deployment placeholders. Blank values fall back to `<placeholder>` text (or to "not used" for the
    optional ones); anything else must match a strict pattern."""

    entrypoint: str = ""
    cert_resolver: str = ""
    portal_url: str = ""
    backend_url: str = ""
    portal_service: str = ""
    authelia_middleware: str = ""
    allowlist_middleware: str = ""
    path_prefix: str = ""

    def __post_init__(self):
        for name, pattern in PATTERNS.items():
            value = (getattr(self, name) or "").strip()
            if name.endswith("_url"):
                value = value.rstrip("/")
            if not value:
                value = PLACEHOLDERS.get(name, "")
            elif not pattern.fullmatch(value) or (name == "path_prefix" and _under_callback(value)):
                raise TraefikOptionError(name, f"not a valid {LABELS[name]}")
            object.__setattr__(self, name, value)

    @classmethod
    def from_form(cls, data) -> TraefikOptions:
        """From a form or query mapping; unknown keys are ignored."""
        return cls(**{f.name: str(data.get(f.name) or "") for f in fields(cls)})

    def unresolved(self, verified: bool) -> list[str]:
        """The placeholders still in place, in output order. The portal service name is only used by the
        sign-in router of a verified application."""
        return [
            PLACEHOLDERS[name]
            for name in PLACEHOLDERS
            if getattr(self, name) == PLACEHOLDERS[name] and (verified or name != "portal_service")
        ]


def _under_callback(path: str) -> bool:
    return (path.rstrip("/") + "/").lower().startswith(CALLBACK_PREFIX)


def _check(app: ProtectedApp) -> None:
    if not SLUG.fullmatch(app.app_id or ""):
        raise TraefikOptionError("app_id", "not a valid application id")
    if not HOSTNAME.fullmatch(app.hostname or ""):
        raise TraefikOptionError("hostname", "not a valid host name")
    if app.policy not in POLICIES:
        raise TraefikOptionError("policy", "unknown policy")


def _q(value: str) -> str:
    """A double-quoted YAML scalar (ASCII-only JSON string)."""
    return json.dumps(value)


def _comment(text: str) -> str:
    """Text for a YAML comment: printable characters only, so it can't start a new line."""
    return " ".join("".join(ch if ch.isprintable() else " " for ch in text).split())


def _networks(app: ProtectedApp, settings: Settings) -> tuple[list[str], list[str]]:
    """(valid CIDRs, ignored entries). The application's own list wins. A verified application falls back
    to the guest networks; standard and elevated ones are restricted only when they list networks, exactly
    as the portal enforces them."""
    raw = [p.strip() for p in app.allowed_networks.replace("\n", ",").split(",") if p.strip()]
    if not raw and app.policy == "verified_elevated":
        raw = [p.strip() for p in settings.forward_auth_untrusted_networks.replace("\n", ",").split(",") if p.strip()]
    valid, ignored = [], []
    for entry in raw:
        try:
            valid.append(str(ipaddress.ip_network(entry, strict=False)))
        except ValueError:
            ignored.append(entry)
    return valid, ignored


@dataclass
class Plan:
    """The names, rules and values both outputs are written from."""

    app_id: str
    title: str
    verified: bool
    guest_router: str
    app_router: str
    check: str  # the forwardAuth middleware
    allowlist: str  # name used in the chains ("" = none)
    own_allowlist: bool  # the generated ipAllowList middleware (False when an existing one is named)
    networks: list[str]
    chain: list[str]
    guest_chain: list[str]
    guest_rule: str
    app_rule: str
    address: str
    options: TraefikOptions
    guest_service: str
    app_service: str


def _plan(app: ProtectedApp, settings: Settings, options: TraefikOptions) -> Plan:
    _check(app)
    verified = app.policy == "verified_elevated"
    networks, _ = _networks(app, settings)
    own = not options.allowlist_middleware and bool(networks)
    allowlist = options.allowlist_middleware or (f"{app.app_id}-guest-allowlist" if own else "")
    check = f"{app.app_id}-verified-auth" if verified else f"{app.app_id}-guest-access"
    host = f"Host(`{app.hostname}`)"
    path = f" && PathPrefix(`{options.path_prefix}`)" if options.path_prefix else ""
    return Plan(
        app_id=app.app_id,
        title=_comment(app.name or app.app_id),
        verified=verified,
        guest_router=f"{app.app_id}-guest-auth",
        app_router=app.app_id,
        check=check,
        allowlist=allowlist,
        own_allowlist=own,
        networks=networks,
        chain=[m for m in (allowlist, options.authelia_middleware, check) if m],
        guest_chain=[allowlist] if allowlist else [],
        guest_rule=f"{host} && PathPrefix(`{CALLBACK_PREFIX}`)",
        app_rule=host + path,
        address=f"{options.portal_url}/auth/verify?required_access={app.policy}&app={app.app_id}",
        options=options,
        guest_service=f"{app.app_id}-guest-portal",
        app_service=f"{app.app_id}-backend",
    )


def _header(plan: Plan, kind: str) -> list[str]:
    lines = [f"# {kind} for the protected application {plan.title!r} ({plan.app_id}), generated by the guest portal."]
    lines.append("# Replace every <placeholder> with a value from your own Traefik setup. The portal does not apply this.")
    return lines


def _list(indent: int, key: str, items: list[str]) -> list[str]:
    pad = " " * indent
    return [f"{pad}{key}:"] + [f"{pad}  - {_q(i)}" for i in items]


def file_provider_yaml(app: ProtectedApp, settings: Settings, options: TraefikOptions) -> str:
    """Traefik file-provider (dynamic configuration) YAML for the application."""
    plan = _plan(app, settings, options)
    o = plan.options
    out = _header(plan, "Traefik file-provider configuration")
    out += ["http:", "  routers:"]
    if plan.verified:
        out += [
            "    # Sign-in callback and start pages. Higher priority than the application's router, no sign-in middleware",
            "    # (it would loop), and it may sit behind the IP allowlist only.",
            f"    {_q(plan.guest_router)}:",
            f"      rule: {_q(plan.guest_rule)}",
            f"      priority: {GUEST_AUTH_PRIORITY}",
            *_list(6, "entryPoints", [o.entrypoint]),
        ]
        if plan.guest_chain:
            out += _list(6, "middlewares", plan.guest_chain)
        out += [f"      service: {_q(plan.guest_service)}", "      tls:", f"        certResolver: {_q(o.cert_resolver)}"]
    out += [
        f"    {_q(plan.app_router)}:",
        f"      rule: {_q(plan.app_rule)}",
        *_list(6, "entryPoints", [o.entrypoint]),
        *_list(6, "middlewares", plan.chain),
        f"      service: {_q(plan.app_service)}",
        "      tls:",
        f"        certResolver: {_q(o.cert_resolver)}",
    ]
    out += ["  middlewares:", f"    {_q(plan.check)}:", "      forwardAuth:", f"        address: {_q(plan.address)}"]
    out += ["        trustForwardHeader: false"]
    out += _list(8, "authRequestHeaders", AUTH_REQUEST_HEADERS)
    out += _list(8, "authResponseHeaders", AUTH_RESPONSE_HEADERS)
    if plan.own_allowlist:
        out += [f"    {_q(plan.allowlist)}:", "      ipAllowList:", *_list(8, "sourceRange", plan.networks)]
    out += ["  services:"]
    if plan.verified:
        out += _service(plan.guest_service, o.portal_url)
    out += _service(plan.app_service, o.backend_url)
    return "\n".join(out) + "\n"


def _service(name: str, url: str) -> list[str]:
    return [f"    {_q(name)}:", "      loadBalancer:", "        servers:", f"          - url: {_q(url)}"]


def docker_labels(app: ProtectedApp, settings: Settings, options: TraefikOptions) -> str:
    """The same configuration as Docker labels (a docker compose `labels:` list) for the application's
    container. The callback router points at the portal's existing Traefik service by name."""
    plan = _plan(app, settings, options)
    o = plan.options
    labels: list[tuple[str, str]] = [("traefik.enable", "true")]

    def router(name: str, rule: str, middlewares: list[str], service: str = "", priority: int = 0) -> None:
        base = f"traefik.http.routers.{name}"
        labels.append((f"{base}.rule", rule))
        if priority:
            labels.append((f"{base}.priority", str(priority)))
        labels.append((f"{base}.entrypoints", o.entrypoint))
        if middlewares:
            labels.append((f"{base}.middlewares", ",".join(middlewares)))
        if service:
            labels.append((f"{base}.service", service))
        labels.append((f"{base}.tls", "true"))
        labels.append((f"{base}.tls.certresolver", o.cert_resolver))

    if plan.verified:
        router(plan.guest_router, plan.guest_rule, plan.guest_chain, service=o.portal_service, priority=GUEST_AUTH_PRIORITY)
    router(plan.app_router, plan.app_rule, plan.chain)
    mw = f"traefik.http.middlewares.{plan.check}.forwardauth"
    labels += [
        (f"{mw}.address", plan.address),
        (f"{mw}.trustforwardheader", "false"),
        (f"{mw}.authrequestheaders", ",".join(AUTH_REQUEST_HEADERS)),
        (f"{mw}.authresponseheaders", ",".join(AUTH_RESPONSE_HEADERS)),
    ]
    if plan.own_allowlist:
        labels.append((f"traefik.http.middlewares.{plan.allowlist}.ipallowlist.sourcerange", ",".join(plan.networks)))
    out = _header(plan, "Traefik Docker labels")
    out += [
        "# Add these to the application's container (the application's own service is used as the router's service).",
        "labels:",
    ]
    out += [f"  - {_q(f'{key}={value}')}" for key, value in labels]
    return "\n".join(out) + "\n"


def warnings(app: ProtectedApp, settings: Settings, options: TraefikOptions) -> list[str]:
    """What is insecure, incomplete or surprising about this application and these options."""
    plan = _plan(app, settings, options)
    out: list[str] = []
    if not app.enabled:
        out.append("The application is disabled: the portal denies every request for it until you enable it.")
    guest_host = hostname_of(urlsplit(settings.public_guest_url.strip()).netloc)
    admin_host = hostname_of(urlsplit(settings.public_admin_url.strip()).netloc)
    if app.hostname in (guest_host, admin_host):
        out.append("The hostname is the portal's own guest or admin host. Use a separate host name for the application.")
    valid, ignored = _networks(app, settings)
    if ignored:
        out.append("Ignored networks that are not valid CIDRs: " + ", ".join(_comment(i) for i in ignored) + ".")
    if plan.verified:
        out += _verified_warnings(settings, valid, plan)
    else:
        out.append(
            "Standard and elevated applications let clients outside the guest networks through without any check "
            "(existing behaviour), so Selected people restricts guests only. Add an IP allowlist for the hosts that "
            "may reach this application if it must stay LAN-only."
        )
    if not settings.trusted_proxy_networks:
        out.append(
            "TRUSTED_PROXIES is empty: the portal won't trust Traefik's X-Forwarded-* headers, so it can't see the "
            "real client address or the original host and every check will fail."
        )
    if options.path_prefix:
        out.append(
            f"Only paths under {options.path_prefix} are routed through the check. Requests to other paths on this host "
            "are not protected by this router: add a catch-all router or make sure nothing else is served there."
        )
    if options.authelia_middleware:
        out.append(
            "Authelia runs before the portal check. The sign-in router for /_guest_auth/ is deliberately not behind "
            "Authelia or the portal check (it would loop)."
        )
    if options.allowlist_middleware:
        out.append(
            f"The existing middleware {options.allowlist_middleware} is used as the IP allowlist, including on "
            "/_guest_auth/. Make sure it admits the guest networks."
        )
    if unresolved := options.unresolved(plan.verified):
        out.append("Replace these placeholders before using the configuration: " + ", ".join(unresolved) + ".")
    return out


def _verified_warnings(settings: Settings, valid: list[str], plan: Plan) -> list[str]:
    out = []
    if not valid:
        out.append(
            "No guest networks are configured (FORWARD_AUTH_UNTRUSTED_NETWORKS is empty): no IP allowlist can be "
            "generated, and verified access is denied for everyone."
        )
    guest_url = settings.public_guest_url.strip()
    if not guest_url.lower().startswith("https://"):
        out.append("PUBLIC_GUEST_URL is not an https URL: browsers only offer passkeys on https pages, so sign-in cannot work.")
    if not settings.passkeys_enabled:
        out.append("Passkeys are disabled, so every request is denied: " + "; ".join(settings.passkey_disabled_reasons()) + ".")
    out.append(
        "Make the entry point HTTPS and have Traefik forward X-Forwarded-Proto: the portal answers 403 'misconfigured' "
        "for a verified application when the request did not arrive over https."
    )
    return out
