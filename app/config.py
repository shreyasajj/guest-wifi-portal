"""Runtime configuration, read from environment variables (see .env.example)."""

from __future__ import annotations

import ipaddress
from functools import lru_cache
from typing import Literal
from urllib.parse import urlsplit
from uuid import UUID

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


def _split(value: str) -> list[str]:
    return [p.strip() for p in value.replace("\n", ",").split(",") if p.strip()]


def _networks(value: str) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    return [ipaddress.ip_network(p, strict=False) for p in _split(value)]


DEFAULT_SECRET_KEY = "change-me"


def _origin(value: str, rp_id: str, *, allow_http_localhost: bool) -> tuple[str, str | None]:
    """Normalize one WebAuthn origin. Returns (origin, problem); a problem means the entry is ignored.
    An origin is scheme://host[:port] and nothing else, https only; http://localhost[:port] is allowed
    only in development (SESSION_COOKIE_SECURE=false). Its host must be the RP id or under it."""
    try:
        parts = urlsplit(value.strip())
        host = (parts.hostname or "").lower()
        port = parts.port
    except ValueError:
        return "", "not a valid origin"
    if parts.username or parts.password or parts.path or parts.query or parts.fragment or not host:
        return "", "an origin is scheme://host[:port] with nothing else"
    scheme = parts.scheme.lower()
    if scheme == "http" and host == "localhost":
        if not allow_http_localhost:
            return "", "http://localhost is allowed only with SESSION_COOKIE_SECURE=false"
    elif scheme != "https":
        return "", "not https://"
    if not rp_id or (host != rp_id and not host.endswith("." + rp_id)):
        return "", f"host is not the RP id {rp_id!r} or under it"
    if port == {"https": 443, "http": 80}[scheme]:
        port = None  # browsers never send the default port in an origin
    return f"{scheme}://{host}" + (f":{port}" if port is not None else ""), None


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    # --- general ---
    site_name: str = "HomeNet"
    secret_key: str = DEFAULT_SECRET_KEY
    database_url: str = "sqlite:////data/portal.db"
    public_admin_url: str = ""  # e.g. https://wifi-admin.home.example (used for the OIDC redirect URI)
    public_guest_url: str = ""  # e.g. https://wifi.home.example (used by the RFC 8908 captive portal API)
    session_cookie_secure: bool = True
    log_level: str = "INFO"

    # --- OPNsense ---
    opnsense_url: str = "https://192.168.1.1"
    opnsense_key: str = ""
    opnsense_secret: str = ""
    opnsense_verify_tls: str = "true"  # "true", "false" or a path to a CA bundle
    opnsense_zone_id: int = 0
    guest_interfaces: str = ""  # comma list; matched against ARP `intf` and lease `if`/`if_name`
    access_mode: Literal["zone", "alias", "both"] = "both"
    opnsense_alias_name: str = "GUEST_AUTH_MACS"
    opnsense_blocked_alias_name: str = ""  # dedicated MAC deny alias; needs a guest-interface block rule
    dhcp_backend: Literal["kea", "dnsmasq", "isc", "none"] = "kea"
    dhcp_recent_seconds: int = 600

    # --- Nextcloud CardDAV ---
    carddav_url: str = ""  # https://cloud.example/remote.php/dav/addressbooks/users/<user>/<book>/
    carddav_user: str = ""
    carddav_password: str = ""
    carddav_verify_tls: bool = True
    contact_cache_seconds: int = 300
    contact_min_refresh_seconds: int = 15
    phone_default_region: str = "US"

    # --- network trust ---
    trusted_proxies: str = ""  # CIDRs of reverse proxies allowed to set X-Forwarded-For
    admin_allowed_networks: str = "192.168.1.0/24"

    # --- admin auth ---
    admin_username: str = "admin"
    admin_password_hash: str = ""  # argon2 hash, generate with: python -m app.hashpw
    oidc_issuer: str = ""  # e.g. https://auth.example.com (Authelia)
    oidc_client_id: str = ""
    oidc_client_secret: str = ""
    oidc_scopes: str = "openid profile email groups"
    oidc_allowed_groups: str = ""  # comma list; empty = any authenticated user
    oidc_label: str = "Authelia"

    # --- API (Home Assistant) ---
    # Comma lists. An entry is the token itself or, better, its hash: sha256:<hex> (python -m app.hashtoken).
    api_tokens: str = ""
    # Tokens that may also change a person's access level through the API. Tokens in API_TOKENS can't.
    api_access_admin_tokens: str = ""

    # --- Traefik ForwardAuth (/auth/verify) ---
    # Client networks that must have a registered device (and elevated access where required). Every
    # other client passes both checks. List the guest VLAN's IPv4 AND IPv6 prefixes. Empty = every client
    # needs a registered device.
    forward_auth_untrusted_networks: str = ""
    # How long the ARP/NDP table (IP -> MAC) is reused between checks. Access levels and blocks are read
    # from the database on every check; this only bounds how often OPNsense is asked for neighbors.
    forward_auth_neighbor_cache_seconds: int = 5
    # Log every refused check at WARNING (client IP, MAC, level asked for, reason, site). false = quiet.
    forward_auth_log_denials: bool = True

    # --- guest lookup (/auth/lookup) ---
    # A guest's name and access level for trusted apps. Off (404) unless both are set. Comma lists:
    # tokens as for API_TOKENS (plain or sha256:<hex>), and the networks callers must connect from.
    guest_lookup_tokens: str = ""
    guest_lookup_networks: str = ""

    # --- approvals ---
    approval_ttl_seconds: int = 600
    approval_cooldown_seconds: int = 20
    # A number that isn't in the contacts asks for the guest's name and sends you an approval request;
    # approving adds them to your contacts. false = such numbers get the generic rejection.
    unknown_number_requests: bool = True
    # Longest auto-approve window that can be turned on from the admin page or the API.
    auto_approve_max_hours: int = 720

    # --- login rate limit ---
    login_max_failures: int = 5
    login_window_seconds: int = 900
    login_backoff_base_seconds: int = 60
    login_backoff_max_seconds: int = 3600

    # --- workers ---
    workers_enabled: bool = True
    presence_poll_seconds: int = 30
    away_grace_seconds: int = 300
    arrival_minimum_away_seconds: int | None = Field(default=None, ge=0, le=86400)
    unifi_presence_enabled: bool = False
    unifi_api_url: str = ""
    unifi_api_key: SecretStr = SecretStr("")
    unifi_site_id: UUID | None = None  # discover automatically when the controller has one site
    unifi_guest_networks: str = ""
    unifi_verify_tls: bool = True
    unifi_ca_file: str = ""

    reconcile_seconds: int = 60
    # What the reconciler does with an authorized device whose MAC is gone from OPNsense:
    # revoke = delete the device and clean up its person; readd = restore its network access.
    missing_mac_action: Literal["revoke", "readd"] = "revoke"
    approval_expiry_check_seconds: int = 5
    mac_expiry_days: int = 0  # 0 = never remove devices that haven't been seen
    event_retention_days: int = 14

    # --- passkeys and verified elevated access ---
    webauthn_rp_id: str = ""  # empty = host of PUBLIC_GUEST_URL
    webauthn_rp_name: str = ""  # empty = SITE_NAME
    webauthn_origins: str = ""  # comma list of exact https origins; empty = origin of PUBLIC_GUEST_URL
    passkey_challenge_seconds: int = 120
    passkey_pending_ttl_seconds: int = 259200
    passkey_max_per_person: int = 5  # approved + pending
    passkey_max_pending: int = 1
    passkey_enroll_max_per_hour: int = 5  # registration attempts per person and per MAC
    passkey_auth_max_failures: int = 10  # failed ceremonies per MAC before a cool-off
    passkey_auth_window_seconds: int = 600
    passkey_stepup_seconds: int = 300
    passkey_new_device_warning_seconds: int = 86400
    passkey_expiry_check_seconds: int = 60
    auth_transaction_seconds: int = 600
    auth_code_seconds: int = 60
    app_session_absolute_seconds: int = 28800
    app_session_idle_seconds: int = 1800
    admin_sensitive_reauth_seconds: int = 900

    @field_validator("unifi_site_id", mode="before")
    @classmethod
    def empty_unifi_site_id(cls, value):
        return None if isinstance(value, str) and not value.strip() else value

    @property
    def trusted_proxy_networks(self):
        return _networks(self.trusted_proxies)

    @property
    def admin_networks(self):
        return _networks(self.admin_allowed_networks)

    @property
    def guest_interface_list(self) -> list[str]:
        return [i.lower() for i in _split(self.guest_interfaces)]

    @property
    def api_token_list(self) -> list[str]:
        return _split(self.api_tokens)

    @property
    def access_admin_token_list(self) -> list[str]:
        return _split(self.api_access_admin_tokens)

    @property
    def forward_auth_untrusted(self):
        return _networks(self.forward_auth_untrusted_networks)

    @property
    def guest_lookup_token_list(self) -> list[str]:
        return _split(self.guest_lookup_tokens)

    @property
    def guest_lookup_network_list(self):
        return _networks(self.guest_lookup_networks)

    @property
    def oidc_group_list(self) -> list[str]:
        return _split(self.oidc_allowed_groups)

    @property
    def oidc_enabled(self) -> bool:
        return bool(self.oidc_issuer and self.oidc_client_id)

    @property
    def opnsense_verify(self) -> bool | str:
        v = self.opnsense_verify_tls.strip()
        if v.lower() in ("true", "1", "yes"):
            return True
        if v.lower() in ("false", "0", "no"):
            return False
        return v

    @property
    def uses_zone(self) -> bool:
        return self.access_mode in ("zone", "both")

    @property
    def uses_alias(self) -> bool:
        return self.access_mode in ("alias", "both")

    # --- passkeys ---
    @property
    def webauthn_rp_id_value(self) -> str:
        if self.webauthn_rp_id.strip():
            return self.webauthn_rp_id.strip().lower().rstrip(".")
        return (urlsplit(self.public_guest_url.strip()).hostname or "").lower()

    @property
    def webauthn_rp_name_value(self) -> str:
        return self.webauthn_rp_name.strip() or self.site_name

    def _webauthn_origins(self) -> tuple[list[str], list[str]]:
        """(usable origins, problems with the rest)."""
        raw = _split(self.webauthn_origins)
        if not raw:
            guest = urlsplit(self.public_guest_url.strip())
            raw = [f"{guest.scheme}://{guest.netloc}"] if guest.scheme and guest.netloc else []
        rp_id = self.webauthn_rp_id_value
        usable: list[str] = []
        problems: list[str] = []
        for value in raw:
            origin, problem = _origin(value, rp_id, allow_http_localhost=not self.session_cookie_secure)
            if problem:
                problems.append(f"WEBAUTHN_ORIGINS entry {value!r} ignored: {problem}")
            elif origin not in usable:
                usable.append(origin)
        return usable, problems

    @property
    def webauthn_origin_list(self) -> list[str]:
        return self._webauthn_origins()[0]

    def webauthn_origin_problems(self) -> list[str]:
        """Why configured origins were ignored (logged at startup)."""
        return self._webauthn_origins()[1]

    def passkey_disabled_reasons(self) -> list[str]:
        """Every reason passkeys are disabled. Empty = enabled."""
        problems: list[str] = []
        origins = self.webauthn_origin_list
        if not self.webauthn_rp_id_value:
            problems.append("no WebAuthn RP id: set WEBAUTHN_RP_ID or PUBLIC_GUEST_URL")
        if not origins:
            problems.append("no usable WebAuthn origin: set WEBAUTHN_ORIGINS or an https PUBLIC_GUEST_URL")
        guest_networks = self.forward_auth_untrusted
        if not guest_networks:
            problems.append("FORWARD_AUTH_UNTRUSTED_NETWORKS is empty; passkeys need the guest networks")
        if self.secret_key == DEFAULT_SECRET_KEY or len(self.secret_key) < 32:
            problems.append("SECRET_KEY is the default or shorter than 32 characters")
        return problems + self.passkey_proxy_overlaps()

    def passkey_proxy_overlaps(self) -> list[str]:
        """TRUSTED_PROXIES entries inside the guest networks (a guest could forge X-Forwarded-For). These
        disable passkeys and are logged at ERROR at startup."""
        guest_networks = self.forward_auth_untrusted
        return [
            f"TRUSTED_PROXIES entry {proxy} overlaps the guest networks"
            for proxy in self.trusted_proxy_networks
            if any(proxy.version == net.version and proxy.overlaps(net) for net in guest_networks)
        ]

    @property
    def passkeys_enabled(self) -> bool:
        return not self.passkey_disabled_reasons()


@lru_cache
def get_settings() -> Settings:
    return Settings()
