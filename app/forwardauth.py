"""Traefik ForwardAuth: may the device behind this request reach a guest-protected site?

Traefik calls `/auth/verify` (see routes/forwardauth.py) for every request to a protected router. The
device is found from the client IP (trusted X-Forwarded-For -> ARP/NDP -> MAC), then its owner's access
level is read from the database on every check, so a grant, revoke or block applies to the next request.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import re
import time
from dataclasses import dataclass
from urllib.parse import parse_qsl

from sqlmodel import Session, select

from .devices import device_is_blocked
from .models import AccessLevel, Device, Person, access_level_of
from .opnsense import OPNsenseClient

log = logging.getLogger(__name__)

PARAM = "required_access"


class InvalidRequiredAccess(ValueError):
    """The middleware's address has a missing-or-unknown parameter: deny instead of guessing a level."""


def parse_required_access(query: str) -> AccessLevel:
    """The level the Traefik middleware asks for, from the query string of its configured address.

    No query means standard. Any other parameter, a repeated `required_access` or an unknown value is
    rejected: a typo such as `required_acess=elevated` must never quietly become a standard check."""
    try:
        pairs = parse_qsl(query, keep_blank_values=True, strict_parsing=bool(query))
    except ValueError as exc:
        raise InvalidRequiredAccess("malformed query string") from exc
    keys = [key for key, _ in pairs]
    if any(key != PARAM for key in keys):
        raise InvalidRequiredAccess("unknown parameter")
    if len(pairs) > 1:
        raise InvalidRequiredAccess("required_access given more than once")
    if not pairs:
        return AccessLevel.standard
    try:
        return AccessLevel(pairs[0][1])
    except ValueError as exc:
        raise InvalidRequiredAccess("unknown access level") from exc


APP_PARAM = "app"
VERIFIED = "verified_elevated"
_APP_SLUG = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")


@dataclass(frozen=True)
class AuthQuery:
    """What the middleware asks for: `access` is standard, elevated or verified_elevated; `app_id` is the
    protected application named by `app=`, if any."""

    access: str
    app_id: str | None = None

    @property
    def verified(self) -> bool:
        return self.access == VERIFIED

    @property
    def level(self) -> AccessLevel:
        """The person access level the device's owner needs (verified needs elevated)."""
        return AccessLevel.elevated if self.verified else AccessLevel(self.access)


def parse_forward_auth(query: str) -> AuthQuery:
    """The extended middleware address: exactly `required_access` (standard, elevated, verified_elevated)
    and `app` (an application id), each at most once. `verified_elevated` needs `app`. Without `app`,
    anything parse_required_access rejects is rejected the same way."""
    try:
        pairs = parse_qsl(query, keep_blank_values=True, strict_parsing=bool(query))
    except ValueError as exc:
        raise InvalidRequiredAccess("malformed query string") from exc
    keys = [key for key, _ in pairs]
    if any(key not in (PARAM, APP_PARAM) for key in keys):
        raise InvalidRequiredAccess("unknown parameter")
    if keys.count(PARAM) > 1:
        raise InvalidRequiredAccess("required_access given more than once")
    if keys.count(APP_PARAM) > 1:
        raise InvalidRequiredAccess("app given more than once")
    values = dict(pairs)
    access = values.get(PARAM, AccessLevel.standard.value)
    if access not in {level.value for level in AccessLevel} | {VERIFIED}:
        raise InvalidRequiredAccess("unknown access level")
    app_id = values.get(APP_PARAM)
    if app_id is not None and not _APP_SLUG.fullmatch(app_id):
        raise InvalidRequiredAccess("invalid app id")
    if access == VERIFIED and app_id is None:
        raise InvalidRequiredAccess("verified_elevated needs app")
    return AuthQuery(access, app_id)


def parse_ip(value: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    try:
        address = ipaddress.ip_address(value.split("%", 1)[0].strip())
    except ValueError:
        return None
    mapped = getattr(address, "ipv4_mapped", None)
    return mapped or address


class NeighborResolver:
    """IP -> MAC from the OPNsense ARP (IPv4) and NDP (IPv6) tables of the guest interfaces.

    The tables are reused for `ttl` seconds so a page with many assets costs one OPNsense round trip,
    and concurrent checks share one fetch. A failed fetch is remembered for the same time, so during an
    OPNsense outage checks are denied at once instead of each waiting for the API to time out. Only the
    IP -> MAC mapping (or the failure) is cached, never a decision."""

    def __init__(self, client: OPNsenseClient, interfaces: list[str] | None, ttl: float):
        self.client = client
        self.interfaces = interfaces or None
        self.ttl = ttl
        self._table: dict = {}
        self._fetched = float("-inf")
        self._error: Exception | None = None
        self._lock = asyncio.Lock()

    async def _refresh(self) -> dict:
        table = {}
        for entry in await self.client.get_arp(self.interfaces):
            address = parse_ip(entry.ip)
            if address is not None and not entry.expired:
                table[address] = entry.mac
        for entry in await self.client.get_ndp(self.interfaces):
            address = parse_ip(entry.ip)
            if address is not None and not address.is_link_local:
                table[address] = entry.mac
        return table

    async def mac_for(self, ip: str) -> str | None:
        address = parse_ip(ip)
        if address is None:
            return None
        async with self._lock:
            if time.monotonic() - self._fetched >= self.ttl:
                try:
                    self._table, self._error = await self._refresh(), None
                except Exception as exc:  # noqa: BLE001 - kept and re-raised for every check in the window
                    self._table, self._error = {}, exc
                self._fetched = time.monotonic()
            if self._error is not None:
                raise self._error  # the caller denies
            return self._table.get(address)

    def forget(self) -> None:
        self._fetched = float("-inf")


@dataclass(frozen=True)
class Decision:
    allowed: bool
    # registered: a known, active device (so a denial means "not enough access", not "sign in first")
    registered: bool
    reason: str
    level: AccessLevel | None = None
    # the owner's display name, on an allowed decision for a device that has an owner
    name: str | None = None


def decide(session: Session, mac: str | None, required: AccessLevel) -> Decision:
    """Fresh from the database every time. Blocks and revocations win over any access level."""
    if not mac:
        return Decision(False, False, "unknown_device")
    device = session.exec(select(Device).where(Device.mac == mac)).first()
    if device is None:
        return Decision(False, False, "unknown_device")
    if device_is_blocked(session, mac):
        return Decision(False, False, "blocked")
    if device.revoked:
        return Decision(False, False, "revoked")
    person = session.get(Person, device.person_uid) if device.person_uid else None
    if device.person_uid and person is None:
        return Decision(False, False, "owner_missing")
    # A device without an owner never gets more than standard.
    level = access_level_of(person.access_level) if person else AccessLevel.standard
    if not level.satisfies(required):
        return Decision(False, True, "insufficient_access", level)
    return Decision(True, True, "ok", level, person.display_name if person else None)
