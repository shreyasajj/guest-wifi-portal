"""Who is asking: the one identification path for the passkey routes (design 5.2 and 12.9).

client address (trusted X-Forwarded-For) -> inside the guest networks -> MAC from the OPNsense ARP/NDP
tables (`NeighborResolver`) -> a registered, unblocked, unrevoked device -> its existing, unblocked
person with `elevated` access. The same checks `/auth/verify` makes. A neighbor lookup failure raises
(the caller answers 503); everything else is a Subject with a reason.
"""

from __future__ import annotations

from dataclasses import dataclass

from fastapi import Request
from sqlmodel import Session, select

from .forwardauth import decide
from .models import AccessLevel, Device, Person
from .security import _in_any, client_ip

ELIGIBLE = "ok"


@dataclass(frozen=True)
class Subject:
    ip: str
    mac: str | None
    # "ok", or why not: outside_guest_networks, unknown_device, blocked, revoked, owner_missing,
    # insufficient_access
    reason: str
    device: Device | None = None
    person: Person | None = None

    @property
    def eligible(self) -> bool:
        return self.reason == ELIGIBLE


def subject_for_mac(session: Session, ip: str, mac: str | None) -> Subject:
    """The database half: MAC -> device -> elevated person, read fresh."""
    decision = decide(session, mac, AccessLevel.elevated)
    if not decision.allowed:
        return Subject(ip, mac, decision.reason)
    # decide() allowed elevated, so the device exists and has an existing, elevated owner.
    device = session.exec(select(Device).where(Device.mac == mac)).first()
    person = session.get(Person, device.person_uid)
    return Subject(ip, mac, ELIGIBLE, device, person)


async def identify(services, session: Session, ip: str) -> Subject:
    """Subject for a client address. Raises when the neighbor lookup fails."""
    if not _in_any(ip, services.settings.forward_auth_untrusted):
        return Subject(ip, None, "outside_guest_networks")
    mac = await services.neighbors.mac_for(ip)
    return subject_for_mac(session, ip, mac)


async def identify_request(request: Request, session: Session) -> Subject:
    """Subject for a request (client address from a trusted proxy's X-Forwarded-For, else the peer)."""
    return await identify(request.app.state.services, session, client_ip(request))
