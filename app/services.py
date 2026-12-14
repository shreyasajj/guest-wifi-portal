from __future__ import annotations

import logging
from dataclasses import dataclass

from .approvals import ApprovalService
from .blocksync import SnapshotStore
from .carddav import CardDAVClient
from .config import Settings
from .devices import DeviceService
from .events import EventBus
from .forwardauth import NeighborResolver
from .opnsense import AccessController, OPNsenseClient
from .passkeys import PasskeyService
from .protected import ProtectedAppService
from .ratelimit import LimitPolicy, LoginLimiter
from .unifi import UniFiPresenceClient

log = logging.getLogger(__name__)


@dataclass
class Services:
    settings: Settings
    opn: OPNsenseClient
    access: AccessController
    carddav: CardDAVClient
    bus: EventBus
    approvals: ApprovalService
    devices: DeviceService
    limiter: LoginLimiter
    neighbors: NeighborResolver
    passkeys: PasskeyService
    protected: ProtectedAppService
    unifi: UniFiPresenceClient | None = None

    async def aclose(self) -> None:
        await self.opn.aclose()
        if self.access.blocked_client:
            await self.access.blocked_client.aclose()
        await self.carddav.aclose()
        if self.unifi is not None:
            await self.unifi.aclose()


def build_services(st: Settings, *, opn_transport=None, carddav_transport=None, unifi_transport=None) -> Services:
    if st.opnsense_blocked_alias_name and st.opnsense_blocked_alias_name == st.opnsense_alias_name:
        raise ValueError("The blocked MAC alias must differ from the authorized MAC alias")
    unifi = (
        UniFiPresenceClient(
            st.unifi_api_url,
            st.unifi_api_key.get_secret_value(),
            st.unifi_site_id,
            st.unifi_guest_networks,
            verify_tls=st.unifi_verify_tls,
            ca_file=st.unifi_ca_file,
            transport=unifi_transport,
        )
        if st.unifi_presence_enabled
        else None
    )
    opn = OPNsenseClient(
        st.opnsense_url,
        st.opnsense_key,
        st.opnsense_secret,
        verify=st.opnsense_verify,
        zone_id=st.opnsense_zone_id,
        alias_name=st.opnsense_alias_name,
        transport=opn_transport,
    )
    blocked_client = None
    if st.opnsense_blocked_alias_name:
        blocked_client = OPNsenseClient(
            st.opnsense_url,
            st.opnsense_key,
            st.opnsense_secret,
            verify=st.opnsense_verify,
            alias_name=st.opnsense_blocked_alias_name,
            transport=opn_transport,
        )
    access = AccessController(opn, use_zone=st.uses_zone, use_alias=st.uses_alias, blocked_client=blocked_client)
    access.block_snapshot = SnapshotStore()
    carddav = CardDAVClient(
        st.carddav_url,
        st.carddav_user,
        st.carddav_password,
        region=st.phone_default_region,
        verify=st.carddav_verify_tls,
        cache_seconds=st.contact_cache_seconds,
        min_refresh_seconds=st.contact_min_refresh_seconds,
        transport=carddav_transport,
    )
    bus = EventBus()
    for problem in st.webauthn_origin_problems():
        log.error("passkeys: %s", problem)
    overlaps = st.passkey_proxy_overlaps()
    for reason in st.passkey_disabled_reasons():
        log.log(logging.ERROR if reason in overlaps else logging.INFO, "passkeys disabled: %s", reason)
    passkeys = PasskeyService(bus, st)
    protected = ProtectedAppService(bus, st)
    passkeys.on_sessions_revoke = protected.on_sessions_revoke
    devices = DeviceService(bus, access)
    # Delete a removed person's rows before the person row (foreign keys are enforced); sessions and
    # transactions reference passkey credentials, so they go first.
    devices.person_purgers.append(passkeys.purge_person)
    devices.person_purgers.insert(0, protected.purge_person)
    devices.person_disqualifiers.append(lambda session, uid: passkeys.on_person_disqualified(session, uid, join=True))
    devices.device_retirers.append(protected.revoke_for_mac)
    return Services(
        settings=st,
        opn=opn,
        access=access,
        carddav=carddav,
        bus=bus,
        approvals=ApprovalService(
            bus,
            carddav,
            ttl_seconds=st.approval_ttl_seconds,
            cooldown_seconds=st.approval_cooldown_seconds,
            auto_approve_max_hours=st.auto_approve_max_hours,
        ),
        devices=devices,
        limiter=LoginLimiter(
            LimitPolicy(
                st.login_max_failures, st.login_window_seconds, st.login_backoff_base_seconds, st.login_backoff_max_seconds
            )
        ),
        neighbors=NeighborResolver(opn, st.guest_interface_list, st.forward_auth_neighbor_cache_seconds),
        passkeys=passkeys,
        protected=protected,
        unifi=unifi,
    )
