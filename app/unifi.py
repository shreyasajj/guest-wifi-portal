"""Read connected clients from the local UniFi Network Integration API."""

from __future__ import annotations

import ssl
from ipaddress import ip_address, ip_network
from uuid import UUID

import httpx
from pydantic import BaseModel, ConfigDict, ValidationError

from .macs import normalize_mac


class UniFiError(RuntimeError):
    """A connected-client snapshot could not be read completely."""


class _Client(BaseModel):
    model_config = ConfigDict(strict=True)

    macAddress: str | None = None
    ipAddress: str | None = None


class _Page(BaseModel):
    model_config = ConfigDict(strict=True)

    offset: int
    count: int
    totalCount: int
    data: list[_Client]


class UniFiPresenceClient:
    def __init__(self, api_url: str, api_key: str, site_id: UUID | None, networks: str, *, ca_file: str = "", transport=None):
        url = httpx.URL(api_url.strip().rstrip("/"))
        if url.scheme != "https" or not url.host or url.userinfo or url.query or url.fragment:
            raise ValueError("UNIFI_API_URL must be the HTTPS Integration API base URL without credentials, query or fragment")
        subnets = [ip_network(item.strip(), strict=False) for item in networks.split(",") if item.strip()]
        if not api_key.strip() or site_id is None or not subnets:
            raise ValueError("UniFi presence requires UNIFI_API_KEY, UNIFI_SITE_ID and UNIFI_GUEST_NETWORKS")
        self._networks = subnets
        self._path = f"{url}/sites/{site_id}/clients"
        self._http = httpx.AsyncClient(
            headers={"Accept": "application/json", "X-API-Key": api_key},
            verify=ssl.create_default_context(cafile=ca_file) if ca_file else True,
            timeout=10.0,
            trust_env=False,
            transport=transport,
        )

    async def aclose(self) -> None:
        await self._http.aclose()

    async def connected_clients(self) -> dict[str, str]:
        """Return connected guest clients by MAC, with the address UniFi reports now."""
        offset = 0
        connected: dict[str, str] = {}
        for _ in range(100):
            try:
                response = await self._http.get(self._path, params={"offset": offset, "limit": 200})
                response.raise_for_status()
                page = _Page.model_validate_json(response.content)
            except httpx.HTTPStatusError as exc:
                raise UniFiError(f"UniFi connected-client API returned HTTP {exc.response.status_code}") from None
            except (httpx.RequestError, ValidationError):
                raise UniFiError("Could not read the UniFi connected-client API") from None

            if page.offset != offset or page.count != len(page.data) or page.totalCount < offset + page.count:
                raise UniFiError("UniFi connected-client pagination was inconsistent")
            for client in page.data:
                mac = normalize_mac(client.macAddress)
                if mac is None or client.ipAddress is None:
                    continue
                try:
                    ip = ip_address(client.ipAddress)
                except ValueError:
                    raise UniFiError("UniFi connected-client API returned an invalid address") from None
                if any(ip in network for network in self._networks):
                    connected[mac] = str(ip)
            offset += page.count
            if offset == page.totalCount:
                return connected
            if page.count == 0:
                break
        raise UniFiError("UniFi connected-client pagination did not finish")
