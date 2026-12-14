"""Read connected clients from the local UniFi Network Integration API."""

from __future__ import annotations

import logging
import ssl
from collections.abc import AsyncIterator
from ipaddress import ip_address, ip_network
from uuid import UUID

import httpx
from pydantic import BaseModel, ConfigDict, ValidationError

from .macs import normalize_mac

log = logging.getLogger(__name__)


class UniFiError(RuntimeError):
    """A UniFi response could not be read or used for presence."""


class _Client(BaseModel):
    model_config = ConfigDict(strict=True)

    macAddress: str | None = None
    ipAddress: str | None = None


class _Site(BaseModel):
    model_config = ConfigDict(strict=True)

    id: UUID
    name: str


class _Page[T](BaseModel):
    model_config = ConfigDict(strict=True)

    offset: int
    count: int
    totalCount: int
    data: list[T]


class UniFiPresenceClient:
    def __init__(
        self,
        api_url: str,
        api_key: str,
        site_id: UUID | None,
        networks: str,
        *,
        verify_tls: bool = True,
        ca_file: str = "",
        transport=None,
    ):
        url = httpx.URL(api_url.strip().rstrip("/"))
        if url.scheme != "https" or not url.host or url.userinfo or url.query or url.fragment:
            raise ValueError("UNIFI_API_URL must be the HTTPS Integration API base URL without credentials, query or fragment")
        subnets = [ip_network(item.strip(), strict=False) for item in networks.split(",") if item.strip()]
        if not api_key.strip() or not subnets:
            raise ValueError("UniFi presence requires UNIFI_API_KEY and UNIFI_GUEST_NETWORKS")
        self._networks = subnets
        self._base = url
        self._site_id = site_id
        self._http = httpx.AsyncClient(
            headers={"Accept": "application/json", "X-API-Key": api_key},
            verify=ssl.create_default_context(cafile=ca_file) if verify_tls and ca_file else verify_tls,
            timeout=10.0,
            trust_env=False,
            transport=transport,
        )

    async def aclose(self) -> None:
        await self._http.aclose()

    async def _items[T](self, path: str, page_model: type[_Page[T]], label: str) -> AsyncIterator[T]:
        offset = 0
        total = None
        for _ in range(100):
            try:
                response = await self._http.get(f"{self._base}{path}", params={"offset": offset, "limit": 200})
                response.raise_for_status()
                page = page_model.model_validate_json(response.content)
            except httpx.HTTPStatusError as exc:
                raise UniFiError(f"UniFi {label} API returned HTTP {exc.response.status_code}") from None
            except (httpx.RequestError, ValidationError):
                raise UniFiError(f"Could not read the UniFi {label} API") from None

            if (
                page.offset != offset
                or page.count != len(page.data)
                or page.totalCount < offset + page.count
                or (total is not None and page.totalCount != total)
            ):
                raise UniFiError(f"UniFi {label} pagination was inconsistent")
            total = page.totalCount
            for item in page.data:
                yield item
            offset += page.count
            if offset == page.totalCount:
                return
            if page.count == 0:
                break
        raise UniFiError(f"UniFi {label} pagination did not finish")

    async def _discover_site(self) -> UUID:
        sites = [site async for site in self._items("/sites", _Page[_Site], "site discovery")]
        if len(sites) == 1:
            return sites[0].id
        if sites:
            choices = ", ".join(f"{site.name!r} ({site.id})" for site in sites)
            message = (
                f"UniFi returned multiple sites. Set UNIFI_SITE_ID to the site that manages your guest APs. Sites: {choices}"
            )
        else:
            message = (
                "UniFi returned no sites. Check that UNIFI_API_URL points to the right controller and the API key can list sites."
            )
        log.error("%s", message)
        raise UniFiError(message)

    async def connected_clients(self) -> dict[str, str]:
        """Return connected guest clients by MAC, with the address UniFi reports now."""
        if self._site_id is None:
            self._site_id = await self._discover_site()
        connected: dict[str, str] = {}
        async for client in self._items(f"/sites/{self._site_id}/clients", _Page[_Client], "connected-client"):
            mac = normalize_mac(client.macAddress)
            if mac is None or client.ipAddress is None:
                continue
            try:
                ip = ip_address(client.ipAddress)
            except ValueError:
                raise UniFiError("UniFi connected-client API returned an invalid address") from None
            if any(ip in network for network in self._networks):
                connected[mac] = str(ip)
        return connected
