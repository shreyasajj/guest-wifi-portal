"""A guest signs in through OPNsense, then UniFi drives the portal's public presence state."""

from datetime import timedelta
from uuid import UUID

import httpx
from fastapi.testclient import TestClient
from pydantic import SecretStr

from app.main import create_app
from app.models import utcnow
from app.services import build_services
from app.workers import WorkerRunner

from ..conftest import ADMIN_IP, GUEST_IP, GUEST_MAC, TOKEN
from .test_journeys import login, register_device


async def test_unifi_presence_journey(settings, opn, dav, monkeypatch):
    settings.unifi_presence_enabled = True
    settings.unifi_api_url = "https://unifi.test:8443/integration/v1"
    settings.unifi_api_key = SecretStr("local-test-key")
    site = UUID("2e35e4d7-d1ff-48a2-828d-3bc251832d0f")
    discovery_requests = []
    settings.unifi_guest_networks = "10.0.20.0/24"
    settings.away_grace_seconds = 60
    clients = [{"macAddress": GUEST_MAC, "ipAddress": GUEST_IP}]

    def unifi(request):
        assert request.headers["X-API-Key"] == "local-test-key"
        if request.url.path == "/integration/v1/sites":
            discovery_requests.append(request)
            return httpx.Response(
                200,
                json={
                    "offset": 0,
                    "count": 1,
                    "totalCount": 1,
                    "data": [{"id": str(site), "name": "Default"}],
                },
            )
        assert request.url.path == f"/integration/v1/sites/{site}/clients"
        return httpx.Response(200, json={"offset": 0, "count": len(clients), "totalCount": len(clients), "data": clients})

    services = build_services(
        settings, opn_transport=opn.transport(), carddav_transport=dav.transport(), unifi_transport=httpx.MockTransport(unifi)
    )
    app = create_app(settings, services)
    runner = WorkerRunner(services)
    now = utcnow()
    monkeypatch.setattr("app.workers.utcnow", lambda: now)
    dav.add("u1", "Maya Chen", ["+14155550142"], "1991-04-12")
    opn.add_arp(GUEST_IP, GUEST_MAC)

    try:
        with (
            TestClient(app, client=(GUEST_IP, 1)) as guest,
            TestClient(app, client=(ADMIN_IP, 2), headers={"Authorization": f"Bearer {TOKEN}"}) as ha,
        ):
            assert login(guest).headers["location"] == "/device"
            assert "All set!" in register_device(guest).text

            await runner.presence_tick()
            assert ha.get("/api/status").json()["guests_home"] == 1

            # The old DHCP/ARP IP is now reported on a different MAC.
            clients[:] = [{"macAddress": "aa:bb:cc:00:00:02", "ipAddress": GUEST_IP}]
            now += timedelta(seconds=59)
            await runner.presence_tick()
            assert ha.get("/api/status").json()["guests_home"] == 1

            now += timedelta(seconds=1)
            await runner.presence_tick()
            snapshot = ha.get("/api/snapshot").json()
            assert snapshot["status"]["guests_home"] == 0
            assert snapshot["people"][0]["home"] is False
            phone = snapshot["people"][0]["devices"][0]
            assert phone["online"] is False and phone["revoked"] is False
            assert opn.allowed == [GUEST_MAC] and opn.arp

            # The same registered phone reappears with a different IP.
            new_ip = "10.0.20.51"
            clients.append({"macAddress": GUEST_MAC, "ipAddress": new_ip})
            await runner.presence_tick()
            snapshot = ha.get("/api/snapshot").json()
            assert snapshot["status"]["guests_home"] == 1
            assert snapshot["people"][0]["devices"][0]["current_ip"] == new_ip
            assert len(discovery_requests) == 1
    finally:
        await services.aclose()
