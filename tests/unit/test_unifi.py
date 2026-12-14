from datetime import timedelta
from uuid import UUID

import httpx
import pytest
from pydantic import SecretStr
from sqlmodel import select

from app.models import Device, Event, Person, utcnow
from app.services import build_services
from app.unifi import UniFiError, UniFiPresenceClient
from app.workers import WorkerRunner

from ..conftest import GUEST_IP, GUEST_MAC

BASE = "https://unifi.test:8443/integration/v1"
SITE = UUID("2e35e4d7-d1ff-48a2-828d-3bc251832d0f")


def page(data, offset=0, total=0):
    return httpx.Response(200, json={"offset": offset, "count": len(data), "totalCount": total, "data": data})


def client(handler, *, site_id=SITE, base=BASE, **options):
    return UniFiPresenceClient(base, "test-key", site_id, "10.0.20.0/24", transport=httpx.MockTransport(handler), **options)


async def test_connected_clients_pagination_and_guest_subnets():
    def handle(request):
        assert request.url.path == f"/integration/v1/sites/{SITE}/clients"
        assert request.headers["X-API-Key"] == "test-key"
        assert request.url.params["limit"] == "200"
        if request.url.params["offset"] == "0":
            return page([{"macAddress": GUEST_MAC.upper(), "ipAddress": GUEST_IP}, {"ipAddress": "10.0.20.44"}], total=4)
        assert request.url.params["offset"] == "2"
        return page(
            [{"macAddress": "aa:bb:cc:00:00:02", "ipAddress": "192.168.1.5"}, {"macAddress": "aa:bb:cc:00:00:03"}],
            offset=2,
            total=4,
        )

    api = client(handle)
    try:
        assert await api.connected_clients() == {GUEST_MAC: GUEST_IP}
    finally:
        await api.aclose()


@pytest.mark.parametrize("url", ["http://unifi.test", "https://", "https://u:p@unifi.test", BASE + "?x=1", BASE + "#x"])
def test_invalid_api_url(url):
    with pytest.raises(ValueError, match="UNIFI_API_URL"):
        UniFiPresenceClient(url, "test-key", SITE, "10.0.20.0/24")


@pytest.mark.parametrize("key, networks", [("", "10.0.20.0/24"), ("key", "")])
def test_requires_key_and_guest_networks(key, networks):
    with pytest.raises(ValueError, match="UNIFI_API_KEY"):
        UniFiPresenceClient(BASE, key, SITE, networks)


@pytest.mark.parametrize(
    "response, error",
    [
        (httpx.Response(401), "HTTP 401"),
        (httpx.Response(302, headers={"Location": "https://other.test"}), "HTTP 302"),
        (httpx.Response(200, json={"data": []}), "Could not read"),
        (page([], offset=2), "inconsistent"),
        (httpx.Response(200, json={"offset": 0, "count": 1, "totalCount": 1, "data": []}), "inconsistent"),
        (page([{}], total=0), "inconsistent"),
        (page([], total=1), "did not finish"),
        (page([{"macAddress": GUEST_MAC, "ipAddress": "invalid"}], total=1), "invalid address"),
    ],
)
async def test_incomplete_result_does_not_look_like_an_empty_site(response, error):
    api = client(lambda _: response)
    try:
        with pytest.raises(UniFiError, match=error):
            await api.connected_clients()
    finally:
        await api.aclose()


async def test_transport_failure_and_custom_ca(monkeypatch):
    import ssl

    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)

    def ca_context(*, cafile):
        assert cafile == "/var/certs/unifi.pem"
        return context

    def fail(request):
        raise httpx.ConnectError("controller unreachable", request=request)

    monkeypatch.setattr(ssl, "create_default_context", ca_context)
    api = client(fail, ca_file="/var/certs/unifi.pem")
    try:
        with pytest.raises(UniFiError, match="Could not read"):
            await api.connected_clients()
    finally:
        await api.aclose()


def test_blank_site_id_from_env(settings, monkeypatch):
    monkeypatch.delenv("UNIFI_SITE_ID", raising=False)
    assert type(settings)(_env_file=None).unifi_site_id is None
    for value in ("", " "):
        monkeypatch.setenv("UNIFI_SITE_ID", value)
        assert type(settings)(_env_file=None).unifi_site_id is None
    monkeypatch.setenv("UNIFI_SITE_ID", str(SITE))
    assert type(settings)(_env_file=None).unifi_site_id == SITE


async def test_presence_handles_reconnect_grace_and_address_reuse(settings, session, monkeypatch):
    settings.unifi_presence_enabled = True
    settings.unifi_api_url = BASE
    settings.unifi_api_key = SecretStr("test-key")
    settings.unifi_site_id = SITE
    settings.unifi_guest_networks = "10.0.20.0/24"
    settings.away_grace_seconds = 60
    now = utcnow()
    rows = [{"macAddress": GUEST_MAC, "ipAddress": GUEST_IP}]
    failing = False

    def handle(_request):
        return httpx.Response(503) if failing else page(rows, total=len(rows))

    services = build_services(settings, unifi_transport=httpx.MockTransport(handle))
    runner = WorkerRunner(services)
    monkeypatch.setattr("app.workers.utcnow", lambda: now)
    session.add(Person(contact_uid="person", display_name="Guest"))
    session.flush()
    session.add(Device(mac=GUEST_MAC, person_uid="person", type="phone"))
    session.commit()

    async def state(home: bool, ip: str):
        await runner.presence_tick()
        session.expire_all()
        assert session.exec(select(Person)).one().home is home
        tracked = session.exec(select(Device)).one()
        assert tracked.online is home
        assert tracked.current_ip == ip and not tracked.revoked

    try:
        await state(True, GUEST_IP)
        now += timedelta(seconds=30)
        rows.clear()
        await state(True, GUEST_IP)
        now += timedelta(seconds=10)
        new_ip = "10.0.20.51"
        rows.append({"macAddress": GUEST_MAC, "ipAddress": new_ip})
        await state(True, new_ip)
        rows[:] = [{"macAddress": "aa:bb:cc:00:00:02", "ipAddress": new_ip}]
        now += timedelta(seconds=60)
        failing = True
        with pytest.raises(UniFiError, match="HTTP 503"):
            await runner.presence_tick()
        session.expire_all()
        assert session.exec(select(Person)).one().home
        failing = False
        await state(False, new_ip)
        assert [event.type for event in session.exec(select(Event))] == [
            "device_online",
            "person_home",
            "device_offline",
            "person_away",
        ]
    finally:
        await services.aclose()


async def test_pagination_safety_bound_rejects_partial_snapshot():
    def handle(request):
        return page([{}], offset=int(request.url.params["offset"]), total=101)

    api = client(handle)
    try:
        with pytest.raises(UniFiError, match="did not finish"):
            await api.connected_clients()
    finally:
        await api.aclose()


@pytest.mark.parametrize("base", [BASE, "https://unifi.test/proxy/network/integration/v1"])
@pytest.mark.parametrize("explicit", [False, True])
async def test_single_site_discovery_is_cached_and_explicit_site_bypasses_it(base, explicit):
    paths = []
    prefix = httpx.URL(base).path

    def handle(request):
        paths.append(request.url.path)
        assert request.headers["X-API-Key"] == "test-key"
        if request.url.path == f"{prefix}/sites":
            return page([{"id": str(SITE), "name": "Default"}], total=1)
        assert request.url.path == f"{prefix}/sites/{SITE}/clients"
        return page([{"macAddress": GUEST_MAC, "ipAddress": GUEST_IP}], total=1)

    api = client(handle, site_id=SITE if explicit else None, base=base)
    try:
        for _ in range(2):
            assert await api.connected_clients() == {GUEST_MAC: GUEST_IP}
        assert paths == ([] if explicit else [f"{prefix}/sites"]) + [f"{prefix}/sites/{SITE}/clients"] * 2
    finally:
        await api.aclose()


@pytest.mark.parametrize("count", [0, 2])
async def test_ambiguous_or_empty_sites_log_how_to_fix_it(count, caplog):
    names = ["Default", "Guest site"]
    ids = [str(SITE), str(UUID(int=2))]
    requests = []

    def handle(request):
        assert request.url.path == "/integration/v1/sites"
        offset = int(request.url.params["offset"])
        requests.append(offset)
        rows = [{"id": ids[offset], "name": names[offset]}] if count else []
        return page(rows, offset=offset, total=count)

    api = client(handle, site_id=None)
    try:
        with pytest.raises(UniFiError, match="UNIFI_SITE_ID" if count else "returned no sites"):
            await api.connected_clients()
        if count:
            assert requests == [0, 1]
            assert all(f"{name!r} ({site_id})" in caplog.text for name, site_id in zip(names, ids, strict=True))
        else:
            assert requests == [0]
            assert "Check that UNIFI_API_URL points to the right controller" in caplog.text
        assert "test-key" not in caplog.text
    finally:
        await api.aclose()


@pytest.mark.parametrize("status", [200, 401, 403])
async def test_invalid_discovery_or_denied_key_does_not_log_response(status, caplog):
    def handle(request):
        assert request.url.path == "/integration/v1/sites"
        return httpx.Response(
            status,
            json={
                "offset": 0,
                "count": 1,
                "totalCount": 1,
                "data": [{"id": "test-key", "name": "Invalid UUID"}],
            },
        )

    api = client(handle, site_id=None)
    try:
        with pytest.raises(UniFiError, match="Could not read" if status == 200 else f"HTTP {status}") as error:
            await api.connected_clients()
        assert "test-key" not in str(error.value) + caplog.text
    finally:
        await api.aclose()


async def test_discovery_retries_after_connection_failure():
    requests = []

    def handle(request):
        requests.append(request.url.path)
        if len(requests) == 1:
            raise httpx.ConnectTimeout("private transport details", request=request)
        if request.url.path == "/integration/v1/sites":
            return page([{"id": str(SITE), "name": "Default"}], total=1)
        return page([])

    api = client(handle, site_id=None)
    try:
        with pytest.raises(UniFiError, match="Could not read the UniFi site discovery API"):
            await api.connected_clients()
        assert await api.connected_clients() == {}
        assert await api.connected_clients() == {}
        assert requests == ["/integration/v1/sites"] * 2 + [f"/integration/v1/sites/{SITE}/clients"] * 2
    finally:
        await api.aclose()


async def test_site_list_changing_during_pagination_does_not_select_a_site():
    def handle(request):
        if request.url.params["offset"] == "0":
            return page([{"id": str(SITE), "name": "Default"}], total=2)
        return page([], offset=1, total=1)

    api = client(handle, site_id=None)
    try:
        with pytest.raises(UniFiError, match="site discovery pagination was inconsistent"):
            await api.connected_clients()
    finally:
        await api.aclose()


async def test_disabled_unifi_does_not_discover_sites(settings, opn, dav, session):
    def unexpected(_request):
        pytest.fail("UniFi was contacted with presence disabled")

    services = build_services(
        settings,
        opn_transport=opn.transport(),
        carddav_transport=dav.transport(),
        unifi_transport=httpx.MockTransport(unexpected),
    )
    try:
        assert services.unifi is None
        await WorkerRunner(services).presence_tick()
    finally:
        await services.aclose()


@pytest.mark.parametrize(("setting", "expected"), [(None, True), ("false", False)])
async def test_unifi_tls_verification_is_opt_in_to_disable(settings, monkeypatch, setting, expected):
    from unittest.mock import Mock

    if setting is None:
        monkeypatch.delenv("UNIFI_VERIFY_TLS", raising=False)
    else:
        monkeypatch.setenv("UNIFI_VERIFY_TLS", setting)
    settings = type(settings)(
        _env_file=None,
        unifi_presence_enabled=True,
        unifi_api_url=BASE,
        unifi_api_key="test-key",
        unifi_site_id=SITE,
        unifi_guest_networks="10.0.20.0/24",
        unifi_ca_file="" if expected else "/nonexistent/unifi-ca.pem",
    )
    constructor = Mock(wraps=httpx.AsyncClient)
    monkeypatch.setattr("app.unifi.httpx.AsyncClient", constructor)

    services = build_services(settings)
    try:
        unifi_client, *_ = constructor.call_args_list
        assert unifi_client.kwargs["headers"]["X-API-Key"] == "test-key"
        assert unifi_client.kwargs["verify"] is expected
    finally:
        await services.aclose()
