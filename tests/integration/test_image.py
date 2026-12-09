"""Integration tests: the Docker image itself, started the way docker-compose starts it.

CI builds the image and names it in CI_IMAGE (shared python.yml, image-context). Locally:
    docker build -t guest-wifi-portal:test . && CI_IMAGE=guest-wifi-portal:test pytest tests/integration
Without CI_IMAGE these tests are skipped."""

from __future__ import annotations

import os
import shutil
import subprocess
import time
import uuid

import httpx
import pytest

IMAGE = os.environ.get("CI_IMAGE", "")
APP_UID = "10001"

pytestmark = pytest.mark.skipif(not IMAGE or not shutil.which("docker"), reason="needs docker and a built image in CI_IMAGE")


def docker(*args: str) -> str:
    return subprocess.run(["docker", *args], check=True, capture_output=True, text=True, timeout=120).stdout.strip()


@pytest.fixture(scope="module")
def container():
    name = f"portal-it-{uuid.uuid4().hex[:8]}"
    docker(
        "run", "-d", "--name", name, "-p", "127.0.0.1::8080",
        "-e", "SECRET_KEY=ci", "-e", "WORKERS_ENABLED=false", "-e", "SESSION_COOKIE_SECURE=false",
        # Nothing listens here: guest pages must fail cleanly, not crash.
        "-e", "OPNSENSE_URL=http://127.0.0.1:9",
        # The test client is never inside this network.
        "-e", "ADMIN_ALLOWED_NETWORKS=192.0.2.0/24", "-e", "API_TOKENS=it-token",
        IMAGE,
    )  # fmt: skip
    try:
        base = "http://" + docker("port", name, "8080/tcp").splitlines()[0]
        deadline = time.monotonic() + 60
        while True:
            try:
                if httpx.get(base + "/healthz", timeout=2).status_code == 200:
                    break
            except httpx.HTTPError:
                pass
            if time.monotonic() > deadline:
                pytest.fail("the container never answered /healthz:\n" + docker("logs", name))
            time.sleep(1)
        yield name, base
    finally:
        subprocess.run(["docker", "rm", "-f", name], capture_output=True, check=False)


def test_health_check_answers_with_security_headers(container):
    _, base = container
    r = httpx.get(base + "/healthz")
    assert r.status_code == 200 and r.json() == {"ok": True}
    assert "default-src 'self'" in r.headers["content-security-policy"]
    assert r.headers["x-content-type-options"] == "nosniff" and r.headers["x-frame-options"] == "DENY"
    assert "server" not in r.headers  # --no-server-header


def test_app_runs_unprivileged_and_owns_its_database(container):
    name, _ = container
    assert docker("exec", name, "stat", "-c", "%u", "/proc/1") == APP_UID  # the entrypoint dropped root
    assert docker("exec", name, "stat", "-c", "%u", "/data/portal.db") == APP_UID


def test_static_assets_and_templates_are_in_the_image(container):
    _, base = container
    for path in ("/static/portal.css", "/static/htmx.min.js", "/static/fonts/oswald-latin.woff2"):
        assert httpx.get(base + path).status_code == 200, path
    login = httpx.get(base + "/admin/login")
    assert login.status_code == 404  # admin pages exist only for ADMIN_ALLOWED_NETWORKS


def test_admin_and_api_are_refused_outside_the_admin_network(container):
    _, base = container
    assert httpx.get(base + "/admin").status_code == 404
    assert httpx.get(base + "/api/status", headers={"Authorization": "Bearer it-token"}).status_code == 404


def test_guest_page_fails_cleanly_when_opnsense_is_unreachable(container):
    _, base = container
    r = httpx.get(base + "/")
    assert r.status_code == 503
    assert "text/html" in r.headers["content-type"] and "reference" in r.text.lower()
