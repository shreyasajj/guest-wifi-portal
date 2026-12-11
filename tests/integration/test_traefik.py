"""Integration tests: the generated Traefik configuration loaded into a real Traefik v3.

The generator (`app.traefik`) is run exactly as the admin page runs it; its output is copied into a Traefik
container (file provider) and, for one application, applied as Docker labels (docker provider). The portal
and the protected application are stand-ins (`standin.py`) that record every request they get, so the tests
can say which service a request reached, and with which headers. No OPNsense and no database are involved.

The container images come from the Docker daemon (pulled by the test if missing). They are pinned by tag and
digest (AGENTS.md); Dependabot's docker ecosystem is the way to move them. Locally:
    docker build -t guest-wifi-portal:test . && CI_IMAGE=guest-wifi-portal:test pytest tests/integration
Without docker or CI_IMAGE these tests are skipped (like the image tests).

Everything the tests learn about Traefik that the docs call "not verified" is asserted here; the observed
behaviour is printed with `pytest -s` (see `OBSERVED`)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import time
import uuid
from pathlib import Path

import httpx
import pytest
import yaml

from app.config import Settings
from app.models import ProtectedApp
from app.traefik import AUTH_REQUEST_HEADERS, TraefikOptions, docker_labels, file_provider_yaml

IMAGE = os.environ.get("CI_IMAGE", "")
DOCKER_SOCKET = "/var/run/docker.sock"

pytestmark = pytest.mark.skipif(not IMAGE or not shutil.which("docker"), reason="needs docker and a built image in CI_IMAGE")

TRAEFIK = "traefik:v3.6@sha256:31267173a15b4944e797a76ffd9c419707c8d8b32fe5b610f80cd0cfa05f372d"  # v3.6.25
PYTHON = "python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016"
STANDIN = Path(__file__).with_name("standin.py")
HTTPS_PORT = 8443
SECRET = "s" * 40
OBSERVED: dict[str, object] = {}  # what Traefik did, for the report

LONG_PREFIX = "/" + "/".join(["some-long-application-path"] * 6)
CALLBACK = "/_guest_auth/callback?tx=T&code=C"


def docker(*args: str, timeout: int = 120) -> str:
    done = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=timeout, check=False)
    if done.returncode:
        raise RuntimeError(f"docker {' '.join(args[:3])} failed: {done.stderr.strip()}")
    return done.stdout.strip()


def settings_for(subnet: str) -> Settings:
    return Settings(
        _env_file=None,
        secret_key=SECRET,
        public_guest_url="https://wifi.home.example",
        public_admin_url="https://admin.home.example",
        forward_auth_untrusted_networks=subnet,  # the test client lives in the test network
        trusted_proxies="10.0.0.2/32",
        session_cookie_secure=True,
    )


def make_app(app_id: str, policy: str = "verified_elevated") -> ProtectedApp:
    return ProtectedApp(app_id=app_id, name=f"Test {app_id}", hostname=f"{app_id}.home.example", policy=policy)


def options(**kw: str) -> TraefikOptions:
    base = {
        "entrypoint": "websecure",
        "cert_resolver": "le",
        "portal_url": "http://portal:8000",
        "backend_url": "http://app:8000",
        "portal_service": "guest-portal@file",
    }
    return TraefikOptions(**{**base, **kw})


class Stack:
    """The containers of one test run. Everything is created through `run` so teardown can remove it."""

    def __init__(self) -> None:
        self.tag = uuid.uuid4().hex[:8]
        self.network = f"traefik-it-{self.tag}"
        self.containers: list[str] = []
        self.ports: dict[str, str] = {}
        self.workdir = Path(tempfile.mkdtemp(prefix="traefik-it-"))

    def run(
        self,
        role: str,
        image: str,
        *cmd: str,
        opts: tuple[str, ...] = (),
        files: dict[str, Path] | None = None,
        alias: str = "",
        publish: str = "",
    ) -> str:
        name = f"traefik-it-{self.tag}-{role}"
        port = ["-p", f"127.0.0.1::{publish}"] if publish else []
        docker(
            "create",
            "--name",
            name,
            "--network",
            self.network,
            *(["--network-alias", alias] if alias else []),
            *port,
            *opts,
            image,
            *cmd,
        )
        self.containers.append(name)
        for dest, src in (files or {}).items():
            docker("cp", str(src), f"{name}:{dest}")
        docker("start", name)
        return name

    def standin(self, role: str, *flags: str, alias: str = "") -> str:
        name = self.run(
            role, PYTHON, "python", "-u", "/standin.py", role, *flags, files={"/standin.py": STANDIN}, alias=alias, publish="8001"
        )  # fmt: skip
        self.ports[role] = "http://" + docker("port", name, "8001/tcp").splitlines()[0]
        return name

    def traefik(self, role: str, alias: str, dynamic: Path, *extra: str, mounts: tuple[str, ...] = ()) -> str:
        name = self.run(
            role,
            TRAEFIK,
            "--log.level=INFO",
            "--api.insecure=true",
            f"--entryPoints.websecure.address=:{HTTPS_PORT}",
            "--providers.file.directory=/dynamic",
            # The generator always writes `tls.certResolver: <name>`. A resolver of that name must exist for the
            # router to load; it points at nothing reachable, so no certificate is issued and Traefik's default
            # self-signed certificate answers (the client does not verify it).
            "--certificatesresolvers.le.acme.tlschallenge=true",
            "--certificatesresolvers.le.acme.email=it@example.invalid",
            "--certificatesresolvers.le.acme.storage=/acme.json",
            "--certificatesresolvers.le.acme.caserver=https://portal:9/directory",
            *extra,
            opts=mounts,
            files={"/dynamic": dynamic},
            alias=alias,
            publish="8080",
        )  # fmt: skip
        self.ports[role] = "http://" + docker("port", name, "8080/tcp").splitlines()[0]
        return name

    def teardown(self) -> None:
        for name in reversed(self.containers):
            subprocess.run(["docker", "rm", "-f", "-v", name], capture_output=True, check=False)
        subprocess.run(["docker", "network", "rm", self.network], capture_output=True, check=False)
        shutil.rmtree(self.workdir, ignore_errors=True)


def wait_for(check, what: str, seconds: float = 40):
    deadline = time.monotonic() + seconds
    last = None
    while time.monotonic() < deadline:
        try:
            result = check()
            if result:
                return result
        except (httpx.HTTPError, KeyError, ValueError) as exc:
            last = exc
        time.sleep(0.3)
    pytest.fail(f"timed out waiting for {what} (last error: {last!r})")


def api(stack: Stack, role: str, path: str):
    return httpx.get(f"{stack.ports[role]}/api{path}", timeout=5).json()


def declared(yaml_text: str) -> dict[str, list[str]]:
    """The router, middleware and service names a generated file provider YAML defines."""
    http = yaml.safe_load(yaml_text)["http"]
    return {kind: list(http.get(kind, {})) for kind in ("routers", "middlewares", "services")}


def settled(stack: Stack, role: str, provider: str, names: dict[str, list[str]]) -> dict[str, dict[str, dict]]:
    """Wait until Traefik reports every generated name, then return the API entries by kind and name."""

    def check():
        found = {}
        for kind in ("routers", "middlewares", "services"):
            found[kind] = {item["name"]: item for item in api(stack, role, f"/http/{kind}")}
        wanted = [f"{n}@{provider}" for kind, items in names.items() for n in items]
        return found if all(any(n in found[k] for k in found) for n in wanted) else None

    return wait_for(check, f"Traefik ({role}) to load {provider} configuration")


@pytest.fixture(scope="module")
def stack():
    s = Stack()
    try:
        yield s
    finally:
        s.teardown()


@pytest.fixture(scope="module")
def env(stack):
    """Network, stand-ins and a Traefik loaded with the generator's file-provider output for four applications."""
    for image in (TRAEFIK, PYTHON):
        if subprocess.run(["docker", "image", "inspect", image], capture_output=True, check=False).returncode:
            docker("pull", image, timeout=300)
    docker("network", "create", stack.network)
    subnet = json.loads(docker("network", "inspect", stack.network))[0]["IPAM"]["Config"][0]["Subnet"]
    settings = settings_for(subnet)

    apps = {
        "lock": (make_app("lock"), options()),
        "longp": (make_app("longp"), options(path_prefix=LONG_PREFIX)),
        # A portal address nothing listens on: the forwardAuth call is refused.
        "dead": (make_app("dead"), options(portal_url="http://portal:9")),
        "elev": (make_app("elev", "elevated"), options()),
    }
    dynamic = stack.workdir / "dynamic"
    dynamic.mkdir()
    generated = {}
    for app_id, (app, opts) in apps.items():
        text = file_provider_yaml(app, settings, opts)
        (dynamic / f"{app_id}.yml").write_text(text)
        generated[app_id] = text

    stack.standin("portal", "--auth", alias="portal")
    stack.standin("app", alias="app")
    client = stack.standin("client")
    stack.traefik("traefik", "traefik", dynamic)
    for role in ("portal", "app", "client"):
        wait_for(lambda role=role: httpx.get(stack.ports[role] + "/__ctl/ping", timeout=2).status_code == 200, f"{role} stand-in")
    client_ip = json.loads(docker("inspect", client))[0]["NetworkSettings"]["Networks"][stack.network]["IPAddress"]
    return {"stack": stack, "settings": settings, "apps": apps, "generated": generated, "client_ip": client_ip}


def ctl(stack: Stack, role: str, action: str, payload: dict | None = None):
    if action == "log":
        return httpx.get(f"{stack.ports[role]}/__ctl/log", timeout=5).json()
    return httpx.post(f"{stack.ports[role]}/__ctl/{action}", json=payload or {}, timeout=20).json()


class Probe:
    """Sends requests from the client stand-in to Traefik and reads what the stand-ins recorded."""

    def __init__(self, stack: Stack, target: str = "traefik"):
        self.stack = stack
        self.target = target

    def reset(self) -> None:
        for role in ("portal", "app"):
            ctl(self.stack, role, "reset")

    def script(self, status: int, **headers: str) -> None:
        ctl(self.stack, "portal", "script", {"status": status, "headers": headers})

    def get(self, host: str, target: str, headers: dict[str, str] | None = None, method: str = "GET") -> dict:
        pairs = [["Host", host], *[[k, v] for k, v in (headers or {}).items()]]
        out = ctl(
            self.stack,
            "client",
            "fetch",
            {"host": self.target, "port": HTTPS_PORT, "method": method, "target": target, "headers": pairs},
        )  # fmt: skip
        out["headers"] = {k.lower(): v for k, v in out["headers"]}
        return out

    def auth_calls(self) -> list[dict]:
        return [e for e in ctl(self.stack, "portal", "log") if e["target"].startswith("/auth/verify")]

    def portal_hits(self) -> list[dict]:
        return [e for e in ctl(self.stack, "portal", "log") if not e["target"].startswith("/auth/verify")]

    def app_hits(self) -> list[dict]:
        return ctl(self.stack, "app", "log")


def headers_of(entry: dict) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for name, value in entry["headers"]:
        out.setdefault(name.lower(), []).append(value)
    return out


@pytest.fixture
def probe(env):
    p = Probe(env["stack"])
    p.reset()
    return p


LOCK = "lock.home.example"
NAV = {"Accept": "text/html", "Sec-Fetch-Mode": "navigate"}


# ---------------------------------------------------------------- 1. the generated configuration loads


def test_traefik_loads_every_generated_router_middleware_and_service(env):
    stack = env["stack"]
    for app_id, text in env["generated"].items():
        names = declared(text)
        found = settled(stack, "traefik", "file", names)
        for kind, items in names.items():
            for name in items:
                entry = found[kind][f"{name}@file"]
                assert entry["status"] == "enabled", (app_id, kind, name, entry)
                assert not entry.get("error"), (app_id, kind, name, entry)
    http = declared(env["generated"]["lock"])
    assert set(http["routers"]) == {"lock-guest-auth", "lock"}
    assert "lock-verified-auth" in http["middlewares"] and "lock-guest-allowlist" in http["middlewares"]


# ---------------------------------------------------------------- 2. routing


def test_callback_reaches_the_portal_and_skips_forward_auth(probe):
    r = probe.get(LOCK, CALLBACK, NAV)
    assert r["status"] == 200, r
    assert json.loads(r["body"])["service"] == "portal"
    assert probe.auth_calls() == [] and probe.app_hits() == []
    hit = probe.portal_hits()[0]
    assert hit["target"] == CALLBACK
    assert headers_of(hit)["x-forwarded-proto"] == ["https"] and headers_of(hit)["x-forwarded-host"] == [LOCK]


def test_other_paths_reach_the_application_only_after_forward_auth(probe):
    probe.script(200, **{"X-Guest-Access": "verified_elevated", "X-Guest-Name": "Alice"})
    r = probe.get(LOCK, "/x/y?a=1")
    assert r["status"] == 200 and json.loads(r["body"])["service"] == "app"
    (auth,) = probe.auth_calls()
    assert auth["target"] == "/auth/verify?required_access=verified_elevated&app=lock"
    assert [e["target"] for e in probe.app_hits()] == ["/x/y?a=1"]
    assert probe.portal_hits() == []


def test_callback_router_wins_over_a_long_application_path_rule(probe):
    host = "longp.home.example"
    probe.script(200, **{"X-Guest-Access": "verified_elevated", "X-Guest-Name": "Alice"})
    # The application's rule (Host && PathPrefix(long)) is far longer than the callback rule, yet the callback
    # router (explicit priority) is the one chosen for a path that matches both.
    both = LONG_PREFIX + "/_guest_auth/callback"
    assert json.loads(probe.get(host, "/_guest_auth/callback?tx=T&code=C", NAV)["body"])["service"] == "portal"
    assert probe.auth_calls() == [] and probe.app_hits() == []
    r = probe.get(host, LONG_PREFIX + "/page")
    assert json.loads(r["body"])["service"] == "app" and len(probe.auth_calls()) == 1
    # Not under the callback prefix, so the application's router (through ForwardAuth) takes it.
    r = probe.get(host, both)
    assert json.loads(r["body"])["service"] == "app" and len(probe.auth_calls()) == 2
    # A path outside the prefix matches neither router: Traefik answers 404 itself (documented in the warnings).
    probe.reset()
    r = probe.get(host, "/elsewhere")
    assert r["status"] == 404 and probe.auth_calls() == [] and probe.app_hits() == [] and probe.portal_hits() == []


# ---------------------------------------------------------------- 3. ForwardAuth semantics


def test_auth_200_sets_the_guest_headers_and_replaces_forged_ones(probe):
    probe.script(200, **{"X-Guest-Access": "verified_elevated", "X-Guest-Name": "Alice"})
    r = probe.get(LOCK, "/p", {"X-Guest-Access": "forged", "X-Guest-Name": "Mallory", "x-guest-name": "Mallory2"})
    assert r["status"] == 200
    (hit,) = probe.app_hits()
    h = headers_of(hit)
    assert h["x-guest-access"] == ["verified_elevated"] and h["x-guest-name"] == ["Alice"]
    # Forged values never reach the auth server either (not in authRequestHeaders).
    (auth,) = probe.auth_calls()
    assert "x-guest-access" not in headers_of(auth) and "x-guest-name" not in headers_of(auth)


def test_forged_guest_headers_when_the_auth_response_omits_them(probe):
    """The portal always sets both on a 200; record what Traefik does if a 200 ever lacks them."""
    probe.script(200)
    probe.get(LOCK, "/p", {"X-Guest-Access": "forged", "X-Guest-Name": "Mallory"})
    h = headers_of(probe.app_hits()[0])
    OBSERVED["forged X-Guest-* at the application when the 200 lacks them"] = [h.get("x-guest-access"), h.get("x-guest-name")]
    print("OBSERVED forged guest headers when auth omits them:", OBSERVED)
    assert "x-guest-access" not in h and "x-guest-name" not in h


def test_auth_302_is_returned_unchanged_with_location_and_cookie(probe):
    location = "https://lock.home.example/_guest_auth/start?rt=%2Fx"
    probe.script(302, Location=location, **{"Set-Cookie": "__Host-gwa_state=abc; Path=/; Secure; HttpOnly"})
    r = probe.get(LOCK, "/x", NAV)
    assert r["status"] == 302 and r["headers"]["location"] == location
    assert r["headers"]["set-cookie"] == "__Host-gwa_state=abc; Path=/; Secure; HttpOnly"
    assert probe.app_hits() == []


@pytest.mark.parametrize("status", [401, 403, 503])
def test_auth_refusals_reach_the_client_and_not_the_application(probe, status):
    probe.script(status)
    r = probe.get(LOCK, "/x")
    assert r["status"] == status
    assert probe.app_hits() == [] and len(probe.auth_calls()) == 1


def test_auth_server_unreachable_is_a_5xx_and_not_the_application(probe):
    r = probe.get("dead.home.example", "/x")
    OBSERVED["auth server unreachable (connection refused)"] = r["status"]
    print("OBSERVED auth unreachable status:", r["status"])
    assert 500 <= r["status"] < 600
    assert probe.app_hits() == [] and probe.auth_calls() == []  # nothing listens on :9, so nothing recorded


# ---------------------------------------------------------------- 4. header trust


def test_auth_request_headers_are_set_by_traefik_and_forged_ones_dropped(env, probe):
    probe.script(200, **{"X-Guest-Access": "verified_elevated", "X-Guest-Name": "Alice"})
    probe.get(
        LOCK,
        "/real/path?q=1",
        {
            "X-Forwarded-Host": "evil.example",
            "X-Forwarded-Uri": "/_guest_auth/callback",
            "X-Forwarded-Method": "DELETE",
            "X-Forwarded-Proto": "http",
            "X-Forwarded-For": "192.168.1.5",
            "X-Real-Ip": "192.168.1.6",
            "Forwarded": "for=192.168.1.7",
            "Cookie": "__Host-gwa_session=abc",
            "Accept": "text/html",
            "Sec-Fetch-Mode": "navigate",
            "Sec-Fetch-Dest": "document",
            "Sec-Fetch-Site": "none",
            "X-Arbitrary": "secret-value",
        },
    )  # fmt: skip
    (auth,) = probe.auth_calls()
    h = headers_of(auth)
    assert h["x-forwarded-host"] == [LOCK]
    assert h["x-forwarded-uri"] == ["/real/path?q=1"]
    assert h["x-forwarded-method"] == ["GET"]
    assert h["x-forwarded-proto"] == ["https"]
    assert h["x-forwarded-for"] == [env["client_ip"]]  # replaced, not appended
    assert h["cookie"] == ["__Host-gwa_session=abc"] and h["accept"] == ["text/html"]
    assert (h["sec-fetch-mode"], h["sec-fetch-dest"], h["sec-fetch-site"]) == (["navigate"], ["document"], ["none"])
    assert "x-arbitrary" not in h
    OBSERVED["headers on the auth request"] = {k: v for k, v in sorted(h.items())}
    OBSERVED["X-Forwarded-For with a forged client value"] = h["x-forwarded-for"]
    OBSERVED["x-real-ip / forwarded on the auth request"] = [h.get("x-real-ip"), h.get("forwarded")]
    print("OBSERVED auth request headers:", json.dumps(OBSERVED["headers on the auth request"]))
    # The generator requests Sec-Fetch-Site; the design lists it too.
    assert "Sec-Fetch-Site" in AUTH_REQUEST_HEADERS


def test_x_forwarded_for_chain_with_several_values(env, probe):
    probe.script(200, **{"X-Guest-Access": "verified_elevated", "X-Guest-Name": "Alice"})
    probe.get(LOCK, "/p", {"X-Forwarded-For": "1.1.1.1, 2.2.2.2"})
    (auth,) = probe.auth_calls()
    xff = headers_of(auth)["x-forwarded-for"]
    OBSERVED["X-Forwarded-For with 'a, b' from the client"] = xff
    assert xff[-1].split(",")[-1].strip() == env["client_ip"]
    (hit,) = probe.app_hits()
    OBSERVED["X-Forwarded-For at the application"] = headers_of(hit).get("x-forwarded-for")
    print("OBSERVED X-Forwarded-For:", {k: v for k, v in OBSERVED.items() if k.startswith("X-Forwarded-For")})
    assert headers_of(hit)["x-forwarded-for"][-1].split(",")[-1].strip() == env["client_ip"]


# ---------------------------------------------------------------- 5. path tricks

TRICKS = ["/_guest_auth/../x", "//_guest_auth/x", "/%2e%2e/_guest_auth/callback", "/guest/..%2f_guest_auth/callback"]


@pytest.mark.parametrize("target", TRICKS)
def test_path_tricks_never_reach_the_application_without_forward_auth(probe, target):
    probe.script(200, **{"X-Guest-Access": "verified_elevated", "X-Guest-Name": "Alice"})
    r = probe.get(LOCK, target, NAV)
    auth, portal, app = probe.auth_calls(), probe.portal_hits(), probe.app_hits()
    reached = "application" if app else "portal" if portal else "nothing (Traefik answered)"
    OBSERVED[f"path {target}"] = {
        "status": r["status"],
        "reached": reached,
        "forward_auth_calls": len(auth),
        "portal_saw": [e["target"] for e in portal],
        "app_saw": [e["target"] for e in app],
        "auth_saw": [headers_of(e)["x-forwarded-uri"] for e in auth],
    }
    print(f"OBSERVED {target!r}:", json.dumps(OBSERVED[f"path {target}"]))
    assert not (app and not auth), f"{target!r} reached the application without ForwardAuth"
    assert len(auth) >= len(app)


# ---------------------------------------------------------------- 7. standard / elevated application


def test_elevated_application_has_no_callback_router_and_goes_through_its_access_middleware(env, probe):
    names = declared(env["generated"]["elev"])
    assert names["routers"] == ["elev"] and names["middlewares"] == ["elev-guest-access"]
    found = settled(env["stack"], "traefik", "file", names)
    router = found["routers"]["elev@file"]
    assert router["status"] == "enabled" and router["middlewares"] == ["elev-guest-access@file"]
    assert not any("_guest_auth" in r.get("rule", "") for r in found["routers"].values() if r["name"].startswith("elev"))
    probe.script(200, **{"X-Guest-Access": "elevated", "X-Guest-Name": "Alice"})
    r = probe.get("elev.home.example", "/x")
    assert r["status"] == 200 and json.loads(r["body"])["service"] == "app"
    (auth,) = probe.auth_calls()
    assert auth["target"] == "/auth/verify?required_access=elevated&app=elev"
    # No callback router: the callback path is just another application path (through ForwardAuth).
    probe.reset()
    assert json.loads(probe.get("elev.home.example", CALLBACK)["body"])["service"] == "app"
    assert len(probe.auth_calls()) == 1


# ---------------------------------------------------------------- 6. Docker labels


@pytest.fixture(scope="module")
def labelled(env):
    """The generator's Docker labels on a stand-in application container, read by a Traefik docker provider."""
    if not Path(DOCKER_SOCKET).exists():
        pytest.skip(f"{DOCKER_SOCKET} is not available, so Traefik's docker provider can't be tested")
    stack, settings = env["stack"], env["settings"]
    app = make_app("lockd")
    text = docker_labels(app, settings, options())
    labels = yaml.safe_load(text)["labels"]
    # Only additions to the generated labels: the port of the application's own service (the generator leaves it
    # to the container) and the explicit docker network. The generated labels are passed through untouched.
    extra = ["traefik.http.services.lockd-backend.loadbalancer.server.port=8000", f"traefik.docker.network={stack.network}"]
    flags = [arg for label in [*labels, *extra] for arg in ("--label", label)]
    stack.run(
        "lockd-app", PYTHON, "python", "-u", "/standin.py", "lockd-app",
        opts=tuple(flags), files={"/standin.py": STANDIN}, alias="lockd-app",
    )  # fmt: skip
    portal_file = stack.workdir / "dynamic-docker"
    portal_file.mkdir()
    (portal_file / "portal.yml").write_text(
        yaml.safe_dump({"http": {"services": {"guest-portal": {"loadBalancer": {"servers": [{"url": "http://portal:8000"}]}}}}})
    )
    stack.traefik(
        "traefik-docker", "traefik-docker", portal_file,
        "--providers.docker=true", "--providers.docker.exposedByDefault=false", f"--providers.docker.network={stack.network}",
        mounts=("-v", f"{DOCKER_SOCKET}:/var/run/docker.sock:ro"),
    )  # fmt: skip
    return app, text


def test_docker_labels_load_enabled_and_behave_like_the_file_provider(env, labelled, probe):
    stack = env["stack"]
    _, text = labelled

    def check():
        routers = {r["name"]: r for r in api(stack, "traefik-docker", "/http/routers")}
        return routers if {"lockd@docker", "lockd-guest-auth@docker"} <= routers.keys() else None

    wait_for(check, "docker-provider routers")
    for kind in ("routers", "middlewares", "services"):
        for item in api(stack, "traefik-docker", f"/http/{kind}"):
            if item["name"].endswith("@docker"):
                assert item["status"] == "enabled" and not item.get("error"), item
    middlewares = {m["name"] for m in api(stack, "traefik-docker", "/http/middlewares")}
    assert {"lockd-verified-auth@docker", "lockd-guest-allowlist@docker"} <= middlewares
    assert "traefik.http.routers.lockd-guest-auth.service=guest-portal@file" in text

    docker_probe = Probe(stack, "traefik-docker")
    docker_host = "lockd.home.example"
    # The callback goes to the portal stand-in without ForwardAuth.
    r = docker_probe.get(docker_host, CALLBACK, NAV)
    assert json.loads(r["body"])["service"] == "portal" and docker_probe.auth_calls() == []
    # Any other path: ForwardAuth first, then the labelled application (it records in its own log).
    docker_probe.script(200, **{"X-Guest-Access": "verified_elevated", "X-Guest-Name": "Alice"})
    r = docker_probe.get(docker_host, "/x", {"X-Guest-Name": "forged"})
    assert r["status"] == 200 and json.loads(r["body"])["service"] == "lockd-app"
    assert json.loads(r["body"])["headers"]  # the echo
    assert dict(map(tuple, json.loads(r["body"])["headers"]))["X-Guest-Name"] == "Alice"
    assert len(docker_probe.auth_calls()) == 1
    docker_probe.script(403)
    assert docker_probe.get(docker_host, "/x")["status"] == 403
