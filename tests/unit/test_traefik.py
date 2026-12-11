"""The Traefik generator: parsed YAML and labels for each policy, options validation, injection safety and
warnings."""

from __future__ import annotations

import pytest
import yaml

from app.config import Settings
from app.models import ProtectedApp
from app.traefik import (
    AUTH_REQUEST_HEADERS,
    AUTH_RESPONSE_HEADERS,
    GUEST_AUTH_PRIORITY,
    TraefikOptionError,
    TraefikOptions,
    docker_labels,
    file_provider_yaml,
    warnings,
)

SECRET = "s" * 40


@pytest.fixture
def st() -> Settings:
    return Settings(
        _env_file=None,
        secret_key=SECRET,
        public_guest_url="https://wifi.home.example",
        public_admin_url="https://admin.home.example",
        forward_auth_untrusted_networks="10.0.20.0/24, 10.0.30.0/24",
        trusted_proxies="10.0.0.2/32",
        session_cookie_secure=True,
    )


def make(policy="verified_elevated", **kw) -> ProtectedApp:
    fields = {"app_id": "lock", "name": "Guest Home", "hostname": "lock.home.example", "policy": policy, **kw}
    return ProtectedApp(**fields)


FULL = TraefikOptions(
    entrypoint="websecure",
    cert_resolver="letsencrypt",
    portal_url="http://portal:8000/",
    backend_url="http://lock:8123",
    portal_service="guest-portal@docker",
    authelia_middleware="authelia@file",
)


def labels_of(text: str) -> dict[str, str]:
    items = yaml.safe_load(text)["labels"]
    return dict(item.split("=", 1) for item in items)


# ----------------------------------------------------------- verified, YAML
def test_verified_yaml_routers_priorities_and_middleware_order(st):
    data = yaml.safe_load(file_provider_yaml(make(), st, FULL))["http"]
    guest, app = data["routers"]["lock-guest-auth"], data["routers"]["lock"]
    assert guest["rule"] == "Host(`lock.home.example`) && PathPrefix(`/_guest_auth/`)"
    assert guest["priority"] == GUEST_AUTH_PRIORITY
    assert guest["priority"] > len(app["rule"]) and "priority" not in app  # Traefik's default priority is the rule length
    assert guest["service"] == "lock-guest-portal" and app["service"] == "lock-backend"
    # No sign-in or Authelia middleware on the callback router; the IP allowlist is allowed.
    assert guest["middlewares"] == ["lock-guest-allowlist"]
    assert app["middlewares"] == ["lock-guest-allowlist", "authelia@file", "lock-verified-auth"]
    for router in (guest, app):
        assert router["entryPoints"] == ["websecure"] and router["tls"] == {"certResolver": "letsencrypt"}
    assert app["rule"] == "Host(`lock.home.example`)"
    check = data["middlewares"]["lock-verified-auth"]["forwardAuth"]
    assert check == {
        "address": "http://portal:8000/auth/verify?required_access=verified_elevated&app=lock",
        "trustForwardHeader": False,
        "authRequestHeaders": ["Cookie", "Accept", "User-Agent", "Sec-Fetch-Mode", "Sec-Fetch-Dest", "Sec-Fetch-Site"],
        "authResponseHeaders": ["X-Guest-Access", "X-Guest-Name"],
    }
    assert check["authRequestHeaders"] == AUTH_REQUEST_HEADERS and check["authResponseHeaders"] == AUTH_RESPONSE_HEADERS
    assert data["middlewares"]["lock-guest-allowlist"] == {"ipAllowList": {"sourceRange": ["10.0.20.0/24", "10.0.30.0/24"]}}
    assert data["services"]["lock-guest-portal"]["loadBalancer"]["servers"] == [{"url": "http://portal:8000"}]
    assert data["services"]["lock-backend"]["loadBalancer"]["servers"] == [{"url": "http://lock:8123"}]


def test_the_applications_own_networks_win_and_a_named_allowlist_replaces_the_generated_one(st):
    own = yaml.safe_load(file_provider_yaml(make(allowed_networks="10.0.30.0/25"), st, FULL))["http"]
    assert own["middlewares"]["lock-guest-allowlist"]["ipAllowList"]["sourceRange"] == ["10.0.30.0/25"]
    named = TraefikOptions(allowlist_middleware="lan-only@file", authelia_middleware="")
    data = yaml.safe_load(file_provider_yaml(make(), st, named))["http"]
    assert data["routers"]["lock-guest-auth"]["middlewares"] == ["lan-only@file"]
    assert data["routers"]["lock"]["middlewares"] == ["lan-only@file", "lock-verified-auth"]
    assert set(data["middlewares"]) == {"lock-verified-auth"}


def test_no_networks_means_no_allowlist(st):
    st.forward_auth_untrusted_networks = ""
    data = yaml.safe_load(file_provider_yaml(make(), st, TraefikOptions()))["http"]
    assert "middlewares" not in data["routers"]["lock-guest-auth"]
    assert data["routers"]["lock"]["middlewares"] == ["lock-verified-auth"]
    assert set(data["middlewares"]) == {"lock-verified-auth"}


def test_path_rule_and_placeholders(st):
    plain = yaml.safe_load(file_provider_yaml(make(), st, TraefikOptions()))["http"]
    assert plain["routers"]["lock"]["entryPoints"] == ["<entrypoint>"]
    assert plain["routers"]["lock"]["tls"]["certResolver"] == "<cert-resolver>"
    assert plain["services"]["lock-backend"]["loadBalancer"]["servers"] == [{"url": "http://<backend-host>:<port>"}]
    assert "http://<portal-host>:<port>/auth/verify" in plain["middlewares"]["lock-verified-auth"]["forwardAuth"]["address"]
    pathed = yaml.safe_load(file_provider_yaml(make(), st, TraefikOptions(path_prefix="/lovelace")))["http"]
    assert pathed["routers"]["lock"]["rule"] == "Host(`lock.home.example`) && PathPrefix(`/lovelace`)"
    assert pathed["routers"]["lock-guest-auth"]["rule"].endswith("PathPrefix(`/_guest_auth/`)")  # unaffected by the app's path


# ------------------------------------------------- standard and elevated apps
@pytest.mark.parametrize("policy", ["standard", "elevated"])
def test_standard_and_elevated_have_no_callback_router(st, policy):
    data = yaml.safe_load(file_provider_yaml(make(policy), st, FULL))["http"]
    assert set(data["routers"]) == {"lock"}
    # The guest networks are not imposed: the portal lets other clients through, so the allowlist would only
    # appear when the application lists its own networks.
    assert data["routers"]["lock"]["middlewares"] == ["authelia@file", "lock-guest-access"]
    assert set(data["services"]) == {"lock-backend"}
    assert data["middlewares"]["lock-guest-access"]["forwardAuth"]["address"].endswith(f"required_access={policy}&app=lock")
    assert "lock-guest-auth" not in docker_labels(make(policy), st, FULL)
    own = yaml.safe_load(file_provider_yaml(make(policy, allowed_networks="10.0.20.0/25"), st, FULL))["http"]
    assert own["routers"]["lock"]["middlewares"] == ["lock-guest-allowlist", "authelia@file", "lock-guest-access"]
    assert own["middlewares"]["lock-guest-allowlist"]["ipAllowList"]["sourceRange"] == ["10.0.20.0/25"]


# ------------------------------------------------------------------- labels
def test_labels_match_the_yaml(st):
    app = make(allowed_networks="10.0.30.0/25")
    labels = labels_of(docker_labels(app, st, FULL))
    assert labels["traefik.enable"] == "true"
    assert labels["traefik.http.routers.lock-guest-auth.rule"] == "Host(`lock.home.example`) && PathPrefix(`/_guest_auth/`)"
    assert labels["traefik.http.routers.lock-guest-auth.priority"] == str(GUEST_AUTH_PRIORITY)
    assert labels["traefik.http.routers.lock-guest-auth.service"] == "guest-portal@docker"
    assert labels["traefik.http.routers.lock-guest-auth.middlewares"] == "lock-guest-allowlist"
    assert labels["traefik.http.routers.lock.rule"] == "Host(`lock.home.example`)"
    assert labels["traefik.http.routers.lock.middlewares"] == "lock-guest-allowlist,authelia@file,lock-verified-auth"
    assert "traefik.http.routers.lock.priority" not in labels and "traefik.http.routers.lock.service" not in labels
    for router in ("lock", "lock-guest-auth"):
        assert labels[f"traefik.http.routers.{router}.entrypoints"] == "websecure"
        assert labels[f"traefik.http.routers.{router}.tls"] == "true"
        assert labels[f"traefik.http.routers.{router}.tls.certresolver"] == "letsencrypt"
    mw = "traefik.http.middlewares.lock-verified-auth.forwardauth"
    assert labels[f"{mw}.address"] == "http://portal:8000/auth/verify?required_access=verified_elevated&app=lock"
    assert labels[f"{mw}.trustforwardheader"] == "false"
    assert labels[f"{mw}.authrequestheaders"] == ",".join(AUTH_REQUEST_HEADERS)
    assert labels[f"{mw}.authresponseheaders"] == ",".join(AUTH_RESPONSE_HEADERS)
    assert labels["traefik.http.middlewares.lock-guest-allowlist.ipallowlist.sourcerange"] == "10.0.30.0/25"


def test_labels_without_any_allowlist_or_service_name(st):
    labels = labels_of(docker_labels(make(), st, TraefikOptions(allowlist_middleware="lan@file")))
    assert labels["traefik.http.routers.lock.middlewares"] == "lan@file,lock-verified-auth"
    assert not [k for k in labels if "ipallowlist" in k]
    assert labels["traefik.http.routers.lock-guest-auth.service"] == "<portal-service>"


# --------------------------------------------------------------- validation
@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("entrypoint", 'web"\nevil: 1'),
        ("entrypoint", "a b"),
        ("cert_resolver", "x`y"),
        ("portal_url", "ftp://portal"),
        ("portal_url", "http://portal:8000/x"),
        ("portal_url", "http://portal\n:8000"),
        ("backend_url", "http://a b"),
        ("portal_service", "svc,other"),
        ("authelia_middleware", "a\nb"),
        ("allowlist_middleware", "../x"),
        ("path_prefix", "lovelace"),
        ("path_prefix", "/a`) || Host(`b"),
        ("path_prefix", "/_guest_auth/x"),
        ("path_prefix", "/_GUEST_AUTH"),
    ],
)
def test_bad_options_are_refused(field, value):
    with pytest.raises(TraefikOptionError) as err:
        TraefikOptions(**{field: value})
    assert err.value.field == field and err.value.message


def test_options_from_a_form_and_unresolved_placeholders():
    o = TraefikOptions.from_form(
        {"entrypoint": " websecure ", "portal_url": "http://portal:8000/", "unknown": "x", "path_prefix": None}
    )
    assert (
        o.entrypoint == "websecure"
        and o.portal_url == "http://portal:8000"
        and o.path_prefix == ""
        and o.authelia_middleware == ""
    )
    assert o.unresolved(True) == ["<cert-resolver>", "http://<backend-host>:<port>", "<portal-service>"]
    assert o.unresolved(False) == ["<cert-resolver>", "http://<backend-host>:<port>"]
    assert TraefikOptions.from_form({}).entrypoint == "<entrypoint>"


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("app_id", "Lock"),
        ("app_id", 'lock"\nx: 1'),
        ("app_id", ""),
        ("hostname", 'lock.example"\n evil: 1'),
        ("hostname", "lock.example`) || Host(`x"),
        ("hostname", "nodots"),
        ("policy", "anything"),
    ],
)
def test_the_application_is_validated_too(st, field, value):
    app = make(**{field: value})
    for generate in (file_provider_yaml, docker_labels, warnings):
        with pytest.raises(TraefikOptionError):
            generate(app, st, TraefikOptions())


def test_a_name_cannot_break_out_of_its_comment(st):
    app = make(name="Front door\nhttp:\n  routers: {}\r # x")
    for text in (file_provider_yaml(app, st, FULL), docker_labels(app, st, FULL)):
        assert " " not in text
        first_lines = text.split("\n")[:2]
        assert first_lines[0].startswith("# ") and "Front door http: routers: {} # x" in first_lines[0]
        assert yaml.safe_load(text)  # still the same document
    assert set(yaml.safe_load(file_provider_yaml(app, st, FULL))["http"]["routers"]) == {"lock-guest-auth", "lock"}
    assert "labels" in yaml.safe_load(docker_labels(app, st, FULL))


def test_numeric_looking_ids_stay_strings(st):
    app = make(app_id="123", hostname="n.home.example")
    data = yaml.safe_load(file_provider_yaml(app, st, FULL))["http"]
    assert set(data["routers"]) == {"123-guest-auth", "123"}


def test_invalid_stored_networks_are_ignored_not_emitted(st):
    app = make(allowed_networks="10.0.20.0/25,not-a-network")
    data = yaml.safe_load(file_provider_yaml(app, st, FULL))["http"]
    assert data["middlewares"]["lock-guest-allowlist"]["ipAllowList"]["sourceRange"] == ["10.0.20.0/25"]
    assert any("not-a-network" in w for w in warnings(app, st, FULL))


# ----------------------------------------------------------------- warnings
def test_a_clean_verified_setup_only_has_the_standing_notes(st):
    notes = warnings(make(), st, FULL)
    assert len(notes) == 2 and "X-Forwarded-Proto" in notes[0] and "Authelia runs before the portal check" in notes[1]


def test_warnings_for_an_unfinished_verified_setup(st):
    st.forward_auth_untrusted_networks = ""
    st.public_guest_url = "http://wifi.home.example"
    st.trusted_proxies = ""
    st.public_admin_url = ""
    app = make(enabled=False, hostname="wifi.home.example")
    text = "\n".join(warnings(app, st, TraefikOptions(path_prefix="/lovelace", allowlist_middleware="lan@file")))
    for needle in (
        "disabled",
        "portal's own guest or admin host",
        "No guest networks are configured",
        "PUBLIC_GUEST_URL is not an https URL",
        "Passkeys are disabled",
        "TRUSTED_PROXIES is empty",
        "Only paths under /lovelace",
        "lan@file",
        "Replace these placeholders",
    ):
        assert needle in text, needle


def test_warnings_for_a_standard_application(st):
    text = "\n".join(warnings(make("standard"), st, TraefikOptions()))
    assert "outside the guest networks through without any check" in text and "Selected people restricts guests only" in text
    assert "PUBLIC_GUEST_URL" not in text and "No guest networks" not in text and "<portal-service>" not in text


def test_the_admin_host_is_also_refused_as_an_application_host(st):
    assert any("portal's own" in w for w in warnings(make(hostname="admin.home.example"), st, FULL))


def test_labels_for_a_callback_router_without_middlewares(st):
    st.forward_auth_untrusted_networks = ""
    labels = labels_of(docker_labels(make(), st, FULL))
    assert "traefik.http.routers.lock-guest-auth.middlewares" not in labels
    assert labels["traefik.http.routers.lock.middlewares"] == "authelia@file,lock-verified-auth"
