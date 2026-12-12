import logging

import pytest

from app.config import Settings
from app.services import build_services

GOOD = {
    "secret_key": "k" * 32,
    "public_guest_url": "https://wifi.home.example",
    "forward_auth_untrusted_networks": "10.0.20.0/24",
    "trusted_proxies": "10.0.0.2/32",
}


def make(**overrides) -> Settings:
    return Settings(_env_file=None, **{**GOOD, **overrides})


def test_defaults_come_from_the_guest_url():
    st = make(site_name="Casa")
    assert st.webauthn_rp_id_value == "wifi.home.example"
    assert st.webauthn_rp_name_value == "Casa"
    assert st.webauthn_origin_list == ["https://wifi.home.example"]
    assert st.passkeys_enabled and st.passkey_disabled_reasons() == []
    assert st.webauthn_origin_problems() == []


def test_setting_defaults():
    st = make()
    assert (st.passkey_challenge_seconds, st.passkey_pending_ttl_seconds) == (120, 259200)
    assert (st.passkey_max_per_person, st.passkey_max_pending, st.passkey_enroll_max_per_hour) == (5, 1, 5)
    assert (st.passkey_auth_max_failures, st.passkey_auth_window_seconds, st.passkey_stepup_seconds) == (10, 600, 300)
    assert (st.auth_transaction_seconds, st.auth_code_seconds) == (600, 60)
    assert (st.app_session_absolute_seconds, st.app_session_idle_seconds) == (28800, 1800)
    assert (st.admin_sensitive_reauth_seconds, st.passkey_expiry_check_seconds) == (900, 60)
    assert st.passkey_new_device_warning_seconds == 86400


def test_explicit_rp_and_origins():
    st = make(
        webauthn_rp_id="Home.Example.",
        webauthn_rp_name="My portal",
        webauthn_origins="https://WIFI.home.example, https://wifi.home.example,https://home.example:8443",
    )
    assert st.webauthn_rp_id_value == "home.example"
    assert st.webauthn_rp_name_value == "My portal"
    assert st.webauthn_origin_list == ["https://wifi.home.example", "https://home.example:8443"]


@pytest.mark.parametrize(
    "origin, problem",
    [
        ("http://wifi.home.example", "not https://"),
        ("ftp://wifi.home.example", "not https://"),
        ("https://wifi.home.example/", "nothing else"),
        ("https://wifi.home.example/path", "nothing else"),
        ("https://user@wifi.home.example", "nothing else"),
        ("https://wifi.home.example?x=1", "nothing else"),
        ("https://wifi.home.example#x", "nothing else"),
        ("https://wifi.home.example:99999", "not a valid origin"),
        ("wifi.home.example", "nothing else"),
        ("https://evil.example", "RP id"),
        ("https://notwifi.home.example.evil", "RP id"),
        ("http://localhost:8000", "SESSION_COOKIE_SECURE=false"),
    ],
)
def test_bad_origins_are_ignored(origin, problem):
    st = make(webauthn_origins=f"{origin},https://wifi.home.example")
    assert st.webauthn_origin_list == ["https://wifi.home.example"]
    (message,) = st.webauthn_origin_problems()
    assert problem in message and origin in message
    assert st.passkeys_enabled  # one usable origin is enough


def test_http_localhost_only_in_development():
    st = make(webauthn_rp_id="localhost", webauthn_origins="http://localhost:8000", session_cookie_secure=False)
    assert st.webauthn_origin_list == ["http://localhost:8000"]
    assert st.passkeys_enabled


def test_subdomain_origin_under_rp_id():
    st = make(webauthn_rp_id="home.example", webauthn_origins="https://wifi.home.example")
    assert st.webauthn_origin_list == ["https://wifi.home.example"]


@pytest.mark.parametrize(
    "overrides, reason",
    [
        ({"public_guest_url": ""}, "no WebAuthn RP id"),
        ({"public_guest_url": "", "webauthn_rp_id": "home.example"}, "no usable WebAuthn origin"),
        ({"webauthn_origins": "http://wifi.home.example"}, "no usable WebAuthn origin"),
        ({"forward_auth_untrusted_networks": ""}, "FORWARD_AUTH_UNTRUSTED_NETWORKS"),
        ({"secret_key": "change-me"}, "SECRET_KEY"),
        ({"secret_key": "x" * 31}, "SECRET_KEY"),
        ({"trusted_proxies": "10.0.20.1/32"}, "overlaps the guest networks"),
        ({"trusted_proxies": "10.0.0.0/8"}, "overlaps the guest networks"),
    ],
)
def test_disabled_reasons(overrides, reason):
    st = make(**overrides)
    assert not st.passkeys_enabled
    assert any(reason in r for r in st.passkey_disabled_reasons())


def test_ipv6_proxy_does_not_overlap_ipv4_guests():
    st = make(trusted_proxies="fd00::/8", forward_auth_untrusted_networks="10.0.20.0/24,fd00:20::/64")
    assert any("fd00::/8" in r for r in st.passkey_disabled_reasons())
    assert make(trusted_proxies="fd00::/8").passkeys_enabled


def test_build_services_logs_passkey_configuration(caplog):
    caplog.set_level(logging.INFO, logger="app.services")
    build_services(make(webauthn_origins="http://wifi.home.example"))
    errors = [r.getMessage() for r in caplog.records if r.levelno == logging.ERROR]
    infos = [r.getMessage() for r in caplog.records if r.levelno == logging.INFO]
    assert any("not https://" in m for m in errors)
    assert any("passkeys disabled: no usable WebAuthn origin" in m for m in infos)


def test_default_ports_are_dropped_from_origins():
    st = make(webauthn_rp_id="home.example", webauthn_origins="https://wifi.home.example:443, https://home.example:8443")
    assert st.webauthn_origin_list == ["https://wifi.home.example", "https://home.example:8443"]
    dev = make(
        session_cookie_secure=False, webauthn_rp_id="localhost", webauthn_origins="http://localhost:80,http://localhost:8000"
    )
    assert dev.webauthn_origin_list == ["http://localhost", "http://localhost:8000"]


def test_proxy_overlap_is_logged_as_an_error(caplog):
    caplog.set_level(logging.INFO, logger="app.services")
    build_services(make(trusted_proxies="10.0.20.1/32", secret_key="short"))
    errors = [r.getMessage() for r in caplog.records if r.levelno == logging.ERROR]
    infos = [r.getMessage() for r in caplog.records if r.levelno == logging.INFO]
    assert any("overlaps the guest networks" in m for m in errors)
    assert not any("overlaps" in m for m in infos)
    assert any("SECRET_KEY" in m for m in infos)
