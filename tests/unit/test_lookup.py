"""`/auth/lookup`: a guest's name and access level for trusted apps holding a lookup token."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from starlette.requests import Request

from app.config import Settings
from app.security import hash_token, require_lookup_caller

LOOKUP_TOKEN = "lookup-k3Jq0m5uYd1x8V2bN7cR4tW9zA6sE0h"
TV_IP = "192.168.1.30"


# ------------------------------------------------------------------ settings
def test_lookup_settings_are_off_by_default_and_parse_like_the_other_lists():
    st = Settings(_env_file=None)
    assert st.guest_lookup_tokens == st.guest_lookup_networks == ""
    assert st.guest_lookup_token_list == [] and st.guest_lookup_network_list == []
    st = Settings(_env_file=None, guest_lookup_tokens=f" a ,\nsha256:{'0' * 64}, ", guest_lookup_networks="192.168.1.30, fd00::/64")
    assert st.guest_lookup_token_list == ["a", "sha256:" + "0" * 64]
    assert [str(n) for n in st.guest_lookup_network_list] == ["192.168.1.30/32", "fd00::/64"]


# ------------------------------------------------------------------ caller check
def _request(settings, peer=TV_IP, token=LOOKUP_TOKEN):
    headers = [(b"authorization", f"Bearer {token}".encode())] if token is not None else []
    app = SimpleNamespace(state=SimpleNamespace(services=SimpleNamespace(settings=settings)))
    scope = {"type": "http", "method": "GET", "path": "/auth/lookup", "headers": headers, "app": app}
    if peer is not None:
        scope["client"] = (peer, 40000)
    return Request(scope)


def _status(settings, **kwargs):
    try:
        require_lookup_caller(_request(settings, **kwargs))
    except HTTPException as exc:
        return exc.status_code, exc.headers
    return 200, None


@pytest.fixture
def lookup_settings():
    return Settings(_env_file=None, guest_lookup_tokens=LOOKUP_TOKEN, guest_lookup_networks=TV_IP + "/32")


def test_allowed_caller_passes(lookup_settings):
    assert _status(lookup_settings) == (200, None)


@pytest.mark.parametrize(
    "tokens, networks",
    [("", ""), (LOOKUP_TOKEN, ""), ("", TV_IP + "/32"), (" , ", TV_IP + "/32")],
)
def test_off_unless_both_settings_are_set(tokens, networks):
    st = Settings(_env_file=None, guest_lookup_tokens=tokens, guest_lookup_networks=networks)
    assert _status(st) == (404, None)
    assert _status(st, peer="10.0.20.50", token="wrong") == (404, None)  # off beats everything


def test_wrong_network_is_403_before_the_token_is_looked_at(lookup_settings):
    assert _status(lookup_settings, peer="10.0.20.50") == (403, None)
    assert _status(lookup_settings, peer="10.0.20.50", token="wrong") == (403, None)
    assert _status(lookup_settings, peer=None) == (403, None)  # no peer address at all


def test_ipv4_mapped_peer_counts_as_its_ipv4_address(lookup_settings):
    assert _status(lookup_settings, peer=f"::ffff:{TV_IP}") == (200, None)


@pytest.mark.parametrize("token", [None, "", "wrong", LOOKUP_TOKEN + "x", hash_token(LOOKUP_TOKEN)])
def test_missing_or_wrong_token_is_401(lookup_settings, token):
    assert _status(lookup_settings, token=token) == (401, {"WWW-Authenticate": "Bearer"})


def test_hashed_and_plain_entries(lookup_settings):
    other = "other-T0ken-zA6sE0hLpQfGiUoXyZ1x8V2bN7"
    lookup_settings.guest_lookup_tokens = f"{hash_token(LOOKUP_TOKEN)}, {other}"
    assert _status(lookup_settings) == (200, None)
    assert _status(lookup_settings, token=other) == (200, None)
    assert _status(lookup_settings, token=hash_token(LOOKUP_TOKEN))[0] == 401  # the hash itself opens nothing
