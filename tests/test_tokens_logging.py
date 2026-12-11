"""Hashed API tokens, the token capability endpoint, and what LOG_LEVEL / ForwardAuth denials print."""

from __future__ import annotations

import logging
import runpy
import sys

import pytest
from fastapi.testclient import TestClient

from app.main import create_app
from app.security import hash_token

from .conftest import ADMIN_IP, GUEST_IP, GUEST_MAC, TOKEN
from .test_blocking import MAYA, register
from .test_forwardauth import ACCESS_TOKEN, ELEVATED, OTHER_IP, STANDARD, check, traefik  # noqa: F401 - fixture

LONG_TOKEN = "k3Jq0m5uYd1x8V2bN7cR4tW9zA6sE0hLpQfGiUoXyZ"


def _client(app, token, port=9):
    return TestClient(app, client=(ADMIN_IP, port), headers={"Authorization": f"Bearer {token}"})


# ------------------------------------------------------------------ hashed tokens
def test_hash_token_format():
    hashed = hash_token(LONG_TOKEN)
    assert hashed.startswith("sha256:") and len(hashed) == 7 + 64 and hashed != hash_token(LONG_TOKEN + "x")


def test_hashed_api_token_is_accepted_and_the_hash_itself_is_not(app, services):
    services.settings.api_tokens = f"{hash_token(LONG_TOKEN)}, {TOKEN}"
    with _client(app, LONG_TOKEN) as client:
        assert client.get("/api/status").status_code == 200
        assert client.get("/api/token").json() == {"can_change_access": False}
    with _client(app, TOKEN) as plain:  # plain entries keep working next to hashed ones
        assert plain.get("/api/status").status_code == 200
    # Someone who read .env has the hash, not the token.
    with _client(app, hash_token(LONG_TOKEN)) as thief:
        assert thief.get("/api/status").status_code == 401
    with _client(app, LONG_TOKEN + "x") as wrong:
        assert wrong.get("/api/status").status_code == 401


def test_hash_entry_is_case_insensitive(app, services):
    services.settings.api_tokens = hash_token(LONG_TOKEN).upper()
    with _client(app, LONG_TOKEN) as client:
        assert client.get("/api/status").status_code == 200


async def test_hashed_access_admin_token_changes_levels(app, services, session):
    services.settings.api_access_admin_tokens = hash_token(ACCESS_TOKEN)
    await register(services, session)
    with _client(app, ACCESS_TOKEN) as client:
        assert client.get("/api/token").json() == {"can_change_access": True}
        r = client.put(f"/api/people/{MAYA.uid}/access", json={"access_level": "elevated"})
        assert r.status_code == 200 and r.json()["changed"]
    with _client(app, TOKEN) as ha:
        assert ha.get("/api/token").json() == {"can_change_access": False}
        assert ha.put(f"/api/people/{MAYA.uid}/access", json={"access_level": "standard"}).status_code == 403


def test_token_endpoint_needs_a_token(app):
    with TestClient(app, client=(ADMIN_IP, 9)) as anonymous:
        assert anonymous.get("/api/token").status_code == 401


def test_hashtoken_command(monkeypatch, capsys):
    def run(*args):
        monkeypatch.setattr(sys, "argv", ["hashtoken", *args])
        runpy.run_module("app.hashtoken", run_name="__main__")
        return capsys.readouterr().out

    runpy.run_module("app.hashtoken")  # imported, not run: prints nothing
    assert capsys.readouterr().out == ""
    out = run(LONG_TOKEN)
    assert LONG_TOKEN in out and hash_token(LONG_TOKEN) in out
    generated = run()
    token = generated.splitlines()[0].split()[-1]
    assert len(token) >= 32 and hash_token(token) in generated
    with pytest.raises(SystemExit, match="at least 32"):
        run("short")


# ------------------------------------------------------------------ logging
def test_log_level_also_quiets_uvicorn_request_lines(settings, services):
    for name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
        logging.getLogger(name).setLevel(logging.INFO)  # what uvicorn does before building the app
    settings.log_level = "warning"
    create_app(settings, services)
    for name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
        assert logging.getLogger(name).level == logging.WARNING
    assert not logging.getLogger("uvicorn.access").isEnabledFor(logging.INFO)


async def test_denials_are_warnings_and_allowed_checks_are_silent(traefik, services, session, caplog):  # noqa: F811
    await register(services, session)  # Maya's device: standard
    with caplog.at_level(logging.DEBUG, logger="app.routes.forwardauth"):
        assert check(traefik, STANDARD) == 200
        assert not caplog.records  # an allowed check prints nothing
        assert check(traefik, ELEVATED, **{"X-Forwarded-Host": "private.example.com"}) == 403
        assert check(traefik, STANDARD, OTHER_IP) == 403
    insufficient, unknown = caplog.records
    assert insufficient.levelno == unknown.levelno == logging.WARNING
    text = insufficient.getMessage()
    assert "elevated" in text and GUEST_IP in text and GUEST_MAC in text
    assert "insufficient_access" in text and "private.example.com" in text
    assert OTHER_IP in unknown.getMessage() and "unknown_device" in unknown.getMessage()


async def test_denial_log_can_be_turned_off(traefik, services, session, caplog):  # noqa: F811
    services.settings.forward_auth_log_denials = False
    with caplog.at_level(logging.DEBUG, logger="app.routes.forwardauth"):
        assert check(traefik, ELEVATED) == 403
        assert traefik.get(STANDARD).status_code == 403  # no X-Forwarded-For
    assert not caplog.records


def test_denial_log_does_not_take_line_breaks_from_the_client(traefik, caplog):  # noqa: F811
    with caplog.at_level(logging.WARNING, logger="app.routes.forwardauth"):
        assert check(traefik, STANDARD, **{"X-Forwarded-Host": "evil.example\tfake line " + "a" * 300}) == 403
    text = caplog.records[0].getMessage()
    assert "\t" not in text and "evil.examplefakeline" in text and len(text) < 300


def test_check_not_from_the_proxy_is_logged(app, caplog):
    with TestClient(app, client=(GUEST_IP, 4)) as direct, caplog.at_level(logging.WARNING, logger="app.routes.forwardauth"):
        assert direct.get(STANDARD, headers={"X-Forwarded-For": "192.168.1.5"}).status_code == 403
    assert "not_through_trusted_proxy" in caplog.text and GUEST_IP in caplog.text
