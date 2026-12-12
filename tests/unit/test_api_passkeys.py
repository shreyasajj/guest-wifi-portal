"""The API shows passkey requests read-only and can never change a passkey."""

from __future__ import annotations

import ast
import json
from datetime import timedelta
from pathlib import Path

import pytest
from fastapi.routing import APIRoute

from app.models import utcnow

from ..passkey_flow import configure
from .test_admin_passkeys import request_for

MUTATING = {"POST", "PUT", "PATCH", "DELETE"}
# Every PasskeyService method that creates or changes a credential, a challenge or a session.
SERVICE_MUTATORS = {
    "approve",
    "deny",
    "cancel",
    "revoke",
    "rename",
    "reset",
    "expire_due",
    "purge_person",
    "on_person_disqualified",
    "registration_options",
    "finish_registration",
    "assertion_options",
    "finish_assertion",
    "new_stepup",
}


@pytest.fixture
def settings(settings):
    configure(settings)
    return settings


async def test_pending_passkeys_over_the_api(ha, services, session, opn):
    assert ha.get("/api/passkeys").json() == []
    _, cred, _ = await request_for(services, session, opn)
    rows = ha.get("/api/passkeys?status=pending").json()
    assert len(rows) == 1
    row = rows[0]
    assert set(row) == {
        "id",
        "person_uid",
        "person_name",
        "credential_name",
        "kind",
        "status",
        "created_at",
        "expires_at",
        "admin_url",
    }
    assert row["id"] == cred.id and row["person_name"] == "Maya Chen" and row["kind"] == "first" and row["status"] == "pending"
    assert row["admin_url"] == f"https://admin.home.example/admin/passkeys/{cred.id}"
    # Nothing secret or identifying: no confirm code, WebAuthn id, key, user agent or address.
    text = json.dumps(ha.get("/api/passkeys").json()) + json.dumps(ha.get("/api/snapshot").json()["passkeys"])
    for secret in (cred.confirm_code, cred.credential_id, cred.public_key, "iPhone", "10.0.20"):
        assert secret not in text
    assert ha.get("/api/snapshot").json()["passkeys"] == {"pending": rows}


async def test_status_filter_and_expired_requests(ha, services, session, opn):
    _person, cred, _ = await request_for(services, session, opn)
    cred.expires_at = utcnow() - timedelta(seconds=1)
    session.add(cred)
    session.commit()
    assert ha.get("/api/passkeys").json() == []  # past its deadline: nothing for an admin to decide
    assert ha.get("/api/snapshot").json()["passkeys"]["pending"] == []
    services.passkeys.expire_due(session)
    assert [r["id"] for r in ha.get("/api/passkeys?status=expired").json()] == [cred.id]
    assert ha.get("/api/passkeys?status=nonsense").status_code == 422


def test_api_requires_the_token(app):
    from fastapi.testclient import TestClient

    from ..conftest import ADMIN_IP

    with TestClient(app, client=(ADMIN_IP, 1)) as client:
        assert client.get("/api/passkeys").status_code == 401


def walk(routes):
    """Every APIRoute, including those of included routers (newer FastAPI keeps them nested)."""
    for route in routes:
        if isinstance(route, APIRoute):
            yield route
        elif hasattr(route, "original_router"):
            yield from walk(route.original_router.routes)


def test_no_api_route_can_change_a_passkey(app):
    api_routes = [r for r in walk(app.routes) if r.path.startswith("/api")]
    assert len(api_routes) > 10
    for route in api_routes:
        if route.methods & MUTATING:
            assert "passkey" not in route.path.lower(), route.path
    assert any("passkey" in r.path for r in api_routes)  # the walk does see the read-only one
    assert {m for r in api_routes if "passkey" in r.path for m in r.methods} <= {"GET", "HEAD"}


def test_api_module_never_calls_a_passkey_mutator():
    tree = ast.parse(Path("app/routes/api.py").read_text())
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and node.attr in SERVICE_MUTATORS:
            chain = ast.unparse(node.value)
            assert "passkeys" not in chain and "PasskeyService" not in chain, ast.unparse(node)
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            names = [a.name for a in node.names] + [getattr(node, "module", "") or ""]
            assert not any(n.endswith("passkeys") and "views" not in n and "routes" not in n for n in names)
