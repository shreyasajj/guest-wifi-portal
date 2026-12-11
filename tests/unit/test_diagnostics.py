"""Failures are actionable for admins and safe and recoverable for guests."""

import asyncio
import logging

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.exc import OperationalError
from sqlmodel import select

from app.carddav import CardDAVError
from app.diagnostics import ERROR_ACTION, diagnostic_context, record_failure, set_step
from app.main import CSP
from app.models import AuditLog, Device, LoginAttempt
from app.opnsense import OPNsenseError
from app.workers import WorkerRunner

from ..conftest import ADMIN_IP, GUEST_MAC, csrf
from .test_flow import login


def failure(session, reference=None):
    query = select(AuditLog).where(AuditLog.action == ERROR_ACTION)
    if reference:
        query = query.where(AuditLog.target == reference)
    return session.exec(query).one()


def test_arp_failure_has_error_page_and_admin_step(guest, opn, session, admin_client, caplog):
    opn.fail_next = 502
    with caplog.at_level(logging.ERROR):
        response = guest.get("/")
    assert response.status_code == 503
    reference = response.headers["x-error-reference"]
    assert "Something went wrong" in response.text and reference in response.text
    assert 'href="/"' in response.text
    assert response.headers["content-security-policy"] == CSP
    assert response.headers["cache-control"] == "no-store"
    assert "boom" not in response.text and "get_arp" not in response.text
    diagnostic = failure(session, reference)
    assert diagnostic.detail["operation"] == "Open guest portal"
    assert diagnostic.detail["step"] == "Identify device from its IP address"
    assert diagnostic.detail["backend"] == "OPNsense GET /api/diagnostics/interface/get_arp"
    assert "HTTP 502 boom" in diagnostic.detail["error"]
    assert reference in caplog.text and "boom" not in caplog.text

    page = admin_client.get("/admin/errors", params={"ref": reference.lower()})
    assert page.status_code == 200
    assert page.headers["cache-control"] == "no-store"
    assert reference in page.text and "Identify device from its IP address" in page.text
    assert "HTTP 502 boom" in page.text
    assert reference in admin_client.get("/admin").text
    assert reference in admin_client.get("/admin/partials/errors").text
    assert guest.get("/").status_code == 200  # transient failure recovered


def test_contact_failure_does_not_lock_out_guest(guest, services, session, monkeypatch, caplog):
    async def unavailable():
        raise CardDAVError("Nextcloud REPORT returned 503")

    monkeypatch.setattr(services.carddav, "contacts", unavailable)
    with caplog.at_level(logging.ERROR):
        for _ in range(6):
            response = login(guest)
            assert response.status_code == 503 and "Something went wrong" in response.text
    diagnostic = failure(session, response.headers["x-error-reference"])
    assert diagnostic.detail["step"] == "Load contacts from Nextcloud"
    assert diagnostic.detail["operation"] == "Guest sign-in"
    assert "REPORT returned 503" not in response.text
    assert "REPORT returned 503" not in caplog.text
    assert session.exec(select(LoginAttempt)).all() == []


def test_registration_failure_preserves_phone_and_does_not_save_device(guest, dav, services, session, monkeypatch):
    dav.add("u1", "Maya", ["+14155550142"], "1991-04-12")
    login(guest)
    token = csrf(guest.get("/device").text)
    response = guest.post("/device", data={"device_type": "phone", "csrf_token": token})
    assert response.status_code == 200
    old_phone = session.exec(select(Device).where(Device.mac == GUEST_MAC)).one()
    old_phone.mac = "aa:bb:cc:00:00:99"
    session.add(old_phone)
    session.commit()
    # The same person signs in from a new MAC and replaces their tracked phone.
    login(guest)
    token = csrf(guest.get("/device").text)

    async def fail(*args):
        raise OPNsenseError("Captive portal service unavailable")

    original_allow = services.access.allow
    monkeypatch.setattr(services.access, "allow", fail)
    response = guest.post("/device", data={"device_type": "phone", "csrf_token": token})
    assert response.status_code == 503
    diagnostic = failure(session, response.headers["x-error-reference"])
    assert diagnostic.detail["step"] == "Grant network access in OPNsense"
    session.expire_all()
    assert session.get(Device, old_phone.id).type == "phone"
    assert session.exec(select(Device).where(Device.mac == GUEST_MAC)).first() is None
    # The verified session survives a temporary backend failure, so retry works.
    monkeypatch.setattr(services.access, "allow", original_allow)
    token = csrf(guest.get("/device").text)
    assert "All set!" in guest.post("/device", data={"device_type": "phone", "csrf_token": token}).text


def test_unexpected_error_is_caught_with_private_diagnostics(guest, session, monkeypatch):
    import app.routes.guest as guest_routes

    def broken_render(*args, **kwargs):
        raise RuntimeError("<script>alert('private')</script>")

    monkeypatch.setattr(guest_routes, "_login", broken_render)
    response = guest.get("/")
    assert response.status_code == 500
    assert "Something went wrong" in response.text and "private" not in response.text
    assert failure(session).detail["error_type"] == "RuntimeError"


def test_approval_poll_failure_returns_json_and_error_page(guest, dav, session, services, monkeypatch):
    dav.add("u1", "Maya", ["+14155550142"])
    assert login(guest).headers["location"] == "/waiting"

    def broken(*args, **kwargs):
        raise RuntimeError("private database diagnostic")

    monkeypatch.setattr(services.approvals, "expire_due", broken)
    response = guest.get("/waiting/status")
    assert response.status_code == 500
    payload = response.json()
    assert payload["state"] == "failed" and payload["error_reference"] in payload["next"]
    assert "private database" not in response.text
    page = guest.get(payload["next"])
    assert page.status_code == 503 and payload["error_reference"] in page.text
    assert failure(session).detail["step"] == "Read and update approval status"


def test_error_records_require_admin_login_and_trusted_network(app, guest):
    assert guest.get("/admin/errors").status_code == 404
    assert guest.get("/admin/partials/errors").status_code == 404
    with TestClient(app, client=(ADMIN_IP, 1)) as client:
        for path in ("/admin/errors", "/admin/partials/errors"):
            response = client.get(path, follow_redirects=False)
            assert response.status_code == 303 and response.headers["location"] == "/admin/login"


def test_error_details_are_escaped_and_secrets_redacted(services, session, admin_client, caplog):
    settings = services.settings
    settings.carddav_password = "nextcloud-super-secret"
    with diagnostic_context("Guest sign-in", settings=settings), caplog.at_level(logging.ERROR):
        set_step("Load contacts from Nextcloud")
        reference = record_failure(
            RuntimeError(
                "<script>alert(1)</script> https://user:embedded-secret@host/ password=unconfigured-secret "
                + settings.carddav_password
                + " token="
                + settings.api_token_list[0]
            )
        )
    error = failure(session).detail["error"]
    for secret in ("embedded-secret", "unconfigured-secret", settings.carddav_password, settings.api_token_list[0]):
        assert secret not in error and secret not in caplog.text
    page = admin_client.get("/admin/errors")
    assert "<script>alert(1)</script>" not in page.text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page.text
    assert reference in page.text


def test_database_errors_do_not_record_sql_parameters(services, session):
    reference = record_failure(
        OperationalError("INSERT INTO person", {"birthday": "1991-04-12"}, Exception("disk full")), settings=services.settings
    )
    error = failure(session, reference).detail["error"]
    assert "Database operation failed" in error and "1991-04-12" not in error and "INSERT" not in error


def test_diagnostic_write_failure_still_returns_guest_error(guest, opn, monkeypatch):
    from app import diagnostics

    def broken_database():
        raise RuntimeError("database offline")

    monkeypatch.setattr(diagnostics, "session_scope", broken_database)
    opn.fail_next = 502
    response = guest.get("/")
    assert response.status_code == 503
    assert response.headers["x-error-reference"] in response.text
    assert "database offline" not in response.text


def test_csrf_error_has_recovery_page_and_diagnostic(guest, session):
    response = guest.post("/login", data={"phone": "1", "birthday": "1991-04-12"})
    assert response.status_code == 403
    assert "Please sign in again" in response.text
    assert failure(session).detail["step"] == "Validate session and form security"


@pytest.mark.parametrize("caller", ["admin", "api"])
def test_revoke_failure_has_diagnostic_without_exposing_exception(
    caller,
    guest,
    dav,
    services,
    session,
    admin_client,
    ha,
    monkeypatch,
):
    dav.add("u1", "Maya", ["+14155550142"], "1991-04-12")
    login(guest)
    guest.post("/device", data={"device_type": "phone", "csrf_token": csrf(guest.get("/device").text)})
    device = session.exec(select(Device)).one()

    async def broken(*args, **kwargs):
        raise OPNsenseError("private OPNsense diagnostic")

    monkeypatch.setattr(services.access, "remove", broken)
    if caller == "admin":
        response = admin_client.post(
            f"/admin/devices/{device.id}/revoke",
            headers={"HX-Request": "true"},
            data={"csrf_token": csrf(admin_client.get("/admin").text)},
        )
        assert response.status_code == 200 and response.headers["x-result-status"] == "502"
        assert response.headers["hx-trigger"] == "refresh"
    else:
        response = ha.post(f"/api/devices/{GUEST_MAC}/revoke")
        assert response.status_code == 502
    reference = response.headers["x-error-reference"]
    assert reference in response.text and "private OPNsense" not in response.text
    diagnostic = failure(session, reference)
    assert diagnostic.detail["step"] == "Revoke network access in OPNsense"
    assert diagnostic.detail["error"] == "private OPNsense diagnostic"
    session.refresh(device)
    assert not device.revoked


def test_unexpected_htmx_error_redirects_to_recovery_page(admin_client, session, monkeypatch):
    def broken(*args, **kwargs):
        raise RuntimeError("private stats failure")

    monkeypatch.setattr("app.routes.admin.status_view", broken)
    response = admin_client.get("/admin/partials/stats", headers={"HX-Request": "true"})
    assert response.status_code == 200 and response.headers["x-result-status"] == "500"
    reference = response.headers["x-error-reference"]
    assert response.headers["hx-redirect"] == f"/error?ref={reference}"
    assert "private stats failure" not in response.text
    assert failure(session, reference).detail["error"] == "private stats failure"


def test_errors_filter_and_paginate_without_other_audit_entries(admin_client, session):
    for number in range(51):
        session.add(AuditLog(action=ERROR_ACTION, target=f"{number:012X}", detail_json='{"step":"Test step"}'))
    session.add(AuditLog(action="other_activity", target="not-an-error"))
    session.commit()
    first = admin_client.get("/admin/errors")
    assert first.text.count('class="error-entry ') == 50 and "Page 1 of 2" in first.text
    second = admin_client.get("/admin/errors?page=2")
    assert second.text.count('class="error-entry ') == 1 and "Page 2 of 2" in second.text
    filtered = admin_client.get("/admin/errors?ref=00000000001a")
    assert filtered.text.count('class="error-entry ') == 1 and "00000000001A" in filtered.text
    assert "not-an-error" not in first.text
    assert admin_client.get("/admin/errors?page=0").status_code == 422


async def test_worker_failure_records_step_and_keeps_running(services, session, monkeypatch):
    runner = WorkerRunner(services)
    calls = 0

    async def tick():
        nonlocal calls
        calls += 1
        if calls == 1:
            set_step("Read allowed devices from OPNsense")
            raise OPNsenseError("GET allowed devices: HTTP 502")
        raise asyncio.CancelledError()

    async def no_sleep(seconds):
        return

    monkeypatch.setattr("app.workers.asyncio.sleep", no_sleep)
    with pytest.raises(asyncio.CancelledError):
        await runner._loop("reconciler", 30, tick)
    assert calls == 2
    diagnostic = failure(session)
    assert diagnostic.detail["operation"] == "Background worker: reconciler"
    assert diagnostic.detail["step"] == "Read allowed devices from OPNsense"


async def test_concurrent_failures_do_not_mix_steps(services, session):
    first_ready, second_ready = asyncio.Event(), asyncio.Event()

    async def first():
        with diagnostic_context("First request", settings=services.settings):
            set_step("First step")
            first_ready.set()
            await second_ready.wait()
            return record_failure(RuntimeError("first error"))

    async def second():
        await first_ready.wait()
        with diagnostic_context("Second request", settings=services.settings):
            set_step("Second step")
            second_ready.set()
            return record_failure(RuntimeError("second error"))

    first_ref, second_ref = await asyncio.gather(first(), second())
    assert failure(session, first_ref).detail["step"] == "First step"
    assert failure(session, second_ref).detail["step"] == "Second step"
