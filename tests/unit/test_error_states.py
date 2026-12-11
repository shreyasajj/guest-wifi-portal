"""Errors are sorted by how much they need the admin: still failing, to review later, or fixed themselves."""

import asyncio
import sqlite3
from datetime import timedelta

import httpx
import pytest
from sqlalchemy import inspect
from sqlmodel import select

from app.db import init_engine
from app.diagnostics import (
    ERROR_ACTION,
    RECOVERED,
    ErrorState,
    describe_http_error,
    diagnostic_context,
    error_state,
    record_failure,
    set_step,
)
from app.models import AuditLog, utcnow
from app.opnsense import OPNsenseError
from app.templating import _span
from app.workers import WorkerRunner

from .test_admin_routes import post

ARP_STEP = "Fetch guest ARP table for presence"


def errors(session) -> list[AuditLog]:
    session.expire_all()
    return list(session.exec(select(AuditLog).where(AuditLog.action == ERROR_ACTION).order_by(AuditLog.id)).all())


def fails(step: str, message: str = "GET diagnostics/interface/get_arp: HTTP 404"):
    async def tick():
        set_step(step)
        raise OPNsenseError(message)

    return tick


async def succeeds():
    set_step(ARP_STEP)


async def run(runner: WorkerRunner, name: str, ticks, monkeypatch) -> None:
    """Run the worker loop once per tick, then stop it."""
    queue = list(ticks)

    async def tick():
        if not queue:
            raise asyncio.CancelledError()
        await queue.pop(0)()

    async def no_sleep(_seconds):
        return

    monkeypatch.setattr("app.workers.asyncio.sleep", no_sleep)
    with pytest.raises(asyncio.CancelledError):
        await runner._loop(name, 30, tick)


async def test_startup_failure_fixes_itself_when_the_worker_succeeds(services, session, monkeypatch, admin_client):
    runner = WorkerRunner(services)
    await run(
        runner, "presence", [fails(ARP_STEP), fails(ARP_STEP, "GET diagnostics/interface/get_arp: "), succeeds], monkeypatch
    )
    first, second = errors(session)
    assert [error_state(e) for e in (first, second)] == [ErrorState.FIXED, ErrorState.FIXED]
    assert first.resolved_by == RECOVERED and first.resolved_at >= first.at
    page = admin_client.get("/admin/errors").text
    assert page.count("Fixed itself") >= 2 and "The worker succeeded again" in page and "Mark reviewed" not in page
    summary = admin_client.get("/admin/partials/errors").text
    assert "0 need attention now" in summary and "2 fixed themselves" in summary
    assert "Nothing needs your attention" in summary and "OPNsense not answering while it starts" in summary


async def test_still_failing_needs_attention_now(services, session, monkeypatch, admin_client):
    runner = WorkerRunner(services)
    await run(runner, "presence", [fails(ARP_STEP), fails(ARP_STEP)], monkeypatch)
    assert [error_state(e) for e in errors(session)] == [ErrorState.NOW, ErrorState.NOW]
    summary = admin_client.get("/admin/partials/errors").text
    assert "2 need attention now" in summary and "Needs attention now" in summary and "Still failing" in summary
    assert "Nothing needs your attention" not in summary
    page = admin_client.get("/admin/errors", params={"state": "now"}).text
    assert page.count('class="error-entry error-now"') == 2 and 'aria-current="page"' in page


async def test_one_workers_success_does_not_fix_another_workers_error(services, session, monkeypatch):
    runner = WorkerRunner(services)
    await run(runner, "reconciler", [fails("Read allowed devices from OPNsense")], monkeypatch)
    await run(runner, "presence", [succeeds], monkeypatch)
    assert [error_state(e) for e in errors(session)] == [ErrorState.NOW]


async def test_a_tolerated_step_that_fails_again_stays_open(services, session, opn, monkeypatch):
    services.settings.dhcp_backend = "kea"
    runner = WorkerRunner(services)
    leases_up = False
    real_leases = services.opn.get_leases

    async def leases(*args, **kwargs):
        if not leases_up:
            raise OPNsenseError("GET leases: could not connect (ConnectError)")
        return await real_leases(*args, **kwargs)

    monkeypatch.setattr(services.opn, "get_leases", leases)

    async def leases_recover():
        nonlocal leases_up
        leases_up = True
        await runner.presence_tick()

    await run(runner, "presence", [fails(ARP_STEP), runner.presence_tick], monkeypatch)
    arp, lease = errors(session)
    assert lease.detail["step"] == "Fetch DHCP leases for presence"
    assert lease.detail["operation"] == "Background worker: presence"
    assert (error_state(arp), error_state(lease)) == (ErrorState.FIXED, ErrorState.NOW)
    await run(runner, "presence", [leases_recover], monkeypatch)
    assert error_state(errors(session)[1]) == ErrorState.FIXED


async def test_bookkeeping_failure_does_not_stop_the_worker(services, session, monkeypatch, caplog):
    def broken(_context):
        raise RuntimeError("database is locked")

    monkeypatch.setattr("app.workers.resolve_recovered", broken)
    runner = WorkerRunner(services)
    await run(runner, "presence", [succeeds, succeeds], monkeypatch)
    assert "Could not mark the presence worker's earlier errors as fixed" in caplog.text


def request_error(services) -> str:
    with diagnostic_context("Guest sign-in", settings=services.settings):
        set_step("Look up the device")
        return record_failure(RuntimeError("ARP lookup failed"))


def test_request_error_waits_for_review_and_can_be_marked_reviewed(services, session, admin_client, settings):
    reference = request_error(services)
    assert error_state(errors(session)[0]) == ErrorState.LATER
    summary = admin_client.get("/admin/partials/errors").text
    assert "1 to review later" in summary and "Review later" in summary and "Mark reviewed" in summary
    r = post(admin_client, f"/admin/errors/{reference.lower()}/review")
    assert f"Error {reference} marked reviewed." in r.text and r.headers["HX-Trigger"] == "refresh"
    row = errors(session)[0]
    assert error_state(row) == ErrorState.REVIEWED and row.resolved_by == settings.admin_username
    assert "no longer needs attention" in post(admin_client, f"/admin/errors/{reference}/review").text
    assert post(admin_client, "/admin/errors/NOPE/review").headers["X-Result-Status"] == "404"
    page = admin_client.get("/admin/errors", params={"state": "reviewed"}).text
    assert f"Marked reviewed by {settings.admin_username}" in page
    assert "Nothing needs your attention" in admin_client.get("/admin/partials/errors").text


def test_review_save_failure_is_reported(services, session, admin_client, monkeypatch):
    reference = request_error(services)

    def broken(self):
        raise RuntimeError("disk full")

    monkeypatch.setattr("sqlmodel.Session.commit", broken)
    r = post(admin_client, f"/admin/errors/{reference}/review")
    assert "Couldn&#x27;t mark the error reviewed." in r.text


def test_errors_page_filters_by_state(services, session, admin_client):
    request_error(services)
    with diagnostic_context("Background worker: reconciler", settings=services.settings):
        record_failure(RuntimeError("down"))
    assert admin_client.get("/admin/errors", params={"state": "later"}).text.count('class="error-entry ') == 1
    assert admin_client.get("/admin/errors", params={"state": "fixed"}).text.count('class="error-entry ') == 0
    everything = admin_client.get("/admin/errors", params={"state": "bogus"}).text
    assert everything.count('class="error-entry ') == 2 and "Needs attention now · 1" in everything


def test_resolved_columns_are_added_to_an_existing_database(tmp_path):
    path = tmp_path / "old.db"
    with sqlite3.connect(path) as conn:
        conn.execute(
            "CREATE TABLE auditlog (id INTEGER PRIMARY KEY, at DATETIME, actor VARCHAR, action VARCHAR, "
            "target VARCHAR, detail_json VARCHAR, needs_review BOOLEAN)"
        )
    engine = init_engine(f"sqlite:///{path}")
    columns = {c["name"] for c in inspect(engine).get_columns("auditlog")}
    assert {"resolved_at", "resolved_by"} <= columns
    init_engine(f"sqlite:///{path}")  # idempotent


@pytest.mark.parametrize(
    ("exc", "expected"),
    [
        (httpx.ConnectError(""), "could not connect (ConnectError)"),
        (httpx.ReadTimeout(""), "timed out (ReadTimeout)"),
        (httpx.RemoteProtocolError(""), "the server closed the connection (RemoteProtocolError)"),
        (httpx.DecodingError(""), "DecodingError"),
        (httpx.ConnectError("[Errno 61] Connection refused"), "[Errno 61] Connection refused"),
    ],
)
def test_http_errors_without_a_message_get_a_reason(exc, expected):
    assert describe_http_error(exc) == expected


async def test_opnsense_connection_error_reason_is_never_empty(services, monkeypatch):
    async def refuse(*_a, **_k):
        raise httpx.ConnectError("")

    monkeypatch.setattr(services.opn._http, "request", refuse)
    with pytest.raises(OPNsenseError, match=r"get_arp: could not connect \(ConnectError\)$"):
        await services.opn.get_arp(None)


def test_span():
    assert [_span(s) for s in (-1, 40, 180, timedelta(hours=2).total_seconds(), 5 * 86400)] == [
        "0 s",
        "40 s",
        "3 min",
        "2 h",
        "5 d",
    ]


def test_fixed_entry_says_how_long_it_took(services, session, admin_client):
    with diagnostic_context("Background worker: presence", settings=services.settings):
        record_failure(RuntimeError("HTTP 404"))
    row = errors(session)[0]
    row.at, row.resolved_at, row.resolved_by = utcnow() - timedelta(seconds=70), utcnow(), RECOVERED
    session.add(row)
    session.commit()
    assert "succeeded again 1 min later" in admin_client.get("/admin/errors").text
