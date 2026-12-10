"""Private failure diagnostics, correlated with a safe error reference shown to guests."""

from __future__ import annotations

import logging
import re
import uuid
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from datetime import datetime

import httpx
from fastapi import Request
from fastapi.responses import JSONResponse
from sqlalchemy import func, update
from sqlalchemy.exc import SQLAlchemyError

from .config import Settings
from .db import session_scope
from .events import audit
from .models import AuditLog, utcnow
from .security import client_ip
from .templating import templates

log = logging.getLogger(__name__)
ERROR_ACTION = "portal_error"
# Background workers run again on their own, so their errors can fix themselves.
WORKER_PREFIX = "Background worker: "
RECOVERED = "recovered"


class ErrorState:
    """How much an error needs the admin, most urgent first."""

    NOW = "now"  # a background worker failed and has not succeeded since: still broken
    LATER = "later"  # a request failed once; nothing retries it, so it waits for a look
    FIXED = "fixed"  # the worker that failed succeeded later: it fixed itself
    REVIEWED = "reviewed"  # an admin marked it reviewed

    ALL = (NOW, LATER, FIXED, REVIEWED)


def error_state(row: AuditLog) -> str:
    if row.resolved_at is not None:
        return ErrorState.FIXED if row.resolved_by == RECOVERED else ErrorState.REVIEWED
    return ErrorState.NOW if row.detail.get("operation", "").startswith(WORKER_PREFIX) else ErrorState.LATER


templates.env.filters["error_state"] = error_state


def _operation():
    return func.json_extract(AuditLog.detail_json, "$.operation")


def state_filter(state: str):
    """The SQL condition for errors in state."""
    worker = _operation().startswith(WORKER_PREFIX, autoescape=True)
    return {
        ErrorState.NOW: AuditLog.resolved_at.is_(None) & worker,
        ErrorState.LATER: AuditLog.resolved_at.is_(None) & ~worker,
        ErrorState.FIXED: AuditLog.resolved_at.is_not(None) & (AuditLog.resolved_by == RECOVERED),
        ErrorState.REVIEWED: AuditLog.resolved_at.is_not(None) & (AuditLog.resolved_by != RECOVERED),
    }[state]


@dataclass
class DiagnosticContext:
    operation: str
    step: str = "Handle request"
    backend: str = ""
    request: Request | None = None
    settings: Settings | None = None
    failed_steps: set[str] = field(default_factory=set)


_context: ContextVar[DiagnosticContext | None] = ContextVar("diagnostic_context", default=None)


@contextmanager
def diagnostic_context(operation: str, *, request: Request | None = None, settings=None):
    context = DiagnosticContext(operation, request=request, settings=settings)
    token = _context.set(context)
    try:
        yield context
    finally:
        _context.reset(token)


def set_step(name: str) -> None:
    if context := _context.get():
        context.step = name
        context.backend = ""


def set_backend(name: str) -> None:
    if context := _context.get():
        context.backend = name


def describe_http_error(exc: httpx.HTTPError) -> str:
    """The error's message, or what happened when it has none (connection errors often don't)."""
    if message := str(exc).strip():
        return message
    for kind, description in (
        (httpx.TimeoutException, "timed out"),
        (httpx.ConnectError, "could not connect"),
        (httpx.RemoteProtocolError, "the server closed the connection"),
    ):
        if isinstance(exc, kind):
            return f"{description} ({type(exc).__name__})"
    return type(exc).__name__


def _safe_error(exc: Exception, settings=None) -> str:
    # SQLAlchemy exception strings include SQL parameters (potentially passwords or birthdays).
    if isinstance(exc, SQLAlchemyError):
        reason = str(getattr(exc, "orig", "")).lower()
        for match, description in (
            ("readonly database", "The database is read-only."),
            ("database is locked", "The database is locked."),
            ("unable to open database", "The database file could not be opened."),
            ("disk is full", "The database disk is full."),
            ("disk full", "The database disk is full."),
            ("disk i/o error", "The database encountered a disk I/O error."),
        ):
            if match in reason:
                return f"Database operation failed. {description}"
        return "Database operation failed. Check database availability, permissions and disk space."
    message = str(exc) or type(exc).__name__
    if settings:
        secrets = [
            getattr(settings, field)
            for field in (
                "secret_key",
                "opnsense_key",
                "opnsense_secret",
                "carddav_password",
                "admin_password_hash",
                "oidc_client_secret",
            )
        ] + settings.api_token_list
        for secret in sorted(set(secrets) - {""}, key=len, reverse=True):
            # Preserve useful words when development credentials are a single character.
            message = (
                message.replace(secret, "[redacted]")
                if len(secret) >= 4
                else re.sub(r"(?<!\w)" + re.escape(secret) + r"(?!\w)", "[redacted]", message)
            )
    message = re.sub(r"(https?://)[^\s/@]+:[^\s/@]+@", r"\1[redacted]@", message)
    message = re.sub(r"(?i)((?:password|secret|token|authorization|api[_-]?key)\s*[=:]\s*)[^\s&,;]+", r"\1[redacted]", message)
    return message[:2000]


def record_failure(
    exc: Exception, *, request: Request | None = None, settings=None, operation: str | None = None, step: str | None = None
) -> str:
    """Use a separate transaction so recording a failure cannot commit a failed operation."""
    reference = uuid.uuid4().hex[:12].upper()
    context = _context.get()
    request = request or (context.request if context else None)
    settings = settings or (request.app.state.services.settings if request else context.settings if context else None)
    detail = {
        "reference": reference,
        "operation": operation or (context.operation if context else "Background task"),
        "step": step or (context.step if context else "Unknown step"),
        "backend": _safe_error(RuntimeError(context.backend), settings) if context and context.backend else "",
        "error_type": type(exc).__name__,
        "error": _safe_error(exc, settings),
    }
    if context and not operation:
        context.failed_steps.add(detail["step"])
    actor = "system"
    if request:
        route = request.scope.get("route")
        detail.update(method=request.method, route=getattr(route, "path", request.url.path), client_ip=client_ip(request))
        actor = "admin" if request.url.path.startswith("/admin") else "api" if request.url.path.startswith("/api") else "guest"
    try:
        with session_scope() as session:
            audit(session, ERROR_ACTION, actor=actor, target=reference, detail=detail, needs_review=True)
    except Exception:  # noqa: BLE001 - the database itself may be unavailable; still render the error page.
        log.error("Could not persist portal error reference=%s type=%s", reference, type(exc).__name__)
    else:
        log.error("Portal error reference=%s type=%s", reference, type(exc).__name__)
    return reference


def resolve_recovered(context: DiagnosticContext, now: datetime | None = None) -> int:
    """After a background run succeeded, mark its operation's earlier errors as fixed by themselves.

    A step that failed during this run (and was tolerated, like the DHCP leases) stays open."""
    conditions = [
        AuditLog.action == ERROR_ACTION,
        AuditLog.resolved_at.is_(None),
        _operation() == context.operation,
    ]
    if context.failed_steps:
        conditions.append(func.json_extract(AuditLog.detail_json, "$.step").not_in(sorted(context.failed_steps)))
    with session_scope() as session:
        result = session.execute(update(AuditLog).where(*conditions).values(resolved_at=now or utcnow(), resolved_by=RECOVERED))
        session.commit()
        return result.rowcount


def error_page(request: Request, reference: str | None, *, status: int = 503, message: str | None = None):
    headers = {"Cache-Control": "no-store"}
    if reference:
        headers["X-Error-Reference"] = reference
    return templates.TemplateResponse(
        request,
        "guest/error.html",
        {
            "reference": reference,
            "message": message or "We couldn't complete your request. Please try again in a minute.",
        },
        status_code=status,
        headers=headers,
    )


def failure_response(request: Request, exc: Exception, *, status: int = 503, message: str | None = None):
    reference = record_failure(exc, request=request)
    if request.url.path.startswith("/api/") or request.url.path in {"/waiting/status", "/captive-portal"}:
        payload = {
            "detail": "Something went wrong. Please try again later.",
            "error_reference": reference,
        }
        if request.url.path == "/waiting/status":
            payload.update(state="failed", next=f"/error?ref={reference}")
        response = JSONResponse(payload, status_code=status, headers={"Cache-Control": "no-store"})
    else:
        response = error_page(request, reference, status=status, message=message)
        if request.headers.get("hx-request"):
            response.headers["HX-Redirect"] = f"/error?ref={reference}"
            response.headers["X-Result-Status"] = str(status)
            # HTMX follows HX-Redirect only for a response it processes successfully.
            response.status_code = 200
    response.headers["X-Error-Reference"] = reference
    return response
