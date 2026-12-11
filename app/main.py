from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.exception_handlers import http_exception_handler
from fastapi.responses import RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.middleware.sessions import SessionMiddleware

from .carddav import CardDAVError
from .config import Settings, get_settings
from .db import init_engine
from .diagnostics import diagnostic_context, failure_response, set_step
from .opnsense import OPNsenseError
from .routes import admin, admin_apps, admin_passkeys, api, appauth, forwardauth, guest, passkeys
from .services import Services, build_services
from .templating import set_site_name
from .workers import WorkerRunner

CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
    "font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"
)


SECRET_QUERY_PREFIXES = ("/_guest_auth/", "/auth/passkey", "/passkeys")


class SecretQueryFilter(logging.Filter):
    """Drops the query string from uvicorn's access log line for the sign-in paths, whose query carries
    transaction ids and authorization codes. uvicorn logs `'%s - "%s %s HTTP/%s" %d'` with args
    (client_addr, method, full_path, http_version, status); anything else is left as it is."""

    def filter(self, record: logging.LogRecord) -> bool:
        args = record.args
        if isinstance(args, tuple) and len(args) >= 3 and isinstance(args[2], str):
            path, sep, _ = args[2].partition("?")
            if sep and path.startswith(SECRET_QUERY_PREFIXES):
                record.args = (*args[:2], path, *args[3:])
        return True


def install_access_log_filter() -> None:
    access = logging.getLogger("uvicorn.access")
    if not any(isinstance(f, SecretQueryFilter) for f in access.filters):
        access.addFilter(SecretQueryFilter())


class PortalSessionMiddleware(SessionMiddleware):
    """The signed `gw_session` cookie, except on `/_guest_auth/*`: those routes run on a protected
    application's host and must never read or set the portal's session."""

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http" and scope["path"].startswith(appauth.PREFIX):
            await self.app(scope, receive, send)
            return
        await super().__call__(scope, receive, send)


# Admin pages that send the admin back after signing in (deep links from notifications). The older pages
# keep their plain redirect to the sign-in page.
RETURN_AFTER_LOGIN = ("/admin/passkeys/", "/admin/apps", "/admin/people/")


def _return_after_login(request: Request) -> str:
    path = request.url.path
    return path if request.method == "GET" and path.startswith(RETURN_AFTER_LOGIN) else ""


def create_app(settings: Settings | None = None, services: Services | None = None) -> FastAPI:
    st = settings or get_settings()
    logging.basicConfig(level=st.log_level.upper(), format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    # uvicorn sets its own loggers to INFO before the app is built; without this LOG_LEVEL=WARNING would
    # still print a line for every request (every /auth/verify check).
    for name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
        logging.getLogger(name).setLevel(st.log_level.upper())
    install_access_log_filter()
    init_engine(st.database_url)
    set_site_name(st.site_name)
    owns_services = services is None
    svc = services or build_services(st)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        runner = WorkerRunner(svc)
        if st.workers_enabled:
            runner.start()
        try:
            yield
        finally:
            await runner.stop()
            if owns_services:
                await svc.aclose()

    app = FastAPI(title="Guest Wi-Fi Portal", lifespan=lifespan, docs_url=None, redoc_url=None, openapi_url=None)
    app.state.services = svc

    if st.oidc_enabled:
        from authlib.integrations.starlette_client import OAuth

        oauth = OAuth()
        oauth.register(
            name="oidc",
            server_metadata_url=st.oidc_issuer.rstrip("/") + "/.well-known/openid-configuration",
            client_id=st.oidc_client_id,
            client_secret=st.oidc_client_secret,
            client_kwargs={"scope": st.oidc_scopes, "code_challenge_method": "S256"},
        )
        app.state.oauth = oauth

    @app.middleware("http")
    async def security_headers(request: Request, call_next):
        operation = {
            "/": "Open guest portal",
            "/login": "Guest sign-in",
            "/name": "Guest name for an unknown number",
            "/start-over": "Start sign-in over",
            "/device": "Device registration",
            "/waiting": "Wait for approval",
            "/waiting/status": "Check approval status",
            "/captive-portal": "Captive portal status",
            "/auth/verify": "ForwardAuth check",
        }.get(request.url.path, f"{request.method} {request.url.path}")
        with diagnostic_context(operation, request=request, settings=st):
            try:
                resp: Response = await call_next(request)
            except Exception as exc:  # noqa: BLE001 - any failure becomes the error page with a reference
                resp = failure_response(request, exc, status=503 if isinstance(exc, (CardDAVError, OPNsenseError)) else 500)
        resp.headers.setdefault("Content-Security-Policy", CSP)
        resp.headers.setdefault("X-Content-Type-Options", "nosniff")
        resp.headers.setdefault("Referrer-Policy", "same-origin")
        resp.headers.setdefault("X-Frame-Options", "DENY")
        if request.url.path in {"/admin", "/admin/errors", "/admin/partials/errors"}:
            resp.headers.setdefault("Cache-Control", "no-store")
        return resp

    app.add_middleware(
        PortalSessionMiddleware,
        secret_key=st.secret_key,
        session_cookie="gw_session",
        same_site="lax",
        https_only=st.session_cookie_secure,
        max_age=12 * 3600,
    )

    @app.exception_handler(admin.NeedsLogin)
    async def _needs_login(request: Request, exc: admin.NeedsLogin):
        if request.headers.get("hx-request"):
            return Response(status_code=401, headers={"HX-Redirect": "/admin/login"})
        return RedirectResponse(admin.login_url(_return_after_login(request)), status_code=303)

    @app.exception_handler(StarletteHTTPException)
    async def _http_error(request: Request, exc: StarletteHTTPException):
        if exc.status_code == 403 and request.url.path in {"/login", "/device", "/name", "/start-over"}:
            set_step("Validate session and form security")
            return failure_response(
                request, exc, status=403, message="Your session expired or the form could not be verified. Please sign in again."
            )
        return await http_exception_handler(request, exc)

    app.mount("/static", StaticFiles(directory=str(Path(__file__).parent / "static")), name="static")
    app.include_router(admin.router)
    app.include_router(admin_passkeys.router)
    app.include_router(admin_apps.router)
    app.include_router(api.router)
    app.include_router(guest.router)
    app.include_router(forwardauth.router)
    app.include_router(appauth.router)
    app.include_router(passkeys.router)

    @app.get("/healthz", include_in_schema=False)
    async def healthz():
        return {"ok": True}

    return app


def app_factory() -> FastAPI:  # used by uvicorn --factory
    return create_app()
