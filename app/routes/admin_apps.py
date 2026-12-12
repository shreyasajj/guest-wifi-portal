"""Admin: protected applications (list, create, edit, delete, enable), who may use them, their sessions, and
the Traefik configuration generator. The portal never writes Traefik configuration anywhere."""

from __future__ import annotations

from urllib.parse import quote

from fastapi import APIRouter, Depends, Form, Request
from fastapi.responses import RedirectResponse
from sqlmodel import Session, col, select

from ..db import get_session
from ..models import AppGrant, PasskeyCredential, Person, ProtectedApp
from ..protected import CALLBACK_PREFIX, AppConfigError
from ..security import csrf_protect, require_admin_network
from ..templating import templates
from ..traefik import TraefikOptionError, TraefikOptions, docker_labels, file_provider_yaml, warnings
from .admin import _flash, _page, _svc, require_admin

router = APIRouter(prefix="/admin/apps", dependencies=[Depends(require_admin_network)])

# `_new` and `_list` start with an underscore, which an application id never does, so they can't clash
# with `/admin/apps/{app_id}`.
FORM_FIELDS = (
    "name",
    "description",
    "icon",
    "hostname",
    "policy",
    "audience",
    "return_prefixes",
    "allowed_networks",
    "session_absolute_seconds",
    "session_idle_seconds",
    "reauth_seconds",
)


def form_values(app: ProtectedApp) -> dict:
    return {
        "app_id": app.app_id,
        "name": app.name,
        "description": app.description,
        "icon": app.icon,
        "hostname": app.hostname,
        "policy": app.policy,
        "audience": app.audience,
        "enabled": app.enabled,
        "return_prefixes": "\n".join(app.return_prefixes),
        "allowed_networks": app.allowed_networks.replace(",", "\n"),
        "session_absolute_seconds": app.session_absolute_seconds,
        "session_idle_seconds": app.session_idle_seconds,
        "reauth_seconds": app.reauth_seconds,
    }


def new_values(request: Request) -> dict:
    st = _svc(request).settings
    return {
        "app_id": "",
        "name": "",
        "description": "",
        "icon": "",
        "hostname": "",
        "policy": "verified_elevated",
        "audience": "all",
        "enabled": True,
        "return_prefixes": "/",
        "allowed_networks": "",
        "session_absolute_seconds": st.app_session_absolute_seconds,
        "session_idle_seconds": st.app_session_idle_seconds,
        "reauth_seconds": 0,
    }


def _context(request: Request, values: dict, errors: dict, *, creating: bool, app: ProtectedApp | None = None) -> dict:
    st = _svc(request).settings
    return {
        "values": values,
        "errors": errors,
        "creating": creating,
        "app": app,
        "callback_path": CALLBACK_PREFIX + "callback",
        "origin": "https://" + (values["hostname"] or "<hostname>"),
        "guest_networks": st.forward_auth_untrusted_networks,
        "passkeys_enabled": st.passkeys_enabled,
    }


async def _submitted(request: Request) -> dict:
    form = await request.form()
    values = {name: str(form.get(name) or "").strip() for name in FORM_FIELDS}
    values["enabled"] = form.get("enabled") is not None
    values["app_id"] = str(form.get("app_id") or "").strip()
    return values


def _service_fields(values: dict, *, creating: bool) -> dict:
    fields = {name: values[name] for name in FORM_FIELDS} | {"enabled": values["enabled"]}
    if creating:
        fields["app_id"] = values["app_id"]
    return fields


# ------------------------------------------------------------------ pages
@router.get("")
async def apps_page(request: Request, admin: dict = Depends(require_admin)):
    return _page(request, "admin/apps.html", admin, "apps")


@router.get("/_list")
async def apps_list(request: Request, admin: dict = Depends(require_admin), session: Session = Depends(get_session)):
    protected = _svc(request).protected
    apps = protected.list_apps(session)
    live = {a.app_id: len(protected.sessions(session, app_id=a.app_id)) for a in apps}
    grants = {a.app_id: len(session.exec(select(AppGrant).where(AppGrant.app_id == a.app_id)).all()) for a in apps}
    return templates.TemplateResponse(request, "admin/_apps.html", {"admin": admin, "apps": apps, "live": live, "grants": grants})


@router.get("/_new")
async def new_page(request: Request, admin: dict = Depends(require_admin)):
    return _page(request, "admin/app_form.html", admin, "apps", **_context(request, new_values(request), {}, creating=True))


@router.post("", dependencies=[Depends(csrf_protect)])
async def create(request: Request, admin: dict = Depends(require_admin), session: Session = Depends(get_session)):
    values = await _submitted(request)
    try:
        app = _svc(request).protected.create_app(session, actor=admin["name"], **_service_fields(values, creating=True))
    except AppConfigError as exc:
        response = _page(
            request, "admin/app_form.html", admin, "apps", **_context(request, values, {exc.field: exc.message}, creating=True)
        )
        response.status_code = 400
        return response
    return RedirectResponse(f"/admin/apps/{app.app_id}?saved=created", status_code=303)


def _app_or_none(request: Request, session: Session, app_id: str) -> ProtectedApp | None:
    return _svc(request).protected.get_app(session, app_id)


def _missing(request: Request, admin: dict, app_id: str):
    response = _page(request, "admin/app_missing.html", admin, "apps", app_id=app_id)
    response.status_code = 404
    return response


@router.get("/{app_id}")
async def app_page(app_id: str, request: Request, admin: dict = Depends(require_admin), session: Session = Depends(get_session)):
    app = _app_or_none(request, session, app_id)
    if app is None:
        return _missing(request, admin, app_id)
    saved = request.query_params.get("saved", "")
    return _page(
        request,
        "admin/app.html",
        admin,
        "apps",
        saved=saved,
        **_context(request, form_values(app), {}, creating=False, app=app),
    )


@router.post("/{app_id}/edit", dependencies=[Depends(csrf_protect)])
async def edit(app_id: str, request: Request, admin: dict = Depends(require_admin), session: Session = Depends(get_session)):
    app = _app_or_none(request, session, app_id)
    if app is None:
        return _missing(request, admin, app_id)
    values = await _submitted(request)
    values["app_id"] = app_id
    try:
        _svc(request).protected.update_app(session, app_id, actor=admin["name"], **_service_fields(values, creating=False))
    except AppConfigError as exc:
        response = _page(
            request,
            "admin/app.html",
            admin,
            "apps",
            saved="",
            **_context(request, values, {exc.field: exc.message}, creating=False, app=app),
        )
        response.status_code = 400
        return response
    return RedirectResponse("/admin/apps/" + quote(app.app_id, safe="") + "?saved=updated", status_code=303)


@router.post("/{app_id}/enabled", dependencies=[Depends(csrf_protect)])
async def set_enabled(
    app_id: str,
    request: Request,
    enabled: str = Form("0"),
    admin: dict = Depends(require_admin),
    session: Session = Depends(get_session),
):
    on = enabled == "1"
    try:
        app = _svc(request).protected.update_app(session, app_id, actor=admin["name"], enabled=on)
    except AppConfigError as exc:
        return _flash("bad", f"Couldn't change {app_id}: {exc.message}.", 404)
    if on:
        return _flash("ok", f"{app.name or app.app_id} is enabled.")
    return _flash("ok", f"{app.name or app.app_id} is disabled and every session of it ended.")


@router.post("/{app_id}/delete", dependencies=[Depends(csrf_protect)])
async def delete(app_id: str, request: Request, admin: dict = Depends(require_admin), session: Session = Depends(get_session)):
    if not _svc(request).protected.delete_app(session, app_id, actor=admin["name"]):
        return _flash("warn", "That application was already deleted.")
    return _flash("ok", f"Deleted {app_id} with its grants and sessions. Remove its Traefik configuration too.")


# ----------------------------------------------------------------- grants
def _grant_view(request: Request, session: Session, app: ProtectedApp) -> dict:
    granted = session.exec(
        select(AppGrant, Person).where(AppGrant.app_id == app.app_id, AppGrant.person_uid == Person.contact_uid)
    ).all()
    taken = {person.contact_uid for _, person in granted}
    others = [p for p in session.exec(select(Person).order_by(col(Person.display_name))).all() if p.contact_uid not in taken]
    return {"app": app, "grants": sorted(granted, key=lambda gp: gp[1].display_name.lower()), "others": others}


@router.get("/{app_id}/section/grants")
async def grants_section(
    app_id: str, request: Request, admin: dict = Depends(require_admin), session: Session = Depends(get_session)
):
    app = _app_or_none(request, session, app_id)
    ctx = _grant_view(request, session, app) if app else {"app": None}
    return templates.TemplateResponse(request, "admin/_app_grants.html", {"admin": admin, **ctx})


@router.post("/{app_id}/grants", dependencies=[Depends(csrf_protect)])
async def add_grant(
    app_id: str,
    request: Request,
    person_uid: str = Form(""),
    admin: dict = Depends(require_admin),
    session: Session = Depends(get_session),
):
    try:
        added = _svc(request).protected.add_grant(session, app_id, person_uid, actor=admin["name"])
    except AppConfigError:
        return _flash("bad", "Pick a person from the list.", 400)
    person = session.get(Person, person_uid)
    if not added:
        return _flash("warn", f"{person.display_name} already has access to {app_id}.")
    return _flash("ok", f"{person.display_name} may now use {app_id}.")


@router.post("/{app_id}/grants/{uid}/remove", dependencies=[Depends(csrf_protect)])
async def remove_grant(
    app_id: str, uid: str, request: Request, admin: dict = Depends(require_admin), session: Session = Depends(get_session)
):
    if not _svc(request).protected.remove_grant(session, app_id, uid, actor=admin["name"]):
        return _flash("warn", "That person had no access to remove.")
    return _flash("ok", "Access removed and their sessions for this application ended.")


# --------------------------------------------------------------- sessions
@router.get("/{app_id}/section/sessions")
async def sessions_section(
    app_id: str, request: Request, admin: dict = Depends(require_admin), session: Session = Depends(get_session)
):
    app = _app_or_none(request, session, app_id)
    if app is None:
        return templates.TemplateResponse(request, "admin/_app_sessions.html", {"admin": admin, "app": None})
    rows = _svc(request).protected.sessions(session, app_id=app_id)
    people = {p.contact_uid: p for p in session.exec(select(Person)).all()}
    creds = {c.id: c.name for c in session.exec(select(PasskeyCredential)).all()}
    return templates.TemplateResponse(
        request, "admin/_app_sessions.html", {"admin": admin, "app": app, "sessions": rows, "people": people, "creds": creds}
    )


@router.post("/{app_id}/sessions/revoke-all", dependencies=[Depends(csrf_protect)])
async def revoke_all(
    app_id: str, request: Request, admin: dict = Depends(require_admin), session: Session = Depends(get_session)
):
    try:
        _svc(request).protected.bump_app_generation(session, app_id, actor=admin["name"])
    except AppConfigError:
        return _flash("bad", "No such application.", 404)
    return _flash("ok", f"Every session of {app_id} ended. Guests sign in again with their passkey.")


# ----------------------------------------------------------- the generator
@router.get("/{app_id}/section/traefik")
async def traefik_section(
    app_id: str, request: Request, admin: dict = Depends(require_admin), session: Session = Depends(get_session)
):
    app = _app_or_none(request, session, app_id)
    ctx: dict = {"admin": admin, "app": app, "error": ""}
    if app is not None:
        st = _svc(request).settings
        try:
            options = TraefikOptions.from_form(request.query_params)
            ctx |= {
                "yaml": file_provider_yaml(app, st, options),
                "labels": docker_labels(app, st, options),
                "warnings": warnings(app, st, options),
            }
        except TraefikOptionError as exc:
            ctx["error"] = f"{exc.field.replace('_', ' ')}: {exc.message}."
    return templates.TemplateResponse(request, "admin/_app_traefik.html", ctx)
