"""Admin protected applications: list, create, edit, enable, delete, grants, sessions and the generator."""

from __future__ import annotations

import html
import re

import pytest
import yaml
from argon2 import PasswordHasher
from fastapi.testclient import TestClient
from sqlmodel import select

from app.models import AppGrant, ProtectedApp

from ..conftest import ADMIN_IP
from ..passkey_flow import APP_HOST, SAM, SAM_IP, SAM_MAC, Flow, configure, elevated_person, make_app
from .test_admin_passkeys import post, request_for, sign_in


@pytest.fixture
def settings(settings):
    configure(settings)
    return settings


@pytest.fixture
def admin(app, settings):
    settings.admin_password_hash = PasswordHasher().hash("admin-test-password")
    with TestClient(app, base_url="https://admin.home.example", client=(ADMIN_IP, 1)) as client:
        sign_in(client, settings)
        yield client


def form(**over) -> dict:
    data = {
        "app_id": "lock",
        "name": "Front door",
        "description": "The smart lock",
        "icon": "🔒",
        "hostname": APP_HOST,
        "policy": "verified_elevated",
        "audience": "all",
        "enabled": "1",
        "return_prefixes": "/\n/lovelace",
        "allowed_networks": "",
        "session_absolute_seconds": "3600",
        "session_idle_seconds": "600",
        "reauth_seconds": "0",
    }
    data.update(over)
    return {k: v for k, v in data.items() if v is not None}


def create(admin, **over):
    return post(admin, "/admin/apps", **form(**over))


def unescaped(response) -> str:
    return html.unescape(response.text)


# ------------------------------------------------------------------ list
def test_empty_list_and_page(admin):
    assert "Protected applications" in admin.get("/admin/apps").text
    assert "No applications yet" in admin.get("/admin/apps/_list").text
    assert 'href="/admin/apps"' in admin.get("/admin").text  # the navigation entry


async def test_list_shows_policy_audience_sessions_and_actions(admin, services, session):
    make_app(services, session, policy="verified_elevated", audience="selected", icon="🔒")
    make_app(services, session, "media", "media.home.example", policy="standard", enabled=False)
    rows = unescaped(admin.get("/admin/apps/_list"))
    for needle in (
        "Lock",
        "lock.home.example",
        "verified elevated",
        "Selected people (0)",
        "Everyone eligible",
        "Enabled",
        "Disabled",
        "/admin/apps/lock/delete",
        "/admin/apps/media/enabled",
        "Disable Lock?",
    ):
        assert needle in rows, needle


# ---------------------------------------------------------------- create
def test_create_application(admin, session):
    page = admin.get("/admin/apps/_new")
    assert page.status_code == 200
    for needle in (
        "https://&lt;hostname&gt;",
        "/_guest_auth/callback",
        "clients outside the guest networks pass without any check",
        "restricts guests only",
        'value="28800"',
    ):
        assert needle in page.text, needle
    done = create(admin)
    assert done.status_code == 200 and done.url.path == "/admin/apps/lock"
    assert "Application added." in done.text and 'Origin <b class="mono">https://lock.home.example</b>' in done.text
    app = session.get(ProtectedApp, "lock")
    assert app.name == "Front door" and app.return_prefixes == ["/", "/lovelace"] and app.session_absolute_seconds == 3600
    assert app.session_idle_seconds == 600 and app.policy == "verified_elevated" and app.icon == "🔒"


@pytest.mark.parametrize(
    ("over", "field", "text"),
    [
        ({"app_id": "Bad Id"}, "app_id", "lower-case letters"),
        ({"app_id": ""}, "app_id", "lower-case letters"),
        ({"hostname": "wifi.home.example"}, "hostname", "portal's own"),
        ({"hostname": "nodots"}, "hostname", "host name such as"),
        ({"policy": "root"}, "policy", "standard, elevated or verified_elevated"),
        ({"audience": "everyone"}, "audience", "all or selected"),
        ({"return_prefixes": "//evil.example"}, "return_prefixes", "paths starting with"),
        ({"session_absolute_seconds": "soon"}, "session_absolute_seconds", "whole number"),
        ({"session_idle_seconds": "999999999"}, "session_idle_seconds", "absolute lifetime"),
        ({"reauth_seconds": "1"}, "reauth_seconds", "0 (off)"),
        ({"allowed_networks": "192.168.9.0/24"}, "allowed_networks", "not inside the guest networks"),
        ({"name": "x" * 200}, "name", "at most 80"),
    ],
)
def test_create_errors_are_shown_next_to_the_form(admin, session, over, field, text):
    response = create(admin, **over)
    assert response.status_code == 400
    body = unescaped(response)
    assert text in body and 'class="field-error"' in body
    assert body.index(text) > body.index(f'name="{field}"')  # shown after its own field
    assert session.exec(select(ProtectedApp)).all() == []


def test_a_failed_create_keeps_what_was_typed(admin):
    response = create(admin, hostname="nodots", name="Keep me")
    assert 'value="Keep me"' in response.text and 'value="lock"' in response.text and 'value="nodots"' in response.text


def test_create_refuses_a_second_application_on_the_same_host_and_id(admin, services, session):
    assert create(admin).status_code == 200
    again = create(admin, hostname="other.home.example")
    assert again.status_code == 400 and "already in use" in again.text
    assert "already used by another application" in create(admin, app_id="lock2").text


# ------------------------------------------------------------------ page
def test_application_page_and_missing(admin, services, session):
    assert admin.get("/admin/apps/nope").status_code == 404
    assert "no application called" in admin.get("/admin/apps/nope").text
    make_app(services, session)
    page = admin.get("/admin/apps/lock?saved=updated")
    assert page.status_code == 200
    for needle in ("Saved.", "Traefik configuration", "Who may use it", "Signed-in sessions", "admin_apps.js", "Generate"):
        assert needle in page.text, needle
    assert 'name="app_id"' not in page.text and "/admin/apps/lock/edit" in page.text  # the id is fixed once created
    assert "Saved." not in admin.get("/admin/apps/lock").text


def test_application_names_are_escaped(admin, services, session):
    make_app(services, session, description="<script>alert(1)</script>", icon="")
    page = admin.get("/admin/apps/lock").text
    assert "<script>alert(1)</script>" not in page and "&lt;script&gt;alert(1)&lt;/script&gt;" in page


# ------------------------------------------------------------------ edit
def test_edit_changes_lifetimes_and_policy(admin, services, session):
    make_app(services, session)
    done = post(
        admin,
        "/admin/apps/lock/edit",
        **form(
            name="Door",
            policy="elevated",
            session_absolute_seconds="7200",
            session_idle_seconds="900",
            reauth_seconds="1800",
            allowed_networks="10.0.20.0/25\n",
            enabled=None,
            app_id="ignored",
        ),
    )
    assert done.url.path == "/admin/apps/lock" and "Saved." in done.text
    session.expire_all()
    app = session.get(ProtectedApp, "lock")
    assert (app.name, app.policy, app.session_absolute_seconds, app.reauth_seconds) == ("Door", "elevated", 7200, 1800)
    assert app.allowed_networks == "10.0.20.0/25" and app.enabled is False and app.generation >= 1
    assert "10.0.20.0/25" in admin.get("/admin/apps/lock").text


def test_edit_errors_and_missing(admin, services, session):
    make_app(services, session)
    bad = post(admin, "/admin/apps/lock/edit", **form(hostname="wifi.home.example"))
    assert bad.status_code == 400 and "portal's own" in unescaped(bad)
    assert 'value="wifi.home.example"' in bad.text
    assert post(admin, "/admin/apps/nope/edit", **form()).status_code == 404


# ------------------------------------------------------- enable and delete
def test_enable_disable_and_delete(admin, services, session):
    make_app(services, session)
    assert "disabled and every session of it ended" in post(admin, "/admin/apps/lock/enabled", enabled="0").text
    session.expire_all()
    assert session.get(ProtectedApp, "lock").enabled is False
    assert "Lock is enabled" in post(admin, "/admin/apps/lock/enabled", enabled="1").text
    missing = post(admin, "/admin/apps/nope/enabled", enabled="1")
    assert missing.headers["x-result-status"] == "404"
    assert "Deleted lock" in post(admin, "/admin/apps/lock/delete").text
    assert "already deleted" in post(admin, "/admin/apps/lock/delete").text
    assert session.exec(select(ProtectedApp)).all() == []


# ---------------------------------------------------------------- grants
async def test_grants(admin, services, session, opn):
    make_app(services, session, audience="selected")
    await elevated_person(services, session, opn=opn)
    await elevated_person(services, session, SAM, SAM_MAC, SAM_IP, opn=opn)
    section = admin.get("/admin/apps/lock/section/grants").text
    assert "nobody is selected" in section and "Maya Chen" in section and "Sam Rivera" in section
    assert "Maya Chen may now use lock" in post(admin, "/admin/apps/lock/grants", person_uid="u1").text
    assert "already has access" in post(admin, "/admin/apps/lock/grants", person_uid="u1").text
    assert post(admin, "/admin/apps/lock/grants", person_uid="nobody").headers["x-result-status"] == "400"
    assert post(admin, "/admin/apps/nope/grants", person_uid="u1").headers["x-result-status"] == "400"
    section = admin.get("/admin/apps/lock/section/grants").text
    assert "nobody is selected" not in section and "/admin/apps/lock/grants/u1/remove" in section
    assert 'value="u1"' not in section and 'value="u2"' in section  # already granted people leave the picker
    assert "Remove Maya Chen" in unescaped(admin.get("/admin/apps/lock/section/grants"))
    assert "Access removed" in post(admin, "/admin/apps/lock/grants/u1/remove").text
    assert "no access to remove" in post(admin, "/admin/apps/lock/grants/u1/remove").text
    assert session.exec(select(AppGrant)).all() == []
    assert "No such application" in admin.get("/admin/apps/nope/section/grants").text


async def test_grants_are_noted_when_the_audience_is_everyone(admin, services, session, opn):
    make_app(services, session)
    await elevated_person(services, session, opn=opn)
    services.protected.add_grant(session, "lock", "u1", actor="admin")
    section = admin.get("/admin/apps/lock/section/grants").text
    assert "these grants are not used" in section and "Maya Chen" in section
    services.protected.update_app(session, "lock", actor="admin", audience="selected")
    assert "these grants are not used" not in admin.get("/admin/apps/lock/section/grants").text


async def test_an_empty_grant_list_for_everyone_says_so(admin, services, session):
    make_app(services, session)
    section = admin.get("/admin/apps/lock/section/grants").text
    assert "No one is selected" in section and "nobody is selected" not in section


# -------------------------------------------------------------- sessions
async def test_sessions_and_revoke_all(app, admin, services, session, opn):
    _, _, auth = await request_for(services, session, opn, approve=True)
    make_app(services, session)
    make_app(services, session, "media", "media.home.example", policy="standard")
    assert "Nobody is signed in" in admin.get("/admin/apps/lock/section/sessions").text
    flow = Flow(app, auth=auth)
    flow.sign_in()
    section = admin.get("/admin/apps/lock/section/sessions").text
    for needle in ("Maya Chen", "Maya&#39;s phone", "/admin/sessions/", "Revoke all sessions"):
        assert needle in section, needle
    assert "1" in re.sub(r"<[^>]+>", " ", admin.get("/admin/apps/_list").text)
    assert "Every session of lock ended" in post(admin, "/admin/apps/lock/sessions/revoke-all").text
    assert flow.verify().status_code == 302
    assert "Nobody is signed in" in admin.get("/admin/apps/lock/section/sessions").text
    assert post(admin, "/admin/apps/nope/sessions/revoke-all").headers["x-result-status"] == "404"
    assert "No such application" in admin.get("/admin/apps/nope/section/sessions").text
    flow.close()


async def test_two_applications_with_different_policies_and_lifetimes(admin, services, session):
    assert create(admin, session_absolute_seconds="7200", session_idle_seconds="900", audience="selected").status_code == 200
    assert (
        create(
            admin, app_id="media", hostname="media.home.example", policy="standard", session_absolute_seconds="28800"
        ).status_code
        == 200
    )
    lock, media = session.get(ProtectedApp, "lock"), session.get(ProtectedApp, "media")
    assert (lock.policy, lock.session_absolute_seconds, lock.audience) == ("verified_elevated", 7200, "selected")
    assert (media.policy, media.session_absolute_seconds, media.audience) == ("standard", 28800, "all")
    page = admin.get("/admin/apps/_list").text
    assert "verified elevated" in page and "standard" in page


# ------------------------------------------------------------- generator
def test_generator_section(admin, services, session):
    make_app(services, session)
    out = admin.get(
        "/admin/apps/lock/section/traefik",
        params={
            "entrypoint": "websecure",
            "cert_resolver": "le",
            "portal_url": "http://portal:8000",
            "backend_url": "http://lock:80",
        },
    )
    assert out.status_code == 200
    boxes = re.findall(r'<textarea class="copy-box" id="([\w-]+)"[^>]*>(.*?)</textarea>', out.text, flags=re.DOTALL)
    ids = {i: html.unescape(t) for i, t in boxes}
    assert set(ids) == {"traefik-yaml", "traefik-labels"}
    data = yaml.safe_load(ids["traefik-yaml"])["http"]
    assert data["routers"]["lock-guest-auth"]["priority"] == 10000 and data["routers"]["lock"]["entryPoints"] == ["websecure"]
    assert any(line.startswith("traefik.http.routers.lock.rule=") for line in yaml.safe_load(ids["traefik-labels"])["labels"])
    assert 'data-copy="traefik-yaml"' in out.text and 'data-copy="traefik-labels"' in out.text and "readonly" in out.text
    assert "Replace these placeholders" in out.text  # portal service and the other defaults are still placeholders


def test_generator_defaults_warnings_and_errors(admin, services, session):
    make_app(services, session)
    page = admin.get("/admin/apps/lock/section/traefik").text
    assert "&lt;entrypoint&gt;" in page and "Replace these placeholders" in page  # placeholders are explained
    bad = admin.get("/admin/apps/lock/section/traefik", params={"entrypoint": 'x"\ny'})
    assert "entrypoint: not a valid entry point." in bad.text and "<textarea" not in bad.text
    assert "No such application" in admin.get("/admin/apps/nope/section/traefik").text


def test_the_portal_never_writes_traefik_files(admin, services, session, tmp_path, monkeypatch):
    cwd = tmp_path / "cwd"
    cwd.mkdir()
    monkeypatch.chdir(cwd)
    make_app(services, session)
    admin.get("/admin/apps/lock/section/traefik")
    assert list(cwd.iterdir()) == []


# --------------------------------------------------------------- security
def test_every_post_needs_csrf_and_every_page_the_admin_network(app, admin, services, session):
    make_app(services, session)
    for path in (
        "/admin/apps",
        "/admin/apps/lock/edit",
        "/admin/apps/lock/enabled",
        "/admin/apps/lock/delete",
        "/admin/apps/lock/grants",
        "/admin/apps/lock/grants/u1/remove",
        "/admin/apps/lock/sessions/revoke-all",
    ):
        assert admin.post(path, data=form()).status_code == 403, path
    with TestClient(app, base_url="https://wifi.home.example", client=("10.0.20.50", 1)) as guest:
        for path in ("/admin/apps", "/admin/apps/_new", "/admin/apps/lock", "/admin/apps/lock/section/traefik"):
            assert guest.get(path).status_code == 404, path


def test_apps_need_a_login_and_come_back(app, settings):
    with TestClient(app, base_url="https://admin.home.example", client=(ADMIN_IP, 1)) as client:
        r = client.get("/admin/apps", follow_redirects=False)
        assert r.status_code == 303 and r.headers["location"] == "/admin/login?next=/admin/apps"


def test_the_copy_script_is_served_from_the_portal(admin):
    js = admin.get("/static/admin_apps.js")
    assert js.status_code == 200 and "data-copy" in js.text
    page = admin.get("/admin/apps/_new").text
    assert "<script>" not in page  # no inline script anywhere


# ------------------------------------------------------- phone layout
async def test_new_tables_label_every_cell(app, admin, services, session, opn):
    _, _, auth = await request_for(services, session, opn, approve=True)
    make_app(services, session, audience="selected")
    services.protected.add_grant(session, "lock", "u1", actor="admin")
    flow = Flow(app, auth=auth)
    flow.sign_in()
    pages = (
        "/admin/apps/_list",
        "/admin/apps/lock/section/grants",
        "/admin/apps/lock/section/sessions",
        "/admin/people/u1/passkeys/block",
    )
    seen = 0
    for path in pages:
        body = admin.get(path).text
        tables = re.findall(r"<table[^>]*>.*?</table>", body, flags=re.DOTALL)
        assert tables, path
        for table in tables:
            assert table.startswith('<table class="stack">'), path
            headers = [re.sub(r"<[^>]+>", "", h).strip() for h in re.findall(r"<th>(.*?)</th>", table, flags=re.DOTALL)]
            for row in re.findall(r"<tr>(.*?)</tr>", table.split("<tbody>", 1)[1], flags=re.DOTALL):
                assert re.findall(r'<td data-label="([^"]*)"', row) == headers, path
                assert len(re.findall(r"<td[ >]", row)) == len(headers), path
                seen += 1
    assert seen >= 4
    flow.close()
