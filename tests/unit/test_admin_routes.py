"""Admin UI routes: sign-in paths, pages, partials, and every action's success and failure answers."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from sqlmodel import select

from app.carddav import CardDAVError
from app.models import ApprovalRequest, AuditLog, Device, UnidentifiedDevice
from app.opnsense import OPNsenseClient

from ..conftest import ADMIN_IP, GUEST_MAC, csrf
from .test_flow import login

OTHER_MAC = "aa:bb:cc:00:00:02"
UNKNOWN_MAC = "aa:bb:cc:00:00:77"


def token(client) -> str:
    return client.get("/admin").text.split('"X-CSRF-Token": "')[1].split('"')[0]


def post(client, path, **data):
    return client.post(path, data=data, headers={"X-CSRF-Token": token(client)})


def flash(response) -> tuple[str, str]:
    return response.headers["x-result-status"], response.text


def sign_in(guest, dav, *, bday="1991-04-12", device_type="phone"):
    dav.add("u1", "Maya Chen", ["+14155550142"], bday)
    login(guest)
    page = guest.get("/device")
    guest.post("/device", data={"device_type": device_type, "csrf_token": csrf(page.text)})


def device_id(session, mac=GUEST_MAC) -> int:
    session.expire_all()
    return session.exec(select(Device).where(Device.mac == mac)).one().id


def failing_carddav(services, monkeypatch):
    async def broken(*_a, **_k):
        raise CardDAVError("nextcloud down")

    monkeypatch.setattr(services.carddav, "contacts", broken)
    monkeypatch.setattr(services.carddav, "get_by_uid", broken)


# ------------------------------------------------------------------ sign-in
def test_password_sign_in_failures_and_rate_limit(app, settings):
    from argon2 import PasswordHasher

    settings.admin_password_hash = PasswordHasher().hash("right")
    with TestClient(app, client=(ADMIN_IP, 1)) as client:
        tok = csrf(client.get("/admin/login").text)
        r = client.post(
            "/admin/login", data={"username": "admin", "password": "wrong", "csrf_token": tok}, follow_redirects=False
        )
        assert r.headers["location"].startswith("/admin/login?error=Wrong")
        r = client.post(
            "/admin/login", data={"username": "nobody", "password": "right", "csrf_token": tok}, follow_redirects=False
        )
        assert r.headers["location"].startswith("/admin/login?error=Wrong")
        for _ in range(5):
            client.post("/admin/login", data={"username": "admin", "password": "x", "csrf_token": tok})
        r = client.post(
            "/admin/login", data={"username": "admin", "password": "right", "csrf_token": tok}, follow_redirects=False
        )
        assert "Too+many+attempts" in r.headers["location"]


def test_broken_password_hash_never_signs_in(app, settings):
    settings.admin_password_hash = "not-an-argon2-hash"
    with TestClient(app, client=(ADMIN_IP, 1)) as client:
        tok = csrf(client.get("/admin/login").text)
        r = client.post("/admin/login", data={"username": "admin", "password": "x", "csrf_token": tok}, follow_redirects=False)
        assert r.headers["location"].startswith("/admin/login?error=Wrong")


def test_logout_and_htmx_requests_without_a_session(admin_client):
    r = admin_client.post("/admin/logout", headers={"X-CSRF-Token": token(admin_client)}, follow_redirects=False)
    assert r.headers["location"] == "/admin/login"
    r = admin_client.get("/admin/partials/stats", headers={"HX-Request": "true"})
    assert r.status_code == 401 and r.headers["hx-redirect"] == "/admin/login"


class FakeOIDC:
    def __init__(self, token=None, userinfo=None, fail=False, userinfo_fails=False):
        self.token = token or {}
        self.info = userinfo or {}
        self.fail = fail
        self.userinfo_fails = userinfo_fails
        self.redirect_uri = None
        self.params = None

    async def authorize_redirect(self, request, redirect_uri, **params):
        from fastapi.responses import RedirectResponse

        self.redirect_uri = redirect_uri
        self.params = params
        return RedirectResponse("https://auth.example.com/authorize", status_code=302)

    async def authorize_access_token(self, request):
        if self.fail:
            raise RuntimeError("state mismatch")
        return self.token

    async def userinfo(self, token):
        if self.userinfo_fails:
            raise RuntimeError("no userinfo endpoint")
        return self.info


class FakeOAuth:
    def __init__(self, oidc):
        self.oidc = oidc


def test_oidc_routes_are_404_without_oidc(app):
    with TestClient(app, client=(ADMIN_IP, 1)) as client:
        assert client.get("/admin/oidc/login").status_code == 404
        assert client.get("/admin/oidc/callback").status_code == 404


@pytest.mark.parametrize("public_url", ["", "https://wifi-admin.example"])
def test_oidc_login_redirects_to_the_provider(app, settings, public_url):
    settings.public_admin_url = public_url
    oidc = FakeOIDC()
    app.state.oauth = FakeOAuth(oidc)
    with TestClient(app, client=(ADMIN_IP, 1)) as client:
        r = client.get("/admin/oidc/login", follow_redirects=False)
    assert r.headers["location"] == "https://auth.example.com/authorize"
    assert oidc.redirect_uri.endswith("/admin/oidc/callback")
    assert oidc.redirect_uri.startswith(public_url or "http://testserver")


def test_oidc_callback_signs_in_members_of_allowed_groups(app, settings, session):
    settings.oidc_allowed_groups = "admins"
    app.state.oauth = FakeOAuth(FakeOIDC({"userinfo": {"sub": "s1", "groups": "admins"}}, {"preferred_username": "maya"}))
    with TestClient(app, client=(ADMIN_IP, 1)) as client:
        r = client.get("/admin/oidc/callback", follow_redirects=False)
        assert r.headers["location"] == "/admin"
        assert client.get("/admin").status_code == 200
    assert session.exec(select(AuditLog).where(AuditLog.action == "admin_login")).one().actor == "maya"


def test_oidc_callback_uses_id_token_claims_when_userinfo_fails(app):
    app.state.oauth = FakeOAuth(FakeOIDC({"userinfo": {"sub": "s1", "email": "m@x"}}, userinfo_fails=True))
    with TestClient(app, client=(ADMIN_IP, 1)) as client:
        assert client.get("/admin/oidc/callback", follow_redirects=False).headers["location"] == "/admin"


def test_oidc_callback_refuses_other_groups_and_failed_sign_ins(app, settings):
    settings.oidc_allowed_groups = "admins"
    app.state.oauth = FakeOAuth(FakeOIDC({"userinfo": {"sub": "s1", "groups": ["family"]}}))
    with TestClient(app, client=(ADMIN_IP, 1)) as client:
        assert "isn%27t+allowed" in client.get("/admin/oidc/callback", follow_redirects=False).headers["location"]
    app.state.oauth = FakeOAuth(FakeOIDC(fail=True))
    with TestClient(app, client=(ADMIN_IP, 1)) as client:
        assert "Sign-in+failed" in client.get("/admin/oidc/callback", follow_redirects=False).headers["location"]


# -------------------------------------------------------- pages and partials
def test_every_page_and_partial_renders(admin_client, app, guest, dav, opn, session):
    sign_in(guest, dav)
    dav.add("u2", "Sam Rivera", ["+14155550199"])
    opn.add_arp("10.0.20.51", OTHER_MAC)
    with TestClient(app, client=("10.0.20.51", 1)) as sam:
        login(sam, phone="(415) 555-0199")  # a pending approval for the pending partial
    session.add(UnidentifiedDevice(mac=UNKNOWN_MAC, sources="zone"))
    session.commit()
    for page in ("/admin/people", "/admin/devices", "/admin/unidentified", "/admin/audit", "/admin/audit?review=1&page=1"):
        assert admin_client.get(page).status_code == 200, page
    for name in ("pending", "badge", "stats", "people", "devices", "unidentified", "feed", "errors"):
        assert admin_client.get(f"/admin/partials/{name}").status_code == 200, name
    assert "Sam Rivera" in admin_client.get("/admin/partials/pending").text
    assert UNKNOWN_MAC in admin_client.get("/admin/partials/unidentified").text
    assert admin_client.get("/admin/partials/nope").status_code == 404


def test_partials_survive_nextcloud_being_down(admin_client, guest, dav, services, monkeypatch):
    dav.add("u2", "Sam Rivera", ["+14155550199"])
    login(guest, phone="(415) 555-0199")
    failing_carddav(services, monkeypatch)
    assert admin_client.get("/admin/partials/pending").status_code == 200
    assert admin_client.get("/admin/partials/unidentified").status_code == 200


def test_event_stream(admin_client):
    with admin_client.stream("GET", "/admin/events") as r:
        assert r.headers["content-type"].startswith("text/event-stream")
        assert next(r.iter_text()).startswith("retry:")


# ---------------------------------------------------------------- approvals
def _pending(dav, guest, *contacts):
    for uid, name in contacts:
        dav.add(uid, name, ["+14155550142"])
    login(guest)


def test_resolve_answers(admin_client, guest, dav, session):
    _pending(dav, guest, ("u1", "Sam Rivera"), ("u2", "Sam R."))
    rid = session.exec(select(ApprovalRequest)).one().id
    _, text = flash(post(admin_client, f"/admin/approvals/{rid}/resolve", decision="approve"))
    assert "Pick which one" in text
    _, text = flash(post(admin_client, f"/admin/approvals/{rid}/resolve", decision="approve", contact_uid="u9"))
    assert "valid for this request" in text
    _, text = flash(post(admin_client, f"/admin/approvals/{rid}/resolve", decision="maybe"))
    assert "valid for this request" in text
    _, text = flash(post(admin_client, f"/admin/approvals/{rid}/resolve", decision="approve", contact_uid="u2"))
    assert "Approved and birthday saved: Sam Rivera / Sam R." in text
    _, text = flash(post(admin_client, f"/admin/approvals/{rid}/resolve", decision="deny"))
    assert "Already handled (approved)" in text
    _, text = flash(post(admin_client, "/admin/approvals/nope/resolve", decision="deny"))
    assert "no longer exists" in text


@pytest.mark.parametrize("decision, word", [("approve_no_save", "Approved (birthday not saved)"), ("deny", "Denied")])
def test_resolve_other_decisions(admin_client, guest, dav, session, decision, word):
    _pending(dav, guest, ("u1", "Sam Rivera"))
    rid = session.exec(select(ApprovalRequest)).one().id
    assert f"{word}: Sam Rivera." in post(admin_client, f"/admin/approvals/{rid}/resolve", decision=decision).text


def test_resolve_reports_a_birthday_that_could_not_be_saved(admin_client, guest, dav, session):
    _pending(dav, guest, ("u1", "Sam Rivera"))
    dav.conflicts_left = 2
    rid = session.exec(select(ApprovalRequest)).one().id
    assert 'class="flash warn"' in post(admin_client, f"/admin/approvals/{rid}/resolve", decision="approve").text


# ------------------------------------------------------------------ devices
def test_edit_device(admin_client, guest, dav, session, app, opn):
    sign_in(guest, dav, device_type="other")
    opn.add_arp("10.0.20.51", OTHER_MAC)
    with TestClient(app, client=("10.0.20.51", 1)) as second:
        login(second)
        second.post("/device", data={"device_type": "phone", "csrf_token": csrf(second.get("/device").text)})
    first = device_id(session)
    assert "Saved Laptop" in post(admin_client, f"/admin/devices/{first}/edit", device_type="phone", nickname=" Laptop ").text
    session.expire_all()
    assert {d.mac: d.type for d in session.exec(select(Device)).all()} == {GUEST_MAC: "phone", OTHER_MAC: "other"}
    assert "Saved Other" in post(admin_client, f"/admin/devices/{first}/edit", device_type="other").text
    assert flash(post(admin_client, f"/admin/devices/{first}/edit", device_type="tablet"))[0] == "400"
    assert flash(post(admin_client, "/admin/devices/999/edit", device_type="other"))[0] == "404"


def test_revoke_device(admin_client, guest, dav, session, opn):
    sign_in(guest, dav)
    assert f"Revoked Phone ({GUEST_MAC})." in post(admin_client, f"/admin/devices/{device_id(session)}/revoke").text
    assert opn.allowed == []


@pytest.mark.parametrize("action", ["revoke", "edit", "block", "unblock"])
def test_device_actions_on_missing_devices(admin_client, action):
    assert flash(post(admin_client, f"/admin/devices/999/{action}", device_type="other"))[0] == "404"


@pytest.mark.parametrize("action", ["block", "unblock"])
def test_person_actions_on_missing_people(admin_client, action):
    assert flash(post(admin_client, f"/admin/people/nobody/{action}"))[0] == "404"


@pytest.mark.parametrize(
    "path, message",
    [
        ("/admin/devices/{id}/revoke", "OPNsense request failed."),
        ("/admin/devices/{id}/block", "Device block saved"),
        ("/admin/devices/{id}/unblock", "Unblock saved"),
        ("/admin/people/u1/block", "Person block saved"),
        ("/admin/people/u1/unblock", "Unblock saved"),
    ],
)
def test_opnsense_failures_are_reported_with_a_reference(admin_client, guest, dav, session, opn, services, path, message):
    services.access.blocked_client = OPNsenseClient(
        "https://opn.test", "k", "s", alias_name="GUEST_BLOCKED_MACS", transport=opn.transport()
    )
    sign_in(guest, dav)
    if "unblock" in path:
        post(admin_client, path.format(id=device_id(session)).replace("unblock", "block"))
    opn.fail_next = 500
    r = post(admin_client, path.format(id=device_id(session)))
    assert r.headers["x-result-status"] == "502" and message in r.text and r.headers["x-error-reference"]


def test_unblock_device_of_a_blocked_person_warns(admin_client, guest, dav, session):
    sign_in(guest, dav)
    post(admin_client, f"/admin/devices/{device_id(session)}/block")
    post(admin_client, "/admin/people/u1/block")
    r = post(admin_client, f"/admin/devices/{device_id(session)}/unblock")
    assert "The owner is still blocked" in r.text


# ------------------------------------------------------------- unidentified
def test_adopt_answers(admin_client, guest, dav, session, opn, services, monkeypatch):
    sign_in(guest, dav)
    assert flash(post(admin_client, "/admin/unidentified/zzz/adopt", contact_uid="u1"))[0] == "400"
    assert flash(post(admin_client, f"/admin/unidentified/{UNKNOWN_MAC}/adopt", contact_uid="u9"))[0] == "404"
    r = post(admin_client, f"/admin/unidentified/{UNKNOWN_MAC}/adopt", contact_uid="u1", device_type="fridge")
    assert f"Assigned {UNKNOWN_MAC} to Maya Chen" in r.text
    session.expire_all()
    assert session.exec(select(Device).where(Device.mac == UNKNOWN_MAC)).one().type == "other"

    post(admin_client, "/admin/people/u1/block")
    assert "Maya Chen is blocked" in post(admin_client, f"/admin/unidentified/{OTHER_MAC}/adopt", contact_uid="u1").text
    post(admin_client, "/admin/people/u1/unblock")
    post(admin_client, f"/admin/devices/{device_id(session, UNKNOWN_MAC)}/block")
    assert "Unblock them before" in post(admin_client, f"/admin/unidentified/{UNKNOWN_MAC}/adopt", contact_uid="u1").text

    opn.fail_next = 500
    assert flash(post(admin_client, f"/admin/unidentified/{OTHER_MAC}/adopt", contact_uid="u1"))[0] == "502"
    failing_carddav(services, monkeypatch)
    assert "load contacts from Nextcloud" in post(admin_client, f"/admin/unidentified/{OTHER_MAC}/adopt", contact_uid="u1").text


def test_remove_unidentified_answers(admin_client, session, opn):
    opn.allowed = [UNKNOWN_MAC]
    session.add(UnidentifiedDevice(mac=UNKNOWN_MAC, sources="zone"))
    session.commit()
    assert flash(post(admin_client, "/admin/unidentified/zzz/remove"))[0] == "400"
    assert f"Removed {UNKNOWN_MAC}" in post(admin_client, f"/admin/unidentified/{UNKNOWN_MAC}/remove").text
    assert opn.allowed == [] and session.get(UnidentifiedDevice, UNKNOWN_MAC) is None
    assert f"Removed {UNKNOWN_MAC}" in post(admin_client, f"/admin/unidentified/{UNKNOWN_MAC}/remove").text  # already gone
    opn.fail_next = 500
    assert flash(post(admin_client, f"/admin/unidentified/{UNKNOWN_MAC}/remove"))[0] == "502"
