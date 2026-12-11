"""Component journeys for the admin side of passkeys and protected applications: the Home Assistant deep
link, approving the right credential, revoke and Reset Passkeys with their effect on sessions, codes and
challenges, grants, sessions, and the generated Traefik configuration working against the real checks."""

from __future__ import annotations

import html
import re
import time

import pytest
import yaml
from argon2 import PasswordHasher
from fastapi.testclient import TestClient
from sqlmodel import select

from app.models import AppSession, Device, PasskeyCredential, PasskeyIdentity

from ..conftest import ADMIN_IP, GUEST_MAC, csrf
from ..passkey_flow import APP_HOST, GUEST_HOST, OTHER_HOST, SAM, SAM_IP, SAM_MAC, Flow, configure, elevated_person, make_app
from ..webauthn_fake import SoftAuthenticator
from .test_passkey_enrollment import creds, elevated_check
from .test_verified_access import admin_post


@pytest.fixture
def settings(settings):
    configure(settings)
    return settings


def sign_in(client, settings, next_url=""):
    page = client.get("/admin/login")
    return client.post(
        "/admin/login",
        data={
            "username": settings.admin_username,
            "password": "admin-test-password",
            "csrf_token": csrf(page.text),
            "next": next_url,
        },
    )


@pytest.fixture
def admin(app, settings):
    settings.admin_password_hash = PasswordHasher().hash("admin-test-password")
    with TestClient(app, base_url="https://admin.home.example", client=(ADMIN_IP, 1)) as client:
        sign_in(client, settings)
        yield client


def say(response) -> str:
    return html.unescape(response.text)


def approve(admin, cred):
    return admin_post(admin, f"/admin/passkeys/{cred.id}/approve")


async def maya_with_a_passkey(app, services, session, opn, admin):
    """Maya (elevated) has registered a passkey and the admin approved it in the UI."""
    services.neighbors.ttl = 0
    await elevated_person(services, session, opn=opn)
    flow = Flow(app)
    assert flow.register(name="Maya's phone").status_code == 200
    [cred] = creds(session)
    assert "Approved Maya's phone" in say(approve(admin, cred))
    return flow, cred


# ------------------------------------------------------ approving and denying
async def test_home_assistant_deep_link_goes_through_sign_in_and_back(app, settings, services, session, opn):
    services.neighbors.ttl = 0
    await elevated_person(services, session, opn=opn)
    flow = Flow(app)
    assert flow.register(name="Maya's phone").status_code == 200
    [cred] = creds(session)
    link = services.passkeys.admin_url(cred.id)
    assert link == f"https://admin.home.example/admin/passkeys/{cred.id}"
    settings.admin_password_hash = PasswordHasher().hash("admin-test-password")
    with TestClient(app, base_url="https://admin.home.example", client=(ADMIN_IP, 1)) as phone:
        opened = phone.get(f"/admin/passkeys/{cred.id}", follow_redirects=False)
        assert opened.status_code == 303 and opened.headers["location"] == f"/admin/login?next=/admin/passkeys/{cred.id}"
        done = sign_in(phone, settings, f"/admin/passkeys/{cred.id}")
        assert done.url.path == f"/admin/passkeys/{cred.id}"
        card = say(done)
        for needle in (cred.confirm_code, "Maya Chen", "first", "channel you start yourself", "Their tracked phone"):
            assert needle in card, needle
    flow.close()


async def test_approving_the_right_credential_among_several_requests(app, admin, services, session, opn):
    services.neighbors.ttl = 0
    await elevated_person(services, session, opn=opn)
    await elevated_person(services, session, SAM, SAM_MAC, SAM_IP, opn=opn)
    maya, sam = Flow(app), Flow(app, ip=SAM_IP)
    assert maya.register(name="Maya's phone").status_code == 200
    assert sam.register(name="Sam's phone", auth=sam.auth).status_code == 200
    mine = creds(session, "u1")[0]
    theirs = creds(session, "u2")[0]
    assert mine.confirm_code in say(admin.get("/admin/partials/passkeys")) and theirs.confirm_code in say(
        admin.get("/admin/partials/passkeys")
    )
    assert 'data-count="2"' in admin.get("/admin/partials/badge").text
    assert "Approved Sam's phone" in say(approve(admin, theirs))
    assert "Denied Maya's phone" in say(admin_post(admin, f"/admin/passkeys/{mine.id}/deny"))
    assert [c.status for c in creds(session, "u2")] == ["approved"] and [c.status for c in creds(session, "u1")] == ["denied"]
    assert 'data-count="0"' in admin.get("/admin/partials/badge").text
    assert maya.stepup().status_code == 403 and sam.stepup().status_code == 200
    # Another decision on the same requests loses, whoever sends it.
    assert "can't be decided any more" in say(approve(admin, mine))
    assert "can't be decided any more" in say(admin_post(admin, f"/admin/passkeys/{theirs.id}/deny"))
    maya.close()
    sam.close()


async def test_an_additional_passkey_is_approved_on_its_own(app, admin, services, session, opn):
    flow, first = await maya_with_a_passkey(app, services, session, opn, admin)
    assert flow.stepup().status_code == 200
    laptop = SoftAuthenticator()
    assert flow.register(auth=laptop, name="Laptop").status_code == 200
    extra = next(c for c in creds(session) if c.name == "Laptop")
    assert "an additional passkey" in say(admin.get(f"/admin/passkeys/{extra.id}")).lower()
    assert [c.status for c in creds(session) if c.id == first.id] == ["approved"]  # approving one never touches another
    assert "Approved Laptop" in say(approve(admin, extra))
    assert sorted(c.status for c in creds(session)) == ["approved", "approved"]
    flow.close()


# ------------------------------------------------------------ revoke one
async def test_revoking_one_credential_kills_its_sessions_only(app, admin, services, session, opn):
    flow, first = await maya_with_a_passkey(app, services, session, opn, admin)
    make_app(services, session)
    make_app(services, session, "media", OTHER_HOST)
    assert flow.stepup().status_code == 200
    laptop = SoftAuthenticator()
    assert flow.register(auth=laptop, name="Laptop").status_code == 200
    extra = next(c for c in creds(session) if c.name == "Laptop")
    approve(admin, extra)
    assert flow.sign_in().status_code == 303 and flow.verify().status_code == 200  # signed in with the phone
    laptop_flow = Flow(app, auth=laptop)
    laptop_flow.browser.cookies.clear()
    assert laptop_flow.sign_in(host=OTHER_HOST).status_code == 303
    assert laptop_flow.verify(host=OTHER_HOST, app_id="media").status_code == 200

    assert "Revoked Maya's phone" in say(admin_post(admin, f"/admin/passkeys/{first.id}/revoke"))
    assert flow.verify().status_code == 302  # the phone's session is gone
    assert laptop_flow.verify(host=OTHER_HOST, app_id="media").status_code == 200  # the laptop's survives
    assert flow.stepup().status_code == 403  # the revoked passkey can't be used for anything
    page = say(admin.get("/admin/people/u1/passkeys/block"))
    assert "revoked" in page and "approved" in page
    flow.close()
    laptop_flow.close()


async def test_revoking_the_last_credential_leaves_the_person_locked_not_free_to_enroll(app, admin, services, session, opn):
    flow, cred = await maya_with_a_passkey(app, services, session, opn, admin)
    make_app(services, session)
    flow.sign_in()
    assert flow.verify().status_code == 200
    admin_post(admin, f"/admin/passkeys/{cred.id}/revoke")
    assert flow.verify().status_code == 302
    assert services.passkeys.state(session, "u1").state == "locked"
    # The guest can't start over by herself, nor sign in; the admin page says why.
    attempt = flow.register(name="Sneaky")
    assert attempt.status_code != 200 and [c.name for c in creds(session)] == ["Maya's phone"]
    tx = flow.tx_from(flow.start())
    assert flow.post("/auth/passkey/options", {"tx": tx}).status_code == 403
    assert "can't enrol a new one themselves" in say(admin.get("/admin/people/u1/passkeys/block"))
    # Reset is the way out.
    assert "Reset passkeys for Maya Chen: 0 passkey(s) revoked" in say(admin_post(admin, "/admin/people/u1/passkeys/reset"))
    assert flow.register(name="New phone").status_code == 200
    flow.close()


# ------------------------------------------------------------------- reset
async def test_reset_revokes_everything_and_the_next_enrollment_is_a_pending_replacement(app, admin, services, session, opn):
    flow, first = await maya_with_a_passkey(app, services, session, opn, admin)
    make_app(services, session)
    flow.sign_in()
    assert flow.verify().status_code == 200
    # A second sign-in is half way: a code has been issued but not redeemed.
    unredeemed = flow.ceremony(flow.tx_from(flow.start())).json()["redirect"]
    # An authentication ceremony and a registration ceremony are open.
    tx = flow.tx_from(flow.start())
    csrf_token = flow.csrf(flow.page(tx).text)
    login_options = flow.post_json("/auth/passkey/options", {"tx": tx}, csrf_token).json()
    login_answer = flow.auth.get(login_options["options"])
    assert flow.stepup().status_code == 200
    register_options = flow.post("/passkeys/register/options", {}).json()
    laptop = SoftAuthenticator()
    register_answer = laptop.create(register_options["options"])
    # ...and one more passkey is waiting for approval from the earlier step-up.
    assert flow.register(auth=SoftAuthenticator(), name="Pending extra").status_code == 200
    pending = [c for c in creds(session) if c.status == "pending"]
    assert [c.name for c in pending] == ["Pending extra"]

    done = say(admin_post(admin, "/admin/people/u1/passkeys/reset"))
    assert "Reset passkeys for Maya Chen" in done and "Wi-Fi and elevated access are unchanged" in done
    session.expire_all()
    assert {c.status for c in creds(session)} == {"revoked"} and all(c.revoke_reason == "reset" for c in creds(session))
    assert all(c.status == "revoked" for c in pending)  # the waiting request was cancelled with the rest
    ident = session.get(PasskeyIdentity, "u1")
    assert ident.generation == 1 and ident.established is False and ident.reset_count == 1

    # Sessions, codes and ceremonies are dead.
    assert flow.verify().status_code == 302
    assert not [s for s in session.exec(select(AppSession)).all() if s.revoked_at is None]
    assert flow.get(unredeemed).status_code == 403
    assert (
        flow.post_json(
            "/auth/passkey/verify",
            {"tx": tx, "challenge_id": login_options["challenge_id"], "response": login_answer},
            csrf_token,
        ).status_code
        != 200
    )
    assert (
        flow.post(
            "/passkeys/register/verify",
            {"challenge_id": register_options["challenge_id"], "response": register_answer, "name": "x"},
        ).status_code
        != 200
    )
    # A stale approval from a notification can't bring anything back.
    assert "can't be decided any more" in say(approve(admin, first))
    assert "It is revoked" in say(approve(admin, first))
    assert {c.status for c in creds(session)} == {"revoked"}

    # Ordinary access is untouched: the Wi-Fi device, elevated access and ordinary ForwardAuth checks.
    assert session.exec(select(Device).where(Device.mac == GUEST_MAC)).one().revoked is False
    assert elevated_check(flow).status_code == 200
    assert (
        flow.traefik.get(
            "/auth/verify?required_access=standard",
            headers={"X-Forwarded-For": flow.ip, "X-Forwarded-Host": "media.home.example", "X-Forwarded-Proto": "https"},
        ).status_code
        == 200
    )

    # The next passkey is a replacement, it waits for the admin, and only then does sign-in work again.
    replacement = SoftAuthenticator()
    assert flow.register(auth=replacement, name="Replacement").status_code == 200
    flow.auth = replacement
    fresh = next(c for c in creds(session) if c.name == "Replacement")
    assert fresh.kind == "replacement" and fresh.status == "pending" and fresh.generation == 1
    assert flow.verify().status_code == 302
    assert flow.post("/auth/passkey/options", {"tx": flow.tx_from(flow.start())}).status_code == 403
    assert "replacement" in say(admin.get(f"/admin/passkeys/{fresh.id}")).lower()
    approve(admin, fresh)
    assert flow.sign_in().status_code == 303 and flow.verify().status_code == 200
    flow.close()


async def test_guests_cannot_reset_or_decide_anything_themselves(app, admin, services, session, opn):
    flow, cred = await maya_with_a_passkey(app, services, session, opn, admin)
    for path in ("/passkeys/reset", f"/passkeys/{cred.id}/approve", f"/passkeys/{cred.id}/revoke", "/passkeys/revoke"):
        assert flow.post(path).status_code in (404, 405, 403), path
    guest_paths = {getattr(r, "path", "") for r in app.router.routes}
    assert not any("reset" in p for p in guest_paths if not p.startswith("/admin"))
    # The admin pages themselves are not reachable from the guest network.
    for path in (f"/admin/passkeys/{cred.id}", "/admin/people/u1/passkeys"):
        assert flow.browser.get(f"https://{GUEST_HOST}{path}").status_code == 404
    session.expire_all()
    assert session.get(PasskeyCredential, cred.id).status == "approved"
    flow.close()


async def test_reset_needs_a_recent_sign_in(app, admin, settings, services, session, opn, monkeypatch):
    flow, cred = await maya_with_a_passkey(app, services, session, opn, admin)
    settings.admin_sensitive_reauth_seconds = 60
    real = time.time
    monkeypatch.setattr(time, "time", lambda: real() + 3600)  # the admin signed in an hour ago
    token = admin.get("/admin").text.split('"X-CSRF-Token": "')[1].split('"')[0]
    stale = admin.post("/admin/people/u1/passkeys/reset", headers={"X-CSRF-Token": token, "HX-Request": "true"})
    assert stale.status_code == 401 and stale.headers["hx-redirect"] == "/admin/login?next=/admin/people/u1/passkeys"
    session.expire_all()
    assert session.get(PasskeyCredential, cred.id).status == "approved"
    # Sign in again, come back to the same page, and the reset goes through.
    back = sign_in(admin, settings, "/admin/people/u1/passkeys")
    assert back.url.path == "/admin/people/u1/passkeys"
    assert "Reset passkeys for Maya Chen" in say(admin_post(admin, "/admin/people/u1/passkeys/reset"))
    flow.close()


# ------------------------------------------------------ applications and grants
def verified_address(yaml_text: str) -> str:
    return yaml.safe_load(yaml_text)["http"]["middlewares"]["lock-verified-auth"]["forwardAuth"]["address"]


async def test_two_applications_with_different_policies_lifetimes_and_grants(app, admin, services, session, opn):
    flow, _ = await maya_with_a_passkey(app, services, session, opn, admin)
    await elevated_person(services, session, SAM, SAM_MAC, SAM_IP, opn=opn)
    # Configure both applications in the admin UI.
    body = {
        "app_id": "lock",
        "name": "Front door",
        "hostname": APP_HOST,
        "policy": "verified_elevated",
        "audience": "selected",
        "session_absolute_seconds": "3600",
        "session_idle_seconds": "600",
        "reauth_seconds": "0",
        "return_prefixes": "/",
        "enabled": "1",
    }
    assert admin_post(admin, "/admin/apps", **body).url.path == "/admin/apps/lock"
    media = body | {
        "app_id": "media",
        "name": "Media",
        "hostname": OTHER_HOST,
        "policy": "standard",
        "audience": "all",
        "session_absolute_seconds": "86400",
        "session_idle_seconds": "7200",
    }
    assert admin_post(admin, "/admin/apps", **media).url.path == "/admin/apps/media"
    lock, mediaapp = services.protected.get_app(session, "lock"), services.protected.get_app(session, "media")
    assert (lock.policy, lock.session_absolute_seconds, lock.session_idle_seconds) == ("verified_elevated", 3600, 600)
    assert (mediaapp.policy, mediaapp.session_absolute_seconds, mediaapp.session_idle_seconds) == ("standard", 86400, 7200)

    # Selected people: Maya has a passkey but no grant yet. A grant is a separate decision from the passkey.
    assert flow.start().status_code == 403
    assert flow.verify().status_code == 403
    assert "Maya Chen may now use lock" in say(admin_post(admin, "/admin/apps/lock/grants", person_uid="u1"))
    assert flow.sign_in().status_code == 303
    assert flow.verify().status_code == 200
    assert flow.verify(host=OTHER_HOST, app_id="media", access="standard").status_code == 200  # no passkey needed there
    # The session list shows her, and the admin can end it; removing the grant ends it as well.
    assert "Maya Chen" in say(admin.get("/admin/apps/lock/section/sessions"))
    sid = services.protected.sessions(session, app_id="lock")[0].id
    assert "Session revoked" in say(admin_post(admin, f"/admin/sessions/{sid}/revoke"))
    assert flow.verify().status_code == 302
    assert flow.sign_in().status_code == 303 and flow.verify().status_code == 200
    assert "Access removed" in say(admin_post(admin, "/admin/apps/lock/grants/u1/remove"))
    assert flow.verify().status_code == 403
    # Revoke all sessions of an application.
    admin_post(admin, "/admin/apps/lock/grants", person_uid="u1")
    flow.sign_in()
    assert flow.verify().status_code == 200
    assert "Every session of lock ended" in say(admin_post(admin, "/admin/apps/lock/sessions/revoke-all"))
    assert flow.verify().status_code == 302
    flow.close()


def routers_and_references_are_consistent(data: dict) -> None:
    """What `traefik` would check when it loads the file: every reference resolves, names are unique."""
    http = data["http"]
    for name, router in http["routers"].items():
        assert router["service"] in http["services"], name
        for ref in router.get("middlewares", []):
            assert ref in http["middlewares"] or "@" in ref, (name, ref)
        assert router["rule"].startswith("Host(`") and router["entryPoints"] and router["tls"]["certResolver"], name
    for name, mw in http["middlewares"].items():
        assert "forwardAuth" in mw or "ipAllowList" in mw, name
    for service in http["services"].values():
        assert service["loadBalancer"]["servers"][0]["url"].startswith("http")


async def test_the_generated_configuration_is_valid_and_matches_what_the_portal_enforces(app, admin, services, session, opn):
    flow, _ = await maya_with_a_passkey(app, services, session, opn, admin)
    make_app(services, session)
    params = {
        "entrypoint": "websecure",
        "cert_resolver": "letsencrypt",
        "portal_url": "http://portal:8000",
        "backend_url": "http://lock:8123",
        "portal_service": "guest-portal@docker",
        "authelia_middleware": "authelia@file",
    }
    out = admin.get("/admin/apps/lock/section/traefik", params=params)
    boxes = {
        i: html.unescape(t)
        for i, t in re.findall(r'<textarea class="copy-box" id="([\w-]+)"[^>]*>(.*?)</textarea>', out.text, flags=re.DOTALL)
    }
    data = yaml.safe_load(boxes["traefik-yaml"])
    routers_and_references_are_consistent(data)
    routers = data["http"]["routers"]
    guest, application = routers["lock-guest-auth"], routers["lock"]
    assert guest["priority"] > len(application["rule"]) and "authelia@file" not in guest["middlewares"]
    assert not [m for m in guest["middlewares"] if "verified-auth" in m]
    assert application["middlewares"] == ["lock-guest-allowlist", "authelia@file", "lock-verified-auth"]
    assert "Replace these placeholders" not in out.text  # all five were typed in

    # Docker labels describe the same routers and middleware.
    labels = dict(item.split("=", 1) for item in yaml.safe_load(boxes["traefik-labels"])["labels"])
    assert labels["traefik.http.routers.lock.middlewares"] == ",".join(application["middlewares"])
    assert labels["traefik.http.routers.lock-guest-auth.priority"] == str(guest["priority"])
    assert labels["traefik.http.middlewares.lock-verified-auth.forwardauth.address"] == verified_address(boxes["traefik-yaml"])

    # The generated ForwardAuth address is the one the portal answers: the same query drives a real check.
    address = verified_address(boxes["traefik-yaml"])
    path_and_query = address.removeprefix("http://portal:8000")
    assert path_and_query == "/auth/verify?required_access=verified_elevated&app=lock"
    headers = {
        "X-Forwarded-For": flow.ip,
        "X-Forwarded-Host": APP_HOST,
        "X-Forwarded-Proto": "https",
        "X-Forwarded-Method": "GET",
        "X-Forwarded-Uri": "/x",
        "Sec-Fetch-Mode": "navigate",
    }
    assert flow.traefik.get(path_and_query, headers=headers, follow_redirects=False).status_code == 302  # not signed in
    flow.sign_in()
    cookie = {"Cookie": f"{flow.cookie_name}={flow.cookie()}"}
    ok = flow.traefik.get(path_and_query, headers=headers | cookie, follow_redirects=False)
    assert ok.status_code == 200 and ok.headers["x-guest-access"] == "verified_elevated" and ok.headers["x-guest-name"]
    # The callback host/path the generator routes to the portal is exactly what the portal serves.
    assert flow.start().status_code == 302
    # A middleware address that downgrades the policy is refused by the portal.
    downgraded = flow.traefik.get("/auth/verify?required_access=standard&app=lock", headers=headers | cookie)
    assert downgraded.status_code == 403
    flow.close()


async def test_generator_for_a_standard_application_has_no_callback_router(app, admin, services, session, opn):
    make_app(services, session, "media", OTHER_HOST, policy="standard")
    out = admin.get("/admin/apps/media/section/traefik", params={"entrypoint": "web", "cert_resolver": "le"})
    text = html.unescape(out.text)
    data = yaml.safe_load(re.search(r'id="traefik-yaml"[^>]*>(.*?)</textarea>', text, flags=re.DOTALL).group(1))
    routers_and_references_are_consistent(data)
    assert set(data["http"]["routers"]) == {"media"} and "/_guest_auth/" not in text
    assert "outside the guest networks through without any check" in text
