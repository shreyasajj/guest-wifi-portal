"""Component journeys for passkey enrollment: the guest portal, the manage page, sign-in to a verified
application and the admin-side approval (played by calling the service) working together."""

from __future__ import annotations

from datetime import timedelta

import pytest
from argon2 import PasswordHasher
from fastapi.testclient import TestClient
from sqlmodel import select

from app.models import PasskeyCredential, Person, utcnow

from ..conftest import ADMIN_IP, GUEST_IP, GUEST_MAC, csrf
from ..passkey_flow import APP_HOST, GUEST_HOST, SAM, SAM_IP, SAM_MAC, Flow, configure, elevated_person
from ..unit.test_flow import login
from ..webauthn_fake import SoftAuthenticator
from .test_verified_access import admin_post, register_device


@pytest.fixture
def settings(settings):
    configure(settings)
    return settings


@pytest.fixture
def admin(app, settings):
    settings.admin_password_hash = PasswordHasher().hash("admin-test-password")
    with TestClient(app, base_url="https://admin.home.example", client=(ADMIN_IP, 1)) as client:
        page = client.get("/admin/login")
        login_form = {"username": settings.admin_username, "password": "admin-test-password", "csrf_token": csrf(page.text)}
        client.post("/admin/login", data=login_form)
        yield client


@pytest.fixture
def portal(app, opn):
    """The guest's phone on the portal itself (signing in to the Wi-Fi)."""
    opn.add_arp(GUEST_IP, GUEST_MAC)
    with TestClient(app, base_url=f"https://{GUEST_HOST}", client=(GUEST_IP, 50000)) as c:
        yield c


def elevated_check(flow: Flow):
    """Traefik's call for an application that wants plain elevated access (no passkey)."""
    return flow.traefik.get(
        "/auth/verify?required_access=elevated",
        headers={"X-Forwarded-For": flow.ip, "X-Forwarded-Host": "media.home.example", "X-Forwarded-Proto": "https"},
        follow_redirects=False,
    )


def creds(session, uid="u1"):
    session.expire_all()
    return list(session.exec(select(PasskeyCredential).where(PasskeyCredential.person_uid == uid)).all())


async def test_standard_guest_never_sees_a_passkey_surface(app, portal, dav, services, session):
    services.neighbors.ttl = 0
    dav.add("u1", "Maya Chen", ["+14155550142"], "1991-04-12")
    assert login(portal).headers["location"] == "/device"
    done = register_device(portal)
    assert "All set!" in done.text and "passkey" not in done.text.lower()
    assert "passkey" not in portal.get("/").text.lower()
    flow = Flow(app)
    assert flow.manage().status_code == 403
    assert flow.register().status_code == 403
    assert elevated_check(flow).status_code == 403
    assert creds(session) == []
    flow.close()


async def test_first_passkey_journey_from_the_wifi_to_a_verified_application(app, portal, admin, dav, opn, services, session):
    services.neighbors.ttl = 0
    dav.add("u1", "Maya Chen", ["+14155550142"], "1991-04-12")
    services.protected.create_app(session, actor="admin", app_id="lock", name="Front door", hostname=APP_HOST)
    login(portal)
    register_device(portal)
    admin_post(admin, "/admin/people/u1/access", access_level="elevated")

    # The elevated guest is offered a passkey on the connected page, skips it and keeps ordinary access.
    flow = Flow(app)
    home = flow.get(f"https://{GUEST_HOST}/")
    assert "Set up passkey" in home.text and "Maybe later" in home.text
    assert flow.post("/passkeys/later").status_code == 303
    assert "Maybe later" not in flow.get(f"https://{GUEST_HOST}/").text
    assert elevated_check(flow).status_code == 200

    # A verified application sends her to sign-in, which sends her to set one up; the transaction survives.
    first = flow.verify(uri="/door")
    start = flow.get(first.headers["location"])
    tx = flow.tx_from(start)
    assert f"/passkeys?tx={tx}" in flow.page(tx).text
    assert f'data-pk-tx="{tx}"' in flow.manage(tx=tx).text
    registered = flow.register(tx=tx, name="Maya's phone")
    assert registered.json() == {"next": f"/passkeys?tx={tx}"}

    # Pending: the code shows here only, nothing signs her in, the admin approves, and sign-in continues.
    [cred] = creds(session)
    assert cred.status == "pending" and cred.confirm_code in flow.manage(tx=tx).text
    assert flow.manage(tx=tx).status_code == 200
    assert flow.post("/auth/passkey/options", {"tx": tx}).status_code == 403  # a pending passkey can't sign in
    assert flow.verify(uri="/door").status_code == 302
    assert elevated_check(flow).status_code == 200
    services.passkeys.approve(session, cred.id, actor="admin")
    back = flow.manage(tx=tx)
    assert back.status_code == 303 and back.headers["location"] == f"/auth/passkey?tx={tx}"
    verified = flow.ceremony(tx)
    assert verified.status_code == 200
    assert flow.get(verified.json()["redirect"]).status_code == 303
    assert flow.verify(uri="/door").status_code == 200
    # Approved people see their status instead of the prompt.
    home = flow.get(f"https://{GUEST_HOST}/").text
    assert "Passkey set up." in home and "Maybe later" not in home
    flow.close()


async def test_additional_passkey_needs_the_existing_one_and_stays_pending(app, services, session, opn):
    services.neighbors.ttl = 0
    await elevated_person(services, session, opn=opn)
    flow = Flow(app)
    assert flow.register().status_code == 200
    services.passkeys.approve(session, creds(session)[0].id, actor="admin")

    # Network identification alone shows no credential details and allows no new passkey.
    page = flow.manage()
    assert "data-pk-stepup" in page.text and "pk-list" not in page.text
    laptop = SoftAuthenticator()
    assert flow.register(auth=laptop, name="Laptop").status_code == 403

    # After a fresh passkey assertion she can add one; it waits for the administrator.
    assert flow.stepup().status_code == 200
    assert "pk-list" in flow.manage().text
    assert flow.register(auth=laptop, name="Laptop").status_code == 200
    extra = next(c for c in creds(session) if c.name == "Laptop")
    assert extra.kind == "additional" and extra.status == "pending"

    # The pending credential can't sign in; the approved one still can (no second approval for it).
    flow.auth = laptop
    assert flow.stepup().status_code == 403
    services.passkeys.approve(session, extra.id, actor="admin")
    assert flow.stepup().status_code == 200
    flow.close()


async def test_other_browsers_and_other_people_get_nothing(app, services, session, opn):
    services.neighbors.ttl = 0
    await elevated_person(services, session, opn=opn)
    await elevated_person(services, session, SAM, SAM_MAC, SAM_IP, opn=opn)
    maya, maya2, sam = Flow(app), Flow(app), Flow(app, ip=SAM_IP)
    assert maya.register().status_code == 200
    [cred] = creds(session)
    assert cred.confirm_code in maya.manage().text
    seen = maya2.manage().text
    assert cred.confirm_code not in seen and "another device is waiting" in seen
    for stranger in (maya2, sam):
        assert stranger.post(f"/passkeys/{cred.id}/cancel").status_code == 403
        assert cred.confirm_code not in stranger.manage().text
    assert creds(session)[0].status == "pending"
    assert [c.person_uid for c in creds(session, "u2")] == []
    assert maya.post(f"/passkeys/{cred.id}/cancel").status_code == 303
    assert "cancelled" in maya.manage().text
    for f in (maya, maya2, sam):
        f.close()


async def test_auto_approve_does_not_approve_passkeys_and_denied_or_expired_cannot_sign_in(app, services, session, opn):
    services.neighbors.ttl = 0
    await elevated_person(services, session, opn=opn)
    services.protected.create_app(session, actor="admin", app_id="lock", hostname=APP_HOST)
    await services.approvals.set_auto_approve(session, seconds=3600, kinds=None, actor="admin")
    flow = Flow(app)
    assert flow.register().status_code == 200
    [cred] = creds(session)
    assert cred.status == "pending"
    tx = flow.tx_from(flow.start())
    assert flow.post("/auth/passkey/options", {"tx": tx}).status_code == 403
    services.passkeys.deny(session, cred.id, actor="admin")
    assert "not approved" in flow.manage().text
    assert flow.post("/auth/passkey/options", {"tx": tx}).status_code == 403
    assert flow.register(auth=SoftAuthenticator()).status_code == 200
    expiring = creds(session)[-1]
    services.passkeys.expire_due(session, utcnow() + timedelta(days=30))
    assert creds(session)[-1].id == expiring.id and creds(session)[-1].status == "expired"
    assert flow.post("/auth/passkey/options", {"tx": tx}).status_code == 403
    assert "expired" in flow.manage().text
    assert session.get(Person, "u1") is not None
    flow.close()
