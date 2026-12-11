"""Shared helpers for the verified-access tests: an elevated person with a registered device and an
approved passkey, a protected application, and a browser + Traefik driving the sign-in flow through
the FastAPI test client."""

from __future__ import annotations

import base64
import json
import re
from dataclasses import dataclass, field
from urllib.parse import parse_qs, urlsplit

from fastapi.testclient import TestClient
from itsdangerous import TimestampSigner

from app.matching import Contact
from app.models import AccessLevel, DeviceType, Person

from .conftest import GUEST_IP, GUEST_MAC, PROXY_IP
from .webauthn_fake import SoftAuthenticator

GUEST_HOST = "wifi.home.example"
APP_HOST = "lock.home.example"
OTHER_HOST = "media.home.example"
SECRET = "s" * 40
MAYA = Contact("u1", "Maya Chen", ["+14155550142"], [])
SAM = Contact("u2", "Sam Rivera", ["+14155550199"], [])
SAM_IP, SAM_MAC = "10.0.20.60", "aa:bb:cc:00:00:03"
MAYA2_IP, MAYA2_MAC = "10.0.20.51", "aa:bb:cc:00:00:02"
NONCE = "test-nonce"


def configure(settings) -> None:
    """Passkeys enabled, production cookie form."""
    settings.secret_key = SECRET
    settings.public_guest_url = f"https://{GUEST_HOST}"
    settings.public_admin_url = "https://admin.home.example"
    settings.forward_auth_untrusted_networks = "10.0.20.0/24"
    settings.session_cookie_secure = True


async def elevated_person(services, session, contact=MAYA, mac=GUEST_MAC, ip=GUEST_IP, opn=None) -> Person:
    await services.devices.register(
        session, contact=contact, mac=mac, ip=ip, device_type=DeviceType.phone, nickname=None, user_agent=None
    )
    if opn is not None:
        opn.add_arp(ip, mac)
    person = session.get(Person, contact.uid)
    services.devices.set_access_level(session, person, AccessLevel.elevated, actor="admin")
    return session.get(Person, contact.uid, populate_existing=True)


def approved_passkey(services, session, person, auth: SoftAuthenticator | None = None, mac=GUEST_MAC):
    auth = auth or SoftAuthenticator()
    svc = services.passkeys
    ceremony = svc.registration_options(session, person, binding=NONCE, mac=mac)
    cred = svc.finish_registration(
        session,
        person,
        challenge_id=ceremony.challenge_id,
        binding=NONCE,
        response=auth.create(ceremony.options),
        name=None,
        ip=GUEST_IP,
        mac=mac,
        user_agent=None,
    )
    return svc.approve(session, cred.id, actor="admin"), auth


def make_app(services, session, app_id="lock", hostname=APP_HOST, **fields):
    return services.protected.create_app(session, actor="admin", app_id=app_id, name=app_id.title(), hostname=hostname, **fields)


def session_cookie(secure=True) -> str:
    return "__Host-gwa_session" if secure else "gwa_session"


@dataclass
class Flow:
    """One guest browser (behind Traefik, client address `ip`) plus Traefik's ForwardAuth calls."""

    app: object
    ip: str = GUEST_IP
    auth: SoftAuthenticator = field(default_factory=SoftAuthenticator)
    browser: TestClient = None
    traefik: TestClient = None

    def __post_init__(self):
        self.browser = TestClient(
            self.app, base_url=f"https://{GUEST_HOST}", client=(PROXY_IP, 41000), headers={"X-Forwarded-For": self.ip}
        )
        self.traefik = TestClient(self.app, client=(PROXY_IP, 42000))

    @property
    def cookie_name(self) -> str:
        return session_cookie(self.app.state.services.settings.session_cookie_secure)

    def close(self):
        self.browser.close()
        self.traefik.close()

    def cookie(self, host=APP_HOST, name=None):
        return self.browser.cookies.get(name or self.cookie_name, domain=host)

    def verify(self, *, host=APP_HOST, app_id="lock", access="verified_elevated", uri="/x", method="GET", cookie=None, **headers):
        """Traefik's ForwardAuth request for a browser request to `host` + `uri`."""
        token = self.cookie(host) if cookie is None else cookie
        sent = {
            "X-Forwarded-For": self.ip,
            "X-Forwarded-Host": host,
            "X-Forwarded-Proto": "https",
            "X-Forwarded-Method": method,
            "X-Forwarded-Uri": uri,
            "Sec-Fetch-Mode": "navigate",
            **({"Cookie": f"{self.cookie_name}={token}"} if token else {}),
            **headers,
        }
        sent = {k: v for k, v in sent.items() if v is not None}
        return self.traefik.get(f"/auth/verify?required_access={access}&app={app_id}", headers=sent, follow_redirects=False)

    def get(self, url, **kw):
        return self.browser.get(url, follow_redirects=False, **kw)

    def start(self, host=APP_HOST, rt="/x"):
        return self.get(f"https://{host}/_guest_auth/start", params={"rt": rt})

    def tx_from(self, response) -> str:
        return parse_qs(urlsplit(response.headers["location"]).query)["tx"][0]

    def page(self, tx):
        return self.get(f"https://{GUEST_HOST}/auth/passkey", params={"tx": tx})

    def csrf(self, html: str) -> str:
        return re.search(r'data-pk-csrf="([^"]+)"', html).group(1)

    def post_json(self, path, body, csrf):
        return self.browser.post(f"https://{GUEST_HOST}{path}", json=body, headers={"X-CSRF-Token": csrf}, follow_redirects=False)

    def ceremony(self, tx, **get):
        """Options + get() + verify for transaction `tx`. Returns the verify response."""
        page = self.page(tx)
        csrf = self.csrf(page.text)
        options = self.post_json("/auth/passkey/options", {"tx": tx}, csrf)
        assert options.status_code == 200, options.text
        body = options.json()
        response = self.auth.get(body["options"], **get)
        return self.post_json(
            "/auth/passkey/verify", {"tx": tx, "challenge_id": body["challenge_id"], "response": response}, csrf
        )

    def sign_in(self, host=APP_HOST, rt="/x"):
        """The whole flow up to (and including) the callback. Returns the callback response."""
        start = self.start(host, rt)
        assert start.status_code == 302, start.text
        verified = self.ceremony(self.tx_from(start))
        assert verified.status_code == 200, verified.text
        return self.get(verified.json()["redirect"])

    # ------------------------------------------------------------ the guest's own passkeys (/passkeys*)
    def session_data(self) -> dict:
        """What this browser's gw_session cookie carries."""
        raw = self.browser.cookies.get("gw_session", domain=GUEST_HOST)
        return json.loads(base64.b64decode(raw.split(".")[0])) if raw else {}

    def set_session(self, **data) -> None:
        """Replace keys in this browser's gw_session cookie (signed like the session middleware does)."""
        merged = {**self.session_data(), **data}
        signer = TimestampSigner(self.app.state.services.settings.secret_key)
        value = signer.sign(base64.b64encode(json.dumps(merged).encode())).decode()
        self.browser.cookies.set("gw_session", value, domain=GUEST_HOST)

    def token(self) -> str:
        """This browser's CSRF token (seeded into the session when no page has issued one yet)."""
        if "csrf" not in self.session_data():
            self.set_session(csrf="t" * 24)
        return self.session_data()["csrf"]

    def manage(self, tx=None):
        return self.get(f"https://{GUEST_HOST}/passkeys", params={"tx": tx} if tx else None)

    def post(self, path, body=None):
        return self.post_json(path, body or {}, self.token())

    def register(self, *, tx=None, name=None, auth=None, **create):
        """options + create() + verify. Returns the verify response (or the refused options response)."""
        options = self.post("/passkeys/register/options", {"tx": tx})
        if options.status_code != 200:
            return options
        body = options.json()
        response = (auth or self.auth).create(body["options"], **create)
        return self.post(
            "/passkeys/register/verify", {"tx": tx, "challenge_id": body["challenge_id"], "response": response, "name": name}
        )

    def stepup(self, **get):
        options = self.post("/passkeys/auth/options")
        if options.status_code != 200:
            return options
        body = options.json()
        response = self.auth.get(body["options"], **get)
        return self.post("/passkeys/auth/verify", {"challenge_id": body["challenge_id"], "response": response})
