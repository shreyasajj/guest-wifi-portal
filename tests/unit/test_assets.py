"""Assets must stay on the browser's origin when a proxy terminates TLS."""

from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

import pytest
from argon2 import PasswordHasher
from fastapi.testclient import TestClient

from app.main import CSP

from ..conftest import ADMIN_IP, PROXY_IP, csrf


class AssetParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.urls = []

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "script" and "src" in attrs:
            self.urls.append(attrs["src"])
        if tag == "link" and attrs.get("rel") in {"stylesheet", "preload"}:
            self.urls.append(attrs["href"])


@pytest.mark.parametrize("browser_scheme", ["http", "https"])
def test_assets_follow_browser_origin_behind_proxy(app, settings, browser_scheme):
    settings.admin_password_hash = PasswordHasher().hash("test-password")
    # Like Traefik: the backend receives HTTP even when the browser uses HTTPS.
    with TestClient(
        app,
        base_url="http://portal-internal:8080",
        client=(PROXY_IP, 50000),
        headers={
            "Host": "login.example.com",
            "X-Forwarded-For": ADMIN_IP,
            "X-Forwarded-Proto": browser_scheme,
        },
    ) as client:
        guest = client.get("/")
        admin_login = client.get("/admin/login")
        admin = client.post(
            "/admin/login",
            data={
                "username": settings.admin_username,
                "password": "test-password",
                "csrf_token": csrf(admin_login.text),
            },
        )
        assert admin.url.path == "/admin"

        for response in (guest, admin_login, admin):
            assert response.status_code == 200
            assert response.headers["content-security-policy"] == CSP
            parser = AssetParser()
            parser.feed(response.text)
            assert parser.urls
            for asset in parser.urls:
                resolved = urlsplit(urljoin(f"{browser_scheme}://login.example.com/", asset))
                assert resolved.scheme == browser_scheme
                assert resolved.netloc == "login.example.com"
                assert client.get(resolved.path).status_code == 200
