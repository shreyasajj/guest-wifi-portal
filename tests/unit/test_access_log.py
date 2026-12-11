"""uvicorn's access log must not carry transaction ids or authorization codes."""

from __future__ import annotations

import logging

import pytest

from app.main import SecretQueryFilter, install_access_log_filter

FORMAT = '%s - "%s %s HTTP/%s" %d'


def access_line(caplog, path):
    caplog.clear()
    logging.getLogger("uvicorn.access").info(FORMAT, "10.0.0.2:41000", "GET", path, "1.1", 200)
    (record,) = [r for r in caplog.records if r.name == "uvicorn.access"]
    return record.getMessage()


@pytest.mark.parametrize(
    "path, logged",
    [
        ("/_guest_auth/callback?tx=TXSECRET&code=CODESECRET", "/_guest_auth/callback"),
        ("/_guest_auth/start?rt=%2Fx", "/_guest_auth/start"),
        ("/auth/passkey?tx=TXSECRET", "/auth/passkey"),
        ("/passkeys?tx=TXSECRET", "/passkeys"),
        ("/waiting/status?x=1", "/waiting/status?x=1"),
        ("/auth/verify?required_access=elevated", "/auth/verify?required_access=elevated"),
        ("/_guest_auth/logout", "/_guest_auth/logout"),
    ],
)
def test_query_is_dropped_only_for_sign_in_paths(app, caplog, path, logged):
    caplog.set_level(logging.INFO, logger="uvicorn.access")
    message = access_line(caplog, path)
    assert message == f'10.0.0.2:41000 - "GET {logged} HTTP/1.1" 200'
    assert "SECRET" not in message


def test_filter_is_installed_once_and_ignores_other_records(app):
    install_access_log_filter()
    access = logging.getLogger("uvicorn.access")
    assert sum(isinstance(f, SecretQueryFilter) for f in access.filters) == 1
    for args in (None, ("a",), ("a", "b", 3), {"k": "v"}):
        record = logging.LogRecord("uvicorn.access", logging.INFO, __file__, 1, "msg", None, None)
        record.args = args
        assert SecretQueryFilter().filter(record) and record.args == args
