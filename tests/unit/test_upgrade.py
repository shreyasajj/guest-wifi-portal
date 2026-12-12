"""Upgrading from the previous release (623a532): a database it created opens with the current code, every
existing row is kept, the new tables appear empty, ForwardAuth answers as before, and a restart changes
nothing more."""

from __future__ import annotations

import sqlite3

from sqlmodel import SQLModel

from app.db import init_engine, session_scope
from app.forwardauth import decide
from app.models import AccessLevel

# The schema exactly as the previous release's init_engine leaves it (sqlite_master of a fresh database).
OLD_SCHEMA = """
CREATE TABLE aliassnapshot (
	name VARCHAR NOT NULL, macs_json VARCHAR NOT NULL, updated_at DATETIME NOT NULL, PRIMARY KEY (name)
);
CREATE TABLE approval_requests (
	id VARCHAR NOT NULL, kind VARCHAR NOT NULL, contact_uids_json VARCHAR NOT NULL, contact_name VARCHAR NOT NULL,
	entered_birthday VARCHAR NOT NULL, entered_phone VARCHAR, entered_first_name VARCHAR, entered_last_name VARCHAR,
	client_ip VARCHAR NOT NULL, mac VARCHAR NOT NULL, user_agent VARCHAR, created_at DATETIME NOT NULL,
	expires_at DATETIME NOT NULL, status VARCHAR NOT NULL, decided_by VARCHAR, decided_at DATETIME,
	chosen_contact_uid VARCHAR, note VARCHAR, error VARCHAR, PRIMARY KEY (id)
);
CREATE TABLE auditlog (
	id INTEGER NOT NULL, at DATETIME NOT NULL, actor VARCHAR NOT NULL, action VARCHAR NOT NULL, target VARCHAR,
	detail_json VARCHAR NOT NULL, needs_review BOOLEAN NOT NULL, resolved_at DATETIME, resolved_by VARCHAR,
	PRIMARY KEY (id)
);
CREATE TABLE device (
	id INTEGER NOT NULL, mac VARCHAR NOT NULL, person_uid VARCHAR, type VARCHAR NOT NULL, nickname VARCHAR,
	hostname VARCHAR, user_agent VARCHAR, first_seen DATETIME NOT NULL, last_seen DATETIME, current_ip VARCHAR,
	online BOOLEAN NOT NULL, blocked BOOLEAN NOT NULL, revoked BOOLEAN NOT NULL, revoked_at DATETIME,
	revoke_reason VARCHAR, PRIMARY KEY (id), FOREIGN KEY(person_uid) REFERENCES person (contact_uid)
);
CREATE TABLE event (
	id INTEGER NOT NULL, at DATETIME NOT NULL, type VARCHAR NOT NULL, payload_json VARCHAR NOT NULL, PRIMARY KEY (id)
);
CREATE TABLE loginattempt (
	id INTEGER NOT NULL, at DATETIME NOT NULL, ip VARCHAR, mac VARCHAR, success BOOLEAN NOT NULL,
	reason VARCHAR NOT NULL, PRIMARY KEY (id)
);
CREATE TABLE person (
	contact_uid VARCHAR NOT NULL, display_name VARCHAR NOT NULL, phones_json VARCHAR NOT NULL, email VARCHAR,
	blocked BOOLEAN NOT NULL, blocked_at DATETIME, access_level VARCHAR NOT NULL, home BOOLEAN NOT NULL,
	home_changed_at DATETIME, created_at DATETIME NOT NULL, PRIMARY KEY (contact_uid)
);
CREATE TABLE setting ("key" VARCHAR NOT NULL, value VARCHAR NOT NULL, PRIMARY KEY ("key"));
CREATE TABLE unidentifieddevice (
	mac VARCHAR NOT NULL, ip VARCHAR, sources VARCHAR NOT NULL, session_id VARCHAR, first_seen DATETIME NOT NULL,
	last_seen DATETIME NOT NULL, PRIMARY KEY (mac)
);
CREATE INDEX ix_approval_requests_mac ON approval_requests (mac);
CREATE INDEX ix_approval_requests_status ON approval_requests (status);
CREATE INDEX ix_auditlog_at ON auditlog (at);
CREATE UNIQUE INDEX ix_device_mac ON device (mac);
CREATE INDEX ix_device_person_uid ON device (person_uid);
CREATE INDEX ix_event_at ON event (at);
CREATE INDEX ix_loginattempt_at ON loginattempt (at);
CREATE INDEX ix_loginattempt_ip ON loginattempt (ip);
CREATE INDEX ix_loginattempt_mac ON loginattempt (mac);
"""

T = "2026-11-01 10:00:00.000000"
OLD_ROWS = f"""
INSERT INTO person VALUES ('u1', 'Maya Chen', '["+14155550142"]', 'maya@example.com', 0, NULL, 'elevated', 1, '{T}', '{T}');
INSERT INTO person VALUES ('u2', 'Sam Rivera', '["+14155550199"]', NULL, 0, NULL, 'standard', 0, NULL, '{T}');
INSERT INTO device VALUES (1, 'aa:bb:cc:00:00:01', 'u1', 'phone', 'Maya''s phone', 'maya-iphone', 'UA', '{T}', '{T}',
    '10.0.20.50', 1, 0, 0, NULL, NULL);
INSERT INTO device VALUES (2, 'aa:bb:cc:00:00:02', 'u1', 'other', NULL, NULL, NULL, '{T}', NULL, NULL, 0, 1, 0, NULL, NULL);
INSERT INTO device VALUES (3, 'aa:bb:cc:00:00:03', 'u2', 'phone', NULL, NULL, NULL, '{T}', NULL, NULL, 0, 0, 0, NULL, NULL);
INSERT INTO device VALUES (4, 'aa:bb:cc:00:00:04', 'u2', 'other', NULL, NULL, NULL, '{T}', NULL, NULL, 0, 0, 1, '{T}', 'admin');
INSERT INTO approval_requests VALUES ('r1', 'birthday', '["u2"]', 'Sam Rivera', '1990-01-02', NULL, NULL, NULL,
    '10.0.20.51', 'aa:bb:cc:00:00:03', 'UA', '{T}', '{T}', 'approved', 'admin_ui', '{T}', 'u2', NULL, NULL);
INSERT INTO setting VALUES ('auto_approve_until', '2026-11-02T00:00:00+00:00');
INSERT INTO auditlog VALUES (1, '{T}', 'admin', 'login_success', 'u1', '{{"ip": "10.0.20.50"}}', 0, NULL, NULL);
INSERT INTO auditlog VALUES (2, '{T}', 'system', 'device_unidentified', 'aa:bb:cc:00:00:09', '{{}}', 1, '{T}', 'admin');
INSERT INTO event VALUES (1, '{T}', 'person_home', '{{"contact_uid": "u1"}}');
INSERT INTO loginattempt VALUES (1, '{T}', '10.0.20.50', 'aa:bb:cc:00:00:01', 1, 'ok');
INSERT INTO unidentifieddevice VALUES ('aa:bb:cc:00:00:09', '10.0.20.99', 'zone', NULL, '{T}', '{T}');
INSERT INTO aliassnapshot VALUES ('GUEST_BLOCKED_MACS', '["aa:bb:cc:00:00:02"]', '{T}');
"""

OLD_TABLES = (
    "aliassnapshot",
    "approval_requests",
    "auditlog",
    "device",
    "event",
    "loginattempt",
    "person",
    "setting",
    "unidentifieddevice",
)


def rows(path) -> dict[str, list[tuple]]:
    with sqlite3.connect(path) as db:
        out = {}
        for table in OLD_TABLES:
            columns = [c[1] for c in db.execute(f"PRAGMA table_info({table})")]
            out[table] = (columns, db.execute(f"SELECT * FROM {table} ORDER BY 1").fetchall())
        return out


def dump(path) -> list[str]:
    with sqlite3.connect(path) as db:
        return list(db.iterdump())


def decisions():
    with session_scope() as session:
        return {
            (mac, required): (d.allowed, d.reason)
            for mac in ("aa:bb:cc:00:00:01", "aa:bb:cc:00:00:02", "aa:bb:cc:00:00:03", "aa:bb:cc:00:00:04", "aa:bb:cc:00:00:99")
            for required in (AccessLevel.standard, AccessLevel.elevated)
            for d in [decide(session, mac, required)]
        }


def test_a_database_from_the_previous_release_upgrades_without_losing_data(tmp_path):
    path = tmp_path / "portal.db"
    with sqlite3.connect(path) as db:
        db.executescript(OLD_SCHEMA + OLD_ROWS)
    before = rows(path)

    init_engine(f"sqlite:///{path}")

    assert rows(path) == before  # every old row and column as it was
    new_tables = set(SQLModel.metadata.tables) - set(OLD_TABLES)
    assert {"passkey_identity", "passkey_credential", "webauthn_challenge", "protected_app", "app_grant"} <= new_tables
    with sqlite3.connect(path) as db:
        present = {name for (name,) in db.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
        assert new_tables <= present
        assert {table: db.execute(f'SELECT COUNT(*) FROM "{table}"').fetchone()[0] for table in new_tables} == dict.fromkeys(
            new_tables, 0
        )
    assert decisions() == {
        ("aa:bb:cc:00:00:01", AccessLevel.standard): (True, "ok"),
        ("aa:bb:cc:00:00:01", AccessLevel.elevated): (True, "ok"),
        ("aa:bb:cc:00:00:02", AccessLevel.standard): (False, "blocked"),
        ("aa:bb:cc:00:00:02", AccessLevel.elevated): (False, "blocked"),
        ("aa:bb:cc:00:00:03", AccessLevel.standard): (True, "ok"),
        ("aa:bb:cc:00:00:03", AccessLevel.elevated): (False, "insufficient_access"),
        ("aa:bb:cc:00:00:04", AccessLevel.standard): (False, "revoked"),
        ("aa:bb:cc:00:00:04", AccessLevel.elevated): (False, "revoked"),
        ("aa:bb:cc:00:00:99", AccessLevel.standard): (False, "unknown_device"),
        ("aa:bb:cc:00:00:99", AccessLevel.elevated): (False, "unknown_device"),
    }

    upgraded = dump(path)
    init_engine(f"sqlite:///{path}")  # a restart
    assert dump(path) == upgraded
