"""Protected applications: sign-in transactions, authorization codes and application sessions.

A website behind Traefik that asks for `verified_elevated` gets, on top of the device and access-level
check, a check for an application session created by a passkey ceremony on the guest host (design 5.4):

    /auth/verify (no session) -> 302 https://<app>/_guest_auth/start?rt=...
    /_guest_auth/start        -> transaction (bound to a state cookie) -> 302 guest host /auth/passkey?tx=
    /auth/passkey/verify      -> transaction authenticated, one code minted -> callback URL
    /_guest_auth/callback     -> code redeemed with the state cookie -> session cookie -> 303 return path

Transaction states (each change one conditional UPDATE whose row count decides the winner):

    started ──stamp──▶ authenticated ──redeem──▶ completed
       └──────────────────┴──cancel──▶ cancelled   (failed callback, reset, demotion, block)

A session is valid only while every check of `check_session` holds; revocation also happens explicitly,
so nothing comes back to life when a person is promoted, unblocked or re-granted later.

Never logged, audited or published: session tokens, codes, state cookie values. Sessions are named by
their handle (`AppSession.id`).
"""

from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import logging
import re
import secrets
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any
from urllib.parse import unquote, urlsplit

from sqlalchemy import delete, or_, update
from sqlmodel import Session, col, select

from .config import Settings
from .db import immediate
from .events import EventBus, audit, defer, publish_deferred
from .forwardauth import decide
from .models import (
    AccessLevel,
    AppAudience,
    AppGrant,
    AppPolicy,
    AppSession,
    AuthTransaction,
    Device,
    PasskeyCredential,
    PasskeyIdentity,
    PasskeyStatus,
    Person,
    ProtectedApp,
    TransactionStatus,
    utcnow,
)
from .paths import ascii_path, bad_path, clean_path, dot_segment, has_control
from .security import _in_any

log = logging.getLogger(__name__)

SLUG = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
HOSTNAME = re.compile(rf"(?=.{{1,253}}$){_LABEL}(?:\.{_LABEL})+")
CALLBACK_PREFIX = "/_guest_auth/"
RETURN_PATH_MAX = 2000
PREFIX_MAX = 200
TOUCH_INTERVAL = timedelta(minutes=1)  # at most; shorter for short idle lifetimes (half the idle time)
RETENTION = timedelta(days=1)
START_WINDOW = timedelta(minutes=10)
START_MAX = 30  # sign-in starts per client address in START_WINDOW
IDLE_MIN_SECONDS = 120
REAUTH_MIN_SECONDS = 60
SESSION_MAX_SECONDS = 30 * 86400
TOKEN_MAX = 128
OPEN = (TransactionStatus.started.value, TransactionStatus.authenticated.value)
SYSTEM = "system"


class AppConfigError(ValueError):
    """An application setting that can't be saved. `field` names the form field."""

    def __init__(self, field: str, message: str):
        super().__init__(f"{field}: {message}")
        self.field = field
        self.message = message


class SignInError(Exception):
    """A refused step of the sign-in. `reason` is for the log and audit; guests see generic text."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class SignedIn:
    """A completed sign-in: the new session, its cookie value, the validated path to return to and what
    `respond` built from them."""

    row: AppSession
    token: str
    return_to: str
    response: Any = None


@dataclass(frozen=True)
class SessionCheck:
    ok: bool
    reason: str
    row: AppSession | None = None


def digest(value: str) -> str:
    """sha256 hex of a token, code or state value; only this is stored."""
    return hashlib.sha256(value.encode()).hexdigest()


def hostname_of(host: str | None) -> str:
    """A Host / X-Forwarded-Host value without port, lower-cased; "" if it isn't a plain host name."""
    value = (host or "").strip().lower().rstrip(".")
    if value.count(":") == 1:
        value, _, port = value.partition(":")
        if not port.isdigit():
            return ""
    return value if HOSTNAME.fullmatch(value) else ""


def _under(path: str, prefix: str) -> bool:
    """`path` is `prefix` or below it, on a path-segment boundary (`/app` matches `/app/x`, not `/apple`)."""
    base = prefix.rstrip("/")
    return base == "" or path == base or path.startswith(base + "/")


def validate_return_path(app: ProtectedApp, rt: Any) -> str:
    """The path to return to after sign-in, or "/" when `rt` is not acceptable: it must be a relative path
    (leading "/", not "//", no backslash, no control characters, no "." or ".." segment, not encoded
    twice, at most 2000 characters), not under /_guest_auth/ and under one of the application's return
    prefixes. The raw and the percent-decoded form are both checked, so nothing can normalise into
    /_guest_auth/. The result is pure ASCII: other characters are percent-encoded (UTF-8), so it always
    fits in a Location header."""
    if not isinstance(rt, str) or len(rt) > RETURN_PATH_MAX:
        return "/"
    parts = clean_path(rt)
    if parts is None:
        return "/"
    path, decoded = parts
    for candidate in (path, decoded):
        if _under(candidate.lower(), CALLBACK_PREFIX):
            return "/"
    if not any(_under(path, p) and _under(decoded, p) for p in app.return_prefixes):
        return "/"
    encoded = ascii_path(rt)
    return encoded if len(encoded) <= RETURN_PATH_MAX else "/"


class ProtectedAppService:
    def __init__(self, bus: EventBus, settings: Settings):
        self.bus = bus
        self.st = settings

    # ------------------------------------------------------- validation
    def _guest_networks(self):
        return self.st.forward_auth_untrusted

    def _parse_networks(self, value: str) -> list:
        return [ipaddress.ip_network(p.strip(), strict=False) for p in value.replace("\n", ",").split(",") if p.strip()]

    def _clean(self, fields: dict[str, Any], current: ProtectedApp | None) -> dict[str, Any]:
        """Validate and normalize application fields. Raises AppConfigError for the first bad one."""
        out: dict[str, Any] = {}
        if "app_id" in fields:
            app_id = str(fields["app_id"] or "").strip()
            if not SLUG.fullmatch(app_id):
                raise AppConfigError("app_id", "lower-case letters, digits and '-', starting with a letter or digit")
            out["app_id"] = app_id
        for name, limit in (("name", 80), ("description", 300), ("icon", 16)):
            if name in fields:
                text = " ".join(str(fields[name] or "").split())
                if has_control(text) or len(text) > limit:
                    raise AppConfigError(name, f"at most {limit} printable characters")
                out[name] = text
        if "hostname" in fields:
            raw = str(fields["hostname"] or "").strip().lower().rstrip(".")
            if not HOSTNAME.fullmatch(raw):
                raise AppConfigError("hostname", "a host name such as app.home.example, without scheme or port")
            reserved = {hostname_of(urlsplit(u.strip()).netloc) for u in (self.st.public_guest_url, self.st.public_admin_url)}
            if raw in reserved:
                raise AppConfigError("hostname", "the portal's own guest or admin host can't be an application")
            out["hostname"] = raw
        if "policy" in fields:
            try:
                out["policy"] = AppPolicy(fields["policy"]).value
            except ValueError as exc:
                raise AppConfigError("policy", "standard, elevated or verified_elevated") from exc
        if "audience" in fields:
            try:
                out["audience"] = AppAudience(fields["audience"]).value
            except ValueError as exc:
                raise AppConfigError("audience", "all or selected") from exc
        if "enabled" in fields:
            out["enabled"] = bool(fields["enabled"])
        if "return_prefixes" in fields:
            out["return_prefixes_json"] = json.dumps(self._prefixes(fields["return_prefixes"]))
        for name in ("session_absolute_seconds", "session_idle_seconds", "reauth_seconds"):
            if name in fields:
                try:
                    out[name] = int(fields[name])
                except (TypeError, ValueError) as exc:
                    raise AppConfigError(name, "a whole number of seconds") from exc
        # create_app always passes both lifetimes, so `current` is only needed for an update.
        absolute = out.get("session_absolute_seconds", getattr(current, "session_absolute_seconds", 0))
        idle = out.get("session_idle_seconds", getattr(current, "session_idle_seconds", 0))
        reauth = out.get("reauth_seconds", getattr(current, "reauth_seconds", 0))
        if not IDLE_MIN_SECONDS <= absolute <= SESSION_MAX_SECONDS:
            raise AppConfigError("session_absolute_seconds", f"between {IDLE_MIN_SECONDS} and {SESSION_MAX_SECONDS}")
        if not IDLE_MIN_SECONDS <= idle <= absolute:
            raise AppConfigError("session_idle_seconds", f"at least {IDLE_MIN_SECONDS} and at most the absolute lifetime")
        if reauth != 0 and not REAUTH_MIN_SECONDS <= reauth <= absolute:
            raise AppConfigError("reauth_seconds", f"0 (off), or {REAUTH_MIN_SECONDS} up to the absolute lifetime")
        if "allowed_networks" in fields:
            out["allowed_networks"] = self._networks_value(str(fields["allowed_networks"] or ""))
        return out

    @staticmethod
    def _prefixes(value: Any) -> list[str]:
        items = [value] if isinstance(value, str) else list(value or [])
        prefixes: list[str] = []
        for item in items:
            for p in str(item).replace("\n", ",").split(","):
                p = p.strip()
                if not p:
                    continue
                if (
                    len(p) > PREFIX_MAX
                    or bad_path(p)
                    or bad_path(unquote(p))
                    or dot_segment(p)
                    or dot_segment(unquote(p))
                    or _under(p.lower(), CALLBACK_PREFIX)
                ):
                    raise AppConfigError("return_prefixes", "paths starting with '/', not '//' and not under /_guest_auth/")
                if p not in prefixes:
                    prefixes.append(p)
        return prefixes or ["/"]

    def _networks_value(self, value: str) -> str:
        """Normalized CIDR list; each must lie inside the guest networks (FORWARD_AUTH_UNTRUSTED_NETWORKS)."""
        try:
            networks = self._parse_networks(value)
        except ValueError as exc:
            raise AppConfigError("allowed_networks", "comma-separated CIDRs such as 10.0.20.0/24") from exc
        guest = self._guest_networks()
        for net in networks:
            if not any(net.version == g.version and net.subnet_of(g) for g in guest):
                raise AppConfigError("allowed_networks", f"{net} is not inside the guest networks")
        return ",".join(str(n) for n in networks)

    # ------------------------------------------------------ applications
    def get_app(self, session: Session, app_id: str) -> ProtectedApp | None:
        return session.get(ProtectedApp, app_id, populate_existing=True)

    def list_apps(self, session: Session) -> list[ProtectedApp]:
        return list(session.exec(select(ProtectedApp).order_by(col(ProtectedApp.app_id))).all())

    def app_for_host(self, session: Session, host: str) -> ProtectedApp | None:
        """The enabled verified_elevated application served on `host` (a Host header value), if any."""
        name = hostname_of(host)
        if not name:
            return None
        app = session.exec(
            select(ProtectedApp).where(ProtectedApp.hostname == name).execution_options(populate_existing=True)
        ).first()
        return app if app is not None and app.enabled and app.policy == AppPolicy.verified_elevated.value else None

    def create_app(self, session: Session, *, actor: str, **fields: Any) -> ProtectedApp:
        fields.setdefault("session_absolute_seconds", self.st.app_session_absolute_seconds)
        fields.setdefault("session_idle_seconds", self.st.app_session_idle_seconds)
        fields.setdefault("return_prefixes", ["/"])
        if "app_id" not in fields or "hostname" not in fields:
            raise AppConfigError("app_id" if "app_id" not in fields else "hostname", "required")
        values = self._clean(fields, None)
        values.setdefault("name", values["app_id"])
        with immediate(session):
            if session.get(ProtectedApp, values["app_id"]) is not None:
                raise AppConfigError("app_id", "already in use")
            self._hostname_free(session, values["hostname"], None)
            now = utcnow()
            app = ProtectedApp(**values, created_at=now, updated_at=now)
            session.add(app)
            session.flush()
            audit(session, "app_created", actor=actor, target=app.app_id, detail=self._audit_view(app), commit=False)
        return self.get_app(session, values["app_id"])

    @staticmethod
    def _hostname_free(session: Session, hostname: str, app_id: str | None) -> None:
        other = session.exec(select(ProtectedApp.app_id).where(ProtectedApp.hostname == hostname)).first()
        if other is not None and other != app_id:
            raise AppConfigError("hostname", "already used by another application")

    @staticmethod
    def _audit_view(app: ProtectedApp) -> dict:
        return {
            "hostname": app.hostname,
            "policy": app.policy,
            "enabled": app.enabled,
            "audience": app.audience,
            "allowed_networks": app.allowed_networks,
            "return_prefixes": app.return_prefixes,
            "session_absolute_seconds": app.session_absolute_seconds,
            "session_idle_seconds": app.session_idle_seconds,
            "reauth_seconds": app.reauth_seconds,
        }

    def update_app(self, session: Session, app_id: str, *, actor: str, **fields: Any) -> ProtectedApp:
        """Change an application. Disabling it, or changing its policy, hostname or audience, ends every
        session (generation + 1), so switching the audience away and back can't revive an old session."""
        with immediate(session):
            app = self.get_app(session, app_id)
            if app is None:
                raise AppConfigError("app_id", "no such application")
            values = self._clean(fields, app)
            if "hostname" in values:
                self._hostname_free(session, values["hostname"], app_id)
            before = self._audit_view(app)
            bump = (
                (values.get("enabled", app.enabled) is False and app.enabled)
                or values.get("policy", app.policy) != app.policy
                or values.get("hostname", app.hostname) != app.hostname
                or values.get("audience", app.audience) != app.audience
            )
            session.execute(
                update(ProtectedApp)
                .where(col(ProtectedApp.app_id) == app_id)
                .values(
                    **values,
                    updated_at=utcnow(),
                    generation=ProtectedApp.generation + (1 if bump else 0),
                )
            )
            after = self._audit_view(self.get_app(session, app_id))
            changed = {k: [before[k], after[k]] for k in after if before[k] != after[k]}
            audit(
                session,
                "app_updated",
                actor=actor,
                target=app_id,
                detail={"changed": changed, "sessions_ended": bump},
                commit=False,
            )
        return self.get_app(session, app_id)

    def delete_app(self, session: Session, app_id: str, *, actor: str) -> bool:
        """Delete an application with its grants, transactions and sessions."""
        with immediate(session):
            app = self.get_app(session, app_id)
            if app is None:
                return False
            self._revoke(session, col(AppSession.app_id) == app_id, reason="app_deleted", actor=actor)
            session.execute(delete(AppSession).where(col(AppSession.app_id) == app_id))
            session.execute(delete(AuthTransaction).where(col(AuthTransaction.app_id) == app_id))
            session.execute(delete(AppGrant).where(col(AppGrant.app_id) == app_id))
            session.execute(delete(ProtectedApp).where(col(ProtectedApp.app_id) == app_id))
            audit(session, "app_deleted", actor=actor, target=app_id, detail={"hostname": app.hostname}, commit=False)
        publish_deferred(self.bus, session)
        return True

    def bump_app_generation(self, session: Session, app_id: str, *, actor: str, reason: str = "revoke_all") -> int:
        """End every session of the application at once ("revoke all sessions"). Returns the new
        generation. The session rows are marked revoked as well."""
        with immediate(session):
            res = session.execute(
                update(ProtectedApp)
                .where(col(ProtectedApp.app_id) == app_id)
                .values(generation=ProtectedApp.generation + 1, updated_at=utcnow())
            )
            if res.rowcount != 1:
                raise AppConfigError("app_id", "no such application")
            self._revoke(session, col(AppSession.app_id) == app_id, reason=reason, actor=actor)
            generation = self.get_app(session, app_id).generation
            audit(
                session,
                "app_updated",
                actor=actor,
                target=app_id,
                detail={"sessions_ended": True, "reason": reason},
                commit=False,
            )
        publish_deferred(self.bus, session)
        return generation

    # ------------------------------------------------------------ grants
    def has_grant(self, session: Session, app_id: str, person_uid: str) -> bool:
        return (
            session.exec(select(AppGrant.id).where(AppGrant.app_id == app_id, AppGrant.person_uid == person_uid)).first()
            is not None
        )

    def in_audience(self, session: Session, app: ProtectedApp, person_uid: str) -> bool:
        if app.audience == AppAudience.all.value:
            return True
        return app.audience == AppAudience.selected.value and self.has_grant(session, app.app_id, person_uid)

    def add_grant(self, session: Session, app_id: str, person_uid: str, *, actor: str) -> bool:
        with immediate(session):
            if self.get_app(session, app_id) is None or session.get(Person, person_uid) is None:
                raise AppConfigError("person_uid", "no such application or person")
            if self.has_grant(session, app_id, person_uid):
                return False
            session.add(AppGrant(app_id=app_id, person_uid=person_uid, granted_by=actor))
            session.flush()
            audit(session, "app_grant_added", actor=actor, target=app_id, detail={"person_uid": person_uid}, commit=False)
        return True

    def remove_grant(self, session: Session, app_id: str, person_uid: str, *, actor: str) -> bool:
        """Remove a grant; the person's sessions for the application are revoked in the same transaction."""
        with immediate(session):
            res = session.execute(delete(AppGrant).where(col(AppGrant.app_id) == app_id, col(AppGrant.person_uid) == person_uid))
            if res.rowcount != 1:
                return False
            self._revoke(
                session,
                col(AppSession.app_id) == app_id,
                col(AppSession.person_uid) == person_uid,
                reason="grant_removed",
                actor=actor,
            )
            audit(session, "app_grant_removed", actor=actor, target=app_id, detail={"person_uid": person_uid}, commit=False)
        publish_deferred(self.bus, session)
        return True

    # ---------------------------------------------------------- networks
    def in_app_networks(self, app: ProtectedApp, ip: str) -> bool:
        """The client is in the guest networks and, when the application lists networks, in one of them.
        An entry that no longer parses denies."""
        if not _in_any(ip, self._guest_networks()):
            return False
        if not app.allowed_networks.strip():
            return True
        try:
            networks = self._parse_networks(app.allowed_networks)
        except ValueError:
            return False
        return _in_any(ip, networks)

    def app_networks_allow(self, app: ProtectedApp, ip: str) -> bool:
        """For standard/elevated applications: only applications that list networks restrict the client."""
        if not app.allowed_networks.strip():
            return True
        try:
            return _in_any(ip, self._parse_networks(app.allowed_networks))
        except ValueError:
            return False

    # ------------------------------------------------------ transactions
    def start_retry_after(self, session: Session, ip: str, now: datetime | None = None) -> int:
        """Seconds until this client address may start another sign-in; 0 = now."""
        now = now or utcnow()
        times = session.exec(
            select(AuthTransaction.created_at)
            .where(AuthTransaction.client_ip == ip, AuthTransaction.created_at > now - START_WINDOW)
            .order_by(col(AuthTransaction.created_at))
        ).all()
        if len(times) < START_MAX:
            return 0
        return max(1, int((times[-START_MAX] + START_WINDOW - now).total_seconds() + 0.999))

    def start_transaction(
        self,
        session: Session,
        app: ProtectedApp,
        *,
        return_to: str,
        person_uid: str,
        ip: str,
        now: datetime | None = None,
    ) -> tuple[AuthTransaction, str]:
        """A new sign-in transaction for `app`, started by `person_uid`'s device. Returns it and the state
        value for the browser's state cookie (only its hash is stored)."""
        now = now or utcnow()
        state = secrets.token_urlsafe(32)
        tx = AuthTransaction(
            id=secrets.token_urlsafe(32),
            app_id=app.app_id,
            binding=digest(state),
            return_to=validate_return_path(app, return_to),
            start_person_uid=person_uid,
            client_ip=ip,
            created_at=now,
            expires_at=now + timedelta(seconds=self.st.auth_transaction_seconds),
        )
        session.add(tx)
        session.commit()
        return tx, state

    def open_transaction(self, session: Session, tx_id: str | None, now: datetime | None = None) -> AuthTransaction | None:
        """A `started`, unexpired transaction, or None."""
        now = now or utcnow()
        if not tx_id or not isinstance(tx_id, str) or len(tx_id) > TOKEN_MAX:
            return None
        tx = session.get(AuthTransaction, tx_id, populate_existing=True)
        if tx is None or tx.status != TransactionStatus.started.value or tx.expires_at <= now:
            return None
        return tx

    def stamp_authenticated(
        self,
        session: Session,
        tx_id: str,
        *,
        person_uid: str,
        credential_pk: str,
        generation: int,
        mac: str,
        now: datetime,
    ) -> bool:
        """started -> authenticated for the person who started it. Runs in the caller's transaction."""
        res = session.execute(
            update(AuthTransaction)
            .where(
                col(AuthTransaction.id) == tx_id,
                col(AuthTransaction.status) == TransactionStatus.started.value,
                col(AuthTransaction.expires_at) > now,
                col(AuthTransaction.code_hash).is_(None),
                col(AuthTransaction.start_person_uid) == person_uid,
            )
            .values(
                status=TransactionStatus.authenticated.value,
                person_uid=person_uid,
                credential_pk=credential_pk,
                generation=generation,
                mac=mac,
                authenticated_at=now,
            )
        )
        return res.rowcount == 1

    def mint_code(self, session: Session, tx_id: str, *, now: datetime) -> str | None:
        """The transaction's one authorization code (None if it already has one or isn't authenticated).
        Only its hash is stored. Runs in the caller's transaction."""
        code = secrets.token_urlsafe(32)
        res = session.execute(
            update(AuthTransaction)
            .where(
                col(AuthTransaction.id) == tx_id,
                col(AuthTransaction.status) == TransactionStatus.authenticated.value,
                col(AuthTransaction.code_hash).is_(None),
            )
            .values(code_hash=digest(code), code_expires_at=now + timedelta(seconds=self.st.auth_code_seconds))
        )
        return code if res.rowcount == 1 else None

    def authenticate(
        self,
        session: Session,
        tx_id: str,
        *,
        app: ProtectedApp,
        person_uid: str,
        credential_pk: str,
        mac: str,
        now: datetime | None = None,
    ) -> str:
        """After a verified passkey assertion: recheck the application, the audience, the device and the
        credential under the write lock, stamp the transaction and mint its code. Returns the code."""
        now = now or utcnow()
        with immediate(session):
            current = self.get_app(session, app.app_id)
            tx = session.get(AuthTransaction, tx_id, populate_existing=True)
            if (
                current is None
                or not current.enabled
                or current.policy != AppPolicy.verified_elevated.value
                or tx is None
                or tx.app_id != current.app_id
            ):
                raise SignInError("app_unavailable")
            self._recheck_person(session, current, person_uid=person_uid, mac=mac)
            cred = session.get(PasskeyCredential, credential_pk, populate_existing=True)
            ident = session.get(PasskeyIdentity, person_uid, populate_existing=True)
            if cred is None or cred.person_uid != person_uid or cred.status != PasskeyStatus.approved.value:
                raise SignInError("credential_invalid")
            if ident is None or cred.generation != ident.generation:
                raise SignInError("credential_invalid")
            if not self.stamp_authenticated(
                session,
                tx_id,
                person_uid=person_uid,
                credential_pk=credential_pk,
                generation=ident.generation,
                mac=mac,
                now=now,
            ):
                raise SignInError("transaction_invalid")
            code = self.mint_code(session, tx_id, now=now)
        return code

    def _recheck_person(self, session: Session, app: ProtectedApp, *, person_uid: str, mac: str) -> None:
        """The device is still registered to `person_uid`, who is still elevated and in the audience."""
        decision = decide(session, mac, AccessLevel.elevated)
        device = session.exec(select(Device).where(Device.mac == mac).execution_options(populate_existing=True)).first()
        if not decision.allowed or device is None or device.person_uid != person_uid:
            raise SignInError("device_not_eligible")
        if not self.in_audience(session, app, person_uid):
            raise SignInError("not_in_audience")

    def cancel_transaction(self, session: Session, tx_id: str | None) -> bool:
        """started or authenticated -> cancelled (a failed callback, or a route that gives up)."""
        if not tx_id or not isinstance(tx_id, str):
            return False
        res = session.execute(
            update(AuthTransaction)
            .where(col(AuthTransaction.id) == tx_id, col(AuthTransaction.status).in_(OPEN))
            .values(status=TransactionStatus.cancelled.value)
        )
        session.commit()
        return res.rowcount == 1

    def redeem_code(self, session: Session, app: ProtectedApp, tx_id: str, code: str, *, now: datetime) -> bool:
        """authenticated -> completed, consuming the code: one conditional UPDATE, so a code works once.
        Runs in the caller's transaction."""
        res = session.execute(
            update(AuthTransaction)
            .where(
                col(AuthTransaction.id) == tx_id,
                col(AuthTransaction.app_id) == app.app_id,
                col(AuthTransaction.status) == TransactionStatus.authenticated.value,
                col(AuthTransaction.code_hash) == digest(code),
                col(AuthTransaction.code_consumed_at).is_(None),
                col(AuthTransaction.code_expires_at) > now,
                col(AuthTransaction.expires_at) > now,
            )
            .values(code_consumed_at=now, status=TransactionStatus.completed.value)
        )
        return res.rowcount == 1

    def create_session(
        self,
        session: Session,
        app: ProtectedApp,
        tx: AuthTransaction,
        *,
        ip: str,
        mac: str,
        user_agent: str | None,
        now: datetime,
    ) -> tuple[AppSession, str]:
        """A new application session for the transaction's person. Returns it and the cookie value (only
        its hash is stored). Runs in the caller's transaction."""
        token = secrets.token_urlsafe(32)
        row = AppSession(
            token_hash=digest(token),
            app_id=app.app_id,
            app_generation=app.generation,
            person_uid=tx.person_uid,
            generation=tx.generation,
            credential_pk=tx.credential_pk,
            created_at=now,
            authenticated_at=tx.authenticated_at or now,
            last_seen_at=now,
            expires_at=now + timedelta(seconds=app.session_absolute_seconds),
            created_ip=ip,
            created_mac=mac,
            user_agent=(user_agent or "")[:300],
        )
        session.add(row)
        session.flush()
        audit(
            session,
            "app_session_started",
            actor="guest",
            target=row.id,
            detail={"app_id": app.app_id, "person_uid": tx.person_uid, "credential": tx.credential_pk, "ip": ip, "mac": mac},
            commit=False,
        )
        defer(session, "app_session_started", self._event(session, row.id, app.app_id, tx.person_uid, "signed_in"))
        return row, token

    def complete_sign_in(
        self,
        session: Session,
        app: ProtectedApp,
        *,
        tx_id: str | None,
        code: str | None,
        state: str | None,
        person_uid: str | None,
        mac: str | None,
        ip: str,
        user_agent: str | None,
        presented_token: str | None = None,
        now: datetime | None = None,
        respond: Callable[[str, str], Any] | None = None,
    ) -> SignedIn:
        """The callback: the transaction belongs to this application and is authenticated, the state cookie
        matches, the code is consumed, and the caller's device still belongs to the transaction's person,
        who is still elevated and in the audience, with the same identity generation and a still-approved
        credential. A still-valid session presented for this application is revoked (rotation). One write
        transaction. On any failure the transaction is cancelled and SignInError raised.

        `respond(return_to, token)` builds the caller's answer inside the same transaction, so a failure
        to build it rolls back the session too (no live session without a cookie to carry it)."""
        now = now or utcnow()
        try:
            if not (tx_id and code and state and person_uid and mac) or max(len(tx_id), len(code), len(state)) > TOKEN_MAX:
                raise SignInError("missing_parameter")
            with immediate(session):
                tx = session.get(AuthTransaction, tx_id, populate_existing=True)
                if tx is None or tx.app_id != app.app_id or tx.status != TransactionStatus.authenticated.value:
                    raise SignInError("transaction_invalid")
                if tx.expires_at <= now:
                    raise SignInError("transaction_expired")
                if not hmac.compare_digest(tx.binding, digest(state)):
                    raise SignInError("state_mismatch")
                if not self.redeem_code(session, app, tx_id, code, now=now):
                    raise SignInError("code_invalid")
                if tx.person_uid != person_uid:
                    raise SignInError("person_mismatch")
                current = self.get_app(session, app.app_id)
                if not current.enabled or current.policy != AppPolicy.verified_elevated.value:
                    raise SignInError("app_unavailable")
                self._recheck_person(session, current, person_uid=person_uid, mac=mac)
                ident = session.get(PasskeyIdentity, person_uid, populate_existing=True)
                cred = session.get(PasskeyCredential, tx.credential_pk, populate_existing=True)
                if ident is None or ident.generation != tx.generation:
                    raise SignInError("generation_changed")
                if cred is None or cred.status != PasskeyStatus.approved.value or cred.person_uid != person_uid:
                    raise SignInError("credential_invalid")
                if presented_token and len(presented_token) <= TOKEN_MAX:
                    self._revoke(
                        session,
                        col(AppSession.token_hash) == digest(presented_token),
                        col(AppSession.app_id) == app.app_id,
                        reason="rotated",
                        actor="guest",
                    )
                row, token = self.create_session(session, current, tx, ip=ip, mac=mac, user_agent=user_agent, now=now)
                response = respond(tx.return_to, token) if respond else None
        except SignInError as exc:
            self.cancel_transaction(session, tx_id)
            log.info("sign-in to %s refused: %s", app.app_id, exc.reason)
            raise
        publish_deferred(self.bus, session)
        return SignedIn(row, token, tx.return_to, response)

    # ---------------------------------------------------------- sessions
    def check_session(
        self, session: Session, app: ProtectedApp, token: str | None, *, person_uid: str, now: datetime | None = None
    ) -> SessionCheck:
        """Design 5.4 step 7: the cookie's session is for this application and generation, owned by the
        device's person under the current identity generation, not revoked, within its absolute and idle
        lifetime, its credential still approved, and (with re-auth on) its passkey ceremony recent."""
        now = now or utcnow()
        if not token or len(token) > TOKEN_MAX:
            return SessionCheck(False, "no_session")
        row = session.exec(
            select(AppSession).where(AppSession.token_hash == digest(token)).execution_options(populate_existing=True)
        ).first()
        if row is None:
            return SessionCheck(False, "unknown_session")
        ident = session.get(PasskeyIdentity, row.person_uid, populate_existing=True)
        cred = session.get(PasskeyCredential, row.credential_pk, populate_existing=True)
        checks = (
            (row.app_id == app.app_id, "other_app"),
            (row.app_generation == app.generation, "app_generation"),
            (row.person_uid == person_uid, "other_person"),
            (ident is not None and row.generation == ident.generation, "identity_generation"),
            (row.revoked_at is None, "revoked"),
            (now < row.expires_at, "expired"),
            (now - row.last_seen_at < timedelta(seconds=app.session_idle_seconds), "idle"),
            (cred is not None and cred.status == PasskeyStatus.approved.value, "credential_not_approved"),
            (app.reauth_seconds == 0 or now - row.authenticated_at < timedelta(seconds=app.reauth_seconds), "reauth"),
        )
        for ok, reason in checks:
            if not ok:
                return SessionCheck(False, reason, row)
        return SessionCheck(True, "ok", row)

    def touch(self, session: Session, app: ProtectedApp, row: AppSession, now: datetime | None = None) -> bool:
        """Record use (`last_seen_at`) at most once a minute, or every half idle lifetime if that is shorter."""
        now = now or utcnow()
        interval = min(TOUCH_INTERVAL, timedelta(seconds=app.session_idle_seconds / 2))
        res = session.execute(
            update(AppSession)
            .where(
                col(AppSession.id) == row.id,
                col(AppSession.revoked_at).is_(None),
                col(AppSession.last_seen_at) <= now - interval,
            )
            .values(last_seen_at=now)
        )
        session.commit()
        return res.rowcount == 1

    def _event(self, session: Session, session_id: str, app_id: str, person_uid: str, reason: str) -> dict:
        person = session.get(Person, person_uid)
        return {
            "id": session_id,
            "app_id": app_id,
            "person_uid": person_uid,
            "person_name": person.display_name if person else "",
            "reason": reason,
        }

    def _revoke(self, session: Session, *where, reason: str, actor: str) -> list[str]:
        """Revoke every live session matching `where`: one conditional UPDATE ... RETURNING. Audits and
        queues an event per session; runs in the caller's transaction (the caller publishes)."""
        now = utcnow()
        res = session.execute(
            update(AppSession)
            .where(col(AppSession.revoked_at).is_(None), *where)
            .values(revoked_at=now, revoke_reason=reason)
            .returning(col(AppSession.id), col(AppSession.app_id), col(AppSession.person_uid))
        )
        rows = list(res.all())
        for session_id, app_id, person_uid in rows:
            audit(
                session,
                "app_session_revoked",
                actor=actor,
                target=session_id,
                detail={"app_id": app_id, "person_uid": person_uid, "reason": reason},
                commit=False,
            )
            defer(session, "app_session_revoked", self._event(session, session_id, app_id, person_uid, reason))
        return [r[0] for r in rows]

    def revoke_session(self, session: Session, session_id: str, *, actor: str, reason: str = "revoked") -> bool:
        """Revoke one session by its handle (admin)."""
        with immediate(session):
            done = self._revoke(session, col(AppSession.id) == session_id, reason=reason, actor=actor)
        publish_deferred(self.bus, session)
        return bool(done)

    def revoke_token(self, session: Session, app: ProtectedApp, token: str | None, *, reason: str = "signed_out") -> bool:
        """Revoke the session whose cookie is `token`, for this application only (sign-out)."""
        if not token or len(token) > TOKEN_MAX:
            return False
        with immediate(session):
            done = self._revoke(
                session,
                col(AppSession.token_hash) == digest(token),
                col(AppSession.app_id) == app.app_id,
                reason=reason,
                actor="guest",
            )
        publish_deferred(self.bus, session)
        return bool(done)

    def revoke_sessions(
        self,
        session: Session,
        *,
        actor: str,
        reason: str,
        person_uid: str | None = None,
        app_id: str | None = None,
        credential_pk: str | None = None,
        mac: str | None = None,
    ) -> list[str]:
        """Revoke every live session matching all the given filters (at least one is required)."""
        where = [
            column == value
            for column, value in (
                (col(AppSession.person_uid), person_uid),
                (col(AppSession.app_id), app_id),
                (col(AppSession.credential_pk), credential_pk),
                (col(AppSession.created_mac), mac),
            )
            if value is not None
        ]
        if not where:
            raise ValueError("revoke_sessions needs a filter")
        with immediate(session):
            done = self._revoke(session, *where, reason=reason, actor=actor)
        publish_deferred(self.bus, session)
        return done

    def sessions(self, session: Session, *, person_uid: str | None = None, app_id: str | None = None) -> list[AppSession]:
        """Sessions not revoked and not past their absolute expiry, newest first (admin lists)."""
        stmt = select(AppSession).where(col(AppSession.revoked_at).is_(None), col(AppSession.expires_at) > utcnow())
        if person_uid is not None:
            stmt = stmt.where(AppSession.person_uid == person_uid)
        if app_id is not None:
            stmt = stmt.where(AppSession.app_id == app_id)
        return list(session.exec(stmt.order_by(col(AppSession.created_at).desc())).all())

    # -------------------------------------------------------- lifecycle
    def _cancel_person_transactions(self, session: Session, person_uid: str) -> None:
        session.execute(
            update(AuthTransaction)
            .where(
                col(AuthTransaction.status).in_(OPEN),
                or_(col(AuthTransaction.person_uid) == person_uid, col(AuthTransaction.start_person_uid) == person_uid),
            )
            .values(status=TransactionStatus.cancelled.value)
        )

    def on_sessions_revoke(self, session: Session, person_uid: str, *, credential_pk: str | None, reason: str) -> None:
        """The PasskeyService hook (credential revoked, reset, person disqualified or removed). Runs inside
        the caller's write transaction and does not commit; events are published by the caller."""
        if credential_pk is not None:
            self._revoke(session, col(AppSession.credential_pk) == credential_pk, reason=reason, actor=SYSTEM)
            session.execute(
                update(AuthTransaction)
                .where(col(AuthTransaction.status).in_(OPEN), col(AuthTransaction.credential_pk) == credential_pk)
                .values(status=TransactionStatus.cancelled.value)
            )
            return
        self._revoke(session, col(AppSession.person_uid) == person_uid, reason=reason, actor=SYSTEM)
        # started and authenticated: a code minted before a reset can no longer be redeemed.
        self._cancel_person_transactions(session, person_uid)

    def revoke_for_mac(self, session: Session, mac: str) -> None:
        """A device was revoked, blocked, removed or given to another person: the sessions created from it
        end. Runs in the caller's transaction and does not commit."""
        self._revoke(session, col(AppSession.created_mac) == mac, reason="device_changed", actor=SYSTEM)
        session.execute(
            update(AuthTransaction)
            .where(col(AuthTransaction.status).in_(OPEN), col(AuthTransaction.mac) == mac)
            .values(status=TransactionStatus.cancelled.value)
        )

    def purge_person(self, session: Session, person_uid: str) -> None:
        """Delete the person's sessions, transactions and grants (person removal). Runs in the caller's
        write transaction before the passkey rows are deleted, and does not commit."""
        self._revoke(session, col(AppSession.person_uid) == person_uid, reason="person_removed", actor=SYSTEM)
        session.execute(delete(AppSession).where(col(AppSession.person_uid) == person_uid))
        session.execute(
            delete(AuthTransaction).where(
                or_(col(AuthTransaction.person_uid) == person_uid, col(AuthTransaction.start_person_uid) == person_uid)
            )
        )
        session.execute(delete(AppGrant).where(col(AppGrant.person_uid) == person_uid))

    def cleanup(self, session: Session, now: datetime | None = None) -> dict[str, int]:
        """Delete transactions that expired, and sessions that expired or were revoked, more than a day ago."""
        now = now or utcnow()
        cutoff = now - RETENTION
        txs = session.execute(delete(AuthTransaction).where(col(AuthTransaction.expires_at) < cutoff)).rowcount
        sessions = session.execute(
            delete(AppSession).where(or_(col(AppSession.expires_at) < cutoff, col(AppSession.revoked_at) < cutoff))
        ).rowcount
        session.commit()
        return {"transactions": txs, "sessions": sessions}
