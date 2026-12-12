"""Database models. All timestamps are timezone-aware UTC."""

from __future__ import annotations

import json
import uuid
from datetime import UTC, datetime
from enum import Enum

from sqlalchemy import UniqueConstraint
from sqlmodel import Field, SQLModel


def utcnow() -> datetime:
    return datetime.now(UTC)


def iso(value: datetime | None) -> str | None:
    """ISO-8601 UTC with a trailing Z."""
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=UTC)
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


class DeviceType(str, Enum):
    phone = "phone"  # the one device per person that drives home/away
    other = "other"


class AccessLevel(str, Enum):
    """What a person's devices may reach through Traefik ForwardAuth. Ordered: each level includes the ones
    before it. Not an admin role: it grants no rights in the portal, OPNsense or any application."""

    standard = "standard"
    elevated = "elevated"

    @property
    def rank(self) -> int:
        return list(AccessLevel).index(self)

    def satisfies(self, required: AccessLevel) -> bool:
        return self.rank >= required.rank


def access_level_of(value: str | None) -> AccessLevel:
    """Stored value -> AccessLevel. Anything unknown counts as standard, never as more."""
    try:
        return AccessLevel(value)
    except ValueError:
        return AccessLevel.standard


class ApprovalStatus(str, Enum):
    pending = "pending"
    approved = "approved"
    approved_no_save = "approved_no_save"
    denied = "denied"
    expired = "expired"


class ApprovalKind(str, Enum):
    birthday = "birthday"  # the number is in your contacts, but none of them has a birthday
    new_contact = "new_contact"  # the number isn't in your contacts; approving adds it


class DecidedBy(str, Enum):
    admin_ui = "admin_ui"
    home_assistant = "home_assistant"
    system = "system"
    auto_approve = "auto_approve"


class Person(SQLModel, table=True):
    contact_uid: str = Field(primary_key=True)
    display_name: str = ""
    phones_json: str = "[]"
    email: str | None = None
    blocked: bool = False
    blocked_at: datetime | None = None
    # Changed only by an administrator (dashboard or an access-admin API token); sign-in, contact sync and
    # reconciliation never touch it. A person deleted and recreated starts at standard again.
    access_level: str = AccessLevel.standard.value
    home: bool = False
    home_changed_at: datetime | None = None
    created_at: datetime = Field(default_factory=utcnow)

    @property
    def phones(self) -> list[str]:
        return json.loads(self.phones_json or "[]")


class Device(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    mac: str = Field(index=True, unique=True)
    person_uid: str | None = Field(default=None, index=True, foreign_key="person.contact_uid")
    type: str = DeviceType.other.value
    nickname: str | None = None
    hostname: str | None = None
    user_agent: str | None = None
    first_seen: datetime = Field(default_factory=utcnow)
    last_seen: datetime | None = None
    current_ip: str | None = None
    online: bool = False
    blocked: bool = False
    revoked: bool = False
    revoked_at: datetime | None = None
    revoke_reason: str | None = None

    @property
    def label(self) -> str:
        return self.nickname or self.hostname or self.type.capitalize()


class ApprovalRequest(SQLModel, table=True):
    __tablename__ = "approval_requests"

    id: str = Field(default_factory=lambda: uuid.uuid4().hex, primary_key=True)
    kind: str = ApprovalKind.birthday.value
    contact_uids_json: str = "[]"  # empty for new_contact
    contact_name: str = ""  # new_contact: "First Last" as the guest typed it
    entered_birthday: str = ""  # YYYY-MM-DD
    entered_phone: str | None = None  # E.164; set for new_contact
    entered_first_name: str | None = None
    entered_last_name: str | None = None
    client_ip: str = ""
    mac: str = Field(index=True)
    user_agent: str | None = None
    created_at: datetime = Field(default_factory=utcnow)
    expires_at: datetime
    status: str = Field(default=ApprovalStatus.pending.value, index=True)
    decided_by: str | None = None
    decided_at: datetime | None = None
    chosen_contact_uid: str | None = None
    note: str | None = None
    error: str | None = None

    @property
    def contact_uids(self) -> list[str]:
        return json.loads(self.contact_uids_json or "[]")


class Setting(SQLModel, table=True):
    """Small key/value store for settings changed at runtime from the admin page (e.g. auto-approve)."""

    key: str = Field(primary_key=True)
    value: str = ""


class LoginAttempt(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    at: datetime = Field(default_factory=utcnow, index=True)
    ip: str | None = Field(default=None, index=True)
    mac: str | None = Field(default=None, index=True)
    success: bool = False
    reason: str = ""


class Event(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    at: datetime = Field(default_factory=utcnow, index=True)
    type: str
    payload_json: str = "{}"

    def as_dict(self) -> dict:
        return {"id": self.id, "type": self.type, "at": iso(self.at), "data": json.loads(self.payload_json)}


class AuditLog(SQLModel, table=True):
    id: int | None = Field(default=None, primary_key=True)
    at: datetime = Field(default_factory=utcnow, index=True)
    actor: str = "system"
    action: str
    target: str | None = None
    detail_json: str = "{}"
    needs_review: bool = False
    # Error diagnostics: when an error stopped needing attention, and why: RECOVERED when the
    # background worker that failed later succeeded, else the admin who marked it reviewed.
    resolved_at: datetime | None = None
    resolved_by: str | None = None

    @property
    def detail(self) -> dict:
        return json.loads(self.detail_json or "{}")


class UnidentifiedDevice(SQLModel, table=True):
    mac: str = Field(primary_key=True)
    ip: str | None = None
    sources: str = ""  # "zone", "alias", "session", "blocked" (comma list)
    session_id: str | None = None
    first_seen: datetime = Field(default_factory=utcnow)
    last_seen: datetime = Field(default_factory=utcnow)


class AliasSnapshot(SQLModel, table=True):
    """The content of a portal-managed alias as of the last successful sync. Comparing the live alias
    with it tells hand edits in OPNsense apart from changes the portal made itself."""

    name: str = Field(primary_key=True)
    macs_json: str = "[]"
    updated_at: datetime = Field(default_factory=utcnow)

    @property
    def macs(self) -> set[str]:
        return set(json.loads(self.macs_json or "[]"))


# ------------------------------------------------------------------ passkeys
class PasskeyKind(str, Enum):
    first = "first"  # the person's first credential (identity not established yet)
    additional = "additional"  # registered while stepped up with an approved credential
    replacement = "replacement"  # the first credential after a reset


class PasskeyStatus(str, Enum):
    pending = "pending"
    approved = "approved"
    denied = "denied"
    expired = "expired"
    cancelled = "cancelled"
    revoked = "revoked"


class ChallengePurpose(str, Enum):
    register = "register"
    login = "login"  # application sign-in
    stepup = "stepup"  # the guest's passkey manage page


class PasskeyIdentity(SQLModel, table=True):
    """One row per person, created lazily. `generation` is bumped by a reset; everything carrying an
    older generation is dead."""

    __tablename__ = "passkey_identity"

    person_uid: str = Field(primary_key=True, foreign_key="person.contact_uid")
    generation: int = 0
    established: bool = False  # a credential of this generation was approved; cleared only by a reset
    reset_count: int = 0
    user_handle: str  # WebAuthn user.id: 32 random bytes, base64url; new on every reset
    updated_at: datetime = Field(default_factory=utcnow)


class PasskeyCredential(SQLModel, table=True):
    __tablename__ = "passkey_credential"

    id: str = Field(default_factory=lambda: uuid.uuid4().hex, primary_key=True)  # handle; not the WebAuthn id
    person_uid: str = Field(index=True, foreign_key="person.contact_uid")
    credential_id: str = Field(unique=True)  # WebAuthn credential id, base64url
    public_key: str  # COSE key, base64url
    sign_count: int = 0
    name: str = ""
    kind: str = PasskeyKind.first.value
    status: str = Field(default=PasskeyStatus.pending.value, index=True)
    generation: int = 0
    confirm_code: str = ""  # shown to the requesting browser and the admin; grants nothing
    aaguid: str = ""
    transports_json: str = "[]"
    device_type: str | None = None  # single_device / multi_device, as reported
    backed_up: bool = False
    created_at: datetime = Field(default_factory=utcnow)
    expires_at: datetime | None = None  # pending deadline
    decided_at: datetime | None = None
    decided_by: str | None = None  # who approved, denied, cancelled or expired the request; never overwritten later
    last_used_at: datetime | None = None
    revoked_at: datetime | None = None
    revoked_by: str | None = None  # the admin who revoked it, or reset the person's passkeys
    revoke_reason: str | None = None
    request_ip: str | None = None
    request_mac: str | None = None
    user_agent: str | None = None
    request_device_first_seen: datetime | None = None  # first_seen of the requesting device, for the admin

    @property
    def transports(self) -> list[str]:
        return json.loads(self.transports_json or "[]")


class WebAuthnChallenge(SQLModel, table=True):
    __tablename__ = "webauthn_challenge"

    id: str = Field(primary_key=True)
    purpose: str
    person_uid: str = Field(index=True, foreign_key="person.contact_uid")
    generation: int = 0
    challenge: str  # base64url, 32 random bytes
    binding: str  # sha256 hex of the browser's guest-session nonce
    transaction_id: str | None = None
    created_at: datetime = Field(default_factory=utcnow)
    expires_at: datetime
    consumed_at: datetime | None = None


# --------------------------------------------------------- protected applications
class AppPolicy(str, Enum):
    standard = "standard"
    elevated = "elevated"
    verified_elevated = "verified_elevated"  # elevated plus an application session from a passkey sign-in


class AppAudience(str, Enum):
    all = "all"  # everyone meeting the policy
    selected = "selected"  # only people with an AppGrant


class TransactionStatus(str, Enum):
    started = "started"
    authenticated = "authenticated"
    completed = "completed"
    cancelled = "cancelled"


class ProtectedApp(SQLModel, table=True):
    __tablename__ = "protected_app"

    app_id: str = Field(primary_key=True)  # slug, used in the middleware's `app=`
    name: str = ""
    description: str = ""
    icon: str = ""
    hostname: str = Field(unique=True)  # lower-case public host, no scheme or port
    policy: str = AppPolicy.verified_elevated.value
    enabled: bool = True
    audience: str = AppAudience.all.value
    return_prefixes_json: str = '["/"]'
    session_absolute_seconds: int = 28800
    session_idle_seconds: int = 1800
    reauth_seconds: int = 0  # 0 = off
    allowed_networks: str = ""  # comma list of CIDRs inside the guest networks; empty = the guest networks
    generation: int = 0  # bumped to end every session of the application at once
    created_at: datetime = Field(default_factory=utcnow)
    updated_at: datetime = Field(default_factory=utcnow)

    @property
    def return_prefixes(self) -> list[str]:
        return json.loads(self.return_prefixes_json or "[]")


class AppGrant(SQLModel, table=True):
    __tablename__ = "app_grant"
    __table_args__ = (UniqueConstraint("app_id", "person_uid"),)

    id: int | None = Field(default=None, primary_key=True)
    app_id: str = Field(index=True, foreign_key="protected_app.app_id")
    person_uid: str = Field(index=True, foreign_key="person.contact_uid")
    granted_at: datetime = Field(default_factory=utcnow)
    granted_by: str = ""


class AuthTransaction(SQLModel, table=True):
    """One sign-in attempt for an application. Only hashes of the state cookie and the code are stored."""

    __tablename__ = "auth_transaction"

    id: str = Field(primary_key=True)  # random, travels in URLs
    app_id: str = Field(index=True, foreign_key="protected_app.app_id")
    binding: str  # sha256 hex of the state cookie set on the application host
    return_to: str = "/"
    start_person_uid: str | None = Field(default=None, index=True)  # the device's person at /_guest_auth/start
    client_ip: str | None = Field(default=None, index=True)
    # filled in when the passkey ceremony succeeds
    person_uid: str | None = Field(default=None, index=True)
    credential_pk: str | None = Field(default=None, foreign_key="passkey_credential.id")
    generation: int | None = None
    mac: str | None = None
    code_hash: str | None = None
    code_expires_at: datetime | None = None
    code_consumed_at: datetime | None = None
    created_at: datetime = Field(default_factory=utcnow, index=True)
    expires_at: datetime
    authenticated_at: datetime | None = None
    status: str = Field(default=TransactionStatus.started.value, index=True)


class AppSession(SQLModel, table=True):
    __tablename__ = "app_session"

    id: str = Field(default_factory=lambda: uuid.uuid4().hex, primary_key=True)  # handle for the admin UI
    token_hash: str = Field(unique=True)  # sha256 hex of the cookie value; the token is never stored
    app_id: str = Field(index=True, foreign_key="protected_app.app_id")
    app_generation: int = 0
    person_uid: str = Field(index=True, foreign_key="person.contact_uid")
    generation: int = 0
    credential_pk: str = Field(index=True, foreign_key="passkey_credential.id")
    created_at: datetime = Field(default_factory=utcnow)
    authenticated_at: datetime = Field(default_factory=utcnow)
    last_seen_at: datetime = Field(default_factory=utcnow)
    expires_at: datetime
    revoked_at: datetime | None = Field(default=None, index=True)
    revoke_reason: str | None = None
    created_ip: str | None = None
    created_mac: str | None = Field(default=None, index=True)
    user_agent: str | None = None
