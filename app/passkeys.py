"""Passkeys (WebAuthn): identities, challenges, registration, assertion and the credential lifecycle.

The only module that imports the WebAuthn library. A passkey is a second factor on top of a registered
device, and every credential is approved by an administrator.

Credential states. Every transition is one conditional UPDATE whose row count decides the winner;
multi-statement operations also run inside BEGIN IMMEDIATE (`app.db.immediate`).

    pending ──approve──▶ approved ──revoke──▶ revoked
            ├─deny─────▶ denied
            ├─expire───▶ expired
            ├─cancel───▶ cancelled   (the guest, a person who lost elevated access, or a sibling approval)
            └─reset────▶ revoked

Nothing leaves denied, expired, cancelled or revoked. Approval also needs the credential's generation to
be the identity's current one, so an approval racing a reset loses.

Never logged, audited or published: challenges, public keys, WebAuthn credential ids, confirm codes.
Credentials are named by their handle (`PasskeyCredential.id`).
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import re
import secrets
import unicodedata
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Protocol

from sqlalchemy import delete, or_, update
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlmodel import Session, col, select
from webauthn import (
    generate_authentication_options,
    generate_registration_options,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers import (
    base64url_to_bytes,
    bytes_to_base64url,
    options_to_json_dict,
    parse_authentication_credential_json,
    parse_registration_credential_json,
)
from webauthn.helpers.cose import COSEAlgorithmIdentifier
from webauthn.helpers.structs import (
    AttestationConveyancePreference,
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from .config import Settings
from .db import immediate, in_write_transaction
from .events import EventBus, audit, defer, publish_deferred
from .models import (
    AccessLevel,
    ChallengePurpose,
    Device,
    LoginAttempt,
    PasskeyCredential,
    PasskeyIdentity,
    PasskeyKind,
    PasskeyStatus,
    Person,
    WebAuthnChallenge,
    access_level_of,
    iso,
    utcnow,
)

log = logging.getLogger(__name__)

SUPPORTED_ALGS = [
    COSEAlgorithmIdentifier.EDDSA,
    COSEAlgorithmIdentifier.ECDSA_SHA_256,
    COSEAlgorithmIdentifier.RSASSA_PKCS1_v1_5_SHA_256,
]
# LoginAttempt reasons; the guest login limiter ignores both (app.ratelimit.NON_FAILURE_REASONS).
ENROLL_REASON = "passkey_enroll"
AUTH_FAILED_REASON = "passkey_auth_failed"
ENROLL_WINDOW = timedelta(hours=1)
CHALLENGE_RETENTION = timedelta(hours=1)
# Open (unconsumed, unexpired) login/step-up challenges kept per person; a new one past this retires the oldest.
OPEN_ASSERTIONS_MAX = 5
NAME_MAX = 60
SYSTEM = "system"
GUEST = "guest"
FIRST_KINDS = (PasskeyKind.first.value, PasskeyKind.replacement.value)
LIVE = (PasskeyStatus.pending.value, PasskeyStatus.approved.value)


class PasskeyError(Exception):
    """A refused passkey operation. `reason` is a short code for routes and the audit log; guests only
    ever see generic text."""

    def __init__(self, reason: str, credential_pk: str | None = None):
        super().__init__(reason)
        self.reason = reason
        self.credential_pk = credential_pk


class RateLimited(PasskeyError):
    def __init__(self, retry_after: int):
        super().__init__("rate_limited")
        self.retry_after = retry_after


class SessionsRevokeHook(Protocol):
    """Revokes a person's application sessions (and open sign-in transactions). Provided by the protected
    application service. Called inside the caller's write transaction: it must not commit."""

    def __call__(self, session: Session, person_uid: str, *, credential_pk: str | None, reason: str) -> None: ...


@dataclass
class Ceremony:
    """Options for navigator.credentials.create()/get() (JSON-ready) and the challenge handle the browser
    sends back with its response."""

    challenge_id: str
    options: dict
    kind: str | None = None  # registration only


@dataclass
class PasskeyState:
    """state: none | pending | approved | locked (established, but no approved credential: admin recovery)."""

    state: str
    identity: PasskeyIdentity | None = None
    pending: PasskeyCredential | None = None
    # The pending request's confirm code, only for the browser that created it.
    confirm_code: str | None = None
    approved: list[PasskeyCredential] = field(default_factory=list)


def binding_hash(nonce: str) -> str:
    return hashlib.sha256(nonce.encode()).hexdigest()


def _b64d(value: str) -> bytes:
    return base64url_to_bytes(value)


def new_user_handle() -> str:
    return bytes_to_base64url(secrets.token_bytes(32))


def ua_hint(user_agent: str | None) -> str:
    """A rough device description from a user agent, for labels only."""
    ua = user_agent or ""
    for needle, hint in (
        ("iPhone", "iPhone"),
        ("iPad", "iPad"),
        ("Android", "Android"),
        ("CrOS", "ChromeOS"),
        ("Macintosh", "Mac"),
        ("Windows", "Windows"),
        ("Linux", "Linux"),
    ):
        if needle in ua:
            return hint
    return ""


def clean_name(value: str | None) -> str:
    """Printable text, single spaces, at most NAME_MAX characters."""
    text = "".join(" " if ch.isspace() else ch for ch in (value or "") if ch.isspace() or unicodedata.category(ch)[0] != "C")
    return re.sub(r"\s+", " ", text).strip()[:NAME_MAX].strip()


def default_name(user_agent: str | None) -> str:
    hint = ua_hint(user_agent)
    return f"Passkey on {hint}" if hint else "Passkey"


def _retry_after(times: list[datetime], limit: int, window: timedelta, now: datetime) -> int:
    """Seconds until fewer than `limit` of `times` (ascending) are inside the window; 0 = allowed."""
    if len(times) < limit:
        return 0
    return max(1, int((times[-limit] + window - now).total_seconds() + 0.999))


class PasskeyService:
    def __init__(self, bus: EventBus, settings: Settings):
        self.bus = bus
        self.st = settings
        # Set by build_services to the protected application service; None = nothing to revoke.
        self.on_sessions_revoke: SessionsRevokeHook | None = None

    # ------------------------------------------------------------ helpers
    def _require_enabled(self) -> None:
        if not self.st.passkeys_enabled:
            raise PasskeyError("disabled")

    @staticmethod
    def _binding(nonce: str | None) -> str:
        if not nonce:
            raise PasskeyError("no_binding")
        return binding_hash(nonce)

    @staticmethod
    def _fresh(session: Session, model, key):
        """Re-read a row; the identity map may hold an older copy (expire_on_commit=False)."""
        return session.get(model, key, populate_existing=True)

    @staticmethod
    def _credentials(session: Session, person_uid: str, status: str, generation: int) -> list[PasskeyCredential]:
        stmt = (
            select(PasskeyCredential)
            .where(
                PasskeyCredential.person_uid == person_uid,
                PasskeyCredential.status == status,
                PasskeyCredential.generation == generation,
            )
            .order_by(col(PasskeyCredential.created_at).desc())
            .execution_options(populate_existing=True)
        )
        return list(session.exec(stmt).all())

    def _approved(self, session: Session, ident: PasskeyIdentity) -> list[PasskeyCredential]:
        return self._credentials(session, ident.person_uid, PasskeyStatus.approved.value, ident.generation)

    def _pending(self, session: Session, ident: PasskeyIdentity, now: datetime) -> list[PasskeyCredential]:
        rows = self._credentials(session, ident.person_uid, PasskeyStatus.pending.value, ident.generation)
        return [c for c in rows if c.expires_at and c.expires_at > now]

    def _hook(self, session: Session, person_uid: str, *, credential_pk: str | None, reason: str) -> None:
        if self.on_sessions_revoke is not None:
            self.on_sessions_revoke(session, person_uid, credential_pk=credential_pk, reason=reason)

    def _person_name(self, session: Session, person_uid: str) -> str:
        person = session.get(Person, person_uid)
        return person.display_name if person else ""

    def admin_url(self, credential_pk: str) -> str:
        base = self.st.public_admin_url.strip().rstrip("/")
        return f"{base}/admin/passkeys/{credential_pk}" if base else ""

    def device_hint(self, session: Session, cred: PasskeyCredential) -> str:
        device = session.exec(select(Device).where(Device.mac == cred.request_mac)).first() if cred.request_mac else None
        if device is not None:
            return device.label
        return ua_hint(cred.user_agent) or "Unknown device"

    def _payload(self, session: Session, cred: PasskeyCredential) -> dict:
        return {
            "id": cred.id,
            "person_uid": cred.person_uid,
            "person_name": self._person_name(session, cred.person_uid),
            "credential_name": cred.name,
            "kind": cred.kind,
            "status": cred.status,
            # Who made this change, as before revoked_by existed: the revoking admin for a revoked passkey.
            "decided_by": cred.revoked_by or cred.decided_by,
        }

    def _publish(self, session: Session, type_: str, pks: list[str]) -> None:
        for pk in pks:
            cred = self._fresh(session, PasskeyCredential, pk)
            self.bus.publish(session, type_, self._payload(session, cred))

    def _transition(self, session: Session, pk: str, from_: str, to: str, *extra, **values) -> bool:
        res = session.execute(
            update(PasskeyCredential)
            .where(col(PasskeyCredential.id) == pk, col(PasskeyCredential.status) == from_, *extra)
            .values(status=to, **values)
        )
        return res.rowcount == 1

    @staticmethod
    def _bulk(session: Session, *where, **values) -> list[str]:
        """One conditional UPDATE of every matching credential; returns the handles it changed."""
        res = session.execute(update(PasskeyCredential).where(*where).values(**values).returning(col(PasskeyCredential.id)))
        return list(res.scalars().all())

    # ----------------------------------------------------------- identity
    def _ensure_identity(self, session: Session, person_uid: str) -> PasskeyIdentity:
        session.execute(
            sqlite_insert(PasskeyIdentity)
            .values(person_uid=person_uid, user_handle=new_user_handle(), updated_at=utcnow())
            .on_conflict_do_nothing(index_elements=["person_uid"])
        )
        return self._fresh(session, PasskeyIdentity, person_uid)

    def identity(self, session: Session, person_uid: str) -> PasskeyIdentity:
        """The person's identity row, created on first use. The person must exist."""
        ident = self._ensure_identity(session, person_uid)
        session.commit()
        return ident

    def state(
        self, session: Session, person_uid: str, *, created_here: str | None = None, now: datetime | None = None
    ) -> PasskeyState:
        """The person's passkey state. `created_here` is the credential handle this browser registered
        (kept in its session); only then is the pending request's confirm code returned."""
        now = now or utcnow()
        ident = self._fresh(session, PasskeyIdentity, person_uid)
        if ident is None:
            return PasskeyState("none")
        approved = self._approved(session, ident)
        pending = self._pending(session, ident, now)
        first = pending[0] if pending else None
        if approved:
            name = "approved"
        elif first:
            name = "pending"
        elif ident.established:
            name = "locked"
        else:
            name = "none"
        code = first.confirm_code if first and created_here and hmac.compare_digest(created_here, first.id) else None
        return PasskeyState(name, ident, first, code, approved)

    # ------------------------------------------------------------ step-up
    @staticmethod
    def new_stepup(cred: PasskeyCredential, now: datetime | None = None) -> dict:
        """The value a route keeps in the guest session after a successful `stepup` assertion."""
        return {
            "person_uid": cred.person_uid,
            "generation": cred.generation,
            "credential_pk": cred.id,
            "at": iso(now or utcnow()),
        }

    def stepup_valid(self, session: Session, person_uid: str, stepup: Any, now: datetime | None = None) -> bool:
        """Honoured only for the same person, the current generation, a still-approved credential of that
        person, and younger than PASSKEY_STEPUP_SECONDS."""
        now = now or utcnow()
        if not isinstance(stepup, dict):
            return False
        try:
            at = datetime.fromisoformat(stepup["at"])
            generation = int(stepup["generation"])
            pk = str(stepup["credential_pk"])
            owner = stepup["person_uid"]
        except (KeyError, TypeError, ValueError):
            return False
        if at.tzinfo is None:
            return False
        age = (now - at).total_seconds()
        if owner != person_uid or not 0 <= age < self.st.passkey_stepup_seconds:
            return False
        ident = self._fresh(session, PasskeyIdentity, person_uid)
        cred = self._fresh(session, PasskeyCredential, pk)
        return bool(
            ident is not None
            and cred is not None
            and ident.generation == generation
            and cred.generation == generation
            and cred.person_uid == person_uid
            and cred.status == PasskeyStatus.approved.value
        )

    # ------------------------------------------------------- rate limits
    def _enroll_retry_after(self, session: Session, person_uid: str, mac: str, now: datetime) -> int:
        since = now - ENROLL_WINDOW
        by_person = session.exec(
            select(WebAuthnChallenge.created_at)
            .where(
                WebAuthnChallenge.person_uid == person_uid,
                WebAuthnChallenge.purpose == ChallengePurpose.register.value,
                WebAuthnChallenge.created_at > since,
            )
            .order_by(col(WebAuthnChallenge.created_at))
        ).all()
        by_mac = session.exec(
            select(LoginAttempt.at)
            .where(LoginAttempt.mac == mac, LoginAttempt.reason == ENROLL_REASON, LoginAttempt.at > since)
            .order_by(col(LoginAttempt.at))
        ).all()
        limit = self.st.passkey_enroll_max_per_hour
        return max(
            _retry_after(list(by_person), limit, ENROLL_WINDOW, now), _retry_after(list(by_mac), limit, ENROLL_WINDOW, now)
        )

    def auth_retry_after(self, session: Session, mac: str, now: datetime | None = None) -> int:
        """Seconds until this MAC may try a passkey ceremony again after too many failures; 0 = now."""
        now = now or utcnow()
        window = timedelta(seconds=self.st.passkey_auth_window_seconds)
        failures = session.exec(
            select(LoginAttempt.at)
            .where(LoginAttempt.mac == mac, LoginAttempt.reason == AUTH_FAILED_REASON, LoginAttempt.at > now - window)
            .order_by(col(LoginAttempt.at))
        ).all()
        return _retry_after(list(failures), self.st.passkey_auth_max_failures, window, now)

    # ------------------------------------------------------- challenges
    def _new_challenge(
        self,
        session: Session,
        *,
        purpose: str,
        ident: PasskeyIdentity,
        binding: str,
        transaction_id: str | None,
        now: datetime,
    ) -> tuple[WebAuthnChallenge, bytes]:
        raw = secrets.token_bytes(32)
        row = WebAuthnChallenge(
            id=secrets.token_urlsafe(32),
            purpose=purpose,
            person_uid=ident.person_uid,
            generation=ident.generation,
            challenge=bytes_to_base64url(raw),
            binding=binding,
            transaction_id=transaction_id,
            created_at=now,
            expires_at=now + timedelta(seconds=self.st.passkey_challenge_seconds),
        )
        session.add(row)
        return row, raw

    def _consume(
        self,
        session: Session,
        challenge_id: str,
        *,
        purpose: str,
        person_uid: str,
        binding: str,
        transaction_id: str | None,
        now: datetime,
    ) -> WebAuthnChallenge:
        """Win the challenge (usable once, even if what follows fails), then check it was issued for this
        purpose, person, browser, transaction and the current generation."""
        bound = self._binding(binding)
        res = session.execute(
            update(WebAuthnChallenge)
            .where(
                col(WebAuthnChallenge.id) == (challenge_id or ""),
                col(WebAuthnChallenge.consumed_at).is_(None),
                col(WebAuthnChallenge.expires_at) > now,
            )
            .values(consumed_at=now)
        )
        session.commit()
        if res.rowcount != 1:
            raise PasskeyError("challenge_invalid")
        ch = self._fresh(session, WebAuthnChallenge, challenge_id)
        ident = self._fresh(session, PasskeyIdentity, person_uid)
        if (
            ch.purpose != purpose
            or ch.person_uid != person_uid
            or not hmac.compare_digest(ch.binding, bound)
            or ch.transaction_id != transaction_id
            or ident is None
            or ch.generation != ident.generation
        ):
            raise PasskeyError("challenge_invalid")
        return ch

    # ------------------------------------------------------ registration
    def _kind(self, session: Session, ident: PasskeyIdentity, kind_context: Any, now: datetime) -> str:
        """The kind a new credential would get, after the credential and pending limits."""
        approved = self._approved(session, ident)
        if not approved and ident.established:
            raise PasskeyError("contact_admin")
        pending = self._pending(session, ident, now)
        if len(pending) >= self.st.passkey_max_pending:
            raise PasskeyError("pending_limit")
        if len(approved) + len(pending) >= self.st.passkey_max_per_person:
            raise PasskeyError("limit_reached")
        if approved:
            if not self.stepup_valid(session, ident.person_uid, kind_context, now):
                raise PasskeyError("stepup_required")
            return PasskeyKind.additional.value
        return PasskeyKind.replacement.value if ident.reset_count > 0 else PasskeyKind.first.value

    def registration_options(
        self,
        session: Session,
        person: Person,
        *,
        binding: str,
        mac: str,
        kind_context: Any = None,
        now: datetime | None = None,
    ) -> Ceremony:
        """Start a registration. `binding` is this browser's guest-session nonce; `kind_context` is the
        browser's step-up (required when the person already has an approved credential)."""
        self._require_enabled()
        now = now or utcnow()
        bound = self._binding(binding)
        uid = person.contact_uid
        # One write transaction: the limits are counted and the challenge and attempt rows written while
        # no other writer can add theirs, so a burst of parallel calls can't exceed the limits.
        with immediate(session):
            retry = self._enroll_retry_after(session, uid, mac, now)
            if retry:
                raise RateLimited(retry)
            ident = self._ensure_identity(session, uid)
            kind = self._kind(session, ident, kind_context, now)
            exclude = [
                PublicKeyCredentialDescriptor(id=_b64d(c.credential_id))
                for c in self._approved(session, ident) + self._pending(session, ident, now)
            ]
            row, raw = self._new_challenge(
                session, purpose=ChallengePurpose.register.value, ident=ident, binding=bound, transaction_id=None, now=now
            )
            options = self._registration_options(person, ident, raw, exclude)
            session.add(LoginAttempt(mac=mac, success=False, reason=ENROLL_REASON, at=now))
        return Ceremony(row.id, options_to_json_dict(options), kind)

    def _registration_options(self, person: Person, ident: PasskeyIdentity, raw: bytes, exclude: list):
        name = person.display_name or "Guest"
        return generate_registration_options(
            rp_id=self.st.webauthn_rp_id_value,
            rp_name=self.st.webauthn_rp_name_value,
            user_name=name,
            user_id=_b64d(ident.user_handle),
            user_display_name=name,
            challenge=raw,
            timeout=self.st.passkey_challenge_seconds * 1000,
            attestation=AttestationConveyancePreference.NONE,
            authenticator_selection=AuthenticatorSelectionCriteria(
                resident_key=ResidentKeyRequirement.PREFERRED,
                user_verification=UserVerificationRequirement.REQUIRED,
            ),
            exclude_credentials=exclude,
            supported_pub_key_algs=SUPPORTED_ALGS,
        )

    def finish_registration(
        self,
        session: Session,
        person: Person,
        *,
        challenge_id: str,
        binding: str,
        response: Any,
        name: str | None,
        ip: str | None,
        mac: str,
        user_agent: str | None,
        kind_context: Any = None,
        now: datetime | None = None,
    ) -> PasskeyCredential:
        """Verify the browser's create() response and store the credential as pending. The route keeps the
        returned credential's `id` in the browser's session (the "created here" marker)."""
        self._require_enabled()
        now = now or utcnow()
        uid = person.contact_uid
        challenge = self._consume(
            session,
            challenge_id,
            purpose=ChallengePurpose.register.value,
            person_uid=uid,
            binding=binding,
            transaction_id=None,
            now=now,
        )
        try:
            parsed = parse_registration_credential_json(response)
            verified = verify_registration_response(
                credential=parsed,
                expected_challenge=_b64d(challenge.challenge),
                expected_rp_id=self.st.webauthn_rp_id_value,
                expected_origin=self.st.webauthn_origin_list,
                require_user_verification=True,
                supported_pub_key_algs=SUPPORTED_ALGS,
            )
        except Exception as exc:  # any malformed or unverifiable response is refused
            log.info("passkey registration refused: %s", type(exc).__name__)
            raise PasskeyError("verification_failed") from exc

        credential_id = bytes_to_base64url(verified.credential_id)
        device = session.exec(select(Device).where(Device.mac == mac)).first()
        with immediate(session):
            ident = self._fresh(session, PasskeyIdentity, uid)
            if ident is None or ident.generation != challenge.generation:
                raise PasskeyError("challenge_invalid")
            kind = self._kind(session, ident, kind_context, now)
            if session.exec(select(PasskeyCredential.id).where(PasskeyCredential.credential_id == credential_id)).first():
                raise PasskeyError("duplicate")
            cred = PasskeyCredential(
                person_uid=uid,
                credential_id=credential_id,
                public_key=bytes_to_base64url(verified.credential_public_key),
                sign_count=verified.sign_count,
                name=clean_name(name) or default_name(user_agent),
                kind=kind,
                status=PasskeyStatus.pending.value,
                generation=challenge.generation,
                confirm_code=f"{secrets.randbelow(10**6):06d}",
                aaguid=verified.aaguid,
                transports_json=_transports_json(parsed),
                device_type=verified.credential_device_type.value,
                backed_up=verified.credential_backed_up,
                created_at=now,
                expires_at=now + timedelta(seconds=self.st.passkey_pending_ttl_seconds),
                request_ip=ip,
                request_mac=mac,
                user_agent=(user_agent or "")[:300],
                request_device_first_seen=device.first_seen if device else None,
            )
            session.add(cred)
            session.flush()
            audit(
                session,
                "passkey_requested",
                actor=GUEST,
                target=cred.id,
                detail={"person_uid": uid, "kind": kind, "name": cred.name, "ip": ip, "mac": mac},
                commit=False,
            )
        cred = self._fresh(session, PasskeyCredential, cred.id)
        self.bus.publish(
            session,
            "passkey_requested",
            {
                "id": cred.id,
                "person_uid": uid,
                "person_name": self._person_name(session, uid),
                "credential_name": cred.name,
                "kind": cred.kind,
                "created_at": iso(cred.created_at),
                "expires_at": iso(cred.expires_at),
                "device_hint": self.device_hint(session, cred),
                "admin_url": self.admin_url(cred.id),
            },
        )
        return cred

    # --------------------------------------------------------- assertion
    @staticmethod
    def _check_purpose(purpose: str, transaction_id: str | None) -> None:
        if purpose == ChallengePurpose.login.value and transaction_id:
            return
        if purpose == ChallengePurpose.stepup.value and transaction_id is None:
            return
        raise PasskeyError("bad_purpose")

    def assertion_options(
        self,
        session: Session,
        person: Person,
        *,
        binding: str,
        purpose: str,
        mac: str,
        transaction_id: str | None = None,
        now: datetime | None = None,
    ) -> Ceremony:
        """Start an assertion: purpose `login` (needs the sign-in transaction id) or `stepup`. At most
        OPEN_ASSERTIONS_MAX of the person's login and step-up challenges stay open: past that the oldest are
        consumed in the same write transaction, so repeated calls can't grow the table and a legitimate
        user is never refused (only an older, abandoned ceremony stops working)."""
        self._require_enabled()
        now = now or utcnow()
        self._check_purpose(purpose, transaction_id)
        bound = self._binding(binding)
        retry = self.auth_retry_after(session, mac, now)
        if retry:
            raise RateLimited(retry)
        ident = self._fresh(session, PasskeyIdentity, person.contact_uid)
        approved = self._approved(session, ident) if ident else []
        if not approved:
            raise PasskeyError("no_credential")
        with immediate(session, join=True):
            self._retire_open_assertions(session, ident.person_uid, now)
            row, raw = self._new_challenge(
                session, purpose=purpose, ident=ident, binding=bound, transaction_id=transaction_id, now=now
            )
            options = generate_authentication_options(
                rp_id=self.st.webauthn_rp_id_value,
                challenge=raw,
                timeout=self.st.passkey_challenge_seconds * 1000,
                allow_credentials=[PublicKeyCredentialDescriptor(id=_b64d(c.credential_id)) for c in approved],
                user_verification=UserVerificationRequirement.REQUIRED,
            )
        session.commit()
        return Ceremony(row.id, options_to_json_dict(options))

    @staticmethod
    def _retire_open_assertions(session: Session, person_uid: str, now: datetime) -> None:
        """Consume all but the newest OPEN_ASSERTIONS_MAX - 1 open login/step-up challenges of the person,
        making room for one more."""
        open_ids = session.exec(
            select(WebAuthnChallenge.id)
            .where(
                col(WebAuthnChallenge.person_uid) == person_uid,
                col(WebAuthnChallenge.purpose).in_([ChallengePurpose.login.value, ChallengePurpose.stepup.value]),
                col(WebAuthnChallenge.consumed_at).is_(None),
                col(WebAuthnChallenge.expires_at) > now,
            )
            .order_by(col(WebAuthnChallenge.created_at).desc(), col(WebAuthnChallenge.id))
        ).all()
        stale = open_ids[OPEN_ASSERTIONS_MAX - 1 :]
        if stale:
            session.execute(
                update(WebAuthnChallenge)
                .where(col(WebAuthnChallenge.id).in_(stale), col(WebAuthnChallenge.consumed_at).is_(None))
                .values(consumed_at=now)
            )

    def finish_assertion(
        self,
        session: Session,
        person: Person,
        *,
        challenge_id: str,
        binding: str,
        response: Any,
        purpose: str,
        mac: str,
        transaction_id: str | None = None,
        now: datetime | None = None,
    ) -> PasskeyCredential:
        """Verify the browser's get() response. Returns the verified, approved credential of this person.
        Audits passkey_login / passkey_stepup on success; on failure records a per-MAC failure, audits
        passkey_login_failed and raises PasskeyError."""
        self._require_enabled()
        now = now or utcnow()
        self._check_purpose(purpose, transaction_id)
        retry = self.auth_retry_after(session, mac, now)
        if retry:
            raise RateLimited(retry)
        try:
            cred = self._assert(
                session,
                person.contact_uid,
                challenge_id=challenge_id,
                binding=binding,
                response=response,
                purpose=purpose,
                mac=mac,
                transaction_id=transaction_id,
                now=now,
            )
        except PasskeyError as exc:
            session.rollback()
            session.add(LoginAttempt(mac=mac, success=False, reason=AUTH_FAILED_REASON, at=now))
            audit(
                session,
                "passkey_login_failed",
                actor=GUEST,
                target=exc.credential_pk,
                detail={"person_uid": person.contact_uid, "purpose": purpose, "reason": exc.reason, "mac": mac},
            )
            raise
        audit(
            session,
            "passkey_login" if purpose == ChallengePurpose.login.value else "passkey_stepup",
            actor=GUEST,
            target=cred.id,
            detail={"person_uid": person.contact_uid, "mac": mac},
        )
        return cred

    def _assert(
        self,
        session: Session,
        uid: str,
        *,
        challenge_id: str,
        binding: str,
        response: Any,
        purpose: str,
        mac: str,
        transaction_id: str | None,
        now: datetime,
    ) -> PasskeyCredential:
        challenge = self._consume(
            session, challenge_id, purpose=purpose, person_uid=uid, binding=binding, transaction_id=transaction_id, now=now
        )
        try:
            parsed = parse_authentication_credential_json(response)
        except Exception as exc:
            raise PasskeyError("verification_failed") from exc
        cred = session.exec(
            select(PasskeyCredential)
            .where(PasskeyCredential.credential_id == bytes_to_base64url(parsed.raw_id))
            .execution_options(populate_existing=True)
        ).first()
        ident = self._fresh(session, PasskeyIdentity, uid)
        if (
            cred is None
            or cred.person_uid != uid
            or cred.status != PasskeyStatus.approved.value
            or cred.generation != ident.generation
        ):
            raise PasskeyError("credential_invalid", cred.id if cred and cred.person_uid == uid else None)
        handle = parsed.response.user_handle
        if handle is not None and not hmac.compare_digest(bytes_to_base64url(handle), ident.user_handle):
            raise PasskeyError("credential_invalid", cred.id)
        try:
            # The counter rule (design 5.6) is applied below, after the signature is known to be good, so
            # the library's own counter check is neutralised by passing 0.
            verified = verify_authentication_response(
                credential=parsed,
                expected_challenge=_b64d(challenge.challenge),
                expected_rp_id=self.st.webauthn_rp_id_value,
                expected_origin=self.st.webauthn_origin_list,
                credential_public_key=_b64d(cred.public_key),
                credential_current_sign_count=0,
                require_user_verification=True,
            )
        except Exception as exc:
            log.info("passkey assertion refused: %s", type(exc).__name__)
            raise PasskeyError("verification_failed", cred.id) from exc
        stored, new = cred.sign_count, verified.new_sign_count
        if not (stored == 0 and new == 0) and new <= stored:
            audit(
                session,
                "passkey_counter_regression",
                actor=GUEST,
                target=cred.id,
                detail={"person_uid": uid, "stored": stored, "received": new, "mac": mac},
                needs_review=True,
            )
            raise PasskeyError("counter_regression", cred.id)
        current_generation = select(PasskeyIdentity.generation).where(PasskeyIdentity.person_uid == uid).scalar_subquery()
        res = session.execute(
            update(PasskeyCredential)
            .where(
                col(PasskeyCredential.id) == cred.id,
                col(PasskeyCredential.status) == PasskeyStatus.approved.value,
                col(PasskeyCredential.sign_count) == stored,
                col(PasskeyCredential.generation) == current_generation,
            )
            .values(sign_count=new, last_used_at=now, backed_up=verified.credential_backed_up)
        )
        session.commit()
        if res.rowcount != 1:
            raise PasskeyError("credential_invalid", cred.id)
        return self._fresh(session, PasskeyCredential, cred.id)

    # --------------------------------------------------------- lifecycle
    def _get_credential(self, session: Session, pk: str) -> PasskeyCredential:
        cred = self._fresh(session, PasskeyCredential, pk)
        if cred is None:
            raise PasskeyError("not_found")
        return cred

    def approve(self, session: Session, credential_pk: str, *, actor: str, now: datetime | None = None) -> PasskeyCredential:
        """Admin approval. Loses to a reset (generation) and to any earlier decision. Approving a first or
        replacement credential cancels the person's other pending first/replacement credentials."""
        now = now or utcnow()
        with immediate(session):
            cred = self._get_credential(session, credential_pk)
            uid = cred.person_uid
            # Read under the write lock: a block or demotion can't land between this check and the UPDATE.
            person = self._fresh(session, Person, uid)
            if person is None or person.blocked or access_level_of(person.access_level) != AccessLevel.elevated:
                raise PasskeyError("person_ineligible", credential_pk)
            current_generation = select(PasskeyIdentity.generation).where(PasskeyIdentity.person_uid == uid).scalar_subquery()
            if not self._transition(
                session,
                credential_pk,
                PasskeyStatus.pending.value,
                PasskeyStatus.approved.value,
                col(PasskeyCredential.generation) == current_generation,
                col(PasskeyCredential.expires_at) > now,
                decided_at=now,
                decided_by=actor,
            ):
                raise PasskeyError("not_pending", credential_pk)
            session.execute(
                update(PasskeyIdentity).where(col(PasskeyIdentity.person_uid) == uid).values(established=True, updated_at=now)
            )
            siblings: list[str] = []
            if cred.kind in FIRST_KINDS:
                siblings = self._bulk(
                    session,
                    col(PasskeyCredential.person_uid) == uid,
                    col(PasskeyCredential.status) == PasskeyStatus.pending.value,
                    col(PasskeyCredential.kind).in_(FIRST_KINDS),
                    status=PasskeyStatus.cancelled.value,
                    decided_at=now,
                    decided_by=SYSTEM,
                )
            audit(session, "passkey_approved", actor=actor, target=credential_pk, detail={"person_uid": uid}, commit=False)
            for pk in siblings:
                audit(
                    session,
                    "passkey_cancelled",
                    actor=SYSTEM,
                    target=pk,
                    detail={"person_uid": uid, "reason": "another first passkey was approved", "approved": credential_pk},
                    commit=False,
                )
        self._publish(session, "passkey_approved", [credential_pk])
        self._publish(session, "passkey_cancelled", siblings)
        return self._fresh(session, PasskeyCredential, credential_pk)

    def _decide(
        self, session: Session, credential_pk: str, to: PasskeyStatus, *, actor: str, extra=(), now: datetime | None
    ) -> PasskeyCredential:
        now = now or utcnow()
        with immediate(session):
            cred = self._get_credential(session, credential_pk)
            if not self._transition(
                session, credential_pk, PasskeyStatus.pending.value, to.value, *extra, decided_at=now, decided_by=actor
            ):
                raise PasskeyError("not_pending", credential_pk)
            audit(
                session,
                f"passkey_{to.value}",
                actor=actor,
                target=credential_pk,
                detail={"person_uid": cred.person_uid},
                commit=False,
            )
        self._publish(session, f"passkey_{to.value}", [credential_pk])
        return self._fresh(session, PasskeyCredential, credential_pk)

    def deny(self, session: Session, credential_pk: str, *, actor: str, now: datetime | None = None) -> PasskeyCredential:
        """Admin denial of a pending credential."""
        return self._decide(session, credential_pk, PasskeyStatus.denied, actor=actor, now=now)

    def cancel(self, session: Session, credential_pk: str, person_uid: str, *, now: datetime | None = None) -> PasskeyCredential:
        """The guest withdraws their own pending request. The route decides whether this browser may
        (stepped up, or the browser that created it)."""
        return self._decide(
            session,
            credential_pk,
            PasskeyStatus.cancelled,
            actor=GUEST,
            extra=(col(PasskeyCredential.person_uid) == person_uid,),
            now=now,
        )

    def revoke(
        self, session: Session, credential_pk: str, *, actor: str, reason: str, now: datetime | None = None
    ) -> PasskeyCredential:
        """Admin revocation of an approved credential; its sessions are revoked in the same transaction.
        `established` stays true, so losing the last credential means admin recovery (Reset)."""
        now = now or utcnow()
        with immediate(session):
            cred = self._get_credential(session, credential_pk)
            if not self._transition(
                session,
                credential_pk,
                PasskeyStatus.approved.value,
                PasskeyStatus.revoked.value,
                revoked_at=now,
                revoke_reason=clean_name(reason) or "revoked",
                revoked_by=actor,
            ):
                raise PasskeyError("not_approved", credential_pk)
            self._hook(session, cred.person_uid, credential_pk=credential_pk, reason="passkey_revoked")
            audit(
                session,
                "passkey_revoked",
                actor=actor,
                target=credential_pk,
                detail={"person_uid": cred.person_uid, "reason": clean_name(reason)},
                commit=False,
            )
        self._publish(session, "passkey_revoked", [credential_pk])
        publish_deferred(self.bus, session)
        return self._fresh(session, PasskeyCredential, credential_pk)

    def rename(self, session: Session, credential_pk: str, *, name: str, actor: str) -> PasskeyCredential:
        """Change a pending or approved credential's label."""
        new = clean_name(name)
        if not new:
            raise PasskeyError("invalid_name", credential_pk)
        cred = self._get_credential(session, credential_pk)
        old = cred.name
        res = session.execute(
            update(PasskeyCredential)
            .where(col(PasskeyCredential.id) == credential_pk, col(PasskeyCredential.status).in_(LIVE))
            .values(name=new)
        )
        session.commit()
        if res.rowcount != 1:
            raise PasskeyError("not_live", credential_pk)
        audit(
            session,
            "passkey_renamed",
            actor=actor,
            target=credential_pk,
            detail={"person_uid": cred.person_uid, "from": old, "to": new},
        )
        return self._fresh(session, PasskeyCredential, credential_pk)

    def reset(self, session: Session, person_uid: str, *, actor: str, now: datetime | None = None) -> int:
        """Reset Passkeys: new generation and user handle, not established, every pending or approved
        credential revoked, unconsumed challenges consumed, sessions revoked. Returns how many credentials
        were revoked. Devices, access level, grants and the contact are untouched."""
        now = now or utcnow()
        with immediate(session):
            if session.get(Person, person_uid) is None:
                raise PasskeyError("not_found")
            self._ensure_identity(session, person_uid)
            session.execute(
                update(PasskeyIdentity)
                .where(col(PasskeyIdentity.person_uid) == person_uid)
                .values(
                    generation=PasskeyIdentity.generation + 1,
                    established=False,
                    reset_count=PasskeyIdentity.reset_count + 1,
                    user_handle=new_user_handle(),
                    updated_at=now,
                )
            )
            revoked = self._bulk(
                session,
                col(PasskeyCredential.person_uid) == person_uid,
                col(PasskeyCredential.status).in_(LIVE),
                status=PasskeyStatus.revoked.value,
                revoked_at=now,
                revoke_reason="reset",
                revoked_by=actor,
            )
            self._consume_open_challenges(session, person_uid, now)
            self._hook(session, person_uid, credential_pk=None, reason="passkeys_reset")
            ident = self._fresh(session, PasskeyIdentity, person_uid)
            audit(
                session,
                "passkeys_reset",
                actor=actor,
                target=person_uid,
                detail={"revoked": revoked, "generation": ident.generation},
                needs_review=False,
                commit=False,
            )
        self._publish(session, "passkey_revoked", revoked)
        publish_deferred(self.bus, session)
        self.bus.publish(
            session,
            "passkeys_reset",
            {
                "person_uid": person_uid,
                "person_name": self._person_name(session, person_uid),
                "revoked": len(revoked),
                "decided_by": actor,
            },
        )
        return len(revoked)

    @staticmethod
    def _consume_open_challenges(session: Session, person_uid: str, now: datetime) -> None:
        session.execute(
            update(WebAuthnChallenge)
            .where(col(WebAuthnChallenge.person_uid) == person_uid, col(WebAuthnChallenge.consumed_at).is_(None))
            .values(consumed_at=now)
        )

    def on_person_disqualified(
        self, session: Session, person_uid: str, *, join: bool = False, now: datetime | None = None
    ) -> list[str]:
        """The person was demoted to standard or blocked: pending credentials cancelled, open challenges
        consumed, sessions revoked. Approved credentials stay (unusable while not elevated). Returns the
        cancelled credential handles.

        join=True runs inside the caller's open write transaction and leaves committing to the caller,
        who then calls events.publish_deferred; otherwise it commits and publishes itself."""
        now = now or utcnow()
        with immediate(session, join=join):
            cancelled = self._bulk(
                session,
                col(PasskeyCredential.person_uid) == person_uid,
                col(PasskeyCredential.status) == PasskeyStatus.pending.value,
                status=PasskeyStatus.cancelled.value,
                decided_at=now,
                decided_by=SYSTEM,
            )
            self._consume_open_challenges(session, person_uid, now)
            self._hook(session, person_uid, credential_pk=None, reason="person_disqualified")
            for pk in cancelled:
                audit(
                    session,
                    "passkey_cancelled",
                    actor=SYSTEM,
                    target=pk,
                    detail={"person_uid": person_uid, "reason": "person no longer elevated"},
                    commit=False,
                )
                defer(session, "passkey_cancelled", self._payload(session, self._fresh(session, PasskeyCredential, pk)))
        if not in_write_transaction(session):
            publish_deferred(self.bus, session)
        return cancelled

    def purge_person(self, session: Session, person_uid: str) -> None:
        """Delete the person's challenges, credentials and identity, so a recreated person starts with
        nothing. Runs inside the caller's write transaction (DeviceService.remove_person_if_orphaned) and
        does not commit."""
        self._hook(session, person_uid, credential_pk=None, reason="person_removed")
        session.execute(delete(WebAuthnChallenge).where(col(WebAuthnChallenge.person_uid) == person_uid))
        session.execute(delete(PasskeyCredential).where(col(PasskeyCredential.person_uid) == person_uid))
        session.execute(delete(PasskeyIdentity).where(col(PasskeyIdentity.person_uid) == person_uid))

    # ------------------------------------------------------------ expiry
    def expire_due(self, session: Session, now: datetime | None = None) -> list[str]:
        """Pending credentials past their deadline -> expired (event passkey_expired); challenges that
        expired or were used more than CHALLENGE_RETENTION (an hour) ago are deleted. Returns the expired
        credential handles."""
        now = now or utcnow()
        expired = self._bulk(
            session,
            col(PasskeyCredential.status) == PasskeyStatus.pending.value,
            col(PasskeyCredential.expires_at) <= now,
            status=PasskeyStatus.expired.value,
            decided_at=now,
            decided_by=SYSTEM,
        )
        for pk in expired:
            audit(session, "passkey_expired", target=pk, commit=False)
        cutoff = now - CHALLENGE_RETENTION
        session.execute(
            delete(WebAuthnChallenge).where(
                or_(col(WebAuthnChallenge.expires_at) < cutoff, col(WebAuthnChallenge.consumed_at) < cutoff)
            )
        )
        session.commit()
        self._publish(session, "passkey_expired", expired)
        return expired


def _transports_json(parsed) -> str:
    return json.dumps([t.value for t in parsed.response.transports or []])
