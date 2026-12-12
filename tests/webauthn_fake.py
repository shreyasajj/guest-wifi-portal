"""A software WebAuthn authenticator for tests.

Real P-256 keys, real `none` attestation and real ES256 assertion signatures, returned in the JSON shape
browsers send (base64url fields: clientDataJSON, attestationObject, authenticatorData, signature,
userHandle). Knobs change origin, RP id, flags and the signature counter to produce bad responses.
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import struct
from dataclasses import dataclass, field

import cbor2
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

UP, UV, BE, BS, AT = 0x01, 0x04, 0x08, 0x10, 0x40


def b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def b64d(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


@dataclass
class SoftKey:
    """One credential held by the authenticator."""

    credential_id: bytes = field(default_factory=lambda: secrets.token_bytes(32))
    private_key: ec.EllipticCurvePrivateKey = field(default_factory=lambda: ec.generate_private_key(ec.SECP256R1()))
    user_handle: bytes = b""
    sign_count: int = 0

    def cose_public_key(self) -> bytes:
        numbers = self.private_key.public_key().public_numbers()
        return cbor2.dumps({1: 2, 3: -7, -1: 1, -2: numbers.x.to_bytes(32, "big"), -3: numbers.y.to_bytes(32, "big")})


@dataclass
class SoftAuthenticator:
    origin: str = "https://wifi.home.example"
    rp_id: str = "wifi.home.example"
    user_verified: bool = True
    backup_eligible: bool = True
    backed_up: bool = True
    counter_step: int = 0  # 0 = synced-passkey style counter that stays 0
    aaguid: bytes = bytes(16)
    keys: list[SoftKey] = field(default_factory=list)

    def _flags(self, attested: bool, user_verified: bool | None) -> int:
        flags = UP
        if self.user_verified if user_verified is None else user_verified:
            flags |= UV
        if self.backup_eligible:
            flags |= BE
        if self.backed_up:
            flags |= BS
        if attested:
            flags |= AT
        return flags

    @staticmethod
    def _client_data(type_: str, challenge: str, origin: str) -> bytes:
        return json.dumps({"type": type_, "challenge": challenge, "origin": origin, "crossOrigin": False}).encode()

    def create(
        self,
        options: dict,
        *,
        origin: str | None = None,
        rp_id: str | None = None,
        user_verified: bool | None = None,
        challenge: str | None = None,
        key: SoftKey | None = None,
    ) -> dict:
        """navigator.credentials.create() for the given (JSON) options. Returns the registration JSON."""
        key = key or SoftKey(user_handle=b64d(options["user"]["id"]))
        rp_hash = hashlib.sha256((rp_id or self.rp_id).encode()).digest()
        attested = self.aaguid + struct.pack(">H", len(key.credential_id)) + key.credential_id + key.cose_public_key()
        auth_data = rp_hash + bytes([self._flags(True, user_verified)]) + struct.pack(">I", key.sign_count) + attested
        client_data = self._client_data("webauthn.create", challenge or options["challenge"], origin or self.origin)
        attestation = cbor2.dumps({"fmt": "none", "attStmt": {}, "authData": auth_data})
        self.keys.append(key)
        return {
            "id": b64e(key.credential_id),
            "rawId": b64e(key.credential_id),
            "type": "public-key",
            "response": {
                "clientDataJSON": b64e(client_data),
                "attestationObject": b64e(attestation),
                "transports": ["internal", "hybrid"],
            },
            "clientExtensionResults": {},
            "authenticatorAttachment": "platform",
        }

    def get(
        self,
        options: dict,
        *,
        key: SoftKey | None = None,
        origin: str | None = None,
        rp_id: str | None = None,
        user_verified: bool | None = None,
        challenge: str | None = None,
        sign_count: int | None = None,
        user_handle: bytes | None = None,
        omit_user_handle: bool = False,
    ) -> dict:
        """navigator.credentials.get() with the given key (default: the last one created)."""
        key = key or self.keys[-1]
        if sign_count is None:
            key.sign_count += self.counter_step
            sign_count = key.sign_count
        rp_hash = hashlib.sha256((rp_id or self.rp_id).encode()).digest()
        auth_data = rp_hash + bytes([self._flags(False, user_verified)]) + struct.pack(">I", sign_count)
        client_data = self._client_data("webauthn.get", challenge or options["challenge"], origin or self.origin)
        signature = key.private_key.sign(auth_data + hashlib.sha256(client_data).digest(), ec.ECDSA(hashes.SHA256()))
        handle = user_handle if user_handle is not None else key.user_handle
        return {
            "id": b64e(key.credential_id),
            "rawId": b64e(key.credential_id),
            "type": "public-key",
            "response": {
                "clientDataJSON": b64e(client_data),
                "authenticatorData": b64e(auth_data),
                "signature": b64e(signature),
                "userHandle": None if omit_user_handle else b64e(handle),
            },
            "clientExtensionResults": {},
            "authenticatorAttachment": "platform",
        }
