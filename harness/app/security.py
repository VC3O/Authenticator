from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def _key_from_environment(name: str, default: bytes | None = None) -> bytes:
    encoded = os.environ.get(name)
    if encoded:
        try:
            value = base64.urlsafe_b64decode(encoded.encode("ascii"))
        except (ValueError, UnicodeDecodeError) as exc:
            raise ValueError(f"{name} must be urlsafe-base64") from exc
        if len(value) != 32:
            raise ValueError(f"{name} must decode to 32 bytes")
        return value
    if default is not None:
        return default
    return os.urandom(32)


@dataclass
class SecretBuffer:
    """Short-lived AES-GCM buffer; callers own TTL and deletion semantics."""

    encryption_key: bytes
    fingerprint_key: bytes

    @classmethod
    def create_for_harness(cls) -> "SecretBuffer":
        return cls(
            encryption_key=_key_from_environment("AUTHENTICATOR_BUFFER_KEY"),
            fingerprint_key=_key_from_environment("AUTHENTICATOR_FINGERPRINT_KEY"),
        )

    def put(self, capability_id: str, secret: str) -> bytes:
        nonce = os.urandom(12)
        aad = capability_id.encode("utf-8")
        ciphertext = AESGCM(self.encryption_key).encrypt(nonce, secret.encode("utf-8"), aad)
        return nonce + ciphertext

    def get(self, capability_id: str, encrypted: bytes) -> str:
        if len(encrypted) < 13:
            raise ValueError("invalid encrypted secret")
        plaintext = AESGCM(self.encryption_key).decrypt(
            encrypted[:12], encrypted[12:], capability_id.encode("utf-8")
        )
        return plaintext.decode("utf-8")

    def fingerprint(self, value: str) -> str:
        return hmac.new(
            self.fingerprint_key,
            value.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()


def constant_time_equal(left: str, right: str) -> bool:
    return hmac.compare_digest(left.encode("utf-8"), right.encode("utf-8"))


ENROLLMENT_TOKEN_VERSION = "v2"
ENROLLMENT_TOKEN_MAX_LIFETIME_SECONDS = 10 * 60


def issue_enrollment_token(
    device_id: str,
    signing_key: bytes,
    *,
    issued_at: datetime | None = None,
    lifetime_seconds: int = ENROLLMENT_TOKEN_MAX_LIFETIME_SECONDS,
) -> str:
    """Create a scoped, short-lived token for an authorized control plane.

    The token is intended to be handed to an operator once.  The gateway
    stores only its keyed fingerprint and verifies this signed claim at
    enrollment time; the signing key must remain in deployment secret
    management and is never written to the repository.
    """
    if not device_id or not device_id.strip():
        raise ValueError("device_id must not be blank")
    if not 1 <= lifetime_seconds <= ENROLLMENT_TOKEN_MAX_LIFETIME_SECONDS:
        raise ValueError("enrollment token lifetime must be at most ten minutes")
    issued = (issued_at or datetime.now(UTC)).astimezone(UTC)
    expires = issued + timedelta(seconds=lifetime_seconds)
    claims = {
        "device_id": device_id.strip(),
        "exp": int(expires.timestamp()),
        "iat": int(issued.timestamp()),
        "nonce": secrets.token_urlsafe(18),
    }
    encoded = base64.urlsafe_b64encode(
        json.dumps(claims, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).rstrip(b"=").decode("ascii")
    signature = hmac.new(signing_key, encoded.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{ENROLLMENT_TOKEN_VERSION}.{encoded}.{signature}"


def validate_enrollment_token(
    token: str,
    expected_device_id: str,
    signing_key: bytes,
    *,
    now: datetime | None = None,
) -> bool:
    """Validate token scope, signature and the ten-minute lifetime."""
    try:
        version, encoded, signature = token.split(".", 2)
        if version != ENROLLMENT_TOKEN_VERSION or len(signature) != 64:
            return False
        expected_signature = hmac.new(
            signing_key,
            encoded.encode("ascii"),
            hashlib.sha256,
        ).hexdigest()
        if not hmac.compare_digest(signature, expected_signature):
            return False
        padding = "=" * (-len(encoded) % 4)
        claims = json.loads(base64.urlsafe_b64decode((encoded + padding).encode("ascii")))
        if not isinstance(claims, dict) or set(claims) != {"device_id", "exp", "iat", "nonce"}:
            return False
        if claims["device_id"] != expected_device_id or not isinstance(claims["nonce"], str) or not claims["nonce"]:
            return False
        issued = int(claims["iat"])
        expires = int(claims["exp"])
        if expires <= issued or expires - issued > ENROLLMENT_TOKEN_MAX_LIFETIME_SECONDS:
            return False
        current = int((now or datetime.now(UTC)).timestamp())
        return issued <= current + 5 and current < expires
    except (AttributeError, ValueError, TypeError, KeyError, json.JSONDecodeError, UnicodeError):
        return False
