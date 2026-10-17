"""LOCAL_MOCK-ONLY Factory authentication (Stage C step 2, approved 2026-10-17).

This is deliberately NOT a JWT library and NOT for production:

- one fixed token format ``pft1.<payload>.<signature>``: HMAC-SHA256 over a domain-separated
  message, no header and no algorithm negotiation (nothing for an attacker to choose);
- fixed issuer, audience and lifetimes (access 15 min, refresh 7 days); the payload must
  carry exactly the expected claims;
- a random 256-bit signing key (``secrets``), created on first use in the local data
  directory, owner-only where the OS allows;
- constant-time signature comparison;
- every verified token is re-bound to the CURRENT account record (``authenticate``): the
  account must exist, be active, and still have the token's tenant and role, so a stale or
  forged role/tenant is refused (no privilege escalation, no tenant hopping);
- passwords: ``hashlib.scrypt`` with a unique 128-bit salt per password and a parameter
  floor (a stored hash with weaker parameters is refused, not accepted);
- everything refuses to construct outside ``RUNTIME_ENVIRONMENT`` development/test with
  ``PANASA_DEPLOYMENT_TARGET=local``.
"""

import base64
import binascii
import contextlib
import hashlib
import hmac
import json
import os
import secrets
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import Final, Literal

TOKEN_PREFIX: Final = "pft1"  # noqa: S105 - a format tag, not a secret
ISSUER: Final = "panasa-local-factory"
AUDIENCE: Final = "panasa-factory-api"
ACCESS_TTL: Final = timedelta(minutes=15)
REFRESH_TTL: Final = timedelta(days=7)
CLOCK_SKEW: Final = timedelta(seconds=30)
KEY_BYTES: Final = 32
MAX_TOKEN_CHARS: Final = 2048
_DOMAIN: Final = b"panasa-local-factory-token:v1\x00"
_CLAIMS: Final = frozenset({"iss", "aud", "sub", "tid", "role", "typ", "iat", "exp", "jti"})

TokenType = Literal["access", "refresh"]
_TTL: Final[Mapping[str, timedelta]] = {"access": ACCESS_TTL, "refresh": REFRESH_TTL}


class Role(StrEnum):
    """Legacy Factory roles (UI contract)."""

    ADMIN = "admin"
    DEVELOPER = "developer"
    ANALYST = "analyst"
    AUDITOR = "auditor"


class LocalAuthRefusedError(RuntimeError):
    """Local authentication is refused outside LOCAL development/test."""


class InvalidTokenError(Exception):
    """Any token problem. Deliberately carries no detail (no oracle)."""


def ensure_local(env: Mapping[str, str]) -> None:
    if env.get("RUNTIME_ENVIRONMENT") not in ("development", "test") or (
        env.get("PANASA_DEPLOYMENT_TARGET") != "local"
    ):
        raise LocalAuthRefusedError("local_auth_refused_outside_local_development")


def _b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64d(text: str) -> bytes:
    if not text or len(text) > MAX_TOKEN_CHARS or "=" in text:
        raise InvalidTokenError()
    try:
        raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except (binascii.Error, ValueError):
        raise InvalidTokenError() from None
    if _b64e(raw) != text:  # canonical encoding only (no malleable variants)
        raise InvalidTokenError()
    return raw


def load_or_create_key(path: Path) -> bytes:
    """A random 256-bit key, created once (atomic replace), owner-only where possible."""
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_suffix(".tmp")
        temporary.write_bytes(secrets.token_bytes(KEY_BYTES))
        with contextlib.suppress(OSError):
            os.chmod(temporary, 0o600)
        os.replace(temporary, path)
    key = path.read_bytes()
    if len(key) < KEY_BYTES:
        raise LocalAuthRefusedError("local_signing_key_too_short")
    return key


@dataclass(frozen=True, slots=True)
class Claims:
    user_id: str
    tenant_id: str
    role: Role
    token_type: TokenType
    issued_at: datetime
    expires_at: datetime
    token_id: str


class TokenCodec:
    """Issue and verify the single fixed local token format."""

    def __init__(
        self,
        key: bytes,
        env: Mapping[str, str],
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        ensure_local(env)
        if len(key) < KEY_BYTES:
            raise LocalAuthRefusedError("local_signing_key_too_short")
        self._key = key
        self._clock = clock

    def _sign(self, payload_b64: str) -> str:
        message = _DOMAIN + payload_b64.encode("ascii")
        return _b64e(hmac.new(self._key, message, hashlib.sha256).digest())

    def issue(self, user_id: str, tenant_id: str, role: Role, token_type: TokenType) -> str:
        now = self._clock()
        payload = {
            "iss": ISSUER,
            "aud": AUDIENCE,
            "sub": user_id,
            "tid": tenant_id,
            "role": Role(role).value,
            "typ": token_type,
            "iat": int(now.timestamp()),
            "exp": int((now + _TTL[token_type]).timestamp()),
            "jti": secrets.token_hex(16),
        }
        body = _b64e(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode())
        return f"{TOKEN_PREFIX}.{body}.{self._sign(body)}"

    def verify(self, token: str, expected_type: TokenType) -> Claims:
        if not isinstance(token, str) or len(token) > MAX_TOKEN_CHARS:
            raise InvalidTokenError()
        parts = token.split(".")
        if len(parts) != 3 or parts[0] != TOKEN_PREFIX:
            raise InvalidTokenError()
        _, body, signature = parts
        _b64d(signature)  # canonical form check before comparison
        if not hmac.compare_digest(self._sign(body), signature):
            raise InvalidTokenError()
        try:
            payload = json.loads(_b64d(body))
        except ValueError:
            raise InvalidTokenError() from None
        if not isinstance(payload, dict) or set(payload) != _CLAIMS:
            raise InvalidTokenError()
        if payload["iss"] != ISSUER or payload["aud"] != AUDIENCE:
            raise InvalidTokenError()
        if payload["typ"] != expected_type:
            raise InvalidTokenError()
        iat, exp = payload["iat"], payload["exp"]
        if type(iat) is not int or type(exp) is not int:  # never bool, float or str
            raise InvalidTokenError()
        if exp - iat != int(_TTL[expected_type].total_seconds()):  # fixed lifetime
            raise InvalidTokenError()
        now = self._clock()
        issued = datetime.fromtimestamp(iat, UTC)
        expires = datetime.fromtimestamp(exp, UTC)
        if issued > now + CLOCK_SKEW or now >= expires:
            raise InvalidTokenError()
        for name in ("sub", "tid", "jti"):
            if not isinstance(payload[name], str) or not 0 < len(payload[name]) <= 128:
                raise InvalidTokenError()
        try:
            role = Role(payload["role"])
        except ValueError:
            raise InvalidTokenError() from None
        return Claims(
            user_id=payload["sub"],
            tenant_id=payload["tid"],
            role=role,
            token_type=expected_type,
            issued_at=issued,
            expires_at=expires,
            token_id=payload["jti"],
        )


# --- passwords -----------------------------------------------------------------------

SCRYPT_N: Final = 2**15
SCRYPT_R: Final = 8
SCRYPT_P: Final = 1
_SALT_BYTES: Final = 16
_DKLEN: Final = 32
_MAXMEM: Final = 64 * 1024 * 1024


def _scrypt(password: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    return hashlib.scrypt(
        password.encode("utf-8"), salt=salt, n=n, r=r, p=p, dklen=_DKLEN, maxmem=_MAXMEM
    )


def hash_password(password: str) -> str:
    if not 12 <= len(password) <= 1024:
        raise ValueError("password must be 12..1024 characters")
    salt = secrets.token_bytes(_SALT_BYTES)  # unique per password
    digest = _scrypt(password, salt, SCRYPT_N, SCRYPT_R, SCRYPT_P)
    return f"scrypt$v1${SCRYPT_N}${SCRYPT_R}${SCRYPT_P}${_b64e(salt)}${_b64e(digest)}"


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, version, n, r, p, salt, digest = stored.split("$")
        params = (int(n), int(r), int(p))
        if (scheme, version) != ("scrypt", "v1") or params < (SCRYPT_N, SCRYPT_R, SCRYPT_P):
            return False  # never accept weaker stored parameters
        if params[0] > 2**20 or params[1] > 32 or params[2] > 16:
            return False
        expected = _b64d(digest)
        candidate = _scrypt(password, _b64d(salt), *params)
    except (ValueError, InvalidTokenError):
        return False
    return hmac.compare_digest(candidate, expected)


# A fixed dummy hash: login for an unknown account costs the same scrypt work.
_DUMMY_SALT: Final = b"\x00" * _SALT_BYTES


def burn_password_check(password: str) -> None:
    _scrypt(password[:1024], _DUMMY_SALT, SCRYPT_N, SCRYPT_R, SCRYPT_P)


__all__ = [
    "ACCESS_TTL",
    "AUDIENCE",
    "ISSUER",
    "REFRESH_TTL",
    "Claims",
    "InvalidTokenError",
    "LocalAuthRefusedError",
    "Role",
    "TokenCodec",
    "burn_password_check",
    "ensure_local",
    "hash_password",
    "load_or_create_key",
    "verify_password",
]
