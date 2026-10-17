"""Stage C step 2: LOCAL_MOCK-only authentication. Negative tests for tampering, expiry,
wrong audience/issuer/type/lifetime, wrong tenant, privilege escalation, refresh replay,
password salts and parameter floors, and refusal outside local development."""

import base64
import hashlib
import hmac
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from panasa_factory_api import local_auth as la
from panasa_factory_api.accounts import (
    ROLE_WRITE,
    LocalAccountStore,
    LocalAuthService,
    require_role,
)
from panasa_factory_api.local_auth import (
    InvalidTokenError,
    LocalAuthRefusedError,
    Role,
    TokenCodec,
)

ENV = {"RUNTIME_ENVIRONMENT": "development", "PANASA_DEPLOYMENT_TARGET": "local"}
NOW = datetime(2026, 10, 17, 12, 0, tzinfo=UTC)
PASSWORD = "correct horse battery staple"


class Clock:
    def __init__(self) -> None:
        self.now = NOW

    def __call__(self) -> datetime:
        return self.now


@pytest.fixture
def key(tmp_path: Path) -> bytes:
    return la.load_or_create_key(tmp_path / "token_key")


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
def codec(key: bytes, clock: Clock) -> TokenCodec:
    return TokenCodec(key, ENV, clock)


@pytest.fixture
def service(tmp_path: Path, codec: TokenCodec) -> tuple[LocalAuthService, LocalAccountStore]:
    store = LocalAccountStore(tmp_path / "accounts.sqlite", ENV)
    return LocalAuthService(store, codec), store


def _forge(key: bytes, payload: dict[str, Any]) -> str:
    """Re-sign an arbitrary payload with the REAL key (an insider with the key, or a
    future service sharing it): the codec must still refuse anything off-contract."""
    body = la._b64e(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode())
    sig = la._b64e(hmac.new(key, la._DOMAIN + body.encode(), hashlib.sha256).digest())
    return f"pft1.{body}.{sig}"


def _payload(token: str) -> dict[str, Any]:
    body = token.split(".")[1]
    return dict(json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))))


# --- local only ------------------------------------------------------------------------


@pytest.mark.parametrize(
    "env",
    [
        {"RUNTIME_ENVIRONMENT": "production", "PANASA_DEPLOYMENT_TARGET": "local"},
        {"RUNTIME_ENVIRONMENT": "development", "PANASA_DEPLOYMENT_TARGET": "customer_aws"},
        {},
    ],
)
def test_refused_outside_local_development(env: dict[str, str], key: bytes, tmp_path: Path) -> None:
    with pytest.raises(LocalAuthRefusedError):
        TokenCodec(key, env)
    with pytest.raises(LocalAuthRefusedError):
        LocalAccountStore(tmp_path / "a.sqlite", env)


def test_key_is_random_persistent_and_long_enough(tmp_path: Path) -> None:
    first = la.load_or_create_key(tmp_path / "k")
    assert len(first) == 32 and la.load_or_create_key(tmp_path / "k") == first
    assert la.load_or_create_key(tmp_path / "other") != first
    with pytest.raises(LocalAuthRefusedError):
        TokenCodec(b"short", ENV)


# --- codec: tampering, expiry, audience, type, lifetime ----------------------------------


def test_round_trip(codec: TokenCodec) -> None:
    claims = codec.verify(codec.issue("usr-1", "tenant-a", Role.DEVELOPER, "access"), "access")
    assert (claims.user_id, claims.tenant_id, claims.role) == ("usr-1", "tenant-a", Role.DEVELOPER)
    assert claims.expires_at - claims.issued_at == la.ACCESS_TTL


def test_tampered_payload_or_signature_is_refused(codec: TokenCodec) -> None:
    token = codec.issue("usr-1", "tenant-a", Role.ANALYST, "access")
    prefix, body, sig = token.split(".")
    payload = _payload(token) | {"role": "admin"}
    escalated = la._b64e(json.dumps(payload, sort_keys=True, separators=(",", ":")).encode())
    flipped = sig[:-2] + ("A" if sig[-2] != "A" else "B") + sig[-1]
    for bad in (
        f"{prefix}.{escalated}.{sig}",  # role changed, old signature
        f"{prefix}.{body}.{flipped}",  # signature changed
        f"pft2.{body}.{sig}",  # another format
        f"{prefix}.{body}",  # truncated
        f"{prefix}.{body}.{sig}.extra",
        f"{prefix}.{body}={sig}",
        token + "=",  # non-canonical encoding
        "",
        "x" * 5000,
    ):
        with pytest.raises(InvalidTokenError):
            codec.verify(bad, "access")


def test_a_token_signed_with_another_key_is_refused(codec: TokenCodec, clock: Clock) -> None:
    other = TokenCodec(b"\x01" * 32, ENV, clock)
    with pytest.raises(InvalidTokenError):
        codec.verify(other.issue("usr-1", "tenant-a", Role.ADMIN, "access"), "access")


def test_expiry_and_not_yet_valid(codec: TokenCodec, clock: Clock) -> None:
    token = codec.issue("usr-1", "tenant-a", Role.DEVELOPER, "access")
    clock.now = NOW + la.ACCESS_TTL
    with pytest.raises(InvalidTokenError):
        codec.verify(token, "access")
    clock.now = NOW - timedelta(minutes=5)  # issued "in the future" beyond the skew
    with pytest.raises(InvalidTokenError):
        codec.verify(token, "access")


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("aud", "another-service"),
        ("iss", "someone-else"),
        ("typ", "refresh"),
        ("role", "superuser"),
        ("sub", ""),
        ("tid", 7),
        ("iat", True),
        ("exp", "9999999999"),
    ],
)
def test_off_contract_claims_are_refused_even_with_a_valid_signature(
    key: bytes, codec: TokenCodec, field: str, value: Any
) -> None:
    payload = _payload(codec.issue("usr-1", "tenant-a", Role.DEVELOPER, "access"))
    payload[field] = value
    with pytest.raises(InvalidTokenError):
        codec.verify(_forge(key, payload), "access")


def test_extra_missing_or_long_lived_claims_are_refused(key: bytes, codec: TokenCodec) -> None:
    payload = _payload(codec.issue("usr-1", "tenant-a", Role.DEVELOPER, "access"))
    with pytest.raises(InvalidTokenError):
        codec.verify(_forge(key, payload | {"scope": "admin"}), "access")
    with pytest.raises(InvalidTokenError):
        codec.verify(_forge(key, {k: v for k, v in payload.items() if k != "jti"}), "access")
    with pytest.raises(InvalidTokenError):  # a self-chosen lifetime
        codec.verify(_forge(key, payload | {"exp": payload["exp"] + 86_400}), "access")


def test_token_types_are_not_interchangeable(codec: TokenCodec) -> None:
    refresh = codec.issue("usr-1", "tenant-a", Role.DEVELOPER, "refresh")
    access = codec.issue("usr-1", "tenant-a", Role.DEVELOPER, "access")
    with pytest.raises(InvalidTokenError):
        codec.verify(refresh, "access")
    with pytest.raises(InvalidTokenError):
        codec.verify(access, "refresh")


# --- account binding: tenant, escalation, deactivation, refresh replay ----------------


def test_login_and_authenticate(service: tuple[LocalAuthService, LocalAccountStore]) -> None:
    auth, store = service
    account = store.create("tenant-a", "Dev@Example.test", Role.DEVELOPER, PASSWORD)
    pair = auth.login("dev@example.test", PASSWORD)
    assert pair is not None
    principal = auth.authenticate(pair.access_token)
    assert (principal.user_id, principal.tenant_id, principal.role) == (
        account.user_id,
        "tenant-a",
        Role.DEVELOPER,
    )
    assert auth.login("dev@example.test", "wrong password!!") is None
    assert auth.login("nobody@example.test", PASSWORD) is None


def test_wrong_tenant_is_refused_even_when_validly_signed(
    key: bytes, codec: TokenCodec, service: tuple[LocalAuthService, LocalAccountStore]
) -> None:
    auth, store = service
    account = store.create("tenant-a", "a@example.test", Role.DEVELOPER, PASSWORD)
    payload = _payload(codec.issue(account.user_id, "tenant-a", Role.DEVELOPER, "access"))
    with pytest.raises(InvalidTokenError):
        auth.authenticate(_forge(key, payload | {"tid": "tenant-b"}))


def test_privilege_escalation_is_refused(
    key: bytes, codec: TokenCodec, service: tuple[LocalAuthService, LocalAccountStore]
) -> None:
    auth, store = service
    analyst = store.create("tenant-a", "an@example.test", Role.ANALYST, PASSWORD)
    pair = auth.login("an@example.test", PASSWORD)
    assert pair is not None
    payload = _payload(pair.access_token)
    with pytest.raises(InvalidTokenError):  # validly signed, but not the account's role
        auth.authenticate(_forge(key, payload | {"role": "admin"}))
    principal = auth.authenticate(pair.access_token)
    with pytest.raises(PermissionError):
        require_role(principal, ROLE_WRITE)
    store.set_role(analyst.user_id, Role.AUDITOR)  # a downgrade invalidates old tokens
    with pytest.raises(InvalidTokenError):
        auth.authenticate(pair.access_token)


def test_deactivated_or_unknown_accounts_are_refused(
    codec: TokenCodec, service: tuple[LocalAuthService, LocalAccountStore]
) -> None:
    auth, store = service
    account = store.create("tenant-a", "x@example.test", Role.ADMIN, PASSWORD)
    pair = auth.login("x@example.test", PASSWORD)
    assert pair is not None
    store.deactivate(account.user_id)
    with pytest.raises(InvalidTokenError):
        auth.authenticate(pair.access_token)
    assert auth.login("x@example.test", PASSWORD) is None
    with pytest.raises(InvalidTokenError):
        auth.authenticate(codec.issue("usr-ghost", "tenant-a", Role.ADMIN, "access"))


def test_refresh_rotates_and_a_replayed_refresh_token_is_refused(
    service: tuple[LocalAuthService, LocalAccountStore],
) -> None:
    auth, store = service
    store.create("tenant-a", "r@example.test", Role.DEVELOPER, PASSWORD)
    pair = auth.login("r@example.test", PASSWORD)
    assert pair is not None
    renewed = auth.refresh(pair.refresh_token)
    assert renewed.refresh_token != pair.refresh_token
    with pytest.raises(InvalidTokenError):
        auth.refresh(pair.refresh_token)  # single use
    with pytest.raises(InvalidTokenError):
        auth.refresh(renewed.access_token)  # an access token is not a refresh token


# --- passwords ---------------------------------------------------------------------------


def test_password_hashes_use_unique_salts_and_verify_constant_time() -> None:
    first, second = la.hash_password(PASSWORD), la.hash_password(PASSWORD)
    assert first != second and first.split("$")[5] != second.split("$")[5]
    assert la.verify_password(PASSWORD, first) and not la.verify_password(PASSWORD + "x", first)
    with pytest.raises(ValueError):
        la.hash_password("short")


def test_weaker_or_malformed_stored_hashes_are_refused() -> None:
    parts = la.hash_password(PASSWORD).split("$")
    weak = "$".join([*parts[:2], str(2**10), *parts[3:]])
    assert not la.verify_password(PASSWORD, weak)
    assert not la.verify_password(PASSWORD, "md5$abc")
    assert not la.verify_password(PASSWORD, "scrypt$v1$32768$8$1$!!$!!")
