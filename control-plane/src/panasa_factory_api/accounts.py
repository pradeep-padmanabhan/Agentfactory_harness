"""LOCAL_MOCK-ONLY Factory accounts (SQLite) and token-to-account binding.

The tenant and role of a request come from the CURRENT account record, never from a
client header (``X-Tenant-Id`` is ignored) and never from token claims alone: a verified
token is accepted only if its account still exists, is active and still has exactly the
token's tenant and role. Refresh tokens are single use (rotation): a replayed refresh
token is refused and revokes nothing silently.
"""

import secrets
import sqlite3
import threading
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

from panasa_factory_api.local_auth import (
    InvalidTokenError,
    Role,
    TokenCodec,
    burn_password_check,
    ensure_local,
    hash_password,
    verify_password,
)

_SCHEMA: Final = """
CREATE TABLE IF NOT EXISTS accounts (
    user_id TEXT PRIMARY KEY, tenant_id TEXT NOT NULL, email TEXT NOT NULL UNIQUE,
    role TEXT NOT NULL, password_hash TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS used_refresh_tokens (
    token_id TEXT PRIMARY KEY, user_id TEXT NOT NULL, used_at TEXT NOT NULL
);
"""


@dataclass(frozen=True, slots=True)
class Account:
    user_id: str
    tenant_id: str
    email: str
    role: Role
    active: bool


@dataclass(frozen=True, slots=True)
class Principal:
    """An authenticated Factory user, bound to the current account record."""

    user_id: str
    tenant_id: str
    email: str
    role: Role


@dataclass(frozen=True, slots=True)
class TokenPair:
    access_token: str
    refresh_token: str
    expires_in: int


class LocalAccountStore:
    def __init__(self, path: Path, env: Mapping[str, str]) -> None:
        ensure_local(env)
        self._path = path
        self._lock = threading.Lock()
        path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as db:
            db.executescript(_SCHEMA)

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        db = sqlite3.connect(self._path, isolation_level=None, timeout=30)
        try:
            yield db
        finally:
            db.close()

    @staticmethod
    def _row(row: tuple[object, ...] | None) -> Account | None:
        if row is None:
            return None
        return Account(
            user_id=str(row[0]),
            tenant_id=str(row[1]),
            email=str(row[2]),
            role=Role(str(row[3])),
            active=bool(row[4]),
        )

    def create(self, tenant_id: str, email: str, role: Role, password: str) -> Account:
        if not tenant_id or not email or len(email) > 254:
            raise ValueError("tenant and email are required")
        user_id = "usr-" + secrets.token_hex(12)
        hashed = hash_password(password)
        with self._lock, self._connect() as db:
            db.execute(
                "INSERT INTO accounts VALUES (?, ?, ?, ?, ?, 1, ?)",
                (user_id, tenant_id, email.lower(), Role(role).value, hashed, _now()),
            )
        return Account(user_id, tenant_id, email.lower(), Role(role), True)

    def get(self, user_id: str) -> Account | None:
        with self._connect() as db:
            row = db.execute(
                "SELECT user_id, tenant_id, email, role, active FROM accounts WHERE user_id = ?",
                (user_id,),
            ).fetchone()
        return self._row(row)

    def set_role(self, user_id: str, role: Role) -> None:
        with self._lock, self._connect() as db:
            db.execute("UPDATE accounts SET role = ? WHERE user_id = ?", (role.value, user_id))

    def deactivate(self, user_id: str) -> None:
        with self._lock, self._connect() as db:
            db.execute("UPDATE accounts SET active = 0 WHERE user_id = ?", (user_id,))

    def check_password(self, email: str, password: str) -> Account | None:
        """Same scrypt cost whether or not the account exists (no user enumeration)."""
        with self._connect() as db:
            row = db.execute(
                "SELECT user_id, tenant_id, email, role, active, password_hash FROM accounts "
                "WHERE email = ?",
                (email.lower(),),
            ).fetchone()
        if row is None:
            burn_password_check(password)
            return None
        account = self._row(row[:5])
        if not verify_password(password, str(row[5])) or account is None or not account.active:
            return None
        return account

    def consume_refresh(self, token_id: str, user_id: str) -> bool:
        """Mark a refresh token used. False if it was already used (replay)."""
        with self._lock, self._connect() as db:
            try:
                db.execute(
                    "INSERT INTO used_refresh_tokens VALUES (?, ?, ?)", (token_id, user_id, _now())
                )
            except sqlite3.IntegrityError:
                return False
        return True


def _now() -> str:
    return datetime.now(UTC).isoformat()


class LocalAuthService:
    """Login, refresh and request authentication over one store and one codec."""

    def __init__(self, store: LocalAccountStore, codec: TokenCodec) -> None:
        self._store = store
        self._codec = codec

    def _pair(self, account: Account) -> TokenPair:
        access = self._codec.issue(account.user_id, account.tenant_id, account.role, "access")
        refresh = self._codec.issue(account.user_id, account.tenant_id, account.role, "refresh")
        return TokenPair(access, refresh, expires_in=15 * 60)

    def login(self, email: str, password: str) -> TokenPair | None:
        account = self._store.check_password(email, password)
        return None if account is None else self._pair(account)

    def _bound(self, user_id: str, tenant_id: str, role: Role) -> Account:
        account = self._store.get(user_id)
        if (
            account is None
            or not account.active
            or account.tenant_id != tenant_id
            or account.role is not role
        ):
            raise InvalidTokenError()  # stale, forged or escalated claims
        return account

    def refresh(self, refresh_token: str) -> TokenPair:
        claims = self._codec.verify(refresh_token, "refresh")
        account = self._bound(claims.user_id, claims.tenant_id, claims.role)
        if not self._store.consume_refresh(claims.token_id, claims.user_id):
            raise InvalidTokenError()  # single use
        return self._pair(account)

    def authenticate(self, access_token: str) -> Principal:
        """The ONLY way a request gets a tenant and a role. Raises ``InvalidTokenError``."""
        claims = self._codec.verify(access_token, "access")
        account = self._bound(claims.user_id, claims.tenant_id, claims.role)
        return Principal(account.user_id, account.tenant_id, account.email, account.role)


ROLE_READ: Final = frozenset({Role.ADMIN, Role.DEVELOPER, Role.ANALYST, Role.AUDITOR})
ROLE_WRITE: Final = frozenset({Role.ADMIN, Role.DEVELOPER})


def require_role(principal: Principal, allowed: frozenset[Role]) -> None:
    if principal.role not in allowed:
        raise PermissionError("forbidden")


__all__ = [
    "ROLE_READ",
    "ROLE_WRITE",
    "Account",
    "LocalAccountStore",
    "LocalAuthService",
    "Principal",
    "TokenPair",
    "require_role",
]
