"""The persistent Factory account directory and token revocations for identity-provider mode
(D16F-C3/C4, AR-1118-10/11, approved 2026-11-18 for LOCAL implementation).

Stored in PostgreSQL by GATED migration 0026 (``factory_account_directory``), read and written
through each tenant's OWN Factory login (``PgBridge``): row-level security confines every
lookup to that tenant, so there is no cross-tenant handle here.

Authorisation model (C4): a Cognito access token AUTHENTICATES the user. The tenant it names
only selects which tenant's directory is consulted. The directory record, read on EVERY
authenticated request, is the authority: it must exist, be ``active`` and carry the role the
token presents. ``suspended`` and ``revoked`` accounts are refused while their tokens are still
unexpired; ``revoked`` is terminal (the database refuses any later change). Any directory or
revocation-store failure raises ``DirectoryUnavailableError`` and the request is refused.

Revocation (C4) never relies on token expiry or on the identity provider's global sign-out
alone: the status change takes effect at once, a subject sign-out is recorded in the shared,
persistent revocation list, and the identity provider is then asked to sign the user out
everywhere (``IdentityProviderSignOut``). A failed IdP call is reported and audited; the account
stays refused regardless.

Nothing here logs or stores a token. Audit events carry ids and codes only."""

import json
import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Final, Literal, Protocol

from panasa_providers_postgres.pools import UnknownTenantError

from panasa_factory_api.accounts import Account
from panasa_factory_api.audit import FactoryAudit
from panasa_factory_api.delegation_policy import RUNTIME_SCOPES
from panasa_factory_api.local_auth import Role
from panasa_factory_api.oidc_auth import DirectoryUnavailableError, VerifiedAccessToken
from panasa_factory_api.pgdb import PgBridge

Status = Literal["active", "suspended", "revoked"]
STATUSES: Final = frozenset({"active", "suspended", "revoked"})
_SUBJECT: Final = re.compile(r"[A-Za-z0-9._:@+-]{1,256}")
_REASON_MAX: Final = 512

_COLUMNS: Final = "subject, tenant_id, email, role, status, runtime_scopes"
_RAISE: Final = object()


class AccountChangeRefusedError(ValueError):
    """A refused directory change; ``code`` is a stable API error code."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


def _guard(action: Callable[[], Any], unknown_tenant: Any = None) -> Any:
    """Every backend failure becomes ``DirectoryUnavailableError`` (fail closed). Refusals
    raised on purpose pass through unchanged. A tenant with no Factory credential at all is
    not an outage: lookups return ``unknown_tenant`` (no account), which is then refused."""
    try:
        return action()
    except (AccountChangeRefusedError, DirectoryUnavailableError):
        raise
    except UnknownTenantError:
        if unknown_tenant is _RAISE:
            raise AccountChangeRefusedError("unknown_tenant") from None
        return unknown_tenant
    except Exception as error:
        raise DirectoryUnavailableError(type(error).__name__) from None


def _account(row: Any) -> Account:
    scopes = tuple(s for s in (row[5] or ()) if s in RUNTIME_SCOPES)  # unknown never honoured
    return Account(
        user_id=str(row[0]),
        tenant_id=str(row[1]),
        email=str(row[2]),
        role=Role(str(row[3])),
        active=str(row[4]) == "active",
        runtime_scopes=tuple(sorted(scopes)),
    )


def _reason(reason: str) -> str:
    text = reason.strip()
    if not text or len(text) > _REASON_MAX:
        raise AccountChangeRefusedError("reason_required")
    return text


class PostgresAccountDirectory:
    """``AccountDirectory`` on migration 0026. Provisioning is an operator act (from the
    identity provider's user lifecycle), never an implicit side effect of a sign-in."""

    def __init__(self, db: PgBridge) -> None:
        self._db = db

    def get_in_tenant(self, tenant_id: str, user_id: str) -> Account | None:
        def read() -> Account | None:
            with self._db.connect(tenant_id) as connection:
                row = connection.execute(
                    f"SELECT {_COLUMNS} FROM panasa.factory_accounts "  # noqa: S608
                    "WHERE tenant_id = ? AND subject = ?",
                    (tenant_id, user_id),
                ).fetchone()
            return None if row is None else _account(row)

        return _guard(read)  # type: ignore[no-any-return]

    def status_in_tenant(self, tenant_id: str, user_id: str) -> Status | None:
        def read() -> Status | None:
            with self._db.connect(tenant_id) as connection:
                row = connection.execute(
                    "SELECT status FROM panasa.factory_accounts "
                    "WHERE tenant_id = ? AND subject = ?",
                    (tenant_id, user_id),
                ).fetchone()
            return None if row is None else str(row[0])  # type: ignore[return-value]

        return _guard(read)  # type: ignore[no-any-return]

    def in_tenant(self, tenant_id: str) -> list[Account]:
        def read() -> list[Account]:
            with self._db.connect(tenant_id) as connection:
                rows = connection.execute(
                    f"SELECT {_COLUMNS} FROM panasa.factory_accounts "  # noqa: S608
                    "WHERE tenant_id = ? ORDER BY email",
                    (tenant_id,),
                ).fetchall()
            return [_account(r) for r in rows]

        return _guard(read, [])  # type: ignore[no-any-return]

    def provision(
        self,
        tenant_id: str,
        subject: str,
        email: str,
        role: Role,
        *,
        actor: str,
        reason: str,
        runtime_scopes: tuple[str, ...] = (),
    ) -> Account:
        if not _SUBJECT.fullmatch(subject) or not email or len(email) > 254:
            raise AccountChangeRefusedError("invalid_account")
        scopes = tuple(sorted(set(runtime_scopes)))
        if set(scopes) - RUNTIME_SCOPES:
            raise AccountChangeRefusedError("unknown_runtime_scope")
        why = _reason(reason)
        role = Role(role)

        def write() -> None:
            with self._db.transaction(tenant_id) as connection:
                exists = connection.execute(
                    "SELECT 1 FROM panasa.factory_accounts WHERE tenant_id = ? AND subject = ?",
                    (tenant_id, subject),
                ).fetchone()
                if exists is not None:
                    raise AccountChangeRefusedError("account_already_provisioned")
                connection.execute(
                    "INSERT INTO panasa.factory_accounts "
                    "(tenant_id, subject, email, role, runtime_scopes) VALUES (?, ?, ?, ?, ?)",
                    (tenant_id, subject, email.lower(), role.value, list(scopes)),
                )
                connection.execute(
                    "INSERT INTO panasa.factory_account_events "
                    "(tenant_id, subject, change, old_value, new_value, actor, reason) "
                    "VALUES (?, ?, 'provisioned', NULL, ?, ?, ?)",
                    (tenant_id, subject, role.value, actor, why),
                )

        _guard(write, _RAISE)
        return Account(subject, tenant_id, email.lower(), role, True, scopes)

    def set_runtime_scopes_in_tenant(
        self, tenant_id: str, user_id: str, scopes: tuple[str, ...]
    ) -> None:
        clean = sorted(set(scopes))
        if set(clean) - RUNTIME_SCOPES:
            raise AccountChangeRefusedError("unknown_runtime_scope")
        self._change(tenant_id, user_id, "runtime_scopes", json.dumps(clean), "admin", "scopes")

    def set_status(
        self, tenant_id: str, user_id: str, status: Status, *, actor: str, reason: str
    ) -> Status:
        """Returns the previous status. ``revoked`` is terminal (database-enforced too)."""
        if status not in STATUSES:
            raise AccountChangeRefusedError("invalid_status")
        return self._change(tenant_id, user_id, "status", status, actor, _reason(reason))  # type: ignore[return-value]

    def _change(
        self, tenant_id: str, user_id: str, change: str, value: str, actor: str, reason: str
    ) -> str:
        column = {"status": "status", "runtime_scopes": "runtime_scopes"}[change]

        def write() -> str:
            with self._db.transaction(tenant_id) as connection:
                row = connection.execute(
                    f"SELECT {column} FROM panasa.factory_accounts "  # noqa: S608
                    "WHERE tenant_id = ? AND subject = ? FOR UPDATE",
                    (tenant_id, user_id),
                ).fetchone()
                if row is None:
                    raise AccountChangeRefusedError("account_not_found")
                if change == "status" and str(row[0]) == "revoked":
                    raise AccountChangeRefusedError("account_revoked_terminal")
                old = (
                    json.dumps(sorted(row[0] or ())) if change == "runtime_scopes" else str(row[0])
                )
                new: Any = json.loads(value) if change == "runtime_scopes" else value
                connection.execute(
                    f"UPDATE panasa.factory_accounts SET {column} = ? "  # noqa: S608
                    "WHERE tenant_id = ? AND subject = ?",
                    (new, tenant_id, user_id),
                )
                connection.execute(
                    "INSERT INTO panasa.factory_account_events "
                    "(tenant_id, subject, change, old_value, new_value, actor, reason) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (tenant_id, user_id, change, old, value, actor, reason),
                )
                return old

        return _guard(write, _RAISE)  # type: ignore[no-any-return]


class PostgresRevocationList:
    """``RevocationList`` on migration 0026: shared by every Factory process, survives
    restarts. Read through the authenticating tenant's own login."""

    def __init__(self, db: PgBridge, clock: Callable[[], datetime] | None = None) -> None:
        self._db = db
        self._clock = clock or (lambda: datetime.now(UTC))

    def is_revoked(self, token: VerifiedAccessToken, tenant_id: str) -> bool:
        def read() -> bool:
            now = self._clock()
            with self._db.connect(tenant_id) as connection:
                rows = connection.execute(
                    "SELECT kind, effective_at, expires_at FROM panasa.factory_token_revocations "
                    "WHERE tenant_id = ? AND ((kind = 'token' AND value = ?) "
                    "OR (kind = 'origin' AND value = ?) OR (kind = 'subject' AND value = ?))",
                    (tenant_id, token.token_id, token.origin_token_id or "", token.subject),
                ).fetchall()
            for kind, effective_at, expires_at in rows:
                if kind == "subject":
                    if token.issued_at <= effective_at:
                        return True
                elif expires_at is None or expires_at > now:
                    return True
            return False

        return _guard(read, False)  # type: ignore[no-any-return]

    def revoke(
        self,
        tenant_id: str,
        kind: Literal["token", "origin", "subject"],
        value: str,
        *,
        actor: str,
        until: datetime | None = None,
        at: datetime | None = None,
    ) -> None:
        if kind == "subject" and until is not None:
            raise AccountChangeRefusedError("subject_revocation_has_no_expiry")
        if kind != "subject" and until is None:
            raise AccountChangeRefusedError("token_revocation_needs_expiry")
        effective = at or self._clock()

        def write() -> None:
            with self._db.transaction(tenant_id) as connection:
                connection.execute(
                    "INSERT INTO panasa.factory_token_revocations "
                    "(tenant_id, kind, value, effective_at, expires_at, revoked_by) "
                    "VALUES (?, ?, ?, ?, ?, ?) "
                    "ON CONFLICT (tenant_id, kind, value) DO UPDATE SET "
                    "effective_at = GREATEST(panasa.factory_token_revocations.effective_at, "
                    "EXCLUDED.effective_at), expires_at = EXCLUDED.expires_at, "
                    "revoked_by = EXCLUDED.revoked_by",
                    (tenant_id, kind, value, effective, until, actor),
                )

        _guard(write, _RAISE)


class IdentityProviderSignOut(Protocol):
    """Signs a subject out everywhere at the identity provider (Cognito
    ``AdminUserGlobalSignOut``; adapter in ``panasa_providers_aws``). Raises on failure."""

    def global_sign_out(self, subject: str) -> None: ...


@dataclass(frozen=True, slots=True)
class StatusChange:
    user_id: str
    previous: str
    status: str
    sign_out: Literal["done", "failed", "not_configured", "not_needed"]


class AccountAdministration:
    """Tenant-admin status changes (C4). Ordering is deliberate: (1) directory status, which
    every request reads, (2) subject sign-out in the persistent revocation list, (3) the
    identity provider's global sign-out. Steps 1 and 2 must succeed; step 3 is best effort
    and audited, because the account is already refused without it."""

    def __init__(
        self,
        directory: PostgresAccountDirectory,
        revocations: PostgresRevocationList,
        audit: FactoryAudit,
        sign_out: IdentityProviderSignOut | None,
    ) -> None:
        self._directory = directory
        self._revocations = revocations
        self._audit = audit
        self._sign_out = sign_out

    def set_status(
        self, tenant_id: str, actor: str, user_id: str, status: Status, reason: str
    ) -> StatusChange:
        if user_id == actor:
            raise AccountChangeRefusedError("self_status_change_refused")
        previous = self._directory.set_status(
            tenant_id, user_id, status, actor=actor, reason=reason
        )
        outcome: Literal["done", "failed", "not_configured", "not_needed"] = "not_needed"
        if status != "active":
            self._revocations.revoke(tenant_id, "subject", user_id, actor=actor)
            if self._sign_out is None:
                outcome = "not_configured"
            else:
                try:
                    self._sign_out.global_sign_out(user_id)
                    outcome = "done"
                except Exception:
                    outcome = "failed"
        self._audit.write(
            "account.status.changed",
            tenant_id=tenant_id,
            actor=actor,
            result="success",
            target_user=user_id,
            previous_status=previous,
            status=status,
            idp_sign_out=outcome,
        )
        return StatusChange(user_id, previous, status, outcome)


__all__ = [
    "STATUSES",
    "AccountAdministration",
    "AccountChangeRefusedError",
    "IdentityProviderSignOut",
    "PostgresAccountDirectory",
    "PostgresRevocationList",
    "StatusChange",
]
