"""Tenant-bound database roles (D16-C decision 1).

Every tenant workload has its OWN login role, created by ``panasa_provisioner`` (an
administrative workload, never a service) and registered in the protected
``panasa.tenant_roles`` mapping. Row-level security binds rows to the tenant of the
AUTHENTICATED login (``panasa.session_tenant()``), so a runtime holding its tenant's
credential cannot reach another tenant's rows even with arbitrary SQL.

Credentials: the provisioner returns the generated password ONCE to its caller, which must
store it in the secret manager under the tenant's own path. A runtime is given only its own
tenant's runtime credential (never another tenant's, never the Factory's).
"""

import base64
import hashlib
import hmac
import re
import secrets
from dataclasses import dataclass, field
from typing import Any, Final, Literal, cast

from panasa_providers_postgres.redaction import register_secret

Workload = Literal["factory", "runtime", "decider", "relay", "exporter"]
WORKLOADS: Final = ("factory", "runtime", "decider", "relay", "exporter")
GROUP: Final = {
    "factory": "panasa_factory",
    "runtime": "panasa_runtime",
    # D16-C D-B: the Decision Authority's per-tenant login (records operator decisions)
    "decider": "panasa_decider",
    # D16-C D3: the customer approval relay (brings customer-SIGNED activation records and
    # revocations in; verifies them, cannot mint them; reads nothing else)
    "relay": "panasa_record_relay",
    # D16F F7.2/F7 closure (F72-D4): the audit evidence exporter (read-only on its OWN
    # tenant's audit chain). Its login can be registered only in a database where gated
    # migration 0028 is active (``register_tenant_role`` refuses the kind elsewhere).
    "exporter": "panasa_audit_exporter",
}
SESSION_LIMITS: Final = {
    "factory": {"statement_timeout": "60s", "idle_in_transaction_session_timeout": "30s"},
    "runtime": {"statement_timeout": "10s", "idle_in_transaction_session_timeout": "15s"},
    "decider": {"statement_timeout": "10s", "idle_in_transaction_session_timeout": "15s"},
    "relay": {"statement_timeout": "10s", "idle_in_transaction_session_timeout": "15s"},
    "exporter": {"statement_timeout": "10s", "idle_in_transaction_session_timeout": "15s"},
}
CONNECTIONS: Final = {"factory": 20, "runtime": 40, "decider": 10, "relay": 2, "exporter": 2}
_ROLES_PATTERN: Final = "^pt_[0-9a-f]{20}_(factory|runtime|decider|relay|exporter)$"
_ROLE: Final = re.compile(_ROLES_PATTERN)
_PASSWORD: Final = re.compile(r"^[A-Za-z0-9_-]{32,128}$")


@dataclass(frozen=True, slots=True)
class TenantCredential:
    tenant_id: str
    workload: Workload
    role: str
    password: str = field(repr=False)


def role_name(tenant_id: str, workload: Workload) -> str:
    """Deterministic, opaque (no tenant name in the catalog), at most 63 bytes."""
    if workload not in WORKLOADS:
        raise ValueError("unknown workload")
    digest = hashlib.sha256(tenant_id.encode("utf-8")).hexdigest()[:20]
    return f"pt_{digest}_{workload}"


SCRAM_ITERATIONS: Final = 4096  # PostgreSQL's default scram_iterations


def scram_verifier(password: str, iterations: int = SCRAM_ITERATIONS) -> str:
    """PostgreSQL's stored SCRAM-SHA-256 verifier (RFC 5802/7677) for ``password``. The
    password is URL-safe ASCII, for which SASLprep is the identity."""
    salt = secrets.token_bytes(16)
    salted = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    client_key = hmac.new(salted, b"Client Key", hashlib.sha256).digest()
    stored_key = hashlib.sha256(client_key).digest()
    server_key = hmac.new(salted, b"Server Key", hashlib.sha256).digest()
    b64 = base64.b64encode
    return (
        f"SCRAM-SHA-256${iterations}:{b64(salt).decode()}"
        f"${b64(stored_key).decode()}:{b64(server_key).decode()}"
    )


def _password_literal(password: str) -> str:
    """DDL cannot take bind parameters: only URL-safe generated secrets are accepted.

    D16F B7-A: the statement carries the SCRAM VERIFIER, never the plaintext, so a failed or
    slow statement in the server log, or a statement shown in a traceback, holds no usable
    password. The server stores a verifier as given (``password_encryption`` is scram)."""
    if not _PASSWORD.fullmatch(password):
        raise ValueError("password must be 32-128 URL-safe characters")
    register_secret(password)
    return f"'{scram_verifier(password)}'"


async def provision(
    connection: Any, tenant_id: str, workload: Workload, *, password: str | None = None
) -> TenantCredential:
    """Create (or rotate the password of) the tenant's login role for ``workload`` and
    register it. ``connection`` must be the provisioner's."""
    role = role_name(tenant_id, workload)
    password = password or secrets.token_urlsafe(32)
    literal = _password_literal(password)
    async with connection.transaction():
        exists = await connection.fetchval("SELECT 1 FROM pg_roles WHERE rolname = $1", role)
        if exists:
            await connection.execute(f"ALTER ROLE {role} PASSWORD {literal}")
        else:
            await connection.execute(
                f"CREATE ROLE {role} LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION "
                f"NOBYPASSRLS CONNECTION LIMIT {CONNECTIONS[workload]} PASSWORD {literal}"
            )
            await connection.execute(
                f"GRANT {GROUP[workload]} TO {role} WITH INHERIT TRUE, SET FALSE"
            )
            for setting, value in SESSION_LIMITS[workload].items():
                await connection.execute(f"ALTER ROLE {role} SET {setting} = '{value}'")
        # Per database (roles are cluster-wide; the binding lives in each database).
        await connection.execute(
            "SELECT panasa.register_tenant_role($1, $2, $3)", role, tenant_id, workload
        )
    return TenantCredential(tenant_id, workload, role, password)


async def terminate_sessions(connection: Any, role: str) -> int:
    """End every session of ``role`` (cluster-wide). Requires ``pg_signal_backend`` (the
    provisioner holds it; it can never signal a superuser). Returns the number ended."""
    if not _ROLE.fullmatch(role):
        raise ValueError("invalid role")
    rows = await connection.fetch(
        "SELECT pg_terminate_backend(pid) AS ended FROM pg_stat_activity "
        "WHERE usename = $1 AND pid <> pg_backend_pid()",
        role,
    )
    return sum(1 for r in rows if r["ended"])


async def rotate(
    connection: Any,
    tenant_id: str,
    workload: Workload,
    *,
    password: str | None = None,
    terminate: bool = True,
) -> TenantCredential:
    """Security-sensitive rotation: a new password, then (by default) every existing
    session of the role is ended, so nothing opened with the old credential survives.
    Services re-read the mounted secret on reconnect (``DatabaseSettings.password_file``)."""
    role = role_name(tenant_id, workload)
    if not await connection.fetchval("SELECT 1 FROM pg_roles WHERE rolname = $1", role):
        raise LookupError("unknown tenant role")
    credential = await provision(connection, tenant_id, workload, password=password)
    if terminate:
        await terminate_sessions(connection, role)
    return credential


async def deprovision(connection: Any, tenant_id: str, workload: Workload) -> None:
    """Revoke a tenant workload: block new logins, unbind (active sessions immediately see
    and write nothing: ``session_tenant()`` no longer maps them), end every session, then
    drop the role."""
    role = role_name(tenant_id, workload)
    if not _ROLE.fullmatch(role):
        raise ValueError("invalid role")
    exists = await connection.fetchval("SELECT 1 FROM pg_roles WHERE rolname = $1", role)
    async with connection.transaction():
        if exists:
            await connection.execute(f"ALTER ROLE {role} NOLOGIN")
        await connection.execute("SELECT panasa.unregister_tenant_role($1)", role)
    if exists:
        await terminate_sessions(connection, role)
        await connection.execute(f"DROP ROLE {role}")


LIMIT_SECONDS: Final = {
    workload: {
        name: int(value.removesuffix("s")) for name, value in SESSION_LIMITS[workload].items()
    }
    for workload in WORKLOADS
}


@dataclass(frozen=True, slots=True)
class Enforcement:
    roles_restored: tuple[str, ...]
    statements_cancelled: int
    idle_sessions_ended: int


async def enforce_limits(connection: Any, *, grace_seconds: int = 5) -> Enforcement:
    """The tenant resource watchdog (D16-C R6), run by the provisioner on a schedule.

    PostgreSQL lets every role change its OWN session defaults (``ALTER ROLE <self> SET``)
    and any session raise its own ``statement_timeout``, so role defaults alone bound
    nothing. This job:

    1. restores every tenant login's canonical session defaults (``SESSION_LIMITS``);
    2. cancels tenant statements running longer than their workload's limit + grace;
    3. ends tenant sessions idle inside a transaction longer than the limit + grace.

    Together with the per-role CONNECTION LIMIT (which a tenant cannot change) this caps a
    tenant's share of the server whatever it sets for itself."""
    restored = []
    rows = await connection.fetch(
        "SELECT rolname, coalesce(rolconfig, '{}') AS config FROM pg_roles WHERE rolname ~ $1",
        _ROLES_PATTERN,
    )
    for row in rows:
        role = row["rolname"]
        workload = cast(Workload, role.rsplit("_", 1)[1])
        canonical = sorted(f"{k}={v}" for k, v in SESSION_LIMITS[workload].items())
        if sorted(row["config"]) != canonical:
            await connection.execute(f"ALTER ROLE {role} RESET ALL")
            for setting, value in SESSION_LIMITS[workload].items():
                await connection.execute(f"ALTER ROLE {role} SET {setting} = '{value}'")
            restored.append(role)
    cancelled = await connection.fetchval(
        "SELECT count(*) FILTER (WHERE pg_cancel_backend(pid)) FROM pg_stat_activity "
        "WHERE usename ~ $4 AND state = 'active' "
        "AND pid <> pg_backend_pid() AND now() - query_start > make_interval(secs => "
        "CASE WHEN usename LIKE '%\\_factory' THEN $1::int ELSE $2::int END + $3::int)",
        LIMIT_SECONDS["factory"]["statement_timeout"],
        LIMIT_SECONDS["runtime"][
            "statement_timeout"
        ],  # runtime, decider, relay, exporter: the same
        grace_seconds,
        _ROLES_PATTERN,
    )
    ended = await connection.fetchval(
        "SELECT count(*) FILTER (WHERE pg_terminate_backend(pid)) FROM pg_stat_activity "
        "WHERE usename ~ $4 "
        "AND state IN ('idle in transaction', 'idle in transaction (aborted)') "
        "AND now() - state_change > make_interval(secs => "
        "CASE WHEN usename LIKE '%\\_factory' THEN $1::int ELSE $2::int END + $3::int)",
        LIMIT_SECONDS["factory"]["idle_in_transaction_session_timeout"],
        LIMIT_SECONDS["runtime"]["idle_in_transaction_session_timeout"],
        grace_seconds,
        _ROLES_PATTERN,
    )
    return Enforcement(tuple(sorted(restored)), int(cancelled or 0), int(ended or 0))


__all__ = [
    "Enforcement",
    "TenantCredential",
    "Workload",
    "deprovision",
    "enforce_limits",
    "provision",
    "role_name",
    "rotate",
    "scram_verifier",
    "terminate_sessions",
]
