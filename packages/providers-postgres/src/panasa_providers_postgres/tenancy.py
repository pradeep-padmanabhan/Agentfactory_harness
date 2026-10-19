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

import hashlib
import re
import secrets
from dataclasses import dataclass, field
from typing import Any, Final, Literal

Workload = Literal["factory", "runtime"]
WORKLOADS: Final = ("factory", "runtime")
GROUP: Final = {"factory": "panasa_factory", "runtime": "panasa_runtime"}
SESSION_LIMITS: Final = {
    "factory": {"statement_timeout": "60s", "idle_in_transaction_session_timeout": "30s"},
    "runtime": {"statement_timeout": "10s", "idle_in_transaction_session_timeout": "15s"},
}
CONNECTIONS: Final = {"factory": 20, "runtime": 40}
_ROLE: Final = re.compile(r"^pt_[0-9a-f]{20}_(factory|runtime)$")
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


def _password_literal(password: str) -> str:
    """DDL cannot take bind parameters: only URL-safe generated secrets are accepted."""
    if not _PASSWORD.fullmatch(password):
        raise ValueError("password must be 32-128 URL-safe characters")
    return f"'{password}'"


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


async def deprovision(connection: Any, tenant_id: str, workload: Workload) -> None:
    role = role_name(tenant_id, workload)
    if not _ROLE.fullmatch(role):
        raise ValueError("invalid role")
    async with connection.transaction():
        await connection.execute("SELECT panasa.unregister_tenant_role($1)", role)
        if await connection.fetchval("SELECT 1 FROM pg_roles WHERE rolname = $1", role):
            await connection.execute(f"DROP ROLE {role}")


__all__ = ["TenantCredential", "Workload", "deprovision", "provision", "role_name"]
