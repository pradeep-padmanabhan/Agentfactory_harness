"""F3T-E1 (D16-C, 2026-11-13): automatic recovery of crashed STANDARD runs in the LOCAL runtime
only. Default OFF (``PANASA_RECOVER_STANDARD_RUNS``). Prohibited in every persistent
environment: when enabled, start-up refuses unless ALL of these hold, checked before anything
is composed:

1. ``RUNTIME_ENVIRONMENT`` is ``development`` or ``test`` (never production);
2. the store backend is PostgreSQL (the recovery identity exists only in gated migration 0024;
   a SQLite store has nowhere durable to keep it);
3. the database is POSITIVELY disposable: its comment carries the test-harness marker
   (``panasa_providers_postgres.disposable.MARKER``) that only the superuser creating a test
   database sets. A persistent development database never carries it;
4. gated migration 0024 is activated on that database (it never is on a persistent one).

The CURRENT authorisation of an initiator comes from ``LocalPrincipalStatus``: a deployer-
written ``principal_status.json`` in the local data directory standing in for the customer's
identity provider. Its absence or a malformed file is an UNAVAILABLE principal-status service:
the Harness then refuses to recover (fail closed), and refuses again before every external
operation of a recovered run (F3T-D3)."""

import asyncio
import json
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Final

from agent_harness.standard_recovery import CurrentAuthorization
from panasa_runtime_core.contracts import SecurityContext
from panasa_runtime_core.contracts.delegation import InitiatorAuthority

ENV_RECOVER_STANDARD_RUNS: Final = "PANASA_RECOVER_STANDARD_RUNS"
ENV_RECOVERY_IDENTITY_TTL: Final = "PANASA_RECOVERY_IDENTITY_TTL_SECONDS"
PRINCIPAL_STATUS_FILE: Final = "principal_status.json"
ALLOWED_ENVIRONMENTS: Final = frozenset({"development", "test"})

NOT_APPROVED: Final = "standard_run_recovery_not_approved"
SETTING_INVALID: Final = "standard_run_recovery_setting_invalid"
STORE_NOT_DISPOSABLE: Final = "standard_run_recovery_store_not_disposable"
SCHEMA_NOT_ACTIVATED: Final = "standard_run_recovery_schema_not_activated"
STORE_UNVERIFIABLE: Final = "standard_run_recovery_store_unverifiable"
"""The database could not answer the disposable/0024 checks (refused: fail closed)."""
NOT_APPLICABLE: Final = "standard_run_recovery_not_applicable"
"""Orchestrators have their own (draft.12) recovery; this setting is for standard agents."""


def requested(env: Mapping[str, str]) -> bool:
    """Off unless explicitly ``true``/``1``. Any other non-off value refuses start-up."""
    value = env.get(ENV_RECOVER_STANDARD_RUNS, "").strip().lower()
    if value in ("", "false", "0"):
        return False
    if value in ("true", "1"):
        return True
    raise ValueError(SETTING_INVALID)


def environment_refusals(env: Mapping[str, str]) -> list[str]:
    """The checks that need no database (1 and 2)."""
    problems: list[str] = []
    if env.get("RUNTIME_ENVIRONMENT") not in ALLOWED_ENVIRONMENTS:
        problems.append(NOT_APPROVED)
    if env.get("PANASA_STORE_BACKEND", "sqlite") != "postgres":
        problems.append(STORE_NOT_DISPOSABLE)
    return problems


async def database_refusals(pools: Any, tenant_id: str, inject_failures: int = 0) -> list[str]:
    """Checks 3 and 4, on the runtime's own tenant connection (read-only catalog queries any
    role may run). Any failure to answer refuses: unverifiable is not disposable."""
    from panasa_providers_postgres.disposable import MARKER
    from panasa_providers_postgres.pools import tenant_tx

    failure = ""
    for attempt in range(3):  # a transient connection error is retried, then refused
        try:
            if attempt < inject_failures:  # development/test fault injection only
                raise ConnectionError("injected start-up check failure")
            async with tenant_tx(pools, tenant_id) as db:
                comment = await db.fetchval(
                    "SELECT coalesce(shobj_description(oid, 'pg_database'), '') "
                    "FROM pg_database WHERE datname = current_database()"
                )
                activated = await db.fetchval(
                    "SELECT to_regprocedure('panasa.recovery_identity(text, text)') IS NOT NULL"
                )
            break
        except Exception as error:
            failure = type(error).__name__
            await asyncio.sleep(0.5 * (attempt + 1))
    else:
        return [f"{STORE_UNVERIFIABLE}:{failure}"]
    problems: list[str] = []
    if not str(comment or "").startswith(MARKER):
        problems.append(STORE_NOT_DISPOSABLE)
    if not activated:
        problems.append(SCHEMA_NOT_ACTIVATED)
    return problems


class LocalPrincipalStatus:
    """``CurrentAuthorizationSource`` of the local runtime. ``principal_status.json``::

        {"principals": {"<principal_id>": {"active": true, "may_invoke": true,
                                            "scopes": ["agent:invoke"]}}}

    Read FRESH on every call (a revocation applies to the very next check). An unknown
    principal is inactive; a missing or malformed file raises (service unavailable)."""

    production_ready = False

    def __init__(self, data_dir: Path, tenant_id: str, agent_id: str) -> None:
        self._file = data_dir / PRINCIPAL_STATUS_FILE
        self.status_file = self._file
        self._owner = (tenant_id, agent_id)

    async def current(
        self, recovery: SecurityContext, initiator: InitiatorAuthority, *, agent_version: int
    ) -> CurrentAuthorization | None:
        if (recovery.tenant_id, recovery.agent_id) != self._owner:
            return None  # never another tenant's or agent's principal
        loaded = json.loads(self._file.read_text(encoding="utf-8"))  # raises: unavailable
        principals = loaded["principals"]
        if not isinstance(principals, dict):
            raise ValueError("principal status malformed")
        entry = principals.get(initiator.principal_id)
        if entry is None:
            return CurrentAuthorization(active=False, may_invoke=False, scopes=frozenset())
        scopes = entry.get("scopes", [])
        if not isinstance(scopes, list) or not all(isinstance(s, str) for s in scopes):
            raise ValueError("principal status malformed")
        return CurrentAuthorization(
            active=entry.get("active") is True,
            may_invoke=entry.get("may_invoke") is True,
            scopes=frozenset(scopes),
        )


def write_principal_status(data_dir: Path, principals: Mapping[str, Mapping[str, Any]]) -> None:
    """DEVELOPMENT/TEST helper for the deployer and tests."""
    path = data_dir / PRINCIPAL_STATUS_FILE
    path.write_text(json.dumps({"principals": dict(principals)}), encoding="utf-8")


__all__ = [
    "ENV_RECOVERY_IDENTITY_TTL",
    "ENV_RECOVER_STANDARD_RUNS",
    "PRINCIPAL_STATUS_FILE",
    "LocalPrincipalStatus",
    "database_refusals",
    "environment_refusals",
    "requested",
    "write_principal_status",
]
