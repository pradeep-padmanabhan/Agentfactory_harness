"""Durable store selection for the local runtime composition (D16-C C1).

``PANASA_STORE_BACKEND``:

* ``sqlite`` (default): the local SQLite/JSONL stores. Unit tests and local development
  only; never production-equivalent evidence.
* ``postgres``: every durable store on PostgreSQL (``panasa-providers-postgres``, extra
  ``postgres``) through the runtime's OWN tenant login role (``PANASA_DB_*``, the password
  from a file). The schema version is verified on first connect.

Only storage changes. Authentication, guardrails, tools, keys and the delegation transport
remain the local development implementations, so this composition is still refused in
production (the local factory's ``production_ready=False`` descriptors).
"""

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Final

from panasa_runtime_core.config import AgentDefinitionSource
from panasa_runtime_core.contracts import utc_now

from panasa_providers_local.audit import JsonlAlerts, JsonlAuditSink, JsonlReconciliationRecovery
from panasa_providers_local.db import LocalDatabase
from panasa_providers_local.delegation import (
    LocalAgentRegistry,
    SqliteDelegationLedger,
    SqliteNonceCache,
)
from panasa_providers_local.faults import with_claim_faults, with_journal_faults
from panasa_providers_local.hitl import SqliteHITLProvider
from panasa_providers_local.memory import SqliteMemoryProvider
from panasa_providers_local.operator_assertion import FileOperatorAssertionVerifier
from panasa_providers_local.orchestration import (
    SqliteRoundRobinCursor,
    SqliteSpecialistWaitStore,
    SqliteTreeBudgetLedger,
)
from panasa_providers_local.quota import SqliteQuotaProvider
from panasa_providers_local.settings import LocalSettings
from panasa_providers_local.state import SqlitePayloadStore, SqliteStateProvider

ENV_STORE_BACKEND: Final = "PANASA_STORE_BACKEND"
STORE_BACKENDS: Final = ("sqlite", "postgres")
_Clock = Callable[[], datetime]


class StoreBackendError(ValueError):
    """Configuration codes only (never connection details)."""


def store_backend(env: Mapping[str, str]) -> str:
    backend = env.get(ENV_STORE_BACKEND, "sqlite")
    if backend not in STORE_BACKENDS:
        raise StoreBackendError("unsupported_store_backend")
    return backend


def _postgres() -> Any:
    try:
        import panasa_providers_postgres as pg
    except ImportError as missing:
        raise StoreBackendError("postgres_backend_not_installed") from missing
    return pg


def tenant_pools(
    env: Mapping[str, str],
    *,
    application_name: str | None = None,
    max_size: int = 10,
    acquire_timeout: float | None = None,
    reserved_connections: int = 0,
    critical_acquire_timeout: float | None = None,
) -> Any:
    """The runtime's own tenant only (``SingleTenantPools``). ``max_size`` with
    ``acquire_timeout`` is a hard connection budget (D16F-F2-R5); ``reserved_connections``
    of it are kept for critical writes (D16F F7.2)."""
    _postgres()
    from panasa_providers_postgres.pools import SingleTenantPools
    from panasa_providers_postgres.settings import DatabaseSettings

    return SingleTenantPools(
        env["TENANT_ID"],
        DatabaseSettings.from_env(env),
        application_name=(application_name or f"panasa-runtime-{env.get('AGENT_ID', 'unknown')}")[
            :63
        ],
        check_schema=True,
        min_size=1,
        max_size=max_size,
        acquire_timeout=acquire_timeout,
        reserved_connections=reserved_connections,
        critical_acquire_timeout=critical_acquire_timeout,
    )


@dataclass
class Stores:
    backend: str
    tenant_id: str
    agent_id: str
    state: Any
    payloads: Any
    hitl: Any
    quota: Any
    memory: Any
    audit: Any
    recovery: Any
    alerts: Any
    db: LocalDatabase | None = None
    pools: Any = None
    version: int | None = None
    """The runtime's pinned agent version (PostgreSQL: scopes reviews and the audit view)."""
    tool_journal: Any = None
    """Write-ahead tool attempts (PostgreSQL only; the local SQLite backend has none)."""
    reconciliation: Any = None
    """Unknown-outcome reconciliation items (PostgreSQL only)."""
    business_guard: Any = None
    """draft.16 business duplicate prevention (PostgreSQL only)."""

    def nonces(self, clock: _Clock = utc_now) -> Any:
        if self.pools is not None:
            from panasa_providers_postgres.coordination_stores import PgNonceCache

            return PgNonceCache(self.pools, clock=clock)
        return SqliteNonceCache(self._db(), clock=clock)

    def delegation_ledger(self, clock: _Clock = utc_now) -> Any:
        if self.pools is not None:
            from panasa_providers_postgres.coordination_stores import PgDelegationLedger

            return PgDelegationLedger(self.pools, clock=clock)
        return SqliteDelegationLedger(self._db(), clock=clock)

    def agent_registry(self, definitions: AgentDefinitionSource) -> Any:
        if self.pools is not None:
            from panasa_providers_postgres.coordination_stores import PgAgentRegistry

            return PgAgentRegistry(self.pools, definitions)
        return LocalAgentRegistry(self._db(), definitions)

    def tree_budget(self) -> Any:
        if self.pools is not None:
            from panasa_providers_postgres.coordination_stores import PgTreeBudgetLedger

            return PgTreeBudgetLedger(self.pools)
        return SqliteTreeBudgetLedger(self._db())

    def waits(self, clock: _Clock = utc_now) -> Any:
        if self.pools is not None:
            from panasa_providers_postgres.coordination_stores import PgSpecialistWaitStore

            return PgSpecialistWaitStore(self.pools, clock=clock)
        return SqliteSpecialistWaitStore(self._db(), clock=clock)

    def cursor(self) -> Any:
        if self.pools is not None:
            from panasa_providers_postgres.coordination_stores import PgRoundRobinCursor

            return PgRoundRobinCursor(self.pools)
        return SqliteRoundRobinCursor(self._db())

    async def audit_events(self) -> list[dict[str, Any]]:
        if self.pools is not None:  # this runtime's own agent and pinned version only
            events: list[dict[str, Any]] = await self.audit.list_events(
                self.tenant_id, self.agent_id, self.version
            )
            return events
        return [e for e in self.audit.events() if e.get("tenant_id") == self.tenant_id]

    async def run_states(self) -> list[dict[str, Any]]:
        """D16F F7.2: the latest durable state of this runtime's runs (codes only), so an
        interrupted or unresolved run stays visible to an authorised operator even when its
        audit could not be written. PostgreSQL only; the local SQLite backend lists none."""
        if self.pools is None:
            return []
        states: list[dict[str, Any]] = await self.state.run_states(
            self.tenant_id,
            self.agent_id,
            agent_version=str(self.version) if self.version is not None else None,
        )
        return states

    def _db(self) -> LocalDatabase:
        if self.db is None:
            raise RuntimeError("no local database for this store backend")
        return self.db


def build_stores(settings: LocalSettings, env: Mapping[str, str], pools: Any = None) -> Stores:
    """``pools``: an existing tenant pool set to use (D16F-F2-R4/R5: one per composition or
    per tenant runtime); by default a new one is opened for these stores."""
    tenant, agent = env.get("TENANT_ID", ""), env.get("AGENT_ID", "")
    if store_backend(env) == "postgres":
        _postgres()
        from panasa_providers_postgres.audit_stores import (
            PgAlerts,
            PgAuditSink,
            PgReconciliationRecovery,
        )
        from panasa_providers_postgres.business_operations import PgBusinessOperations
        from panasa_providers_postgres.runtime_stores import (
            PgHITLProvider,
            PgMemoryProvider,
            PgPayloadStore,
            PgQuotaProvider,
            PgStateProvider,
        )
        from panasa_providers_postgres.tool_journal import PgReconciliation, PgToolJournal

        pools = pools if pools is not None else tenant_pools(env)
        version = (
            int(env["AGENT_DEFINITION_VERSION"])
            if env.get("AGENT_DEFINITION_VERSION", "").isdigit()
            else None
        )
        return Stores(
            backend="postgres",
            tenant_id=tenant,
            agent_id=agent,
            state=PgStateProvider(pools, runtime_version=version),
            payloads=PgPayloadStore(pools),
            hitl=with_claim_faults(
                PgHITLProvider(
                    pools,
                    tenant,
                    agent,
                    version=version,
                    # P2-R1 D-F25-2: ALWAYS verify operator-signed decision evidence before an
                    # approved review is resumed (the runtime's own public trust document)
                    evidence_trust=FileOperatorAssertionVerifier(
                        settings.data_dir, tenant, agent
                    ).evidence_trust,
                ),
                env,
            ),
            quota=PgQuotaProvider(pools),
            memory=PgMemoryProvider(pools),
            audit=PgAuditSink(pools, runtime_version=version),
            recovery=PgReconciliationRecovery(pools),
            alerts=PgAlerts(pools, tenant),
            pools=pools,
            version=version,
            tool_journal=with_journal_faults(PgToolJournal(pools, runtime_version=version), env),
            reconciliation=PgReconciliation(pools, tenant, agent, runtime_version=version),
            business_guard=PgBusinessOperations(pools),
        )
    db = LocalDatabase(settings.database)
    return Stores(
        backend="sqlite",
        tenant_id=tenant,
        agent_id=agent,
        state=SqliteStateProvider(db),
        payloads=SqlitePayloadStore(db),
        hitl=with_claim_faults(SqliteHITLProvider(db), env),
        quota=SqliteQuotaProvider(db),
        memory=SqliteMemoryProvider(db),
        audit=JsonlAuditSink(settings.data_dir / "audit.jsonl"),
        recovery=JsonlReconciliationRecovery(settings.data_dir / "pending_reconciliations.jsonl"),
        alerts=JsonlAlerts(settings.data_dir / "alerts.jsonl"),
        db=db,
    )


def model_tree_ledger(settings: LocalSettings, env: Mapping[str, str], pools: Any = None) -> Any:
    """G-O1 ledger for the Model Gateway: SQLite file (local) or PostgreSQL (tenant-bound,
    on ``pools`` when given, else on a new pool set)."""
    if store_backend(env) == "postgres":
        _postgres()
        from panasa_providers_postgres.tree_spend import PgTreeSpendLedger

        return PgTreeSpendLedger(
            pools if pools is not None else tenant_pools(env), env["TENANT_ID"]
        )
    from panasa_model_gateway.tree_ledger import TreeSpendLedger

    return TreeSpendLedger(settings.tree_ledger)


__all__ = [
    "ENV_STORE_BACKEND",
    "StoreBackendError",
    "Stores",
    "build_stores",
    "model_tree_ledger",
    "store_backend",
]
