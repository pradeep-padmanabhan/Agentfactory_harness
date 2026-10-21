"""Admin-approved local connector registry (CA-D1, D11-7, CA-D6) and the projection's
``CatalogResolver``.

- One row per connector OPERATION, with risk and status (APPROVED / DEPRECATED /
  REJECTED). Scope ``__global__`` (a reserved value no tenant id can take) or one tenant.
- A tenant sees the global scope plus its OWN scope only; a foreign tenant's connector is
  "unknown" (no existence oracle).
- Only operations with a LOCAL executor can be registered (synthetic, offline, CA-D6).
- Knowledge bases: none exist locally, so every ``kb_id`` is unresolved (explicit 422).
- Guardrails: the single local rules policy.
"""

import json
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from typing import Any, Final

from panasa_runtime_core.config.catalog import (
    ConnectorSpec,
    ExecutorType,
    ToolRegistryRef,
    ToolRegistryStatus,
    ToolRisk,
)
from panasa_runtime_core.contracts.references import GuardrailRef, KnowledgeBaseRef

from panasa_factory_api.pgdb import PgBridge

GLOBAL_SCOPE: Final = "__global__"
LOCAL_RULES: Final = GuardrailRef(
    policy_id="local-rules", provider_guardrail_ref="local-rules", provider_guardrail_version="1"
)
SEED_REVIEWER: Final = "local-factory-seed"

# The executors that exist in the local runtime (providers-local SYNTHETIC_TOOLS).
LOCAL_EXECUTORS: Final[Mapping[str, Mapping[str, Any]]] = {
    "lookup": {
        "executor_ref": "local-lookup",
        "name": "Synthetic lookup",
        "risk": "LOW",
        "input_schema": {
            "type": "object",
            "properties": {"q": {"type": "string", "maxLength": 200}},
            "required": ["q"],
            "additionalProperties": False,
        },
    },
    "wire_transfer": {
        "executor_ref": "local-wire-transfer",
        "name": "Synthetic transfer",
        "risk": "HIGH",
        "input_schema": {
            "type": "object",
            "properties": {"amount": {"type": "integer", "minimum": 1, "maximum": 1000}},
            "required": ["amount"],
            "additionalProperties": False,
        },
    },
}
INVOKE: Final = "invoke"


def _now() -> str:
    return datetime.now(UTC).isoformat()


class ConnectorRegistry:
    def __init__(self, db: PgBridge) -> None:
        self._db = db

    def seed(self) -> None:
        """The global synthetic connectors are seeded by migration 0006 (read-only table)."""

    def _rows(self, tenant_id: str, connector_id: str | None = None) -> list[tuple[Any, ...]]:
        columns = (
            "connector_id, operation, name, description, executor_type, executor_ref, "
            "input_schema, risk, status, reviewed_by, reviewed_at"
        )
        where = "" if connector_id is None else " AND connector_id = ?"
        # Built only from the constants above (no caller input); values are parameters.
        query = (
            f"SELECT * FROM (SELECT CAST(? AS text) AS scope, {columns} FROM "  # noqa: S608
            f"connector_catalog_global WHERE true{where} UNION ALL SELECT scope, {columns} "
            f"FROM connector_operations WHERE scope = ?{where}) AS ops "
            "ORDER BY connector_id, operation, scope"
        )
        params: list[Any] = [GLOBAL_SCOPE]
        if connector_id is not None:
            params.append(connector_id)
        params.append(tenant_id)
        if connector_id is not None:
            params.append(connector_id)
        with self._db.connect(tenant_id) as db:
            return [tuple(r) for r in db.execute(query, params)]

    def operations(self, tenant_id: str, connector_id: str) -> tuple[ToolRegistryRef, ...]:
        return tuple(
            ToolRegistryRef(
                tool_id=f"{r[1]}.{r[2]}",
                connector_id=r[1],
                operation=r[2],
                status=ToolRegistryStatus(r[9]),
                risk_level=ToolRisk(r[8]),
                input_schema=json.loads(r[7]),
                reviewed_by_ref=r[10],
                reviewed_at=datetime.fromisoformat(r[11]),
            )
            for r in self._rows(tenant_id, connector_id)
        )

    def connector(self, tenant_id: str, connector_id: str) -> ConnectorSpec | None:
        rows = [r for r in self._rows(tenant_id, connector_id) if r[9] == "APPROVED"]
        if not rows:
            return None
        r = rows[0]
        return ConnectorSpec(
            connector_id=r[1],
            name=r[3],
            description=r[4],
            executor_type=ExecutorType(r[5]),
            input_schema=json.loads(r[7]),
        )

    def executor_ref(self, connector_id: str) -> str | None:
        spec = LOCAL_EXECUTORS.get(connector_id)
        return None if spec is None else str(spec["executor_ref"])

    def list_connectors(self, tenant_id: str) -> list[dict[str, Any]]:
        """Legacy ``ConnectorRecord`` shape (``GET /connectors``): APPROVED only."""
        seen: dict[str, dict[str, Any]] = {}
        for r in self._rows(tenant_id):
            if r[9] != "APPROVED" or r[1] in seen:
                continue
            seen[r[1]] = {
                "tenant_id": tenant_id if r[0] != GLOBAL_SCOPE else "GLOBAL",
                "connector_id": r[1],
                "name": r[3],
                "executor_type": r[5],
                "description": r[4],
                "input_schema": json.loads(r[7]),
                "output_schema": {},
                "endpoint_template": None,
                "credentials_required": [],
                "is_global": r[0] == GLOBAL_SCOPE,
                "created_by": r[10],
                "created_at": r[11],
                "risk_level": r[8],
            }
        return list(seen.values())

    def list_operations(self, tenant_id: str) -> list[dict[str, Any]]:
        return [
            {
                "scope": "global" if r[0] == GLOBAL_SCOPE else "tenant",
                "connector_id": r[1],
                "operation": r[2],
                "risk_level": r[8],
                "status": r[9],
                "reviewed_by": r[10],
                "reviewed_at": r[11],
            }
            for r in self._rows(tenant_id)
        ]

    def register(
        self, tenant_id: str, connector_id: str, risk: ToolRisk, reviewer: str
    ) -> dict[str, Any]:
        """Tenant-scoped approval of a connector that has a LOCAL executor (CA-D6)."""
        spec = LOCAL_EXECUTORS.get(connector_id)
        if spec is None:
            raise ValueError("no_local_executor")
        floor = ToolRisk(spec["risk"])
        order = list(ToolRisk)
        if order.index(ToolRisk(risk)) < order.index(floor):
            raise ValueError("risk_below_executor_floor")
        with self._db.transaction(tenant_id) as db:
            db.execute(
                "INSERT INTO connector_operations VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT (scope, connector_id, operation) DO UPDATE SET name = excluded.name, "
                "description = excluded.description, executor_type = excluded.executor_type, "
                "executor_ref = excluded.executor_ref, input_schema = excluded.input_schema, "
                "risk = excluded.risk, status = excluded.status, reviewed_by = "
                "excluded.reviewed_by, reviewed_at = excluded.reviewed_at",
                (
                    tenant_id,
                    connector_id,
                    INVOKE,
                    spec["name"],
                    spec["name"],
                    ExecutorType.HTTP.value,
                    spec["executor_ref"],
                    json.dumps(spec["input_schema"]),
                    ToolRisk(risk).value,
                    ToolRegistryStatus.APPROVED.value,
                    reviewer,
                    _now(),
                ),
            )
        return {"connector_id": connector_id, "operation": INVOKE, "risk_level": risk}

    def set_status(
        self, tenant_id: str, connector_id: str, status: ToolRegistryStatus, reviewer: str
    ) -> bool:
        """Tenant scope only: a tenant admin can never change the global catalog."""
        with self._db.transaction(tenant_id) as db:
            cursor = db.execute(
                "UPDATE connector_operations SET status = ?, reviewed_by = ?, reviewed_at = ? "
                "WHERE scope = ? AND connector_id = ?",
                (status.value, reviewer, _now(), tenant_id, connector_id),
            )
            return cursor.rowcount > 0


class FactoryResolver:
    """``CatalogResolver`` bound to the caller's tenant (never another tenant)."""

    def __init__(
        self,
        registry: ConnectorRegistry,
        tenant_id: str,
        knowledge_bases: Callable[[str, str], bool] | None = None,
    ) -> None:
        self._registry = registry
        self._tenant = tenant_id
        self._knowledge_bases = knowledge_bases

    def resolve_knowledge_base(self, tenant_id: str, kb_id: str) -> KnowledgeBaseRef | None:
        """Step 6: a KB of THIS tenant that exists (agent access is checked by the caller,
        which knows the agent). Unknown and other-tenant KBs are both ``None``."""
        if tenant_id != self._tenant or self._knowledge_bases is None:
            return None
        if not self._knowledge_bases(tenant_id, kb_id):
            return None
        return KnowledgeBaseRef(kb_id=kb_id, provider_kb_ref=f"local:{kb_id}")

    def resolve_guardrail_policy(self, tenant_id: str, policy_id: str) -> GuardrailRef | None:
        return LOCAL_RULES if policy_id == LOCAL_RULES.policy_id else None

    def resolve_connector(self, tenant_id: str, connector_id: str) -> ConnectorSpec | None:
        if tenant_id != self._tenant:
            return None
        return self._registry.connector(tenant_id, connector_id)

    def tool_executor_ref(self, agent_id: str, tool_id: str) -> str | None:
        return self._registry.executor_ref(tool_id)

    def resolve_tool_registry(self, tenant_id: str, tool_id: str) -> ToolRegistryRef | None:
        return None  # legacy tools[] bindings are not supported locally (explicit refusal)

    def resolve_connector_operations(
        self, tenant_id: str, connector_id: str
    ) -> tuple[ToolRegistryRef, ...]:
        if tenant_id != self._tenant:
            return ()
        return self._registry.operations(tenant_id, connector_id)
