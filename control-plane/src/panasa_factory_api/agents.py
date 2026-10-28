"""Agent definitions and IMMUTABLE versions for both roles (SINGLE_AGENT = ``standard``,
ORCHESTRATOR_AGENT = ``orchestrator``).

Every lookup is ``(tenant_id, agent_id)``; another tenant's agent is the same 404 as an
unknown id. Every save:
1. normalises the legacy configuration (complete readback, explicit refusals);
2. checks the model route, connector, knowledge-base and HITL references;
3. derives tool grants ONLY from APPROVED registry operations of the selected connectors;
4. projects with the Core legacy projection and refuses anything unmapped;
5. for orchestrators, resolves EXPLICIT specialist pins: each named specialist's LIVE
   version and definition hash in the same tenant, which must explicitly accept this
   orchestrator (never granted on its behalf, never "latest");
6. stores a NEW immutable version (an identical save returns the current version).
"""

import copy
import hashlib
import json
import re
import secrets
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Final

from panasa_runtime_core.config import (
    AgentDefinition,
    DefinitionArtifact,
    Severity,
    capability_digest,
    validate_definition,
)
from panasa_runtime_core.config.errors import ProjectionError
from panasa_runtime_core.config.legacy_adapter import (
    LegacyAgentFields,
    ProjectionOptions,
    project_legacy_configuration,
)
from panasa_runtime_core.contracts.security import DelegationMode
from panasa_runtime_core.registry import RuntimeEnvironment
from pydantic import ValidationError

from panasa_factory_api.accounts import Principal
from panasa_factory_api.audit import FactoryAudit
from panasa_factory_api.catalog import ModelCatalog
from panasa_factory_api.delegation_policy import HIGH_RISK_SCOPE, high_policy
from panasa_factory_api.errors import (
    ApiError,
    FieldError,
    ValidationFailedError,
    conflict,
    not_found,
)
from panasa_factory_api.knowledge import KnowledgeService
from panasa_factory_api.legacy_config import normalise_configuration, projection_input
from panasa_factory_api.local_auth import Role
from panasa_factory_api.pgdb import Connection, PgBridge
from panasa_factory_api.registry import ConnectorRegistry, FactoryResolver

ROLES: Final = ("standard", "orchestrator")
MAX_SPECIALISTS: Final = 16
_SLUG: Final = re.compile(r"[^a-z0-9]+")
_HIGH_RISKS: Final = frozenset({"HIGH", "DESTRUCTIVE"})
_RISK_ORDER: Final = ("LOW", "MEDIUM", "HIGH", "DESTRUCTIVE")


def now_iso() -> str:
    return datetime.now(UTC).isoformat()


def canonical_hash(document: Any) -> str:
    raw = json.dumps(document, sort_keys=True, separators=(",", ":"), default=str)
    return "sha256:" + hashlib.sha256(raw.encode("utf-8")).hexdigest()


@dataclass(frozen=True, slots=True)
class Pin:
    agent_id: str
    version: int
    definition_hash: str
    position: int


@dataclass(frozen=True, slots=True)
class BuiltVersion:
    configuration: dict[str, Any]
    artifact: DefinitionArtifact
    config_hash: str
    pins: tuple[Pin, ...]
    grants: dict[str, tuple[str, ...]]
    warnings: tuple[FieldError, ...] = ()


def _identity(body: Mapping[str, Any], errors: list[FieldError]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, limit, required in (
        ("name", 120, True),
        ("description", 2000, True),
        ("business_purpose", 2000, True),
    ):
        value = body.get(key)
        if not isinstance(value, str) or (required and not value.strip()):
            errors.append(FieldError(key, "is required", "required"))
        elif len(value) > limit:
            errors.append(FieldError(key, f"must be at most {limit} characters", "too_long"))
        out[key] = value if isinstance(value, str) else ""
    tags = body.get("tags") or {}
    if (
        not isinstance(tags, Mapping)
        or len(tags) > 50
        or not all(
            isinstance(k, str) and isinstance(v, str) and len(k) <= 64 and len(v) <= 256
            for k, v in tags.items()
        )
    ):
        errors.append(FieldError("tags", "string map, at most 50 entries", "invalid_value"))
        tags = {}
    out["tags"] = dict(tags)
    return out


class AgentService:
    def _embed_capabilities(
        self,
        tenant_id: str,
        data: dict[str, Any],
        refs: list[tuple[int, dict[str, Any]]],
        errors: list[FieldError],
    ) -> None:
        """draft.16 (plan revision 3, §3.4): each named record must be APPROVED (digest
        re-verified) and current; it is embedded in the definition and its operation
        declared keyed/natural. The definition validator then checks it matches the
        binding's executor and the operation exactly (fail closed)."""
        if not refs:
            return
        tools = data["capabilities"].get("tools") or {}
        now = datetime.now(UTC)
        for index, ref in refs:
            field = f"tool_instances[{index}].idempotency_capabilities"
            record = (
                None
                if self._capabilities is None
                else self._capabilities.approved(tenant_id, ref["capability_id"], ref["version"])
            )
            if record is None:
                errors.append(
                    FieldError(field, "not an approved capability", "capability_unapproved")
                )
                continue
            if not record.is_current(now):
                errors.append(FieldError(field, "the capability has expired", "capability_expired"))
                continue
            target = next(
                (
                    op
                    for policy in tools.get("policies") or []
                    if policy.get("tool_name") == record.tool_name
                    for op in policy.get("operations") or []
                    if op.get("operation") == record.operation
                ),
                None,
            )
            if target is None:
                errors.append(
                    FieldError(
                        field,
                        "names an operation this agent does not use",
                        "capability_operation_not_bound",
                    )
                )
                continue
            target["idempotency"] = record.idempotency
            target["idempotency_capability"] = {
                "capability_id": record.capability_id,
                "version": record.version,
                "digest": capability_digest(record),
            }
            tools.setdefault("idempotency_capabilities", []).append(record.model_dump(mode="json"))

    def __init__(
        self,
        db: PgBridge,
        registry: ConnectorRegistry,
        catalog: ModelCatalog,
        audit: FactoryAudit,
        knowledge: KnowledgeService | None = None,
        capabilities: Any = None,
    ) -> None:
        self._capabilities = capabilities
        """draft.16: the reviewed idempotency capability records (``ToolCapabilityStore``)."""
        self._db = db
        self._registry = registry
        self._catalog = catalog
        self._audit = audit
        self._knowledge = knowledge

    # --- reads (tenant-scoped) ----------------------------------------------------------

    def _agent_row(self, db: Connection, tenant_id: str, agent_id: str) -> dict[str, Any]:
        row = db.execute(
            "SELECT agent_id, tenant_id, name, description, business_purpose, role, status, "
            "current_version, live_version, tags, created_by, created_at, updated_by, "
            "updated_at FROM agents WHERE tenant_id = ? AND agent_id = ?",
            (tenant_id, agent_id),
        ).fetchone()
        if row is None:
            raise not_found()  # unknown OR another tenant's: identical answer
        keys = [
            "agent_id",
            "tenant_id",
            "name",
            "description",
            "business_purpose",
            "agent_type",
            "status",
            "current_version",
            "live_version",
            "tags",
            "created_by",
            "created_at",
            "updated_by",
            "updated_at",
        ]
        record = dict(zip(keys, row, strict=True))
        record["tags"] = json.loads(record["tags"])
        return record

    def _version_row(
        self, db: Connection, tenant_id: str, agent_id: str, version: int
    ) -> dict[str, Any]:
        row = db.execute(
            "SELECT version, identity, configuration, artifact, definition_hash, config_hash, "
            "change_description, changed_by, created_at, version_status, validation, "
            "validated_hash, deployment_result, rolled_back_from_version FROM agent_versions "
            "WHERE tenant_id = ? AND agent_id = ? AND version = ?",
            (tenant_id, agent_id, version),
        ).fetchone()
        if row is None:
            raise not_found()
        keys = [
            "version",
            "identity",
            "configuration",
            "artifact",
            "definition_hash",
            "config_hash",
            "change_description",
            "changed_by",
            "created_at",
            "version_status",
            "validation",
            "validated_hash",
            "deployment_result",
            "rolled_back_from_version",
        ]
        record = dict(zip(keys, row, strict=True))
        for key in ("identity", "configuration", "artifact", "validation"):
            if record[key] is not None:
                record[key] = json.loads(record[key])
        return record

    def agent(self, tenant_id: str, agent_id: str) -> dict[str, Any]:
        with self._db.connect(tenant_id) as db:
            return self._agent_row(db, tenant_id, agent_id)

    def version(self, tenant_id: str, agent_id: str, version: int) -> dict[str, Any]:
        with self._db.connect(tenant_id) as db:
            self._agent_row(db, tenant_id, agent_id)
            return self._version_row(db, tenant_id, agent_id, version)

    def detail(self, tenant_id: str, agent_id: str) -> dict[str, Any]:
        with self._db.connect(tenant_id) as db:
            agent = self._agent_row(db, tenant_id, agent_id)
            current = self._version_row(db, tenant_id, agent_id, agent["current_version"])
        return {
            "agent": _public_agent(agent),
            "configuration": current["configuration"],
            "capability_contract": _contract(agent, current),
        }

    def list_agents(
        self, tenant_id: str, status: str | None, limit: int, offset: int
    ) -> tuple[list[dict[str, Any]], int | None]:
        with self._db.connect(tenant_id) as db:
            if status:
                rows = db.execute(
                    "SELECT agent_id FROM agents WHERE tenant_id = ? AND status = ? "
                    "ORDER BY created_at, agent_id LIMIT ? OFFSET ?",
                    (tenant_id, status, limit + 1, offset),
                )
            else:
                rows = db.execute(
                    "SELECT agent_id FROM agents WHERE tenant_id = ? "
                    "ORDER BY created_at, agent_id LIMIT ? OFFSET ?",
                    (tenant_id, limit + 1, offset),
                )
            ids = [r[0] for r in rows]
            items = [_public_agent(self._agent_row(db, tenant_id, i)) for i in ids[:limit]]
        return items, (offset + limit if len(ids) > limit else None)

    def versions(self, tenant_id: str, agent_id: str) -> list[dict[str, Any]]:
        with self._db.connect(tenant_id) as db:
            agent = self._agent_row(db, tenant_id, agent_id)
            rows = [
                self._version_row(db, tenant_id, agent_id, v)
                for v in range(agent["current_version"], 0, -1)
            ]
        return [
            {
                "version": r["version"],
                "version_status": r["version_status"],
                "change_description": r["change_description"],
                "changed_by": r["changed_by"],
                "created_at": r["created_at"],
                "deployment_result": r["deployment_result"],
                "rolled_back_from_version": r["rolled_back_from_version"],
                "definition_hash": r["definition_hash"],
                "validated": r["validated_hash"] == r["definition_hash"],
            }
            for r in rows
        ]

    def pins(self, tenant_id: str, agent_id: str, version: int) -> list[Pin]:
        with self._db.connect(tenant_id) as db:
            rows = db.execute(
                "SELECT specialist_id, specialist_version, definition_hash, position FROM "
                "specialist_pins WHERE tenant_id = ? AND orchestrator_id = ? AND "
                "orchestrator_version = ? ORDER BY position",
                (tenant_id, agent_id, version),
            ).fetchall()
        return [Pin(r[0], int(r[1]), r[2], int(r[3])) for r in rows]

    # --- building a version ----------------------------------------------------------------

    def _build(
        self,
        db: Connection,
        tenant_id: str,
        agent_id: str,
        version: int,
        role: str,
        identity: Mapping[str, Any],
        raw_configuration: Any,
        errors: list[FieldError],
        warnings: list[FieldError] | None = None,
    ) -> BuiltVersion | None:
        """``warnings`` given (save): a specialist that does not (yet) accept this
        orchestrator is REPORTED and the version is stored; activation is refused later.
        ``warnings`` absent (validation): the same problem is an error."""
        cfg, problems = normalise_configuration(raw_configuration)
        errors.extend(problems)
        if not cfg:
            return None
        if isinstance(cfg.get("model_id"), str) and not self._catalog.has(cfg["model_id"]):
            errors.append(FieldError("model_id", "no route in the model catalog", "unknown_model"))
        kb_ref = cfg.get("kb_id") or (
            cfg["knowledge_base"].get("kb_id")
            if isinstance(cfg.get("knowledge_base"), Mapping)
            and cfg["knowledge_base"].get("enabled", True)
            else None
        )
        if kb_ref or (cfg.get("knowledge_base") and not cfg.get("kb_id")):
            # Step 6.11: the KB must exist in THIS tenant and grant this agent (save time;
            # re-checked at activation and on every retrieval).
            code = (
                self._knowledge.usable_by(tenant_id, str(kb_ref), agent_id)
                if self._knowledge is not None and isinstance(kb_ref, str) and kb_ref
                else "unknown_knowledge_base"
            )
            if code is not None:
                messages = {
                    "unknown_knowledge_base": "no such knowledge base in this tenant",
                    "knowledge_base_not_granted": "this agent may not use the knowledge base",
                    "knowledge_base_reindex_required": "the knowledge base must be reindexed",
                }
                errors.append(
                    FieldError(
                        "kb_id" if cfg.get("kb_id") else "knowledge_base", messages[code], code
                    )
                )
        if cfg.get("skills") or cfg.get("skill_ids") or cfg.get("mcp_servers") or cfg.get("tools"):
            for key in ("skills", "skill_ids", "mcp_servers", "tools"):
                if cfg.get(key):
                    errors.append(
                        FieldError(
                            key, "not supported in this milestone", "unsupported_configuration"
                        )
                    )

        grants: dict[str, tuple[str, ...]] = {}
        capability_refs: list[tuple[int, dict[str, Any]]] = []
        derived_policies: list[dict[str, Any]] = []
        risks: dict[str, str] = {}
        for index, instance in enumerate(cfg.get("tool_instances") or []):
            connector_id = instance.get("connector_id")
            if not isinstance(connector_id, str):
                continue
            approved = [
                op
                for op in self._registry.operations(tenant_id, connector_id)
                if op.status.value == "APPROVED"
            ]
            if self._registry.connector(tenant_id, connector_id) is None or not approved:
                errors.append(
                    FieldError(
                        f"tool_instances[{index}].connector_id",
                        "unknown or unapproved connector",
                        "unknown_connector",
                    )
                )
                continue
            grants[connector_id] = tuple(op.operation for op in approved)
            capability_refs += [
                (index, ref) for ref in instance.get("idempotency_capabilities") or []
            ]
            risk = max((op.risk_level.value for op in approved), key=_RISK_ORDER.index)
            risks[connector_id] = risk
            derived_policies.append({"tool": connector_id, "allowed": True, "risk": risk})

        hitl_on = any(
            isinstance(cfg.get(k), Mapping) and cfg[k].get("enabled")
            for k in ("hitl", "human_review")
        )
        if hitl_on and not any(r in _HIGH_RISKS for r in risks.values()):
            errors.append(
                FieldError(
                    "hitl.enabled",
                    "no granted operation requires human review (only HIGH or DESTRUCTIVE "
                    "operations pause for approval)",
                    "hitl_enabled_without_review_trigger",
                )
            )

        orchestration = cfg.get("orchestration")
        has_orchestration = isinstance(orchestration, Mapping) and bool(
            orchestration.get("sub_agents") or orchestration.get("sub_agent_ids")
        )
        if role == "standard" and has_orchestration:
            errors.append(
                FieldError(
                    "orchestration",
                    "a standard agent cannot carry specialists",
                    "role_orchestration_mismatch",
                )
            )
        pins: list[Pin] = []
        orchestration_settings: dict[str, Any] | None = None
        if role == "orchestrator":
            if not has_orchestration:
                errors.append(
                    FieldError(
                        "orchestration.sub_agents",
                        "an orchestrator needs at least one specialist (never run as a single "
                        "agent)",
                        "orchestrator_without_specialists",
                    )
                )
            elif isinstance(orchestration, Mapping):
                orchestration_settings = self._orchestration(
                    db, tenant_id, agent_id, orchestration, errors, pins, warnings
                )
        if errors:
            return None

        policies = cfg.get("tool_policies") or derived_policies
        source = projection_input(cfg)
        source["tool_policies"] = policies
        for instance in source.get("tool_instances") or []:
            instance.pop("idempotency_capabilities", None)  # applied after the projection
        try:
            projected = project_legacy_configuration(
                LegacyAgentFields(
                    tenant_id=tenant_id,
                    agent_id=agent_id,
                    version=version,
                    name=identity["name"][:256] or agent_id,
                    agent_type="standard",  # role is applied below with explicit pins
                ),
                source,
                FactoryResolver(self._registry, tenant_id, self._kb_exists),
                ProjectionOptions(
                    delegation_for_legacy=DelegationMode.DISABLED,
                    grandfathered_legacy=False,
                    migration_exceptions=(),
                    as_of=datetime.now(UTC),
                    legacy_operation_grants=grants,
                ),
            )
        except ProjectionError as error:
            for code, field in error.problems:
                errors.append(FieldError(field, "refused by validation", code))
            return None
        for field in projected.report.unmapped:
            if field.startswith("tool_policies"):
                continue  # derived policies for unbound tools are dropped and reported below
            errors.append(
                FieldError(
                    field,
                    "set but not supported: it would have no effect at run time",
                    "unsupported_configuration",
                )
            )
        if errors:
            return None

        data = projected.definition.model_dump(mode="json")
        data["role"] = role
        acceptance = cfg.get("delegation_acceptance") or []
        if acceptance:
            data["identity"]["accept_delegation_from"] = [
                {
                    "orchestrator_agent_id": a["orchestrator_agent_id"],
                    "max_risk": a.get("max_risk", "MEDIUM"),
                    "accept_delegated_subjects": a.get("accept_delegated_subjects", False),
                }
                for a in acceptance
            ]
        self._embed_capabilities(tenant_id, data, capability_refs, errors)
        if errors:
            return None
        if orchestration_settings is not None:
            data["capabilities"]["orchestration"] = orchestration_settings
            if any(
                (s.get("grant") or {}).get("max_risk") == "HIGH"
                for s in orchestration_settings["specialists"]
            ):
                # D13-11: HIGH authority comes only from this VERIFIED runtime scope.
                data["identity"]["high_risk_initiator_scopes"] = [HIGH_RISK_SCOPE]
        try:
            definition = AgentDefinition.model_validate(data)
        except ValidationError as error:
            for e in error.errors()[:20]:
                loc = ".".join(str(p) for p in e.get("loc", ()))
                errors.append(FieldError(loc or "configuration", "invalid", "definition_invalid"))
            return None
        for problem in validate_definition(definition, RuntimeEnvironment.DEVELOPMENT):
            if problem.severity is Severity.ERROR:
                errors.append(FieldError(problem.field, "refused by validation", problem.code))
        if errors:
            return None
        artifact = projected.model_copy(update={"definition": definition}).to_artifact(
            datetime.now(UTC)
        )
        return BuiltVersion(
            configuration=cfg,
            artifact=artifact,
            # The pins are part of what a save means: re-saving to pin a newer specialist
            # version is a real change even when the configuration text is identical.
            config_hash=canonical_hash(
                {
                    "identity": identity,
                    "configuration": cfg,
                    "pins": [(p.agent_id, p.version, p.definition_hash) for p in pins],
                }
            ),
            pins=tuple(pins),
            grants=grants,
            warnings=tuple(warnings or ()),
        )

    def _orchestration(
        self,
        db: Connection,
        tenant_id: str,
        agent_id: str,
        orchestration: Mapping[str, Any],
        errors: list[FieldError],
        pins: list[Pin],
        warnings: list[FieldError] | None = None,
    ) -> dict[str, Any] | None:
        refs = [r for r in orchestration.get("sub_agents") or [] if isinstance(r, Mapping)]
        ids = list(orchestration.get("sub_agent_ids") or [])
        if refs and ids and [r.get("agent_id") for r in refs] != ids:
            errors.append(
                FieldError(
                    "orchestration.sub_agent_ids",
                    "must list the same specialists, in the same order, as sub_agents",
                    "conflict:orchestration",
                )
            )
            return None
        if not refs:
            refs = [{"agent_id": i} for i in ids]
        if len(refs) > MAX_SPECIALISTS:
            errors.append(
                FieldError("orchestration.sub_agents", "at most 16 specialists", "too_many")
            )
            return None
        for key in ("parent_orchestrator_id", "pipeline_config"):
            if orchestration.get(key):
                errors.append(
                    FieldError(
                        f"orchestration.{key}",
                        "not supported (nested and pipeline orchestration are not available)",
                        "unsupported_configuration",
                    )
                )
        if orchestration.get("hitl_enabled"):
            errors.append(
                FieldError(
                    "orchestration.hitl_enabled",
                    "not enforced: human review comes from specialist tool risk",
                    "hitl_setting_not_enforced",
                )
            )
        strategy = orchestration.get("strategy")
        mode = orchestration.get("execution_mode")
        routing = orchestration.get("routing_strategy", "llm")
        if strategy is None:
            if routing not in (None, "llm"):
                errors.append(
                    FieldError(
                        "orchestration.routing_strategy",
                        "set orchestration.strategy explicitly for non-sequential routing",
                        "unsupported_configuration",
                    )
                )
            strategy = {None: "sequential", "sequential": "sequential", "sync": "sequential"}.get(
                mode, "parallel" if mode in ("parallel", "async") else None
            )
            if strategy is None:
                errors.append(
                    FieldError(
                        "orchestration.execution_mode", "sequential or parallel", "invalid_value"
                    )
                )
        depth = orchestration.get("max_delegation_depth", 2)
        if not isinstance(depth, int) or isinstance(depth, bool) or not 1 <= depth <= 5:
            errors.append(
                FieldError("orchestration.max_delegation_depth", "must be 1..5", "invalid_value")
            )
            depth = 2

        specialists = []
        seen: set[str] = set()
        for position, ref in enumerate(refs):
            field = f"orchestration.sub_agents[{position}]"
            specialist_id = ref.get("agent_id")
            if not isinstance(specialist_id, str) or not specialist_id:
                errors.append(FieldError(f"{field}.agent_id", "is required", "required"))
                continue
            if specialist_id == agent_id:
                errors.append(
                    FieldError(f"{field}.agent_id", "cannot pin itself", "self_reference")
                )
                continue
            if specialist_id in seen:
                errors.append(FieldError(f"{field}.agent_id", "listed twice", "duplicate"))
                continue
            seen.add(specialist_id)
            if (
                isinstance(ref.get("grant"), Mapping)
                and ref["grant"].get("max_risk") == "DESTRUCTIVE"
            ):
                errors.append(
                    FieldError(
                        f"{field}.grant.max_risk",
                        "DESTRUCTIVE operations are never delegable",
                        "destructive_not_delegable",
                    )
                )
                continue
            pin = self._pin(
                db, tenant_id, agent_id, specialist_id, position, ref, field, errors, warnings
            )
            if pin is None:
                continue
            pins.append(pin)
            grant = ref.get("grant") or {}
            if not isinstance(grant, Mapping):
                errors.append(FieldError(f"{field}.grant", "must be an object", "invalid_type"))
                grant = {}
            specialists.append(
                {
                    "agent_id": specialist_id,
                    "version": pin.version,
                    "definition_hash": pin.definition_hash,
                    "agent_name": str(ref.get("agent_name") or specialist_id)[:120],
                    "capability_description": str(ref.get("capability_description") or "")[:2000],
                    "order": position,
                    **({"grant": dict(grant)} if grant else {}),
                }
            )
        fallback = orchestration.get("fallback_agent_id")
        if fallback is not None and fallback not in seen:
            errors.append(
                FieldError(
                    "orchestration.fallback_agent_id",
                    "must be one of the pinned specialists",
                    "fallback_not_pinned",
                )
            )
        if errors:
            return None
        settings: dict[str, Any] = {
            "specialists": specialists,
            "strategy": strategy,
            "limits": {**dict(orchestration.get("limits") or {}), "max_delegation_depth": depth},
        }
        for key in ("sequence", "rules", "aggregation"):
            if orchestration.get(key) is not None:
                settings[key] = orchestration[key]
        if fallback is not None:
            settings["fallback_agent_id"] = fallback
        return settings

    def _pin(
        self,
        db: Connection,
        tenant_id: str,
        orchestrator_id: str,
        specialist_id: str,
        position: int,
        ref: Mapping[str, Any],
        field: str,
        errors: list[FieldError],
        warnings: list[FieldError] | None = None,
    ) -> Pin | None:
        row = db.execute(
            "SELECT role, status, live_version FROM agents WHERE tenant_id = ? AND agent_id = ?",
            (tenant_id, specialist_id),
        ).fetchone()
        if row is None:  # unknown OR another tenant's: identical refusal
            errors.append(
                FieldError(f"{field}.agent_id", "unknown specialist", "unknown_specialist")
            )
            return None
        role, status, live = row
        if status == "DEPRECATED":
            errors.append(FieldError(f"{field}.agent_id", "specialist is deprecated", "deprecated"))
            return None
        if role != "standard":
            errors.append(
                FieldError(
                    f"{field}.agent_id",
                    "nested orchestrators are not supported in Phase 1",
                    "nested_orchestrator_not_supported",
                )
            )
            return None
        if live is None:
            errors.append(
                FieldError(
                    f"{field}.agent_id",
                    "specialist has no ACTIVE version to pin",
                    "specialist_not_active",
                )
            )
            return None
        version = self._version_row(db, tenant_id, specialist_id, int(live))
        acceptance = {
            a.get("orchestrator_agent_id"): a
            for a in version["configuration"].get("delegation_acceptance") or []
        }
        accepted = acceptance.get(orchestrator_id)
        pin = Pin(specialist_id, int(live), version["definition_hash"], position)
        report = warnings if warnings is not None else errors
        if accepted is None:
            report.append(
                FieldError(
                    f"{field}.agent_id",
                    "the specialist's active version does not accept delegation from this "
                    "orchestrator (it must be added to the specialist's own "
                    "delegation_acceptance in a new specialist version)",
                    "specialist_does_not_accept_orchestrator",
                )
            )
            return pin if warnings is not None else None
        requested = (ref.get("grant") or {}).get("max_risk", "MEDIUM")
        if requested not in _RISK_ORDER[:3] or _RISK_ORDER.index(requested) > _RISK_ORDER.index(
            accepted.get("max_risk", "MEDIUM")
        ):
            errors.append(
                FieldError(
                    f"{field}.grant.max_risk",
                    "wider than the specialist accepts",
                    "ceiling_exceeds_acceptance",
                )
            )
            return None
        return pin

    # --- writes ------------------------------------------------------------------------

    def _insert_version(
        self,
        db: Connection,
        tenant_id: str,
        agent_id: str,
        version: int,
        identity: Mapping[str, Any],
        built: BuiltVersion,
        change: str,
        actor: str,
        rolled_back_from: int | None = None,
    ) -> None:
        artifact = built.artifact
        db.execute(
            "INSERT INTO agent_versions VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, "
            "NULL, ?)",
            (
                tenant_id,
                agent_id,
                version,
                json.dumps(dict(identity)),
                json.dumps(built.configuration),
                artifact.model_dump_json(),
                artifact.definition_hash,
                built.config_hash,
                change[:1000],
                actor,
                now_iso(),
                "DRAFT",
                rolled_back_from,
            ),
        )
        for pin in built.pins:
            db.execute(
                "INSERT INTO specialist_pins VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    tenant_id,
                    agent_id,
                    version,
                    pin.agent_id,
                    pin.version,
                    pin.definition_hash,
                    pin.position,
                ),
            )

    def create(self, principal: Principal, body: Mapping[str, Any]) -> dict[str, Any]:
        errors: list[FieldError] = []
        identity = _identity(body, errors)
        role = body.get("agent_type")
        if role not in ROLES:
            errors.append(FieldError("agent_type", "standard or orchestrator", "invalid_value"))
        change = body.get("changelog") or "Initial version"
        slug = _SLUG.sub("-", identity["name"].lower()).strip("-")[:40] or "agent"
        agent_id = f"{slug}-{secrets.token_hex(6)}"
        with self._db.transaction(principal.tenant_id) as db:
            built = self._build(
                db,
                principal.tenant_id,
                agent_id,
                1,
                str(role),
                identity,
                body.get("configuration"),
                errors,
                warnings=[],
            )
            if errors or built is None:
                raise ValidationFailedError(errors)
            policy = self._policy_change(principal, agent_id, str(role), frozenset(), built)
            created = now_iso()
            db.execute(
                "INSERT INTO agents VALUES (?, ?, ?, ?, ?, ?, 'DRAFT', 1, NULL, ?, ?, ?, ?, ?)",
                (
                    agent_id,
                    principal.tenant_id,
                    identity["name"],
                    identity["description"],
                    identity["business_purpose"],
                    role,
                    json.dumps(identity["tags"]),
                    principal.email,
                    created,
                    principal.email,
                    created,
                ),
            )
            self._insert_version(
                db, principal.tenant_id, agent_id, 1, identity, built, str(change), principal.email
            )
        self._audit.write(
            "agent.created",
            tenant_id=principal.tenant_id,
            actor=principal.user_id,
            result="success",
            agent_id=agent_id,
            version=1,
            role=str(role),
        )
        self._audit_policy(principal, agent_id, 1, policy)
        return {
            "agent_id": agent_id,
            "version": 1,
            "status": "DRAFT",
            "created_at": created,
            "warnings": [w.as_dict() for w in built.warnings],
        }

    def _policy_change(
        self,
        principal: Principal,
        agent_id: str,
        role: str,
        previous: frozenset[str],
        built: BuiltVersion,
    ) -> frozenset[str] | None:
        """D13-11: configuring or changing HIGH delegation policy is a tenant-admin decision.
        Returns the new policy when it changed (for the audit), ``None`` when unchanged.
        A developer's save that leaves the HIGH policy untouched is allowed."""
        policy = high_policy(role, built.configuration)
        if policy == previous:
            return None
        if principal.role is not Role.ADMIN:
            self._audit.write(
                "delegation_policy.refused",
                tenant_id=principal.tenant_id,
                actor=principal.user_id,
                result="denied",
                agent_id=agent_id,
                reason_code="delegation_policy_requires_admin",
            )
            raise ApiError(
                403,
                [
                    {
                        "field": "delegation_acceptance"
                        if role == "standard"
                        else "orchestration.sub_agents",
                        "message": "only a tenant admin can configure or change HIGH-risk "
                        "delegation policy",
                        "code": "delegation_policy_requires_admin",
                    }
                ],
            )
        return policy

    def _audit_policy(
        self, principal: Principal, agent_id: str, version: int, policy: frozenset[str] | None
    ) -> None:
        if policy is None:
            return
        self._audit.write(
            "delegation_policy.changed",
            tenant_id=principal.tenant_id,
            actor=principal.user_id,
            result="success",
            agent_id=agent_id,
            version=version,
            high_risk=",".join(sorted(policy))[:128] or "none",
        )

    def update(
        self, principal: Principal, agent_id: str, body: Mapping[str, Any]
    ) -> dict[str, Any]:
        with self._db.transaction(principal.tenant_id) as db:
            agent = self._agent_row(db, principal.tenant_id, agent_id)
            if agent["status"] == "DEPRECATED":
                raise conflict("agent_deprecated")
            errors: list[FieldError] = []
            if "agent_type" in body and body["agent_type"] != agent["agent_type"]:
                errors.append(
                    FieldError("agent_type", "the role cannot change after creation", "immutable")
                )
            merged = {
                "name": body.get("name", agent["name"]),
                "description": body.get("description", agent["description"]),
                "business_purpose": body.get("business_purpose", agent["business_purpose"]),
                "tags": body.get("tags", agent["tags"]),
            }
            identity = _identity(merged, errors)
            change = body.get("change_description")
            if not isinstance(change, str) or not change.strip():
                errors.append(FieldError("change_description", "is required", "required"))
            version = int(agent["current_version"]) + 1
            built = self._build(
                db,
                principal.tenant_id,
                agent_id,
                version,
                agent["agent_type"],
                identity,
                body.get("configuration"),
                errors,
                warnings=[],
            )
            if errors or built is None:
                raise ValidationFailedError(errors)
            current = self._version_row(db, principal.tenant_id, agent_id, version - 1)
            policy = self._policy_change(
                principal,
                agent_id,
                agent["agent_type"],
                high_policy(agent["agent_type"], current["configuration"]),
                built,
            )
            if built.config_hash == current["config_hash"]:  # FC-7: no-op save
                return {
                    "agent_id": agent_id,
                    "version": version - 1,
                    "status": agent["status"],
                    "updated_at": agent["updated_at"],
                    "warnings": [w.as_dict() for w in built.warnings],
                }
            self._insert_version(
                db,
                principal.tenant_id,
                agent_id,
                version,
                identity,
                built,
                str(change),
                principal.email,
            )
            updated = now_iso()
            db.execute(
                "UPDATE agents SET name = ?, description = ?, business_purpose = ?, tags = ?, "
                "current_version = ?, status = CASE WHEN status = 'DEPLOYING' THEN status "
                "ELSE 'DRAFT' END, updated_by = ?, updated_at = ? WHERE tenant_id = ? AND "
                "agent_id = ?",
                (
                    identity["name"],
                    identity["description"],
                    identity["business_purpose"],
                    json.dumps(identity["tags"]),
                    version,
                    principal.email,
                    updated,
                    principal.tenant_id,
                    agent_id,
                ),
            )
        self._audit.write(
            "agent.updated",
            tenant_id=principal.tenant_id,
            actor=principal.user_id,
            result="success",
            agent_id=agent_id,
            version=version,
        )
        self._audit_policy(principal, agent_id, version, policy)
        return {
            "agent_id": agent_id,
            "version": version,
            "status": "DRAFT",
            "updated_at": updated,
            "warnings": [w.as_dict() for w in built.warnings],
        }

    def deprecate(self, principal: Principal, agent_id: str) -> dict[str, Any]:
        with self._db.transaction(principal.tenant_id) as db:
            agent = self._agent_row(db, principal.tenant_id, agent_id)
            pinned = db.execute(
                "SELECT p.orchestrator_id FROM specialist_pins p JOIN agents a ON "
                "a.agent_id = p.orchestrator_id AND a.tenant_id = p.tenant_id WHERE "
                "p.tenant_id = ? AND p.specialist_id = ? AND a.status != 'DEPRECATED' "
                "AND p.orchestrator_version IN (a.current_version, a.live_version) LIMIT 1",
                (principal.tenant_id, agent_id),
            ).fetchone()
            if pinned is not None:
                raise conflict("agent_pinned_by_active_orchestrator")
            if agent["status"] == "DEPLOYING":
                raise conflict("deployment_in_progress")
            updated = now_iso()
            db.execute(
                "UPDATE agents SET status = 'DEPRECATED', updated_by = ?, updated_at = ? WHERE "
                "tenant_id = ? AND agent_id = ?",
                (principal.email, updated, principal.tenant_id, agent_id),
            )
        self._audit.write(
            "agent.deprecated",
            tenant_id=principal.tenant_id,
            actor=principal.user_id,
            result="success",
            agent_id=agent_id,
        )
        return {"agent_id": agent_id, "status": "DEPRECATED", "updated_at": updated}

    def clone(self, principal: Principal, agent_id: str, name: Any) -> dict[str, Any]:
        source = self.detail(principal.tenant_id, agent_id)
        agent = source["agent"]
        configuration = copy.deepcopy(source["configuration"])
        configuration.pop("delegation_acceptance", None)  # acceptance is never copied
        created = self.create(
            principal,
            {
                "name": name,
                "description": agent["description"],
                "business_purpose": agent["business_purpose"],
                "agent_type": agent["agent_type"],
                "tags": agent["tags"],
                "configuration": configuration,
                "changelog": f"Cloned from {agent_id}",
            },
        )
        return self.detail(principal.tenant_id, created["agent_id"])

    def rollback(
        self, principal: Principal, agent_id: str, target: Any, reason: Any
    ) -> dict[str, Any]:
        """R23: a NEW version from the target's configuration, DRAFT, never deployed here
        (FC-6: the normal validate-then-deploy path applies)."""
        if not isinstance(target, int) or isinstance(target, bool):
            raise ValidationFailedError([FieldError("target_version", "integer", "invalid_type")])
        if not isinstance(reason, str) or not reason.strip():
            raise ValidationFailedError([FieldError("reason", "is required", "required")])
        with self._db.connect(principal.tenant_id) as db:
            agent = self._agent_row(db, principal.tenant_id, agent_id)
            if target == agent["current_version"]:
                raise ApiError(400, "target_is_current")
            source = self._version_row(db, principal.tenant_id, agent_id, target)
        identity = source["identity"]
        result = self.update(
            principal,
            agent_id,
            {
                **identity,
                "configuration": source["configuration"],
                "change_description": f"Rollback to v{target}: {reason}"[:1000],
            },
        )
        if result["version"] == agent["current_version"]:
            raise conflict("rollback_identical_to_current")
        with self._db.transaction(principal.tenant_id) as db:
            db.execute(
                "UPDATE agent_versions SET rolled_back_from_version = ? WHERE tenant_id = ? AND "
                "agent_id = ? AND version = ?",
                (agent["current_version"], principal.tenant_id, agent_id, result["version"]),
            )
        self._audit.write(
            "agent.rollback.created",
            tenant_id=principal.tenant_id,
            actor=principal.user_id,
            result="success",
            agent_id=agent_id,
            version=result["version"],
            target_version=target,
        )
        return {
            **result,
            "rolled_back_from_version": agent["current_version"],
            "deployment_id": None,
            "branch": None,
            "pull_request_id": None,
        }

    # --- validation (generate-iac?validation_mode=local, CA-D3) --------------------------

    def validate(self, principal: Principal, agent_id: str) -> tuple[bool, dict[str, Any]]:
        """Re-build the CURRENT version from its stored configuration against today's
        registry, catalog and specialist state, and require the IDENTICAL definition hash.
        A drifted registry or a specialist that moved to another live version fails (a new
        version must pin it explicitly). Pass: the version is marked validated FOR THIS
        HASH only; any later change produces a new hash that is not validated."""
        tenant = principal.tenant_id
        with self._db.transaction(tenant) as db:
            agent = self._agent_row(db, tenant, agent_id)
            if agent["status"] == "DEPRECATED":
                raise conflict("agent_deprecated")
            version = int(agent["current_version"])
            stored = self._version_row(db, tenant, agent_id, version)
            errors: list[FieldError] = []
            built = self._build(
                db,
                tenant,
                agent_id,
                version,
                agent["agent_type"],
                stored["identity"],
                stored["configuration"],
                errors,
            )
            same = built is not None and (
                built.artifact.definition_hash == stored["definition_hash"]
            )
            checks = [
                {
                    "name": "configuration",
                    "passed": not any(not e.code.startswith("specialist") for e in errors),
                    "detail": "; ".join(
                        f"{e.field}: {e.code}"
                        for e in errors
                        if not e.code.startswith("specialist")
                    )[:500]
                    or "schema, model route, connectors and HITL settings resolved",
                },
                {
                    "name": "specialist_pins",
                    "passed": not any(e.code.startswith("specialist") for e in errors)
                    and (
                        built is None
                        or tuple(built.pins) == tuple(self.pins_in(db, tenant, agent_id, version))
                    ),
                    "detail": (
                        "; ".join(
                            f"{e.field}: {e.code}"
                            for e in errors
                            if e.code.startswith("specialist")
                        )[:500]
                        or (
                            "pinned specialist versions are live with the pinned hashes"
                            if built is None
                            or tuple(built.pins)
                            == tuple(self.pins_in(db, tenant, agent_id, version))
                            else "a pinned specialist has a different live version now: save a "
                            "new version to pin it explicitly"
                        )
                    )
                    if agent["agent_type"] == "orchestrator"
                    else "not applicable (standard agent)",
                },
                {
                    "name": "definition_hash",
                    "passed": same,
                    "detail": stored["definition_hash"]
                    if same
                    else "definition changed since "
                    "save (registry, catalog or specialist state); save a new version",
                },
            ]
            passed = all(c["passed"] for c in checks)
            report = {
                "passed": passed,
                "checks": checks,
                "tool": "panasa-local-validator",
                "generated_at": now_iso(),
            }
            db.execute(
                "UPDATE agent_versions SET validation = ?, validated_hash = ? WHERE tenant_id = ? "
                "AND agent_id = ? AND version = ?",
                (
                    json.dumps(report),
                    stored["definition_hash"] if passed else None,
                    tenant,
                    agent_id,
                    version,
                ),
            )
        self._audit.write(
            "agent.validated" if passed else "agent.validation_failed",
            tenant_id=tenant,
            actor=principal.user_id,
            result="success" if passed else "failure",
            agent_id=agent_id,
            version=version,
        )
        return passed, {
            "agent_id": agent_id,
            "version": version,
            "tool": "panasa-local-validator",
            "iac_version": None,
            "s3_key": None,
            "modules": [],
            "validation_report": report,
            "validation_mode": "local",
            "environment_note": "local — no infrastructure generated",
        }

    def pins_in(self, db: Connection, tenant_id: str, agent_id: str, version: int) -> list[Pin]:
        rows = db.execute(
            "SELECT specialist_id, specialist_version, definition_hash, position FROM "
            "specialist_pins WHERE tenant_id = ? AND orchestrator_id = ? AND "
            "orchestrator_version = ? ORDER BY position",
            (tenant_id, agent_id, version),
        ).fetchall()
        return [Pin(r[0], int(r[1]), r[2], int(r[3])) for r in rows]

    def _kb_exists(self, tenant_id: str, kb_id: str) -> bool:
        return self._knowledge is not None and self._knowledge.get(tenant_id, kb_id) is not None

    def kb_activation_problem(
        self, tenant_id: str, agent_id: str, artifact: Mapping[str, Any]
    ) -> str | None:
        """Step 6.11: at ACTIVATION the selected KB must still exist in this tenant, grant
        this agent and be READY (it may have changed since the version was saved)."""
        rag = (artifact.get("definition") or {}).get("capabilities", {}).get("rag")
        if not isinstance(rag, Mapping):
            return None
        kb_id = (rag.get("knowledge_base") or {}).get("kb_id")
        if self._knowledge is None or not isinstance(kb_id, str):
            return "unknown_knowledge_base"
        return self._knowledge.usable_by(tenant_id, kb_id, agent_id)

    def kb_references(self, tenant_id: str, kb_id: str) -> list[str]:
        """Non-deprecated agents whose current or live version selects this KB."""
        found: set[str] = set()
        with self._db.connect(tenant_id) as db:
            rows = db.execute(
                "SELECT a.agent_id, v.configuration FROM agents a JOIN agent_versions v ON "
                "v.tenant_id = a.tenant_id AND v.agent_id = a.agent_id AND v.version IN "
                "(a.current_version, a.live_version) WHERE a.tenant_id = ? AND a.status != "
                "'DEPRECATED'",
                (tenant_id,),
            ).fetchall()
        for agent_id, raw in rows:
            cfg = json.loads(raw)
            kb = cfg.get("knowledge_base") if isinstance(cfg.get("knowledge_base"), dict) else {}
            if kb_id in (cfg.get("kb_id"), (kb or {}).get("kb_id")):
                found.add(agent_id)
        return sorted(found)

    def iac_status(self, tenant_id: str, agent_id: str) -> dict[str, Any]:
        with self._db.connect(tenant_id) as db:
            agent = self._agent_row(db, tenant_id, agent_id)
            version = self._version_row(db, tenant_id, agent_id, agent["current_version"])
        report = version["validation"]
        if report is None:
            status, stages = "not_started", []
        else:
            status = "completed" if report["passed"] else "failed"
            stages = [
                {"name": c["name"], "status": "completed" if c["passed"] else "failed"}
                for c in report["checks"]
            ]
        return {
            "agent_id": agent_id,
            "version": version["version"],
            "status": status,
            "stages": stages,
            "validation": report,
        }

    def diff(self, tenant_id: str, agent_id: str, version: int) -> dict[str, Any]:
        with self._db.connect(tenant_id) as db:
            self._agent_row(db, tenant_id, agent_id)
            to_row = self._version_row(db, tenant_id, agent_id, version)
            from_row = (
                self._version_row(db, tenant_id, agent_id, version - 1) if version > 1 else None
            )
        before = {"identity": from_row["identity"], **from_row["configuration"]} if from_row else {}
        after = {"identity": to_row["identity"], **to_row["configuration"]}
        changed, added, removed = _diff(before, after)
        fields = [c["field"] for c in changed] + [a["field"] for a in added]
        level = "LOW"
        for field in fields:
            if field.startswith(
                ("model_", "tool_instances", "orchestration", "delegation_acceptance")
            ):
                level = "HIGH"
            elif (
                field.startswith(("system_prompt", "guardrail", "hitl", "memory"))
                and level == "LOW"
            ):
                level = "MEDIUM"
        return {
            "agent_id": agent_id,
            "from_version": version - 1 if from_row else None,
            "to_version": version,
            "config_diff": {"changed": changed, "added": added, "removed": removed},
            "impact_analysis": {
                "impact_level": level,
                "required_validations": ["LOCAL_VALIDATION"] if fields else [],
                "matched_rules": [],
            },
        }


def _flatten(prefix: str, value: Any, out: dict[str, Any]) -> None:
    if isinstance(value, Mapping) and value:
        for key, item in value.items():
            _flatten(f"{prefix}.{key}" if prefix else str(key), item, out)
    else:
        out[prefix] = value


def _diff(
    before: Mapping[str, Any], after: Mapping[str, Any]
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[dict[str, Any]]]:
    a: dict[str, Any] = {}
    b: dict[str, Any] = {}
    _flatten("", before, a)
    _flatten("", after, b)
    changed = [
        {"field": k, "from": a[k], "to": b[k]} for k in sorted(a.keys() & b.keys()) if a[k] != b[k]
    ]
    added = [{"field": k, "value": b[k]} for k in sorted(b.keys() - a.keys())]
    removed = [{"field": k, "value": a[k]} for k in sorted(a.keys() - b.keys())]
    return changed, added, removed


def _public_agent(agent: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "tenant_id": agent["tenant_id"],
        "agent_id": agent["agent_id"],
        "name": agent["name"],
        "description": agent["description"],
        "business_purpose": agent["business_purpose"],
        "agent_type": agent["agent_type"],
        "current_version": agent["current_version"],
        "live_version": agent["live_version"],
        "status": agent["status"],
        "platform_version": "1.0.0",
        "runtime_version": "local",
        "created_by": agent["created_by"],
        "created_at": agent["created_at"],
        "updated_by": agent["updated_by"],
        "updated_at": agent["updated_at"],
        "tags": agent["tags"],
    }


def _contract(agent: Mapping[str, Any], version: Mapping[str, Any]) -> dict[str, Any]:
    cfg = version["configuration"]
    artifact = version["artifact"]["definition"]
    tools = (artifact.get("capabilities") or {}).get("tools") or {}
    return {
        "agent_id": agent["agent_id"],
        "agent_name": agent["name"],
        "agent_type": agent["agent_type"],
        "version": version["version"],
        "definition_hash": version["definition_hash"],
        "validated": version["validated_hash"] == version["definition_hash"],
        "tools": [b["tool_name"] for b in tools.get("bindings") or []],
        "tool_permissions": [
            {
                "tool": p["tool_name"],
                "operations": [
                    {"operation": o["operation"], "risk": o["effective_risk"]}
                    for o in p.get("operations") or []
                ],
            }
            for p in tools.get("policies") or []
        ],
        "accepts_delegation_from": [
            a.get("orchestrator_agent_id") for a in cfg.get("delegation_acceptance") or []
        ],
        "description": agent["description"],
    }
