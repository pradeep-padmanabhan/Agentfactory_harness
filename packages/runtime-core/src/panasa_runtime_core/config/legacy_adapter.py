"""Legacy ``AgentConfiguration`` -> ``AgentDefinition`` projection (D4 rev. 2, approved).

Principles (``docs/architecture/D4_CONFIG_FIELD_MAPPING.md`` §2):

1. Backward compatible: map from the field the current Factory UI / Task Planner writes,
   falling back to the older field.
2. Conflicts are REJECTED (``conflict:<pair>``), never resolved by picking one value.
3. "Set" means present and different from the field's declared legacy default (stored
   configurations always contain every default).
4. Nothing is silently dropped: fields without a consumer are reported as ``unmapped``.
5. Catalog references (knowledge base, guardrail policy, connectors, tool executors) are
   resolved through ``CatalogResolver``; anything unresolved is an error. A resolver must
   return the id it was asked for (``resolver_mismatch:<kind>``), and an exception inside
   a resolver becomes ``resolver_failed:<kind>`` without its message (Phase 3.1).

The legacy ``AGENT_CONFIG_HASH`` is computed over the stored configuration BEFORE
projection, byte-compatible with the legacy algorithm (R68, R-MAP-10).

Problems and report entries carry codes and field paths only, never values.
"""

import json
import re
from collections.abc import Callable, Mapping
from fnmatch import fnmatchcase
from typing import Annotated, Any, Final

from pydantic import AwareDatetime, Field, PositiveInt, StringConstraints, ValidationError

from panasa_runtime_core.config.agent_definition import (
    MIGRATION_EXCEPTION_MIN_RISK,
    AgentDefinition,
    AgentRole,
    DelegationOrigin,
    MigrationException,
    ModelProvider,
    OutputFormat,
    PolicyOrigin,
    ToolEffect,
    ToolRisk,
    ToolSettings,
    exposed_operations,
    is_wildcard_scope,
    normalise_role,
    tool_name_problems,
)
from panasa_runtime_core.config.artifact import (
    DefinitionArtifact,
    LegacyConfigHash,
    ProjectionReport,
    ReportItem,
)
from panasa_runtime_core.config.catalog import (
    INVOKE,
    CatalogResolver,
    OperationName,
    ToolRegistryRef,
    ToolRegistryStatus,
    max_risk,
)
from panasa_runtime_core.config.errors import Problem, ProjectionError
from panasa_runtime_core.config.integrity import legacy_config_hash
from panasa_runtime_core.contracts.common import AgentId, CoreModel, Frozen, TenantId
from panasa_runtime_core.contracts.security import DelegationMode
from panasa_runtime_core.contracts.tools import ToolName

BUILTIN_SKILLS: Final = frozenset(
    {
        "code_execution",
        "web_search",
        "image_gen",
        "document_reader",
        "email_send",
        "data_query",
        "calculator",
        "url_reader",
        "chart_gen",
    }
)
"""Legacy §29 built-in skills. Any other id inside ``skills`` is a catalog skill."""

LEGACY_FLAT_DEFAULTS: Final[Mapping[str, Any]] = {
    "temperature": 0.3,
    "top_p": 0.9,
    "max_tokens": 2048,
    "fallback_model_string": None,
}
LEGACY_ADVANCED_DEFAULTS: Final[Mapping[str, Any]] = {
    "temperature": 0.7,
    "top_p": 0.9,
    "max_output_tokens": 2048,
    "presence_penalty": 0.0,
    "frequency_penalty": 0.0,
    "stop_sequences": [],
    "request_timeout_ms": 30000,
    "retry_count": 3,
    "streaming": False,
    "conversation_history_turns": 10,
    "max_context_tokens": 32000,
    "fallback_model_string": None,
    "cost_budget_usd": None,
    "latency_budget_ms": None,
}
_ADVANCED_VS_FLAT: Final = (
    ("temperature", "temperature"),
    ("top_p", "top_p"),
    ("max_output_tokens", "max_tokens"),
    ("fallback_model_string", "fallback_model_string"),
)
_ADVANCED_EXTRAS: Final = (
    ("request_timeout_ms", "request_timeout_ms"),
    ("retry_count", "retry_count"),
    ("streaming", "streaming"),
    ("stop_sequences", "stop_sequences"),
    ("presence_penalty", "presence_penalty"),
    ("frequency_penalty", "frequency_penalty"),
    ("max_context_tokens", "max_context_tokens"),
)
_UNMAPPED_IF_SET: Final[Mapping[str, Any]] = {
    "context_window_k": 32,
    "policies": [],
    "max_turns": None,
    "langfuse_enabled": True,
    "audit_s3_prefix": None,
    "persona_name": None,
    "greeting_message": None,
    "response_tone": None,
    "session_timeout_minutes": None,
    "trigger": None,
    "access": None,
    "memory_config": None,  # reported unless it contradicts `memory` (then a conflict)
}
_KB_PROVISIONING_DEFAULTS: Final[Mapping[str, Any]] = {
    # legacy KBConfig provisioning fields: consumed by IaC/KB provisioning, not the runtime
    "kb_name": None,
    "s3_bucket": None,
    "s3_prefix": None,
    "embedding_model": "amazon.titan-embed-text-v2:0",
    "chunk_strategy": "semantic",
}
_KNOWN_KEYS: Final = frozenset(
    {
        "model_id", "model_provider", "temperature", "max_tokens", "top_p", "context_window_k",
        "fallback_model_string", "system_prompt", "system_prompt_variables", "prompt_version",
        "guardrails", "policies", "knowledge_base", "tools", "tool_policies", "human_review",
        "token_budget_daily", "rate_limit_rpm", "rate_limit_rpd", "monthly_budget_usd",
        "observability_enabled", "langfuse_enabled", "audit_enabled", "audit_s3_prefix", "memory",
        "output_format", "orchestration", "mcp_servers", "skills", "kb_id", "guardrail_policy_id",
        "model_advanced", "memory_config", "tool_instances", "output_schema", "persona_name",
        "greeting_message", "response_tone", "max_turns", "session_timeout_minutes", "skill_ids",
        "trigger", "access", "hitl",
    }
)  # fmt: skip
_FIELD_SAFE: Final = re.compile(r"^[a-z_][a-z0-9_.\[\]]{0,127}$")
_OUTPUT_SCHEMA_FORMATS: Final = {
    "none": OutputFormat.TEXT,
    "json": OutputFormat.JSON,
    "xml": OutputFormat.XML,
    "markdown": OutputFormat.MARKDOWN,
}
_OUTPUT_FORMAT_TYPES: Final = {
    "text": OutputFormat.TEXT,
    "json": OutputFormat.JSON,
    "markdown": OutputFormat.MARKDOWN,
    "structured": OutputFormat.STRUCTURED,
}


class LegacyAgentFields(CoreModel):
    """Agent-record fields needed for projection (raw legacy ``agent_type``)."""

    tenant_id: TenantId
    agent_id: AgentId
    version: PositiveInt
    name: Annotated[str, StringConstraints(min_length=1, max_length=256)]
    agent_type: Annotated[str, StringConstraints(min_length=1, max_length=64)]


class ProjectionOptions(CoreModel):
    """Every option is explicit; none has a default (the control plane decides).

    - ``delegation_for_legacy``: LD-3 stays open.
    - ``grandfathered_legacy``: True only for agents deployed before cut-over (draft.4).
      Allows DEPRECATED registry entries (with a warning) and migration exceptions.
    - ``migration_exceptions``: customer-approved, time-limited exceptions (D4-Q1b/Q6).
    - ``as_of``: the instant at which exception validity is evaluated (deterministic).
    - ``legacy_operation_grants`` (R4-1): tool name -> operations the customer confirmed in
      the migration report. For a connector whose operations come from the tool registry,
      a legacy ALLOW policy covers EXACTLY the granted operations; no grant means no
      permission. Registry additions therefore never expand a legacy agent's permissions.
    """

    delegation_for_legacy: DelegationMode
    grandfathered_legacy: bool
    migration_exceptions: tuple[MigrationException, ...] = Field(max_length=256)
    as_of: AwareDatetime
    legacy_operation_grants: Annotated[dict[ToolName, tuple[OperationName, ...]], Frozen] = Field(
        max_length=512
    )


class ProjectionResult(CoreModel):
    definition: AgentDefinition
    report: ProjectionReport
    source_config_hash: LegacyConfigHash

    def to_artifact(self, created_at: AwareDatetime) -> DefinitionArtifact:
        return DefinitionArtifact.build(
            self.definition,
            created_at=created_at,
            source_config_hash=self.source_config_hash,
            projection_report=self.report,
        )


class _Collector:
    def __init__(self) -> None:
        self.problems: list[Problem] = []
        self.warnings: list[ReportItem] = []
        self.unmapped: list[str] = []

    def problem(self, code: str, field: str) -> None:
        self.problems.append((code, field))

    def warn(self, code: str, field: str) -> None:
        self.warnings.append(ReportItem(code=code, field=_safe_field(field)))

    def unmap(self, field: str) -> None:
        safe = _safe_field(field)
        if safe not in self.unmapped:
            self.unmapped.append(safe)


def _resolve[T](
    c: _Collector,
    kind: str,
    field: str,
    lookup: Callable[[str, str], T | None],
    scope_id: str,
    requested: str,
    returned_id: Callable[[T], str] | None,
) -> T | None:
    """Call ``lookup(scope_id, requested)`` and record any problem under ``field``.

    ``scope_id`` is the tenant id (or the agent id for ``tool_executor_ref``).

    - The resolver raises -> ``resolver_failed:<kind>`` (P3-F12). The exception is
      neither re-raised nor chained, and its message is never recorded. Only
      ``Exception`` is caught: cancellation and interrupts propagate.
    - ``None`` or an empty reference -> ``unresolved:<kind>`` (unchanged).
    - A reference for another id -> ``resolver_mismatch:<kind>`` (P3-F1).
    """
    try:
        result = lookup(scope_id, requested)
    except Exception:
        c.problem(f"resolver_failed:{kind}", field)
        return None
    if result is None or (isinstance(result, str) and not result):
        c.problem(f"unresolved:{kind}", field)
        return None
    if returned_id is not None and returned_id(result) != requested:
        c.problem(f"resolver_mismatch:{kind}", field)
        return None
    return result


def _safe_field(field: str) -> str:
    return field if _FIELD_SAFE.fullmatch(field) else "unknown_field"


def _is_set(value: Any, default: Any) -> bool:
    if value is None:
        return False
    if isinstance(value, list | dict) and not value and default in (None, [], {}):
        return False
    return bool(value != default)


def _mapping(cfg: Mapping[str, Any], key: str, c: _Collector) -> dict[str, Any] | None:
    value = cfg.get(key)
    if value is None:
        return None
    if not isinstance(value, Mapping):
        c.problem("invalid_value", key)
        return None
    return dict(value)


def _items(cfg: Mapping[str, Any], key: str, c: _Collector) -> list[dict[str, Any]]:
    value = cfg.get(key)
    if value is None:
        return []
    if not isinstance(value, list) or not all(isinstance(v, Mapping) for v in value):
        c.problem("invalid_value", key)
        return []
    return [dict(v) for v in value]


def _parse(configuration: str | Mapping[str, Any]) -> dict[str, Any]:
    if isinstance(configuration, str):
        try:
            loaded = json.loads(configuration)
        except json.JSONDecodeError:
            raise ProjectionError([("invalid_configuration", "configuration")]) from None
    else:
        loaded = configuration
    if not isinstance(loaded, Mapping):
        raise ProjectionError([("invalid_configuration", "configuration")])
    return dict(loaded)


# --- pairs ---------------------------------------------------------------------------


def _model(cfg: Mapping[str, Any], c: _Collector) -> dict[str, Any]:
    provider = cfg.get("model_provider")
    if provider not in {p.value for p in ModelProvider}:
        c.problem("unsupported_model_provider", "model_provider")
    model: dict[str, Any] = {
        "provider": provider,
        "model_id": cfg.get("model_id"),
        "temperature": cfg.get("temperature", LEGACY_FLAT_DEFAULTS["temperature"]),
        "top_p": cfg.get("top_p", LEGACY_FLAT_DEFAULTS["top_p"]),
        "max_tokens": cfg.get("max_tokens", LEGACY_FLAT_DEFAULTS["max_tokens"]),
        "fallback_model": cfg.get("fallback_model_string"),
    }
    advanced = _mapping(cfg, "model_advanced", c)
    if advanced is None:
        return model
    for adv_key, flat_key in _ADVANCED_VS_FLAT:
        adv_value = advanced.get(adv_key)
        flat_value = cfg.get(flat_key, LEGACY_FLAT_DEFAULTS[flat_key])
        if _is_set(adv_value, LEGACY_ADVANCED_DEFAULTS[adv_key]) and adv_value != flat_value:
            c.problem("conflict:model", f"model_advanced.{adv_key}")
    for adv_key, target in _ADVANCED_EXTRAS:
        value = advanced.get(adv_key)
        if _is_set(value, LEGACY_ADVANCED_DEFAULTS[adv_key]):
            model[target] = value
    for adv_key in ("conversation_history_turns", "latency_budget_ms"):
        if _is_set(advanced.get(adv_key), LEGACY_ADVANCED_DEFAULTS[adv_key]):
            c.unmap(f"model_advanced.{adv_key}")
    return model


def _memory(cfg: Mapping[str, Any], c: _Collector) -> dict[str, Any] | None:
    memory = _mapping(cfg, "memory", c) or {"memory_type": "none"}
    memory_type = memory.get("memory_type", "none")
    advanced = _mapping(cfg, "memory_config", c)
    if advanced is not None:
        contradicts = (
            advanced.get("long_term_enabled") is True and memory_type != "persistent"
        ) or (advanced.get("session_enabled") is False and memory_type == "session")
        if contradicts:
            c.problem("conflict:memory", "memory_config")
        else:
            c.unmap("memory_config")
    if memory_type == "none":
        return None
    return {
        "memory_type": memory_type,
        "ttl_days": memory.get("persistent_memory_ttl_days", 30),
        "max_session_turns": memory.get("max_session_turns", 50),
    }


def _output(cfg: Mapping[str, Any], c: _Collector) -> dict[str, Any]:
    schema_cfg = _mapping(cfg, "output_schema", c)
    format_cfg = _mapping(cfg, "output_format", c)
    from_format: dict[str, Any] | None = None
    if format_cfg is not None and (
        format_cfg.get("format_type", "text") != "text"
        or format_cfg.get("json_schema")
        or format_cfg.get("output_instructions")
    ):
        fmt = _OUTPUT_FORMAT_TYPES.get(format_cfg.get("format_type", "text"))
        if fmt is None:
            c.problem("invalid_value", "output_format.format_type")
            fmt = OutputFormat.TEXT
        from_format = {
            "format": fmt,
            "json_schema": format_cfg.get("json_schema"),
            "instructions": format_cfg.get("output_instructions"),
        }
    from_schema: dict[str, Any] | None = None
    if schema_cfg is not None:
        fmt = _OUTPUT_SCHEMA_FORMATS.get(schema_cfg.get("format", "none"))
        if fmt is None:
            c.problem("invalid_value", "output_schema.format")
            fmt = OutputFormat.TEXT
        from_schema = {
            "format": fmt,
            "json_schema": schema_cfg.get("schema_definition"),
            "strict": schema_cfg.get("strict_mode", True),
            "max_retries": schema_cfg.get("max_retries", 2),
        }
        if _is_set(schema_cfg.get("fallback_on_max_retries"), "return_error"):
            c.unmap("output_schema.fallback_on_max_retries")

    if from_schema is not None and from_format is not None:
        same_format = from_schema["format"] is from_format["format"]
        schemas = (from_schema["json_schema"], from_format["json_schema"])
        if not same_format or (None not in schemas and schemas[0] != schemas[1]):
            c.problem("conflict:output", "output_schema")
            return {}
        output = dict(from_schema)
        output["instructions"] = from_format["instructions"]
        if output["json_schema"] is None:
            output["json_schema"] = from_format["json_schema"]
    else:
        output = dict(from_schema or from_format or {})
    if output.get("format") is not OutputFormat.JSON:
        output.pop("json_schema", None)
    elif output.get("json_schema") is None:
        c.warn("json_output_without_schema", "output_schema")
    return output


def _knowledge_base(
    cfg: Mapping[str, Any], tenant_id: str, resolver: CatalogResolver, c: _Collector
) -> dict[str, Any] | None:
    kb_id = cfg.get("kb_id")
    kb = _mapping(cfg, "knowledge_base", c)
    chosen: str | None = None
    field = "kb_id"
    if kb_id:
        if kb is not None and (
            kb.get("enabled") is False or (kb.get("kb_id") and kb.get("kb_id") != kb_id)
        ):
            c.problem("conflict:knowledge_base", "kb_id")
            return None
        chosen = kb_id
    elif kb is not None and kb.get("enabled"):
        field = "knowledge_base.kb_id"
        chosen = kb.get("kb_id")
        if not chosen:
            c.problem("missing_reference", field)
            return None
    if not chosen:
        return None
    ref = _resolve(
        c,
        "knowledge_base",
        field,
        resolver.resolve_knowledge_base,
        tenant_id,
        chosen,
        lambda r: r.kb_id,
    )
    if ref is None:
        return None
    rag: dict[str, Any] = {"knowledge_base": ref}
    if kb is not None:
        for key in (
            "top_k",
            "reranking_enabled",
            "hybrid_mode",
            "fusion_weight",
            "reranker_model",
            "filter_threshold",
            "candidate_limit",  # draft.15 (Step 6)
            "require_evidence",
            "max_evidence_chars",
        ):
            if kb.get(key) is not None:
                rag[key] = kb[key]
        for key, default in _KB_PROVISIONING_DEFAULTS.items():
            if _is_set(kb.get(key), default):
                c.unmap(f"knowledge_base.{key}")
    return rag


def _registry_for_operations(
    c: _Collector,
    resolver: CatalogResolver,
    legacy: LegacyAgentFields,
    *,
    connector_id: str | None,
    tool_id: str,
    field: str,
) -> tuple[tuple[str, ...], dict[str, ToolRegistryRef]] | None:
    """Registered operations of a bound tool (draft.4 D4-Q1a, Option B).

    Connector binding: every registry entry of the connector (each must echo the
    connector id). Legacy ``tools[]`` binding: the registry entry with that id, as the
    single ``invoke`` operation. Returns ``(binding operations, registry by operation)``;
    an unregistered tool has the single ``invoke`` operation and no entries.
    """
    if connector_id is not None:
        try:
            refs = tuple(resolver.resolve_connector_operations(legacy.tenant_id, connector_id))
        except Exception:
            c.problem("resolver_failed:tool_registry", field)
            return None
        if any(r.connector_id != connector_id for r in refs):
            c.problem("resolver_mismatch:tool_registry", field)
            return None
        by_operation: dict[str, ToolRegistryRef] = {}
        for ref in refs:
            if ref.operation in by_operation:
                c.problem("resolver_mismatch:tool_registry", field)  # duplicate operation
                return None
            by_operation[ref.operation] = ref
        if not by_operation:
            return (INVOKE,), {}
        return tuple(sorted(by_operation)), by_operation
    try:
        entry = resolver.resolve_tool_registry(legacy.tenant_id, tool_id)
    except Exception:
        c.problem("resolver_failed:tool_registry", field)
        return None
    if entry is None:
        return (INVOKE,), {}
    if entry.tool_id != tool_id:
        c.problem("resolver_mismatch:tool_registry", field)
        return None
    return (INVOKE,), {INVOKE: entry}


def _tools(
    cfg: Mapping[str, Any],
    legacy: LegacyAgentFields,
    resolver: CatalogResolver,
    options: ProjectionOptions,
    c: _Collector,
) -> dict[str, Any] | None:
    instances = _items(cfg, "tool_instances", c)
    tools = _items(cfg, "tools", c)
    policies = _items(cfg, "tool_policies", c)
    tool_by_id = {t.get("tool_id"): t for t in tools}

    if instances and tools and {i.get("connector_id") for i in instances} != set(tool_by_id):
        c.problem("conflict:tools", "tool_instances")
        return None

    bindings: list[dict[str, Any]] = []
    registry: dict[str, dict[str, ToolRegistryRef]] = {}
    binding_fields: dict[str, str] = {}
    registry_derived: set[str] = set()  # connector bindings whose operations come from the registry
    for index, instance in enumerate(instances):
        field = f"tool_instances[{index}]"
        connector_id = instance.get("connector_id")
        if not connector_id:
            c.problem("missing_reference", f"{field}.connector_id")
            continue
        spec = _resolve(
            c,
            "connector",
            f"{field}.connector_id",
            resolver.resolve_connector,
            legacy.tenant_id,
            connector_id,
            lambda s: s.connector_id,
        )
        if spec is None:
            continue
        executor_ref = _resolve(
            c,
            "tool_executor",
            field,
            resolver.tool_executor_ref,
            legacy.agent_id,
            connector_id,
            None,
        )
        if executor_ref is None:
            continue
        resolved = _registry_for_operations(
            c, resolver, legacy, connector_id=connector_id, tool_id=connector_id, field=field
        )
        if resolved is None:
            continue
        operations, registry[connector_id] = resolved
        if registry[connector_id]:
            registry_derived.add(connector_id)
        binding_fields[connector_id] = field
        legacy_tool = tool_by_id.get(connector_id, {})
        for key, default in (
            ("cache_enabled", False),
            ("cache_ttl_seconds", 300),
            ("parallel_calls_allowed", True),
            ("fallback_connector_id", None),
        ):
            if _is_set(instance.get(key), default):
                c.unmap(f"{field}.{key}")
        bindings.append(
            {
                "tool_name": connector_id,
                "description": spec.description or spec.name,
                "input_schema": spec.input_schema,
                "executor_type": spec.executor_type,
                "executor_ref": executor_ref,
                "endpoint": spec.endpoint_template or legacy_tool.get("endpoint"),
                "auth_ref": legacy_tool.get("credentials_secret_arn"),
                "connection_id": legacy_tool.get("connection_id"),
                "timeout_ms": instance.get("timeout_ms", 10_000),
                "retry_count": instance.get("retry_count", 1),
                "error_handling": instance.get("error_handling", "fail_request"),
                "operations": operations,
            }
        )
    if not instances:
        for index, tool in enumerate(tools):
            field = f"tools[{index}]"
            tool_id = tool.get("tool_id")
            if not tool_id:
                c.problem("missing_reference", f"{field}.tool_id")
                continue
            executor_ref = _resolve(
                c,
                "tool_executor",
                field,
                resolver.tool_executor_ref,
                legacy.agent_id,
                tool_id,
                None,
            )
            if executor_ref is None:
                continue
            resolved = _registry_for_operations(
                c, resolver, legacy, connector_id=None, tool_id=tool_id, field=field
            )
            if resolved is None:
                continue
            operations, registry[tool_id] = resolved
            binding_fields[tool_id] = field
            for key in ("lambda_arn", "endpoint_cidr"):
                if tool.get(key) is not None:
                    c.unmap(f"{field}.{key}")
            bindings.append(
                {
                    "tool_name": tool_id,
                    "description": tool.get("tool_name", ""),
                    # P2-R1 D-F01-1: absent stays "not configured" (never ``{}``), so a
                    # schema-less legacy tool with an ALLOW policy is refused, not opened.
                    "input_schema": tool.get("input_schema"),
                    "executor_type": tool.get("executor_type"),
                    "executor_ref": executor_ref,
                    "endpoint": tool.get("endpoint"),
                    "auth_ref": tool.get("credentials_secret_arn"),
                    "connection_id": tool.get("connection_id"),
                    "operations": operations,
                }
            )

    operations_by_tool = {b["tool_name"]: b["operations"] for b in bindings}
    policed: set[str] = set()
    mapped_policies: list[dict[str, Any]] = []
    for index, policy in enumerate(policies):
        field = f"tool_policies[{index}]"
        name = policy.get("tool")
        if not isinstance(name, str) or not name:
            c.problem("invalid_value", f"{field}.tool")
            continue
        if name not in operations_by_tool:
            # P3-F8: a policy for a tool that is not bound grants nothing. It is dropped
            # and reported, as the legacy system tolerated stale policies.
            c.warn("policy_for_unbound_tool", field)
            c.unmap(field)
            continue
        scope = policy.get("scope")
        if isinstance(scope, str) and is_wildcard_scope(scope):
            c.problem("invalid_scope", f"{field}.scope")  # P3-F2
            continue
        risk = policy.get("risk", ToolRisk.LOW.value)
        if risk not in {r.value for r in ToolRisk}:
            c.problem("invalid_value", f"{field}.risk")
            continue
        requires = policy.get("requires_human_approval")
        if requires is False and risk in (ToolRisk.HIGH.value, ToolRisk.DESTRUCTIVE.value):
            c.warn("approval_cannot_be_disabled", f"{field}.requires_human_approval")
        if policy.get("auto_approve") is not None:
            c.unmap(f"{field}.auto_approve")  # never bypasses approval
        effect = ToolEffect.ALLOW if policy.get("allowed", True) else ToolEffect.DENY
        operations = operations_by_tool[name]
        if effect is ToolEffect.ALLOW and name in registry_derived:
            # R4-1: only customer-confirmed operations; never "whatever is registered now".
            granted = options.legacy_operation_grants.get(name, ())
            if any(op not in operations for op in granted):
                c.problem("grant_for_unregistered_operation", field)
                continue
            if not granted:
                c.warn("legacy_policy_needs_operation_confirmation", field)
                c.unmap(field)
                continue
            operations = tuple(op for op in operations if op in granted)
        mapped = _policy(
            c,
            options,
            legacy,
            name=name,
            effect=effect,
            declared=ToolRisk(risk),
            requires=bool(requires),
            scope=scope if isinstance(scope, str) and scope else None,
            operations=operations,
            registry=registry[name],
            field=field,
        )
        if mapped is not None:
            policed.add(name)
            mapped_policies.append(mapped)

    for binding in bindings:
        name = binding["tool_name"]
        if name not in policed and not registry[name]:
            # No policy, so the tool is denied anyway; report that it is also unregistered.
            c.warn("unregistered_tool", binding_fields[name])
    if not bindings:
        return None
    return {"bindings": bindings, "policies": mapped_policies}


def _policy(
    c: _Collector,
    options: ProjectionOptions,
    legacy: LegacyAgentFields,
    *,
    name: str,
    effect: ToolEffect,
    declared: ToolRisk,
    requires: bool,
    scope: str | None,
    operations: tuple[str, ...],
    registry: Mapping[str, ToolRegistryRef],
    field: str,
) -> dict[str, Any] | None:
    """Project one legacy policy onto every operation of its tool (draft.4 §2.3, §4).

    A legacy policy covered the whole tool, so it covers all of the tool's operations.
    Each operation's effective risk is never below its registry risk (approved rule).
    """
    if effect is ToolEffect.DENY:
        denied: list[dict[str, Any]] = [
            {
                "operation": op,
                "registry_tool_id": registry[op].tool_id if op in registry else None,
                "declared_risk": declared,
                "effective_risk": declared,
            }
            for op in operations
        ]
        return {
            "tool_name": name,
            "effect": effect,
            "operations": denied,
            "data_scope": (scope,) if scope else (),
            "review": {"origin": PolicyOrigin.LEGACY_PROJECTED},
        }

    unregistered = [op for op in operations if op not in registry]
    if unregistered:
        exception, expired = _matching_exception(options, legacy, name, unregistered)
        if exception is None or len(unregistered) != len(operations):
            # D4-Q1b: blocked by default; an expired exception never authorizes anything.
            c.problem("migration_exception_expired" if expired else "unregistered_tool", field)
            return None
        c.warn("migration_exception_applied", field)
        return {
            "tool_name": name,
            "effect": effect,
            "operations": [
                {
                    "operation": op,
                    "registry_tool_id": None,
                    "declared_risk": declared,
                    "effective_risk": max_risk(declared, MIGRATION_EXCEPTION_MIN_RISK),
                    "requires_human_approval": requires,
                }
                for op in operations
            ],
            "data_scope": (scope,) if scope else (),
            "review": {"origin": PolicyOrigin.MIGRATION_EXCEPTION, "migration_exception": exception}
            | {"reviewed_by_ref": exception.approved_by_ref, "reviewed_at": exception.approved_at},
        }

    ops: list[dict[str, Any]] = []
    raised = False
    for op in operations:
        entry = registry[op]
        if entry.status is ToolRegistryStatus.REJECTED:
            c.problem("unapproved_tool", field)
            return None
        if entry.status is ToolRegistryStatus.DEPRECATED:
            if not options.grandfathered_legacy:
                c.problem("unapproved_tool", field)
                return None
            c.warn("deprecated_tool", field)
        if (
            scope is not None
            and entry.allowed_scopes
            and not any(fnmatchcase(scope, pattern) for pattern in entry.allowed_scopes)
        ):
            c.problem("scope_not_allowed", f"{field}.scope")
            return None
        effective = max_risk(declared, entry.risk_level)
        raised = raised or effective is not declared
        ops.append(
            {
                "operation": op,
                "registry_tool_id": entry.tool_id,
                "declared_risk": declared,
                "effective_risk": effective,
                "requires_human_approval": requires,
            }
        )
    if raised:
        c.warn("risk_raised_to_registry_floor", f"{field}.risk")
    return {
        "tool_name": name,
        "effect": effect,
        "operations": ops,
        "data_scope": (scope,) if scope else (),
        "review": {"origin": PolicyOrigin.LEGACY_PROJECTED},
    }


def _matching_exception(
    options: ProjectionOptions,
    legacy: LegacyAgentFields,
    tool_name: str,
    operations: list[str],
) -> tuple[MigrationException | None, bool]:
    """``(active exception, expired-match-found)``. A migration exception applies only to
    grandfathered legacy agents, only to this tenant/agent/tool, only to listed operations,
    and only while it is active at ``options.as_of``."""
    if not options.grandfathered_legacy:
        return None, False
    expired = False
    for exception in options.migration_exceptions:
        if (
            exception.tenant_id == legacy.tenant_id
            and exception.agent_id == legacy.agent_id
            and exception.tool_name == tool_name
            and set(operations) <= set(exception.operations)
        ):
            if exception.is_active(options.as_of):
                return exception, False
            expired = True
    return None, expired


def _guardrails(
    cfg: Mapping[str, Any], tenant_id: str, resolver: CatalogResolver, c: _Collector
) -> dict[str, Any]:
    flags = _mapping(cfg, "guardrails", c) or {}
    policy_id = cfg.get("guardrail_policy_id")
    section: dict[str, Any] = {"flags": flags}
    if policy_id:
        ref = _resolve(
            c,
            "guardrail_policy",
            "guardrail_policy_id",
            resolver.resolve_guardrail_policy,
            tenant_id,
            policy_id,
            lambda r: r.policy_id,
        )
        if ref is not None:
            section["policy"] = ref
        boolean_flags = [v for k, v in flags.items() if k != "blocked_topics"]
        if flags and not any(boolean_flags):
            c.warn("guardrail_policy_with_flags_off", "guardrails")
    return section


def _hitl(cfg: Mapping[str, Any], c: _Collector) -> dict[str, Any] | None:
    review = _mapping(cfg, "human_review", c)
    queue = _mapping(cfg, "hitl", c)
    if review is None and queue is None:
        return None
    if review is not None and queue is not None:
        if bool(review.get("enabled")) != bool(queue.get("enabled")):
            c.problem("conflict:hitl", "hitl.enabled")
        review_timeout = review.get("approval_timeout_hours", 24)
        queue_timeout = queue.get("timeout_hours", 24)
        if (
            _is_set(review_timeout, 24)
            and _is_set(queue_timeout, 24)
            and review_timeout != queue_timeout
        ):
            c.problem("conflict:hitl", "hitl.timeout_hours")
    primary = review if review is not None else queue
    if primary is None:  # explicit: survives python -O
        raise AssertionError("internal invariant violated: primary is not None")
    timeout: Any = 24
    for candidate in (
        (review or {}).get("approval_timeout_hours"),
        (queue or {}).get("timeout_hours"),
    ):
        if _is_set(candidate, 24):
            timeout = candidate
            break
    conditions = (
        (review or {}).get("trigger_conditions") or (queue or {}).get("trigger_conditions") or []
    )
    return {
        "enabled": bool(primary.get("enabled")),
        "trigger_conditions": conditions,
        "timeout_hours": timeout,
        "reviewers": (queue or {}).get("reviewer_emails") or [],
        "threshold": (queue or {}).get("threshold"),
        "notification_ref": (review or {}).get("notification_sns_arn"),
    }


def _orchestration(
    cfg: Mapping[str, Any], role: AgentRole | None, c: _Collector
) -> dict[str, Any] | None:
    orch = _mapping(cfg, "orchestration", c)
    if orch is not None:
        for key, default in (
            ("pipeline_config", None),
            ("parent_orchestrator_id", None),
            ("hitl_enabled", False),
        ):
            if _is_set(orch.get(key), default):
                c.unmap(f"orchestration.{key}")
    refs = [dict(r) for r in (orch or {}).get("sub_agents") or [] if isinstance(r, Mapping)]
    ids = list((orch or {}).get("sub_agent_ids") or [])
    if refs and ids and {r.get("agent_id") for r in refs} != set(ids):
        c.problem("conflict:orchestration", "orchestration.sub_agent_ids")
        return None
    if not refs and ids:
        refs = [{"agent_id": i, "agent_name": i} for i in ids]
        c.warn("sub_agent_without_capability_description", "orchestration.sub_agent_ids")
    is_manager = bool(orch and orch.get("is_manager"))
    has_orchestration = is_manager and bool(refs)
    if role is not None and (role is AgentRole.ORCHESTRATOR) != has_orchestration:
        c.problem("role_orchestration_mismatch", "agent_type")
        return None
    if not has_orchestration:
        return None
    if orch is None:  # explicit: survives python -O
        raise AssertionError("internal invariant violated: orch is not None")
    return {
        "sub_agents": [
            {
                "agent_id": r.get("agent_id"),
                "agent_name": r.get("agent_name") or r.get("agent_id"),
                "capability_description": r.get("capability_description") or "",
                "allowed_actions": r.get("allowed_actions") or [],
            }
            for r in refs
        ],
        "routing_strategy": orch.get("routing_strategy", "llm"),
        "fallback_agent_id": orch.get("fallback_agent_id"),
        "max_delegation_depth": orch.get("max_delegation_depth", 2),
        "execution_mode": orch.get("execution_mode"),
    }


def _skills(
    cfg: Mapping[str, Any], c: _Collector
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    builtin: list[dict[str, Any]] = []
    catalog: dict[str, dict[str, Any]] = {}
    for index, skill in enumerate(_items(cfg, "skills", c)):
        if not skill.get("enabled", True):
            c.unmap(f"skills[{index}]")
            continue
        entry = {"skill_id": skill.get("skill_id"), "config": skill.get("config") or {}}
        if entry["skill_id"] in BUILTIN_SKILLS:
            builtin.append(entry)
        else:
            catalog[str(entry["skill_id"])] = entry
            c.warn("catalog_skill_in_skills", f"skills[{index}]")
    raw_ids = cfg.get("skill_ids") or []
    if not isinstance(raw_ids, list):
        c.problem("invalid_value", "skill_ids")
        raw_ids = []
    for skill_id in raw_ids:
        existing = catalog.get(str(skill_id))
        if existing is not None and existing["config"]:
            c.problem("conflict:skills", "skill_ids")
        catalog.setdefault(str(skill_id), {"skill_id": skill_id, "config": {}})
    return builtin, list(catalog.values())


def _limits(cfg: Mapping[str, Any]) -> dict[str, Any]:
    advanced = cfg.get("model_advanced") if isinstance(cfg.get("model_advanced"), Mapping) else {}
    if not isinstance(advanced, Mapping):  # explicit: survives python -O
        raise AssertionError("internal invariant violated: isinstance(advanced, Mapping)")
    return {
        "rate_limit_rpm": cfg.get("rate_limit_rpm"),
        "rate_limit_rpd": cfg.get("rate_limit_rpd"),
        "monthly_budget_usd": cfg.get("monthly_budget_usd"),
        "daily_budget_tokens": cfg.get("token_budget_daily"),
        "cost_budget_usd": advanced.get("cost_budget_usd"),
    }


def _check_tool_names(data: Mapping[str, Any], c: _Collector) -> None:
    """D4-Q5: report invalid or colliding model-visible tool names with specific codes.
    The model validator rejects them too; this only makes the projection report precise."""
    tools = data["capabilities"].get("tools")
    provider = data["model"].get("provider")
    if tools is None or provider is None:
        return
    try:
        settings = ToolSettings.model_validate(tools)
    except ValidationError:
        return  # reported by the full definition validation
    for code, _tool in tool_name_problems(str(provider), exposed_operations(settings)):
        c.problem(code, "tool_policies")  # names are not echoed (they may not be safe paths)


def _validation_problems(exc: ValidationError) -> list[Problem]:
    problems: list[Problem] = []
    for error in exc.errors():
        parts = [f"[{p}]" if isinstance(p, int) else str(p) for p in error["loc"]]
        path = ".".join(parts).replace(".[", "[")
        problems.append(("invalid_definition", _safe_field(path.lower())))
    return problems


# --- entry point -----------------------------------------------------------------------


def project_legacy_configuration(
    legacy: LegacyAgentFields,
    configuration: str | Mapping[str, Any],
    resolver: CatalogResolver,
    options: ProjectionOptions,
) -> ProjectionResult:
    """Project a stored legacy configuration. Raises ``ProjectionError`` with ALL problems."""
    cfg = _parse(configuration)
    source_hash = legacy_config_hash(cfg)  # before any projection (R-MAP-10)
    c = _Collector()

    role: AgentRole | None
    try:
        role = normalise_role(legacy.agent_type)
    except ValueError:
        role = None
        c.problem("invalid_agent_type", "agent_type")

    for key in cfg:
        if key not in _KNOWN_KEYS:
            c.unmap(key)
            c.warn("unknown_field", key)
    for key, default in _UNMAPPED_IF_SET.items():
        if key != "memory_config" and _is_set(cfg.get(key), default):
            c.unmap(key)

    model = _model(cfg, c)
    memory = _memory(cfg, c)
    output = _output(cfg, c)
    rag = _knowledge_base(cfg, legacy.tenant_id, resolver, c)
    tools = _tools(cfg, legacy, resolver, options, c)
    guardrails = _guardrails(cfg, legacy.tenant_id, resolver, c)
    hitl = _hitl(cfg, c)
    orchestration = _orchestration(cfg, role, c)
    builtin_skills, catalog_skills = _skills(cfg, c)
    limits = _limits(cfg)
    if limits["daily_budget_tokens"] is not None:
        c.warn("declared_not_enforced", "token_budget_daily")
    if limits["cost_budget_usd"] is not None:
        c.warn("declared_not_enforced", "model_advanced.cost_budget_usd")
    mcp_servers = [
        {
            "server_id": s.get("server_id"),
            "server_name": s.get("server_name"),
            "transport": s.get("transport"),
            "endpoint": s.get("endpoint"),
            "auth_ref": s.get("credentials_secret_arn"),
            "tool_filter": s.get("tool_filter") or [],
        }
        for s in _items(cfg, "mcp_servers", c)
    ]

    if c.problems:
        raise ProjectionError(c.problems)

    delegation = options.delegation_for_legacy
    data: dict[str, Any] = {
        "tenant_id": legacy.tenant_id,
        "agent_id": legacy.agent_id,
        "version": legacy.version,
        "name": legacy.name,
        "role": role,
        "model": model,
        "prompt": {
            "system_prompt": cfg.get("system_prompt"),
            "variables": cfg.get("system_prompt_variables") or [],
            "prompt_version": cfg.get("prompt_version"),
        },
        "output": output,
        "capabilities": {
            "memory": memory,
            "rag": rag,
            "tools": tools,
            "guardrails": guardrails,
            "hitl": hitl,
            "orchestration": orchestration,
            "builtin_skills": builtin_skills,
            "catalog_skills": catalog_skills,
            "mcp_servers": mcp_servers,
        },
        "limits": limits,
        "identity": {
            "delegated_subjects": delegation,
            "delegation_origin": (
                DelegationOrigin.LEGACY_COMPAT
                if delegation is DelegationMode.ENABLED
                else DelegationOrigin.DEFAULT
            ),
        },
        "audit_enabled": cfg.get("audit_enabled", True),
        "observability_enabled": cfg.get("observability_enabled", True),
        "provenance": "legacy_projection",
    }
    _check_tool_names(data, c)
    if c.problems:
        raise ProjectionError(c.problems)
    try:
        definition = AgentDefinition.model_validate(data)
    except ValidationError as exc:
        raise ProjectionError(_validation_problems(exc)) from None

    report = ProjectionReport(warnings=tuple(c.warnings), unmapped=tuple(c.unmapped))
    return ProjectionResult(definition=definition, report=report, source_config_hash=source_hash)
