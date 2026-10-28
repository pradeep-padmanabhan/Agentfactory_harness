"""Legacy ``AgentConfiguration`` normalisation (the shape the existing UI sends and reads
back, ``L/modules/registry/models.py:370-481``).

- Every top-level field is present in the stored configuration with the legacy default, so
  the UI's unguarded dereferences never crash (A10).
- Unknown fields are REFUSED (legacy silently dropped them).
- HITL settings the Harness does not enforce (trigger conditions, threshold, reviewer
  lists, notifications) are REFUSED with ``hitl_setting_not_enforced``: HITL comes from
  tool risk (HIGH/DESTRUCTIVE operations) and ``timeout_hours`` only.
- One Factory extension: ``delegation_acceptance`` (a specialist's explicit acceptance of
  named orchestrators). The Factory never adds it on anyone's behalf.
"""

import copy
from collections.abc import Mapping
from typing import Any, Final

from panasa_factory_api.errors import FieldError

DEFAULT_GUARDRAIL_POLICY: Final = "local-rules"

_GUARDRAILS: Final = {
    "prompt_injection": True,
    "pii_detection": True,
    "toxicity_filter": True,
    "topic_filter": False,
    "blocked_topics": [],
    "hallucination_check": True,
    "pii_strip_output": True,
}
_MEMORY: Final = {"memory_type": "none", "persistent_memory_ttl_days": 30, "max_session_turns": 50}
_OUTPUT_FORMAT: Final = {"format_type": "text", "json_schema": None, "output_instructions": None}
_TOOL_INSTANCE: Final = {
    "timeout_ms": 10000,
    "retry_count": 1,
    "cache_enabled": False,
    "cache_ttl_seconds": 300,
    "error_handling": "fail_request",
    "fallback_connector_id": None,
    "parallel_calls_allowed": True,
}
_OUTPUT_SCHEMA: Final = {
    "format": "none",
    "schema_definition": None,
    "strict_mode": True,
    "max_retries": 2,
    "fallback_on_max_retries": "return_error",
}
_HITL: Final = {
    "enabled": False,
    "trigger_conditions": [],
    "reviewer_emails": [],
    "timeout_hours": 24,
    "threshold": None,
}
_HUMAN_REVIEW: Final = {
    "enabled": False,
    "trigger_conditions": [],
    "notification_sns_arn": None,
    "approval_timeout_hours": 24,
}

TOP_LEVEL_DEFAULTS: Final[Mapping[str, Any]] = {
    "temperature": 0.3,
    "max_tokens": 2048,
    "top_p": 0.9,
    "context_window_k": 32,
    "fallback_model_string": None,
    "system_prompt_variables": [],
    "prompt_version": None,
    "guardrails": _GUARDRAILS,
    "policies": [],
    "knowledge_base": None,
    "tools": [],
    "tool_policies": [],
    "human_review": None,
    "token_budget_daily": None,
    "rate_limit_rpm": None,
    "rate_limit_rpd": None,
    "monthly_budget_usd": None,
    "observability_enabled": True,
    "langfuse_enabled": True,
    "audit_enabled": True,
    "audit_s3_prefix": None,
    "memory": _MEMORY,
    "output_format": _OUTPUT_FORMAT,
    "orchestration": None,
    "mcp_servers": [],
    "skills": [],
    "kb_id": None,
    "guardrail_policy_id": None,
    "model_advanced": None,
    "memory_config": None,
    "tool_instances": [],
    "output_schema": None,
    "persona_name": None,
    "greeting_message": None,
    "response_tone": None,
    "max_turns": None,
    "session_timeout_minutes": None,
    "skill_ids": [],
    "trigger": None,
    "access": None,
    "hitl": None,
}
REQUIRED: Final = ("model_id", "model_provider", "system_prompt")
EXTENSIONS: Final = frozenset({"delegation_acceptance"})
KNOWN: Final = frozenset(TOP_LEVEL_DEFAULTS) | frozenset(REQUIRED) | EXTENSIONS
_RISKS: Final = ("LOW", "MEDIUM", "HIGH")


def _merged(defaults: Mapping[str, Any], value: Any, field: str, errors: list[FieldError]) -> Any:
    if value is None:
        return None
    if not isinstance(value, Mapping):
        errors.append(FieldError(field, "must be an object", "invalid_type"))
        return None
    out = copy.deepcopy(dict(defaults))
    for key, item in value.items():
        if key not in defaults:
            errors.append(FieldError(f"{field}.{key}", "unsupported field", "unsupported_field"))
            continue
        out[key] = item
    return out


def _capability_refs(value: Any, field: str, errors: list[FieldError]) -> list[dict[str, Any]]:
    """draft.16: ``[{capability_id, version}]`` naming APPROVED idempotency capability
    records for operations of this connector (checked against the registry at save)."""
    path = f"{field}.idempotency_capabilities"
    if not isinstance(value, list) or len(value) > 16:
        errors.append(FieldError(path, "must be a list of at most 16", "invalid_type"))
        return []
    refs = []
    for index, item in enumerate(value):
        if (
            not isinstance(item, Mapping)
            or set(item) != {"capability_id", "version"}
            or not isinstance(item["capability_id"], str)
            or not 0 < len(item["capability_id"]) <= 256
            or isinstance(item["version"], bool)
            or not isinstance(item["version"], int)
            or item["version"] < 1
        ):
            errors.append(
                FieldError(f"{path}[{index}]", "{capability_id, version}", "invalid_value")
            )
            continue
        refs.append({"capability_id": item["capability_id"], "version": item["version"]})
    return refs


def _string(cfg: Mapping[str, Any], key: str, limit: int, errors: list[FieldError]) -> None:
    value = cfg.get(key)
    if not isinstance(value, str) or not value.strip():
        errors.append(FieldError(key, "is required", "required"))
    elif len(value) > limit:
        errors.append(FieldError(key, f"must be at most {limit} characters", "too_long"))


def normalise_configuration(raw: Any) -> tuple[dict[str, Any], list[FieldError]]:
    """Return (full stored configuration, errors). Errors list every problem found."""
    errors: list[FieldError] = []
    if not isinstance(raw, Mapping):
        return {}, [FieldError("configuration", "must be an object", "invalid_type")]
    for key in raw:
        if key not in KNOWN:
            errors.append(
                FieldError(f"configuration.{key}", "unsupported field", "unsupported_field")
            )
    _string(raw, "model_id", 256, errors)
    _string(raw, "model_provider", 64, errors)
    _string(raw, "system_prompt", 32_000, errors)

    cfg: dict[str, Any] = {k: copy.deepcopy(v) for k, v in TOP_LEVEL_DEFAULTS.items()}
    for key in KNOWN:
        if key in raw:
            cfg[key] = copy.deepcopy(raw[key])
    cfg["guardrails"] = _merged(
        _GUARDRAILS, raw.get("guardrails", _GUARDRAILS), "guardrails", errors
    )
    if cfg["guardrails"] is None:
        cfg["guardrails"] = copy.deepcopy(_GUARDRAILS)
    cfg["memory"] = _merged(_MEMORY, raw.get("memory", _MEMORY), "memory", errors) or copy.deepcopy(
        _MEMORY
    )
    cfg["output_format"] = _merged(
        _OUTPUT_FORMAT, raw.get("output_format", _OUTPUT_FORMAT), "output_format", errors
    ) or copy.deepcopy(_OUTPUT_FORMAT)
    cfg["output_schema"] = _merged(
        _OUTPUT_SCHEMA, raw.get("output_schema"), "output_schema", errors
    )
    cfg["hitl"] = _merged(_HITL, raw.get("hitl"), "hitl", errors)
    cfg["human_review"] = _merged(_HUMAN_REVIEW, raw.get("human_review"), "human_review", errors)

    instances = raw.get("tool_instances", [])
    if not isinstance(instances, list) or len(instances) > 32:
        errors.append(FieldError("tool_instances", "must be a list of at most 32", "invalid_type"))
        instances = []
    cfg["tool_instances"] = []
    for index, instance in enumerate(instances):
        field = f"tool_instances[{index}]"
        capabilities = None
        if isinstance(instance, Mapping) and "idempotency_capabilities" in instance:
            # draft.16: kept only when set, so existing stored configurations are unchanged
            instance = {k: v for k, v in instance.items() if k != "idempotency_capabilities"}
            capabilities = _capability_refs(
                raw["tool_instances"][index]["idempotency_capabilities"], field, errors
            )
        merged = _merged({"connector_id": None, **_TOOL_INSTANCE}, instance, field, errors)
        if merged is None:
            continue
        if capabilities:
            merged["idempotency_capabilities"] = capabilities
        if not isinstance(merged.get("connector_id"), str) or not merged["connector_id"]:
            errors.append(FieldError(f"{field}.connector_id", "is required", "required"))
        cfg["tool_instances"].append(merged)

    for list_key in ("skills", "skill_ids", "tools", "tool_policies", "mcp_servers", "policies"):
        if not isinstance(cfg[list_key], list):
            errors.append(FieldError(list_key, "must be a list", "invalid_type"))
            cfg[list_key] = []

    _hitl_refusals(cfg, errors)
    _acceptance(cfg, errors)
    if not cfg.get("guardrail_policy_id"):
        cfg["guardrail_policy_id"] = DEFAULT_GUARDRAIL_POLICY  # stored explicitly, visible
    return cfg, errors


def _hitl_refusals(cfg: Mapping[str, Any], errors: list[FieldError]) -> None:
    hitl = cfg.get("hitl")
    if isinstance(hitl, Mapping):
        for key in ("trigger_conditions", "reviewer_emails"):
            if hitl.get(key):
                errors.append(
                    FieldError(
                        f"hitl.{key}",
                        "not enforced: human review is required by tool risk (HIGH or "
                        "DESTRUCTIVE operations), not by trigger conditions or reviewer lists",
                        "hitl_setting_not_enforced",
                    )
                )
        if hitl.get("threshold") is not None:
            errors.append(
                FieldError(
                    "hitl.threshold",
                    "not enforced: no confidence threshold exists",
                    "hitl_setting_not_enforced",
                )
            )
        timeout = hitl.get("timeout_hours")
        if not isinstance(timeout, int) or isinstance(timeout, bool) or not 1 <= timeout <= 168:
            errors.append(FieldError("hitl.timeout_hours", "must be 1..168", "invalid_value"))
    review = cfg.get("human_review")
    if isinstance(review, Mapping):
        if review.get("trigger_conditions"):
            errors.append(
                FieldError(
                    "human_review.trigger_conditions",
                    "not enforced: human review is required by tool risk",
                    "hitl_setting_not_enforced",
                )
            )
        if review.get("notification_sns_arn"):
            errors.append(
                FieldError(
                    "human_review.notification_sns_arn",
                    "not supported locally",
                    "hitl_setting_not_enforced",
                )
            )


def _acceptance(cfg: Mapping[str, Any], errors: list[FieldError]) -> None:
    entries = cfg.get("delegation_acceptance")
    if entries is None:
        return
    if not isinstance(entries, list) or len(entries) > 32:
        errors.append(
            FieldError("delegation_acceptance", "must be a list of at most 32", "invalid_type")
        )
        return
    seen: set[str] = set()
    for index, entry in enumerate(entries):
        field = f"delegation_acceptance[{index}]"
        if not isinstance(entry, Mapping) or set(entry) - {
            "orchestrator_agent_id",
            "max_risk",
            "accept_delegated_subjects",
        }:
            errors.append(FieldError(field, "unsupported shape", "invalid_type"))
            continue
        orchestrator = entry.get("orchestrator_agent_id")
        if not isinstance(orchestrator, str) or not orchestrator or orchestrator in seen:
            errors.append(
                FieldError(f"{field}.orchestrator_agent_id", "required and unique", "invalid_value")
            )
            continue
        seen.add(orchestrator)
        if entry.get("max_risk", "MEDIUM") == "DESTRUCTIVE":
            errors.append(
                FieldError(
                    f"{field}.max_risk",
                    "DESTRUCTIVE operations are never delegable",
                    "destructive_not_delegable",
                )
            )
        elif entry.get("max_risk", "MEDIUM") not in _RISKS:
            errors.append(FieldError(f"{field}.max_risk", "LOW, MEDIUM or HIGH", "invalid_value"))
        if not isinstance(entry.get("accept_delegated_subjects", False), bool):
            errors.append(
                FieldError(f"{field}.accept_delegated_subjects", "must be boolean", "invalid_type")
            )


def projection_input(cfg: Mapping[str, Any]) -> dict[str, Any]:
    """What the Core projection sees: the legacy configuration without Factory extensions
    and without the orchestration block (the Factory replaces it with explicit pins)."""
    return {
        k: copy.deepcopy(v) for k, v in cfg.items() if k not in EXTENSIONS and k != "orchestration"
    }
