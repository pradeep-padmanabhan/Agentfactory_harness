"""D4 rev. 2 projection scenarios R-MAP-03..09 and R-MAP-11..18.

R-MAP-01/02 (LF-1) are in tests/regression/test_lf1_kb_tools_mapping.py; R-MAP-10 in
test_legacy_config_hash.py.
"""

import json
from typing import Any

import pytest
from pydantic import ValidationError

from panasa_runtime_core.config import (
    AgentRole,
    DelegationOrigin,
    OutputFormat,
    ProjectionError,
    ProjectionOptions,
)
from panasa_runtime_core.contracts import DelegationMode
from tests.legacy_parity.fake_catalog import migrated_dict, project, stored_dict, with_changes

WIZARD, PLANNER, KYC = "wizard_kb_tools", "task_planner", "pre_wizard_kyc"


def _problems(name: str, configuration: dict[str, Any] | str, **agent: Any) -> set[tuple[str, str]]:
    with pytest.raises(ProjectionError) as info:
        project(name, configuration, **agent)
    return set(info.value.problems)


# R-MAP-03 -------------------------------------------------------------------------------
def test_r_map_03_kb_id_conflicts_with_knowledge_base_id() -> None:
    cfg = with_changes(WIZARD, knowledge_base={"enabled": True, "kb_id": "kb-other"})
    assert ("conflict:knowledge_base", "kb_id") in _problems(WIZARD, cfg)


def test_r_map_03_kb_id_conflicts_with_disabled_knowledge_base() -> None:
    cfg = with_changes(WIZARD, knowledge_base={"enabled": False, "kb_id": "kb-kyc-policies"})
    assert ("conflict:knowledge_base", "kb_id") in _problems(WIZARD, cfg)


def test_r_map_03_same_kb_in_both_is_not_a_conflict() -> None:
    cfg = with_changes(
        WIZARD, knowledge_base={"enabled": True, "kb_id": "kb-kyc-policies", "top_k": 8}
    )
    rag = project(WIZARD, cfg).definition.capabilities.rag
    assert rag is not None and rag.top_k == 8


# R-MAP-04 -------------------------------------------------------------------------------
def test_r_map_04_tools_and_tool_instances_with_different_ids_conflict() -> None:
    cfg = with_changes(
        WIZARD, tools=[{"tool_id": "something-else", "tool_name": "X", "executor_type": "http"}]
    )
    assert ("conflict:tools", "tool_instances") in _problems(WIZARD, cfg)


def test_r_map_04_equivalent_tools_merge_references() -> None:
    cfg = with_changes(
        PLANNER,
        tools=[
            {
                "tool_id": "conn-payroll-api",
                "tool_name": "Payroll",
                "executor_type": "lambda",
                "credentials_secret_arn": "arn:aws:secretsmanager:eu-west-2:123456789012:secret:p",
            }
        ],
    )
    tools = project(PLANNER, cfg).definition.capabilities.tools
    assert tools is not None and tools.bindings[0].auth_ref is not None


# R-MAP-05 -------------------------------------------------------------------------------
def test_r_map_05_pre_wizard_parity_with_legacy_runtime() -> None:
    result = project(KYC)
    caps = result.definition.capabilities
    assert caps.rag is not None and caps.rag.knowledge_base.kb_id == "kb-kyc-documents"
    assert caps.rag.top_k == 5
    assert caps.tools is not None
    (binding,) = caps.tools.bindings
    assert binding.tool_name == "companies-house"
    assert binding.executor_ref == "panasa-kyc-agent-a1b2c3-tool-companies-house"
    assert binding.endpoint == "https://api.companieshouse.gov.uk"
    assert binding.auth_ref is not None and binding.auth_ref.startswith("arn:aws:secretsmanager")
    assert [p.tool_name for p in caps.tools.policies] == ["companies-house"]
    assert caps.hitl is not None and caps.hitl.enabled and caps.hitl.timeout_hours == 4
    assert caps.hitl.trigger_conditions == ("high_risk_decision",)
    assert result.definition.model.temperature == 0.2


# R-MAP-06 -------------------------------------------------------------------------------
def test_r_map_06_output_schema_only() -> None:
    output = project(WIZARD).definition.output
    assert output.format is OutputFormat.JSON
    assert output.json_schema == {
        "type": "object",
        "properties": {"decision": {"type": "string"}},
        "required": ["decision"],
    }


def test_r_map_06_output_format_only() -> None:
    cfg = with_changes(
        PLANNER,
        output_format={
            "format_type": "markdown",
            "json_schema": None,
            "output_instructions": "Use headings.",
        },
    )
    output = project(PLANNER, cfg).definition.output
    assert output.format is OutputFormat.MARKDOWN and output.instructions == "Use headings."


def test_r_map_06_output_conflict_rejected() -> None:
    cfg = with_changes(
        WIZARD,
        output_format={"format_type": "markdown", "json_schema": None, "output_instructions": None},
    )
    assert ("conflict:output", "output_schema") in _problems(WIZARD, cfg)


def test_r_map_06_json_without_schema_warns_not_rejects() -> None:
    schema = {**stored_dict(WIZARD)["output_schema"], "schema_definition": None}
    result = project(WIZARD, with_changes(WIZARD, output_schema=schema))
    assert result.definition.output.json_schema is None
    assert ("json_output_without_schema", "output_schema") in {
        (w.code, w.field) for w in result.report.warnings
    }


# R-MAP-07 -------------------------------------------------------------------------------
def _advanced(**values: Any) -> dict[str, Any]:
    defaults = {
        "temperature": 0.7, "top_p": 0.9, "max_output_tokens": 2048, "presence_penalty": 0.0,
        "frequency_penalty": 0.0, "stop_sequences": [], "request_timeout_ms": 30000,
        "retry_count": 3, "streaming": False, "conversation_history_turns": 10,
        "max_context_tokens": 32000, "fallback_model_string": None, "cost_budget_usd": None,
        "latency_budget_ms": None,
    }  # fmt: skip
    return {**defaults, **values}


def test_r_map_07_set_advanced_value_conflicting_with_flat_rejected() -> None:
    cfg = with_changes(WIZARD, model_advanced=_advanced(temperature=0.9))
    assert ("conflict:model", "model_advanced.temperature") in _problems(WIZARD, cfg)


def test_r_map_07_advanced_at_defaults_uses_flat() -> None:
    model = project(WIZARD, with_changes(WIZARD, model_advanced=_advanced())).definition.model
    assert (model.temperature, model.max_tokens) == (0.2, 1024)
    assert model.request_timeout_ms is None


def test_r_map_07_advanced_absent_uses_flat_and_extras_carried_when_set() -> None:
    assert project(WIZARD).definition.model.temperature == 0.2
    cfg = with_changes(WIZARD, model_advanced=_advanced(request_timeout_ms=5000, streaming=True))
    model = project(WIZARD, cfg).definition.model
    assert (model.request_timeout_ms, model.streaming) == (5000, True)


# R-MAP-08 -------------------------------------------------------------------------------
def test_r_map_08_policy_with_flags_off_warns() -> None:
    flags = {k: False for k in stored_dict(WIZARD)["guardrails"] if k != "blocked_topics"}
    cfg = with_changes(WIZARD, guardrails={**flags, "blocked_topics": []})
    warnings = {(w.code, w.field) for w in project(WIZARD, cfg).report.warnings}
    assert ("guardrail_policy_with_flags_off", "guardrails") in warnings


# R-MAP-09 -------------------------------------------------------------------------------
def test_r_map_09_fields_without_consumer_are_reported_unmapped() -> None:
    cfg = with_changes(
        PLANNER,
        memory_config={"session_enabled": True, "long_term_enabled": False},
        policies=["pii-policy"],
        max_turns=20,
        orchestration={"is_manager": False, "hitl_enabled": True},
        model_advanced=_advanced(conversation_history_turns=30),
    )
    unmapped = set(project(PLANNER, cfg).report.unmapped)
    assert {
        "memory_config",
        "policies",
        "max_turns",
        "orchestration.hitl_enabled",
        "model_advanced.conversation_history_turns",
    } <= unmapped


def test_r_map_09_defaults_are_not_reported() -> None:
    assert project(WIZARD).report.unmapped == ()


# R-MAP-11 -------------------------------------------------------------------------------
def test_r_map_11_hitl_enabled_conflict() -> None:
    cfg = with_changes(KYC, hitl={"enabled": False, "trigger_conditions": [], "timeout_hours": 24})
    assert ("conflict:hitl", "hitl.enabled") in _problems(KYC, cfg)


def test_r_map_11_hitl_timeout_conflict() -> None:
    cfg = with_changes(KYC, hitl={"enabled": True, "timeout_hours": 12})
    assert ("conflict:hitl", "hitl.timeout_hours") in _problems(KYC, cfg)


def test_r_map_11_only_hitl_present_is_mapped() -> None:
    cfg = with_changes(
        PLANNER,
        hitl={
            "enabled": True,
            "trigger_conditions": ["low_confidence"],
            "reviewer_emails": ["analyst@example.com"],
            "timeout_hours": 48,
            "threshold": 0.7,
        },
    )
    hitl = project(PLANNER, cfg).definition.capabilities.hitl
    assert hitl is not None
    assert (hitl.enabled, hitl.timeout_hours, hitl.threshold) == (True, 48, 0.7)
    assert hitl.reviewers == ("analyst@example.com",)


def test_r_map_11_review_and_queue_agreeing_merge() -> None:
    cfg = with_changes(KYC, hitl={"enabled": True, "reviewer_emails": ["a@example.com"]})
    hitl = project(KYC, cfg).definition.capabilities.hitl
    assert hitl is not None and hitl.timeout_hours == 4 and hitl.reviewers == ("a@example.com",)


# R-MAP-12 -------------------------------------------------------------------------------
def test_r_map_12_catalog_skill_ids_inside_skills() -> None:
    result = project(PLANNER)
    caps = result.definition.capabilities
    assert [s.skill_id for s in caps.catalog_skills] == ["skill-payroll-compliance"]
    assert caps.builtin_skills == ()
    assert ("catalog_skill_in_skills", "skills[0]") in {
        (w.code, w.field) for w in result.report.warnings
    }


def test_r_map_12_builtin_skills_and_skill_ids() -> None:
    cfg = with_changes(
        PLANNER,
        skills=[{"skill_id": "web_search", "enabled": True, "config": {"max_results": 5}}],
        skill_ids=["skill-a", "skill-a"],
    )
    caps = project(PLANNER, cfg).definition.capabilities
    assert [s.skill_id for s in caps.builtin_skills] == ["web_search"]
    assert [s.skill_id for s in caps.catalog_skills] == ["skill-a"]


def test_r_map_12_conflicting_catalog_skill_config() -> None:
    cfg = with_changes(
        PLANNER,
        skills=[{"skill_id": "skill-x", "enabled": True, "config": {"mode": "strict"}}],
        skill_ids=["skill-x"],
    )
    assert ("conflict:skills", "skill_ids") in _problems(PLANNER, cfg)


# R-MAP-13 -------------------------------------------------------------------------------
@pytest.mark.parametrize("fixture", [WIZARD, PLANNER, KYC])
def test_r_map_13_projection_is_deterministic(fixture: str) -> None:
    from panasa_runtime_core.config import definition_hash

    first, second = project(fixture), project(fixture)
    assert first == second
    assert definition_hash(first.definition) == definition_hash(second.definition)


# R-MAP-14 -------------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("agent_type", "role"),
    [
        ("conversational", AgentRole.STANDARD),
        ("task", AgentRole.STANDARD),
        ("rag", AgentRole.STANDARD),
        ("tool_executor", AgentRole.STANDARD),
        ("standard", AgentRole.STANDARD),
    ],
)
def test_r_map_14_legacy_types_normalised(agent_type: str, role: AgentRole) -> None:
    assert project(PLANNER, agent_type=agent_type).definition.role is role


def test_r_map_14_retired_multi_step_normalises_to_orchestrator() -> None:
    cfg = with_changes(
        PLANNER,
        orchestration={
            "is_manager": True,
            "sub_agents": [
                {"agent_id": "sub-1", "agent_name": "Sub", "capability_description": "x"}
            ],
        },
    )
    assert project(PLANNER, cfg, agent_type="multi-step").definition.role is AgentRole.ORCHESTRATOR


@pytest.mark.parametrize("agent_type", ["Standard", "manager", "planner"])
def test_r_map_14_unknown_type_rejected(agent_type: str) -> None:
    assert ("invalid_agent_type", "agent_type") in _problems(
        PLANNER, stored_dict(PLANNER), agent_type=agent_type
    )


# R-MAP-15 -------------------------------------------------------------------------------
def test_r_map_15_orchestrator_without_manager_rejected() -> None:
    problems = _problems(PLANNER, stored_dict(PLANNER), agent_type="orchestrator")
    assert ("role_orchestration_mismatch", "agent_type") in problems


def test_r_map_15_multi_step_without_orchestration_rejected() -> None:
    problems = _problems(PLANNER, stored_dict(PLANNER), agent_type="multi-step")
    assert ("role_orchestration_mismatch", "agent_type") in problems


def test_r_map_15_standard_with_manager_rejected() -> None:
    cfg = with_changes(
        PLANNER,
        orchestration={"is_manager": True, "sub_agents": [{"agent_id": "s", "agent_name": "S"}]},
    )
    assert ("role_orchestration_mismatch", "agent_type") in _problems(PLANNER, cfg)


def test_r_map_15_sub_agent_ids_conflict() -> None:
    cfg = with_changes(
        PLANNER,
        orchestration={
            "is_manager": True,
            "sub_agents": [{"agent_id": "a", "agent_name": "A"}],
            "sub_agent_ids": ["b"],
        },
    )
    problems = _problems(PLANNER, cfg, agent_type="orchestrator")
    assert ("conflict:orchestration", "orchestration.sub_agent_ids") in problems


# R-MAP-16 -------------------------------------------------------------------------------
@pytest.mark.parametrize(
    ("memory", "memory_config"),
    [
        ({"memory_type": "session"}, {"long_term_enabled": True}),
        ({"memory_type": "session"}, {"session_enabled": False}),
    ],
)
def test_r_map_16_memory_config_contradiction_rejected(
    memory: dict[str, Any], memory_config: dict[str, Any]
) -> None:
    cfg = with_changes(PLANNER, memory=memory, memory_config=memory_config)
    assert ("conflict:memory", "memory_config") in _problems(PLANNER, cfg)


# R-MAP-17 -------------------------------------------------------------------------------
def test_r_map_17_all_conflicts_reported_in_one_error() -> None:
    cfg = with_changes(
        KYC,
        kb_id="kb-other",
        tool_instances=[{"connector_id": "conn-jira"}],
        hitl={"enabled": False},
        model_advanced=_advanced(top_p=0.5),
        output_format={"format_type": "json", "json_schema": None, "output_instructions": None},
        output_schema={"format": "markdown"},
    )
    problems = _problems(KYC, cfg)
    assert {code for code, _ in problems} >= {
        "conflict:knowledge_base",
        "conflict:tools",
        "conflict:hitl",
        "conflict:model",
        "conflict:output",
    }


def test_r_map_17_error_message_carries_no_values() -> None:
    cfg = with_changes(WIZARD, model_advanced=_advanced(temperature=0.99))
    with pytest.raises(ProjectionError) as info:
        project(WIZARD, cfg)
    message = str(info.value)
    assert "0.99" not in message and "KYC document assistant" not in message


# R-MAP-18 -------------------------------------------------------------------------------
@pytest.mark.parametrize("fixture", [WIZARD, PLANNER, KYC])
def test_r_map_18_string_and_dict_input_give_same_projection(fixture: str) -> None:
    from_string = project(fixture)
    from_dict = project(fixture, migrated_dict(fixture))
    assert from_string == from_dict


@pytest.mark.parametrize("bad", ["[1, 2]", '"text"', "not json", "null"])
def test_r_map_18_non_object_configuration_rejected(bad: str) -> None:
    assert _problems(WIZARD, bad) == {("invalid_configuration", "configuration")}


# LD-3 / condition 9 ----------------------------------------------------------------------
def test_delegation_option_is_required_and_never_defaulted_on() -> None:
    with pytest.raises(ValidationError):
        ProjectionOptions()  # type: ignore[call-arg]
    identity = project(WIZARD).definition.identity
    assert identity.delegated_subjects is DelegationMode.DISABLED
    assert identity.delegation_origin is DelegationOrigin.DEFAULT


def test_explicit_legacy_delegation_records_origin() -> None:
    identity = project(WIZARD, delegation=DelegationMode.ENABLED).definition.identity
    assert identity.delegation_origin is DelegationOrigin.LEGACY_COMPAT


def test_unresolved_guardrail_policy_rejected() -> None:
    cfg = with_changes(WIZARD, guardrail_policy_id="gp-unknown")
    assert ("unresolved:guardrail_policy", "guardrail_policy_id") in _problems(WIZARD, cfg)


def test_high_risk_policy_cannot_disable_approval() -> None:
    cfg = with_changes(
        KYC,
        tool_policies=[
            {"tool": "companies-house", "risk": "HIGH", "requires_human_approval": False,
             "auto_approve": True}
        ],
    )  # fmt: skip
    result = project(KYC, cfg)
    tools = result.definition.capabilities.tools
    assert tools is not None and tools.needs_approval
    assert "tool_policies[0].auto_approve" in result.report.unmapped
    assert ("approval_cannot_be_disabled", "tool_policies[0].requires_human_approval") in {
        (w.code, w.field) for w in result.report.warnings
    }


def test_unknown_top_level_field_reported() -> None:
    result = project(PLANNER, with_changes(PLANNER, future_flag=True))
    assert "future_flag" in result.report.unmapped


def test_stored_configuration_json_is_not_mutated() -> None:
    stored = stored_dict(WIZARD)
    snapshot = json.dumps(stored, sort_keys=True)
    project(WIZARD, stored)
    assert json.dumps(stored, sort_keys=True) == snapshot
