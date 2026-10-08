import pytest
from pydantic import ValidationError

from panasa_runtime_core.config import (
    DelegationOrigin,
    IdentitySettings,
    ModelProvider,
    OutputFormat,
    ToolPolicy,
    ToolRisk,
)
from panasa_runtime_core.contracts import DelegationMode, FrozenDict
from tests.unit.config.conftest import KB_REF, make_definition, tool_binding


def test_minimal_definition_defaults() -> None:
    d = make_definition()
    assert d.definition_schema_version == "1"
    assert d.output.format is OutputFormat.TEXT
    assert d.identity.delegated_subjects is DelegationMode.DISABLED
    assert d.audit_enabled and d.observability_enabled


def test_definition_is_immutable_including_nested_containers() -> None:
    d = make_definition(output={"format": "json", "json_schema": {"type": "object"}})
    with pytest.raises(ValidationError):
        d.name = "other"  # type: ignore[misc]
    assert isinstance(d.output.json_schema, FrozenDict)
    with pytest.raises(TypeError):
        d.output.json_schema["type"] = "array"  # type: ignore[index]


def test_system_prompt_required() -> None:
    with pytest.raises(ValidationError):
        make_definition(prompt={"system_prompt": ""})


def test_only_the_three_existing_model_providers() -> None:
    assert {p.value for p in ModelProvider} == {"bedrock", "azure_openai", "self_hosted"}
    with pytest.raises(ValidationError):
        make_definition(model={"provider": "openai", "model_id": "gpt-4o"})


@pytest.mark.parametrize(
    "model",
    [
        {"temperature": 2.5},
        {"top_p": 1.5},
        {"max_tokens": 0},
        {"retry_count": 11},
        {"model_id": "has space"},
    ],
)
def test_model_bounds(model: dict[str, object]) -> None:
    with pytest.raises(ValidationError):
        make_definition(model={"provider": "bedrock", "model_id": "m", **model})


def test_fallback_model_is_explicit_only() -> None:
    assert make_definition().model.fallback_model is None


def test_json_schema_only_with_json_output() -> None:
    with pytest.raises(ValidationError):
        make_definition(output={"format": "text", "json_schema": {"type": "object"}})
    assert make_definition(output={"format": "json"}).output.json_schema is None


def test_tool_names_unique_and_policies_must_refer_to_bound_tools() -> None:
    with pytest.raises(ValidationError):
        make_definition(capabilities={"tools": {"bindings": [tool_binding(), tool_binding()]}})
    with pytest.raises(ValidationError):
        make_definition(
            capabilities={
                "tools": {"bindings": [tool_binding()], "policies": [{"tool_name": "other"}]}
            }
        )


def test_tool_binding_requires_executor_ref() -> None:
    with pytest.raises(ValidationError):
        make_definition(
            capabilities={"tools": {"bindings": [{"tool_name": "x", "executor_type": "http"}]}}
        )


@pytest.mark.parametrize(
    ("risk", "requires", "expected"),
    [
        (ToolRisk.LOW, False, False),
        (ToolRisk.MEDIUM, False, False),
        (ToolRisk.HIGH, False, True),
        (ToolRisk.DESTRUCTIVE, False, True),
        (ToolRisk.LOW, True, True),
    ],
)
def test_tool_policy_needs_approval(risk: ToolRisk, requires: bool, expected: bool) -> None:
    policy = ToolPolicy(tool_name="t", risk=risk, requires_human_approval=requires)
    assert policy.needs_approval is expected


def test_disallowed_tool_never_needs_approval() -> None:
    assert (
        ToolPolicy(tool_name="t", allowed=False, risk=ToolRisk.DESTRUCTIVE).needs_approval is False
    )


def test_rag_settings_carry_resolved_reference() -> None:
    d = make_definition(capabilities={"rag": {"knowledge_base": KB_REF}})
    assert d.capabilities.rag is not None
    assert d.capabilities.rag.knowledge_base.provider_kb_ref == "BDRKB0001"


def test_delegation_never_enabled_without_origin() -> None:
    with pytest.raises(ValidationError):
        IdentitySettings(delegated_subjects=DelegationMode.ENABLED)
    enabled = IdentitySettings(
        delegated_subjects=DelegationMode.ENABLED, delegation_origin=DelegationOrigin.LEGACY_COMPAT
    )
    assert enabled.delegated_subjects is DelegationMode.ENABLED


def test_limits_must_be_positive() -> None:
    with pytest.raises(ValidationError):
        make_definition(limits={"rate_limit_rpm": 0})
