"""P2-R1 SEC-F01: tool-argument schema semantics at definition level (D-F01-1/2/4).

Definition validation, Factory publish, signed activation and run-time load all construct
an ``AgentDefinition``, so these model-level refusals apply on every path.
"""

from typing import Any

import pytest
from pydantic import ValidationError

from panasa_runtime_core.config import (
    AgentDefinition,
    ProjectionError,
    UnrestrictedArgumentsPolicy,
    inspect_tool_schema,
    legacy_config_hash,
)
from panasa_runtime_core.config.integrity import canonical_definition_document, definition_hash
from panasa_runtime_core.testing.builders import (
    NO_ARGUMENTS_SCHEMA,
    make_definition,
    policy,
    tool_binding,
)
from tests.legacy_parity.fake_catalog import load_fixture, project, stored_dict

OPEN: dict[str, Any] = {"type": "object", "additionalProperties": True}
MARKER: dict[str, Any] = {
    "reason": "free-form search filters reviewed by security",
    "authored_by_ref": "author-1",
    "approved_by_ref": "security-reviewer-1",
    "approved_at": "2026-12-01T00:00:00Z",
}


def _define(binding: dict[str, Any], *policies: dict[str, Any]) -> AgentDefinition:
    return make_definition(
        capabilities={"tools": {"bindings": [binding], "policies": list(policies)}}
    )


# D-F01-1 ---------------------------------------------------------------------------------
def test_absent_schema_on_an_allowed_tool_is_refused() -> None:
    binding = tool_binding()
    del binding["input_schema"]
    with pytest.raises(ValidationError, match="schema_not_configured"):
        _define(binding, policy())


def test_empty_schema_on_an_allowed_tool_is_refused_not_opened() -> None:
    with pytest.raises(ValidationError, match="schema_empty_ambiguous"):
        _define(tool_binding(input_schema={}), policy())


@pytest.mark.parametrize("effect", ["deny", None])
def test_unexposable_tool_without_schema_is_still_denied_not_refused(effect: str | None) -> None:
    """A binding without an ALLOW policy is never exposed (default deny)."""
    binding = tool_binding()
    del binding["input_schema"]
    policies = [] if effect is None else [policy(effect="deny", registered=False)]
    definition = _define(binding, *policies)
    tools = definition.capabilities.tools
    assert tools is not None and tools.bindings[0].input_schema is None


def test_explicit_no_arguments_schema_is_accepted() -> None:
    definition = _define(tool_binding(), policy())
    tools = definition.capabilities.tools
    assert tools is not None and tools.bindings[0].input_schema == NO_ARGUMENTS_SCHEMA


# D-F01-2 ---------------------------------------------------------------------------------
@pytest.mark.parametrize(
    "schema",
    [
        {"type": "object", "required": "q"},
        {"type": "object", "required": [1]},
        {"type": "object", "patternProperties": {".*": {}}},
        {"type": "objekt"},
        {"type": []},
        {"type": "object", "additionalProperties": {"type": "string"}},
        {"type": "object", "properties": {"q": "string"}},
        {"type": "object", "properties": {"q": {"type": "string", "pattern": ".*"}}},
        {"type": "object", "properties": {"a": {"type": "array", "items": {"oneOf": []}}}},
        {"type": "object", "properties": ["q"]},
        {"type": "string", "minLength": -1},
        {"type": "number", "maximum": "10"},
    ],
)
def test_malformed_or_unsupported_schemas_fail_closed(schema: dict[str, Any]) -> None:
    assert inspect_tool_schema(schema).problem == "schema_unsupported"
    with pytest.raises(ValidationError, match="schema_unsupported"):
        _define(tool_binding(input_schema=schema), policy())


def test_closed_by_default_is_not_unrestricted() -> None:
    schema = {"type": "object", "properties": {"q": {"type": "object", "properties": {}}}}
    inspection = inspect_tool_schema(schema)
    assert inspection.problem is None and inspection.unrestricted is False
    _define(tool_binding(input_schema=schema), policy())


# D-F01-4 ---------------------------------------------------------------------------------
@pytest.mark.parametrize(
    "schema",
    [
        OPEN,
        {"type": "object", "properties": {"q": {"type": "string"}}, "additionalProperties": True},
        {
            "type": "object",
            "properties": {"f": {"type": "object", "additionalProperties": True}},
            "additionalProperties": False,
        },
        {
            "type": "object",
            "properties": {"l": {"type": "array", "items": OPEN}},
            "additionalProperties": False,
        },
    ],
)
def test_unrestricted_schema_without_reviewed_policy_is_refused(schema: dict[str, Any]) -> None:
    assert inspect_tool_schema(schema).unrestricted is True
    with pytest.raises(ValidationError, match="schema_unrestricted_without_policy"):
        _define(tool_binding(input_schema=schema), policy())


def test_unrestricted_schema_with_reviewed_low_policy_is_accepted() -> None:
    definition = _define(
        tool_binding(input_schema=OPEN, unrestricted_arguments=MARKER), policy(risk="LOW")
    )
    tools = definition.capabilities.tools
    assert tools is not None and tools.bindings[0].unrestricted_arguments is not None


@pytest.mark.parametrize("risk", ["MEDIUM", "HIGH", "DESTRUCTIVE"])
def test_unrestricted_policy_never_covers_a_risk_above_low(risk: str) -> None:
    with pytest.raises(ValidationError, match="unrestricted_arguments_risk_above_low"):
        _define(tool_binding(input_schema=OPEN, unrestricted_arguments=MARKER), policy(risk=risk))


def test_unrestricted_policy_needs_every_binding_operation_low() -> None:
    binding = tool_binding(
        input_schema=OPEN, unrestricted_arguments=MARKER, operations=["read", "write"]
    )
    with pytest.raises(ValidationError, match="unrestricted_arguments_risk_above_low"):
        _define(binding, policy(operations=("read",)))


def test_unrestricted_policy_must_be_independently_approved() -> None:
    with pytest.raises(ValidationError, match="someone other than its author"):
        UnrestrictedArgumentsPolicy.model_validate(
            {**MARKER, "approved_by_ref": MARKER["authored_by_ref"]}
        )


@pytest.mark.parametrize("ceiling", ["MEDIUM", "HIGH", "DESTRUCTIVE"])
def test_unrestricted_policy_ceiling_cannot_be_raised(ceiling: str) -> None:
    with pytest.raises(ValidationError, match="unrestricted_arguments_risk_above_low"):
        UnrestrictedArgumentsPolicy.model_validate({**MARKER, "risk_ceiling": ceiling})


def test_unrestricted_policy_on_a_closed_schema_is_refused() -> None:
    with pytest.raises(ValidationError, match="unrestricted_policy_without_unrestricted_schema"):
        _define(tool_binding(unrestricted_arguments=MARKER), policy())


def test_unrestricted_policy_is_covered_by_the_definition_hash() -> None:
    one = _define(tool_binding(input_schema=OPEN, unrestricted_arguments=MARKER), policy())
    other = _define(
        tool_binding(
            input_schema=OPEN, unrestricted_arguments={**MARKER, "reason": "different reason"}
        ),
        policy(),
    )
    assert definition_hash(one) != definition_hash(other)


def test_new_fields_are_hash_neutral_when_absent() -> None:
    binding = tool_binding()
    del binding["input_schema"]
    document = canonical_definition_document(_define(binding))
    stored = document["capabilities"]["tools"]["bindings"][0]
    assert "input_schema" not in stored and "unrestricted_arguments" not in stored


# Legacy compatibility ----------------------------------------------------------------------
def test_raw_legacy_tool_with_empty_schema_is_refused_on_projection() -> None:
    """The pre-wizard legacy fixture stores ``input_schema: {}`` with an allowed LOW tool:
    the S-001 shape. Without the explicit migration step it is refused."""
    assert stored_dict("pre_wizard_kyc")["tools"][0]["input_schema"] == {}
    with pytest.raises(ProjectionError, match="invalid_definition"):
        project("pre_wizard_kyc", migrated=False)


def test_raw_legacy_tool_without_schema_maps_to_not_configured() -> None:
    config = stored_dict("pre_wizard_kyc")
    del config["tools"][0]["input_schema"]
    with pytest.raises(ProjectionError, match="invalid_definition"):
        project("pre_wizard_kyc", config)


@pytest.mark.parametrize("name", ["pre_wizard_kyc", "wizard_kb_tools", "task_planner"])
def test_raw_legacy_config_hash_unchanged(name: str) -> None:
    assert legacy_config_hash(stored_dict(name)) == load_fixture(name)["legacy_config_hash"]
