"""F-3 regression: container contents cannot change after validation.

Before Phase 1.1, ``AuditEvent.attributes`` accepted post-validation injection of a
``prompt`` key and ``ToolCall.arguments`` could be changed after construction.
"""

import json
import warnings
from collections.abc import Callable

import pytest

from panasa_runtime_core.contracts import (
    AgentRequest,
    AgentResponse,
    AuditEvent,
    AuditEventType,
    AuditResult,
    EvaluationResult,
    FrozenDict,
    FrozenList,
    RAGQuery,
    RunStatus,
    ToolCall,
    ToolDefinition,
    ToolOutcome,
    ToolResult,
    tool_call_digest,
)
from panasa_runtime_core.testing.builders import KB_REF, NOW

EVENT = AuditEvent(
    event_id="e",
    timestamp=NOW,
    tenant_id="t",
    agent_id="a",
    event_type=AuditEventType.AGENT_INVOKED,
    principal_id="p",
    action="invoke",
    resource="a",
    result=AuditResult.SUCCESS,
    attributes={"latency_ms": 5},
)
CALL = ToolCall(
    call_id="c1", tool_name="payments.transfer", arguments={"amount": 10, "to": ["acc-1"]}
)

MUTATIONS: list[tuple[str, Callable[[], object]]] = [
    ("audit_setitem", lambda: EVENT.attributes.__setitem__("prompt", "customer text")),
    ("audit_update", lambda: EVENT.attributes.update({"prompt": "x"})),
    ("audit_setdefault", lambda: EVENT.attributes.setdefault("prompt", "x")),
    ("audit_delete", lambda: EVENT.attributes.__delitem__("latency_ms")),
    ("audit_clear", lambda: EVENT.attributes.clear()),
    ("args_setitem", lambda: CALL.arguments.__setitem__("amount", 1_000_000)),
    ("args_pop", lambda: CALL.arguments.pop("amount")),
    ("args_nested_list_append", lambda: CALL.arguments["to"].append("attacker")),  # type: ignore[union-attr]
    ("args_nested_list_setitem", lambda: CALL.arguments["to"].__setitem__(0, "attacker")),  # type: ignore[union-attr]
    ("args_ior", lambda: CALL.arguments.__ior__({"amount": 1})),
]


@pytest.mark.parametrize("mutate", [m[1] for m in MUTATIONS], ids=[m[0] for m in MUTATIONS])
def test_post_validation_mutation_raises(mutate: Callable[[], object]) -> None:
    with pytest.raises(TypeError, match="immutable"):
        mutate()


def test_audit_attributes_unchanged_after_attempts() -> None:
    assert dict(EVENT.attributes) == {"latency_ms": 5}


def test_tool_call_digest_unchanged_after_attempts() -> None:
    before = tool_call_digest(CALL)
    with pytest.raises(TypeError):
        CALL.arguments["amount"] = 999  # type: ignore[index]
    assert tool_call_digest(CALL) == before


def test_nested_values_are_frozen_types() -> None:
    call = ToolCall(call_id="c", tool_name="t", arguments={"a": {"b": [1, {"c": 2}]}})
    assert isinstance(call.arguments, FrozenDict)
    assert isinstance(call.arguments["a"], FrozenDict)
    inner = call.arguments["a"]["b"]  # type: ignore[index]
    assert isinstance(inner, FrozenList)
    assert isinstance(inner[1], FrozenDict)


@pytest.mark.parametrize(
    "build",
    [
        lambda: AgentRequest(request_id="r", session_id="s", message="m").metadata,
        lambda: ToolDefinition(name="t").input_schema,
        lambda: ToolResult(call_id="c", outcome=ToolOutcome.SUCCESS, content={"a": 1}).content,
        lambda: (
            AgentResponse(
                run_id="r", session_id="s", status=RunStatus.COMPLETED, structured_output=[1]
            ).structured_output
        ),
        lambda: RAGQuery(knowledge_base=KB_REF, query="q").filters,
        lambda: EvaluationResult(passed=True).scores,
    ],
    ids=[
        "request_metadata_default",
        "tool_schema_default",
        "tool_content",
        "structured_output",
        "rag_filters_default",
        "evaluation_scores_default",
    ],
)
def test_every_container_field_is_frozen_including_defaults(build: Callable[[], object]) -> None:
    value = build()
    assert isinstance(value, FrozenDict | FrozenList)


def test_frozen_values_serialize_without_warnings_and_round_trip() -> None:
    with warnings.catch_warnings():
        warnings.simplefilter("error")
        dumped = CALL.model_dump_json()
    assert json.loads(dumped)["arguments"] == {"amount": 10, "to": ["acc-1"]}
    assert ToolCall.model_validate_json(dumped) == CALL


def test_frozen_models_are_hashable() -> None:
    assert hash(CALL) == hash(ToolCall.model_validate_json(CALL.model_dump_json()))
    assert isinstance(hash(EVENT), int)
