"""draft.16 tool idempotency contracts (D16-C plan revision 3, §3.1-§3.4, §6)."""

from datetime import timedelta
from typing import Any

import pytest
from pydantic import ValidationError

from panasa_runtime_core.config import (
    AgentDefinition,
    BusinessDedupePolicy,
    ToolIdempotencyCapability,
    capability_digest,
    exposed_operations,
)
from panasa_runtime_core.config.integrity import definition_hash
from panasa_runtime_core.contracts import ToolOutcome, ToolResult
from panasa_runtime_core.contracts.tool_idempotency import (
    TOOL_NOT_EXECUTED,
    TOOL_REJECTED,
    ToolFailureClass,
    ToolIdempotency,
    ToolNotExecutedError,
    ToolOperation,
    ToolRejectedError,
    business_reference,
    classify_tool_failure,
    tool_arguments_digest,
    tool_idempotency_key,
    tool_operation_id,
)
from panasa_runtime_core.testing.builders import (
    NOW,
    capability_record,
    capability_ref,
    keyed_tools,
    make_call,
    make_definition,
    policy,
    tool_binding,
)
from tests.legacy_parity.schema_compat import document_hash, pre_p2r1_document

# Hashes computed with the code at c85cd4a (before draft.16), pinned: existing definitions
# keep their exact hash.
PINNED_TOOLS_HASH = "sha256:26888c98303b3ec04483820371ec53829b676e1455922162d4abd4cb4f59e7db"
PINNED_PLAIN_HASH = "sha256:9047953ea76f4387a7bfc20d60838ec610ac41e0ff00c9b15bcdd9c1562e8649"


def _error(code: str) -> ToolResult:
    return ToolResult(call_id="c", outcome=ToolOutcome.ERROR, reason_code=code)


# --- D2 failure classification -----------------------------------------------------------


@pytest.mark.parametrize(
    ("kwargs", "expected"),
    [
        ({"error": ToolNotExecutedError()}, ToolFailureClass.NOT_EXECUTED),
        ({"error": ToolRejectedError()}, ToolFailureClass.FAILED),
        ({"error": RuntimeError("x")}, ToolFailureClass.UNKNOWN),
        ({"error": TimeoutError()}, ToolFailureClass.UNKNOWN),
        ({"error": ConnectionResetError()}, ToolFailureClass.UNKNOWN),
        ({"result": _error(TOOL_NOT_EXECUTED)}, ToolFailureClass.NOT_EXECUTED),
        ({"result": _error(TOOL_REJECTED)}, ToolFailureClass.FAILED),
        ({"result": _error("tool_failed")}, ToolFailureClass.UNKNOWN),
        ({"result": _error("tool_outcome_unknown")}, ToolFailureClass.UNKNOWN),
        ({"result": _error("tool_transient")}, ToolFailureClass.UNKNOWN),
        ({"result": _error("http_400")}, ToolFailureClass.UNKNOWN),
        (
            {
                "result": ToolResult(
                    call_id="c", outcome=ToolOutcome.DENIED, reason_code="not_in_policy"
                )
            },
            ToolFailureClass.NOT_EXECUTED,
        ),
    ],
)
def test_classification_defaults_to_unknown(kwargs: Any, expected: ToolFailureClass) -> None:
    assert classify_tool_failure(**kwargs) is expected


def test_classification_needs_exactly_one_input_and_a_failure() -> None:
    with pytest.raises(ValueError):
        classify_tool_failure()
    with pytest.raises(ValueError):
        classify_tool_failure(result=_error("x"), error=RuntimeError())
    with pytest.raises(ValueError):
        classify_tool_failure(result=ToolResult(call_id="c", outcome=ToolOutcome.SUCCESS))


# --- identifiers -------------------------------------------------------------------------


def test_operation_id_and_key_are_stable_and_distinct() -> None:
    call = make_call("call-1", "pay", amount="10")
    op = tool_operation_id("t-a", "agent-a", "run-1", call)
    assert op == tool_operation_id("t-a", "agent-a", "run-1", call)
    assert op.startswith("op1-") and len(op) == 68
    others = {
        tool_operation_id("t-b", "agent-a", "run-1", call),
        tool_operation_id("t-a", "agent-b", "run-1", call),
        tool_operation_id("t-a", "agent-a", "run-2", call),
        tool_operation_id("t-a", "agent-a", "run-1", make_call("call-2", "pay", amount="10")),
        tool_operation_id("t-a", "agent-a", "run-1", make_call("call-1", "pay", amount="11")),
    }
    assert op not in others and len(others) == 5
    key = tool_idempotency_key(op)
    assert key.startswith("ik1-") and key[4:] != op[4:]
    assert key == tool_idempotency_key(op)
    with pytest.raises(ValueError):
        tool_idempotency_key("ik1-" + "0" * 64)
    ToolOperation(
        operation_id=op, idempotency_key=key, idempotency=ToolIdempotency.KEYED, attempt=1
    )


def test_arguments_digest_excludes_call_id() -> None:
    a = make_call("call-1", "pay", amount="10")
    b = make_call("call-9", "pay", amount="10")
    assert tool_arguments_digest(a.tool_name, a.arguments) == tool_arguments_digest(
        b.tool_name, b.arguments
    )
    assert tool_arguments_digest("pay", {"amount": "10"}) != tool_arguments_digest(
        "pay", {"amount": "11"}
    )
    assert tool_arguments_digest("pay", {"x": 1}) != tool_arguments_digest("other", {"x": 1})


def test_business_reference_is_scoped() -> None:
    ref = business_reference("t-a", "", "transfer", "arguments", ["p", 10])
    assert ref.startswith("br1-")
    assert ref != business_reference("t-b", "", "transfer", "arguments", ["p", 10])
    assert ref != business_reference("t-a", "agent-a", "transfer", "arguments", ["p", 10])
    assert ref != business_reference("t-a", "", "refund", "arguments", ["p", 10])
    assert ref != business_reference("t-a", "", "transfer", "caller", ["p", 10])


# --- D5 capability record ----------------------------------------------------------------


def test_valid_capability_and_key_acceptance() -> None:
    cap = ToolIdempotencyCapability.model_validate(capability_record())
    key = tool_idempotency_key(tool_operation_id("t", "a", "r", make_call()))
    assert cap.accepts_key(key)
    narrow = ToolIdempotencyCapability.model_validate(capability_record(key_max_length=40))
    assert not narrow.accepts_key(key)
    assert cap.is_current(NOW)
    assert not cap.is_current(NOW + timedelta(days=400))
    assert not ToolIdempotencyCapability.model_validate(
        capability_record(status="revoked")
    ).is_current(NOW)


@pytest.mark.parametrize(
    "overrides",
    [
        {"approved_by": "author-1"},  # four eyes
        {"parameter_mismatch_behaviour": "undocumented"},
        {"parameter_mismatch_behaviour": "ignores_new_parameters"},
        {"concurrent_request_behaviour": "undocumented"},
        {"valid_until": NOW},
        {"adapter_versions": ["1.0.0", "1.0.0"]},
        {"evidence": [{**capability_record()["evidence"][0], "covers": ["duplicate"]}]},
    ],
)
def test_capability_approval_criteria_are_enforced(overrides: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        ToolIdempotencyCapability.model_validate(capability_record(**overrides))


def test_natural_also_needs_a_concurrency_guarantee() -> None:
    ToolIdempotencyCapability.model_validate(capability_record(idempotency="natural"))
    with pytest.raises(ValidationError):
        ToolIdempotencyCapability.model_validate(
            capability_record(idempotency="natural", concurrent_request_behaviour="undocumented")
        )


def test_takeover_resend_needs_evidence_and_a_bound_inside_the_window() -> None:
    ToolIdempotencyCapability.model_validate(capability_record(takeover_resend=True))
    record = capability_record(takeover_resend=True)
    record["takeover_resend"]["stale_request_bound_s"] = 86_400
    with pytest.raises(ValidationError):
        ToolIdempotencyCapability.model_validate(record)
    record = capability_record(takeover_resend=True)
    record["takeover_resend"]["evidence"][0]["covers"] = ["concurrent"]
    with pytest.raises(ValidationError):
        ToolIdempotencyCapability.model_validate(record)


def test_lookup_needs_lookup_evidence() -> None:
    record = capability_record(lookup=True)
    ToolIdempotencyCapability.model_validate(record)
    record["evidence"][0]["covers"] = ["duplicate", "concurrent", "parameter_mismatch"]
    with pytest.raises(ValidationError):
        ToolIdempotencyCapability.model_validate(record)


def test_capability_digest_changes_with_content() -> None:
    a = ToolIdempotencyCapability.model_validate(capability_record())
    b = ToolIdempotencyCapability.model_validate(capability_record(retention_window_s=3600))
    assert capability_digest(a) != capability_digest(b)
    assert capability_digest(a) == capability_digest(
        ToolIdempotencyCapability.model_validate(capability_record())
    )


# --- policy and definition wiring --------------------------------------------------------


def test_keyed_operation_is_exposed_with_its_capability() -> None:
    record = capability_record()
    d = make_definition(capabilities={"tools": keyed_tools(record)})
    ops = {o.model_visible_name: o for o in exposed_operations(d.capabilities.tools)}
    pay = ops["pay"]
    assert pay.idempotency is ToolIdempotency.KEYED
    assert pay.idempotency_capability is not None
    assert pay.idempotency_capability.capability_id == "cap-pay-invoke"
    assert pay.provider == "panasa-agent-a-tool-pay"
    assert ops["lookup"].idempotency is ToolIdempotency.NONE
    assert ops["lookup"].idempotency_capability is None


def _tools_with(op_overrides: dict[str, Any], records: list[dict[str, Any]]) -> dict[str, Any]:
    pay = policy("pay")
    pay["operations"][0].update(op_overrides)
    return {
        "bindings": [tool_binding("pay")],
        "policies": [pay],
        "idempotency_capabilities": records,
    }


@pytest.mark.parametrize(
    "case",
    ["missing", "digest", "draft", "provider", "tool", "operation_mode", "keyed_without_ref"],
)
def test_definition_refuses_an_unmatched_capability(case: str) -> None:
    record = capability_record()
    ref = capability_ref(record)
    op: dict[str, Any] = {"idempotency": "keyed", "idempotency_capability": ref}
    records = [record]
    if case == "missing":
        records = []
    elif case == "digest":
        op["idempotency_capability"] = {**ref, "digest": "sha256:" + "0" * 64}
    elif case == "draft":
        records = [capability_record(status="draft")]
        op["idempotency_capability"] = capability_ref(records[0])
    elif case == "provider":
        records = [capability_record(provider="someone-elses-executor")]
        op["idempotency_capability"] = capability_ref(records[0])
    elif case == "tool":
        records = [capability_record(tool_name="other")]
        op["idempotency_capability"] = capability_ref(records[0])
    elif case == "operation_mode":
        op["idempotency"] = "natural"
    elif case == "keyed_without_ref":
        op = {"idempotency": "keyed"}
    with pytest.raises(ValidationError):
        make_definition(capabilities={"tools": _tools_with(op, records)})


def test_none_operation_cannot_carry_a_capability() -> None:
    record = capability_record()
    op = {"idempotency": "none", "idempotency_capability": capability_ref(record)}
    with pytest.raises(ValidationError):
        make_definition(capabilities={"tools": _tools_with(op, [record])})


def test_existing_definition_hashes_are_unchanged() -> None:
    d = make_definition(
        capabilities={
            "tools": {
                "bindings": [tool_binding("lookup"), tool_binding("pay", timeout_ms=5000)],
                "policies": [policy("lookup"), policy("pay", "HIGH")],
            }
        }
    )
    # P2-R1 SEC-F01: the pinned document stored both schemas as ``{}``; its bytes and hash
    # are unchanged, and that stored definition is now refused (not reinterpreted).
    document = pre_p2r1_document(d)
    assert document_hash(document) == PINNED_TOOLS_HASH
    with pytest.raises(ValidationError, match="schema_empty_ambiguous"):
        AgentDefinition.model_validate(document)
    assert definition_hash(make_definition()) == PINNED_PLAIN_HASH


def test_new_fields_change_the_hash() -> None:
    plain = make_definition(capabilities={"tools": keyed_tools(None)})
    keyed = make_definition(capabilities={"tools": keyed_tools(capability_record())})
    assert definition_hash(plain) != definition_hash(keyed)


def test_older_runtime_shape_refuses_new_fields() -> None:
    """A draft.15 runtime has ``extra="forbid"`` on the same models, so a definition using
    the new fields fails to load there (activation refused). Simulated by an unknown
    field on this runtime."""
    data = keyed_tools(capability_record())
    data["policies"][0]["operations"][0]["future_field"] = 1
    with pytest.raises(ValidationError):
        make_definition(capabilities={"tools": data})


# --- business dedupe policy --------------------------------------------------------------


def test_business_dedupe_policy_validation() -> None:
    BusinessDedupePolicy(
        operation_class="transfer",
        reference_source="arguments",
        reference_fields=("/payee", "/amount"),
        scope="tenant",
        window_s=3600,
        on_duplicate="require_approval",
    )
    BusinessDedupePolicy(
        operation_class="transfer",
        reference_source="caller",
        scope="tenant",
        window_s=3600,
        on_duplicate="deny",
    )
    with pytest.raises(ValidationError):
        BusinessDedupePolicy(
            operation_class="transfer",
            reference_source="arguments",
            scope="tenant",
            window_s=3600,
            on_duplicate="deny",
        )
    with pytest.raises(ValidationError):
        BusinessDedupePolicy(
            operation_class="transfer",
            reference_source="caller",
            reference_fields=("/payee",),
            scope="tenant",
            window_s=3600,
            on_duplicate="deny",
        )
    with pytest.raises(ValidationError):
        BusinessDedupePolicy(
            operation_class="transfer",
            reference_source="arguments",
            reference_fields=("payee",),
            scope="tenant",
            window_s=3600,
            on_duplicate="deny",
        )
