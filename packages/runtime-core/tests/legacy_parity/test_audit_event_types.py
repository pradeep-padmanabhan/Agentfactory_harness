"""Every legacy runtime audit event type and result value exists with identical spelling.

Extracted from legacy-reference/agent-factory-api/services/agent-runtime/*.py
(write_audit_event calls). Copied as literals, not imported.
"""

import pytest

from panasa_runtime_core.contracts import AuditEventType, AuditResult

LEGACY_EVENT_TYPES = [
    "agent.config_integrity_failed",
    "agent.invoked",
    "auth.failed",
    "auth.tenant_mismatch",
    "budget.exceeded",
    "guardrail.input_blocked",
    "guardrail.output_blocked",
    "human.approval.granted",
    "human.approval.rejected",
    "human.approval.requested",
    "human.approval.timeout",
    "rate_limit.exceeded",
    "tool.denied",
    "tool.failed",
    "tool.invoked",
]

LEGACY_RESULTS = ["success", "error", "denied", "allowed", "pending"]


def test_fifteen_legacy_event_types() -> None:
    assert len(LEGACY_EVENT_TYPES) == 15


@pytest.mark.parametrize("event_type", LEGACY_EVENT_TYPES)
def test_legacy_event_type_preserved(event_type: str) -> None:
    assert AuditEventType(event_type).value == event_type


def test_only_addition_is_subject_delegated() -> None:
    added = {e.value for e in AuditEventType} - set(LEGACY_EVENT_TYPES)
    assert added == {"subject.delegated"}


def test_legacy_result_values_preserved() -> None:
    assert {r.value for r in AuditResult} == set(LEGACY_RESULTS)
