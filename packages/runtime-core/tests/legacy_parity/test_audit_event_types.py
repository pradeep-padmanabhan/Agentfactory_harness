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


APPROVED_ADDITIONS = {
    "subject.delegated",  # LD-3
    "tool.migration_exception_used",  # draft.4 D4-Q1b
    "agent.activation_refused",  # draft.4 §5
    "run.resume_refused",  # draft.7 C4A-3 (approved 2026-10-10)
    "guardrail.context_blocked",  # draft.8 C8-3 (approved 2026-10-12)
    "guardrail.exception_used",  # draft.8 C8-7 (approved 2026-10-12, Task 3)
    "subject_key.revoked",  # draft.6 G4 (approved 0.4.2: revocation must be audited)
    "subject_key.rotated",  # draft.10 X10-4 (approved 2026-10-12)
    "quota.reconciliation.deferred",  # draft.10 X10-4
    "quota.reconciliation.replayed",  # draft.10 X10-4
    "quota.contract_violation",  # draft.10 X10-4
    "agent.activation_signed",  # Phase 4A.5-1 (approved 2026-10-12)
    "agent.activation_recorded",  # Phase 4A.5-1
    "agent.activation_revoked",  # Phase 4A.5-1
    "agent.delegation.requested",  # draft.11 (approved 2026-10-15)
    "agent.delegation.received",  # draft.11
    "agent.delegation.completed",  # draft.11
    "agent.delegation.pending",  # draft.11
    "agent.delegation.denied",  # draft.11
    "agent.delegation.limit_exceeded",  # draft.11
    "agent.delegation.cancelled",  # draft.11
    "agent.specialist_wait.opened",  # draft.11 (runtime-owned wait, D11-1)
    "agent.specialist_wait.settled",  # draft.11
    "agent.specialist_wait.expired",  # draft.11
    "agent.orchestration.routed",  # draft.12 (orchestrator graph, 2026-10-16)
    "agent.orchestration.recovered",  # draft.12
    "agent.orchestration.model_attempt_charged",  # draft.13
    "kb.retrieval",  # draft.15 (Step 6)
    "run.recovered",  # F-3T implementation (2026-11-12; additive; confirm at review)
    "tool.outcome_reconciled",  # D16F F7.2 P0-2 (approved F7.2 plan, 2026-11-26)
}


def test_only_approved_additions() -> None:
    added = {e.value for e in AuditEventType} - set(LEGACY_EVENT_TYPES)
    assert added == APPROVED_ADDITIONS


def test_legacy_result_values_preserved() -> None:
    assert {r.value for r in AuditResult} == set(LEGACY_RESULTS)
