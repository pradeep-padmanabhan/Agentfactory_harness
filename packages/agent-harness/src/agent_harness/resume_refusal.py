"""Resume-refusal classification and audit preparation (C4A-3, approved as ``run.resume_refused``).

Every refused resume gets ONE reason code. The audit event carries the reason, the run id
and request id for correlation, the definition version and (when relevant) the key-version
state and number. It never carries the subject binding, the subject id, prompts or any
payload content.

Emitted as ``AuditEventType.RUN_RESUME_REFUSED`` (Runtime Core draft.7) by
``agent_harness.execution``.
"""

import uuid
from datetime import datetime
from enum import StrEnum

from panasa_runtime_core.contracts import AuditEvent, AuditEventType, AuditResult, SecurityContext
from panasa_runtime_core.contracts.common import CoreModel, RequestId, RunId, VersionLabel
from panasa_runtime_core.errors import AuthorizationError, CheckpointError

from agent_harness.key_ring import KeyVersionState


class ResumeRefusalReason(StrEnum):
    SUBJECT_MISMATCH = "subject_mismatch"
    SUBJECT_KEY_REVOKED = "subject_key_revoked"
    SUBJECT_KEY_EXPIRED = "subject_key_expired"
    SUBJECT_KEY_UNKNOWN = "subject_key_unknown"
    SUBJECT_KEY_STORE_UNAVAILABLE = "subject_key_store_unavailable"
    CHECKPOINT_EXPIRED = "checkpoint_expired"
    CHECKPOINT_MISMATCH = "checkpoint_mismatch"
    DEFINITION_UNAVAILABLE = "definition_unavailable"
    ACTIVATION_INVALID = "activation_invalid"
    IDENTITY_MISMATCH = "identity_mismatch"
    CAPABILITY_ENVIRONMENT_MISMATCH = "capability_environment_mismatch"
    REVIEW_PENDING = "review_pending"
    REVIEW_NOT_FOUND = "review_not_found"
    ALREADY_RESUMED = "already_resumed"
    CHECKPOINT_NOT_FOUND = "checkpoint_not_found"
    ORCHESTRATION_NOT_AVAILABLE = "orchestration_not_available"
    """H-6: the run's definition is an orchestrator; never resumed as a single agent."""
    DELEGATION_MISMATCH = "delegation_mismatch"
    """draft.11: a delegated run resumed by a context that is not its verified delegating
    parent, a non-delegated run resumed by a delegated context, or checkpoint lineage
    metadata that differs from the run's own (forged or changed lineage)."""
    SPECIALISTS_PENDING = "specialists_pending"
    """draft.12: an orchestrator resume while a delegated specialist is still waiting for
    its own human review (nothing claimed; resume again once it is decided)."""
    NOT_RECOVERABLE = "not_recoverable"
    """draft.12: a recovery of a run that is paused, terminal, not yet stale or already
    claimed by another recoverer."""
    DECISION_AUTHORITY_NOT_ENFORCED = "decision_authority_not_enforced"
    """P2-R1 D-F25-1: a PRODUCTION resume while the tenant is not ``authority_enforced`` or
    the gated decision contract (0019) is not activated (nothing claimed, nothing run)."""
    DECISION_EVIDENCE_INVALID = "decision_evidence_invalid"
    """P2-R1 D-F25-2: an ``approved`` review without valid operator-signed decision evidence
    (missing, unverifiable, not bound to this review, outside its validity at the database
    record time, or signed by a key that is no longer active). Nothing claimed, nothing run."""
    CHECKPOINT_INTEGRITY_FAILED = "checkpoint_integrity_failed"
    """P2-R1 D-F03-1: the checkpoint payload does not verify against its keyed MAC (modified,
    replaced, forged at a new sequence, partially sealed or sealed with a key version that is
    no longer on the ring). Never parsed, never executed; left for reconciliation."""
    CHECKPOINT_INTEGRITY_UNVERIFIED_LEGACY = "checkpoint_integrity_unverified_legacy"
    """P2-R1 Gap 1: a checkpoint written before D-F03-1 (no integrity fields at all). Refused
    exactly like a failed MAC, with a distinct code so operators can tell it from tampering;
    no fallback accepts it and nothing back-signs it."""
    CHECKPOINT_COMMITMENT_MISMATCH = "checkpoint_commitment_mismatch"
    """P2-R1 SEC-F03 Gap 2: the checkpoint presented at a human-review resume is not the one
    the review's commitment (recorded independently at the pause) names, or a store that
    enforces commitments holds none for the review. Nothing claimed, nothing run."""


class ResumeRefusedError(CheckpointError):
    """A resume refused before any step ran; keeps Core's ``CHECKPOINT_ERROR`` mapping."""

    def __init__(self, reason: ResumeRefusalReason) -> None:
        self.reason = reason
        super().__init__()


class ResumeForbiddenError(AuthorizationError):
    """A resume refused for identity reasons; keeps Core's ``AUTHORIZATION`` mapping."""

    def __init__(self, reason: ResumeRefusalReason, *, key_version: int | None = None) -> None:
        self.reason = reason
        self.key_version = key_version
        """P2-R1 D-F03-1: the ring version of a checkpoint MAC refused because that version
        is revoked, expired or unknown (audited as the key state, never the MAC)."""
        super().__init__()


KEY_STATE_REASONS = {
    KeyVersionState.REVOKED: ResumeRefusalReason.SUBJECT_KEY_REVOKED,
    KeyVersionState.EXPIRED: ResumeRefusalReason.SUBJECT_KEY_EXPIRED,
    KeyVersionState.UNKNOWN: ResumeRefusalReason.SUBJECT_KEY_UNKNOWN,
}


def classify_resume_refusal(
    error: BaseException, key_state: KeyVersionState | None
) -> ResumeRefusalReason:
    """Reason for a refusal raised by ``HarnessRuntime.resume_step_context`` or by the
    engine's own ``resume`` checks. ``key_state`` is ``HarnessRuntime.binding_key_state``
    of the checkpoint's binding."""
    if isinstance(error, ResumeRefusedError | ResumeForbiddenError):
        return error.reason
    if isinstance(error, AuthorizationError):
        # The engine refused the subject binding: revocation/expiry vs another subject.
        return KEY_STATE_REASONS.get(key_state, ResumeRefusalReason.SUBJECT_MISMATCH)  # type: ignore[arg-type]
    return ResumeRefusalReason.CHECKPOINT_MISMATCH


class ResumeRefusal(CoreModel):
    run_id: RunId
    reason: ResumeRefusalReason
    definition_version: VersionLabel
    request_id: RequestId | None = None
    key_state: KeyVersionState | None = None
    key_version: int | None = None

    def audit_attributes(self) -> dict[str, str | int]:
        attributes: dict[str, str | int] = {
            "reason_code": self.reason.value,
            "run_id": self.run_id,
            "definition_version": self.definition_version,
        }
        if self.key_state is not None:
            attributes["key_state"] = self.key_state.value
        if self.key_version is not None:
            attributes["key_version"] = self.key_version
        return attributes


def build_resume_refused_event(
    refusal: ResumeRefusal,
    security_context: SecurityContext,
    *,
    now: datetime,
    event_type: AuditEventType = AuditEventType.RUN_RESUME_REFUSED,
) -> AuditEvent:
    """The ``run.resume_refused`` audit event. Principal is the authenticated caller
    (service or user principal id as for every other event); the END-USER subject is never
    included, and neither is the binding."""
    return AuditEvent(
        event_id=f"resume-refused-{uuid.uuid4().hex}",
        timestamp=now,
        tenant_id=security_context.tenant_id,
        agent_id=security_context.agent_id,
        event_type=event_type,
        principal_id=security_context.principal_id,
        action="run.resume",
        resource=f"run:{refusal.run_id}",
        result=AuditResult.DENIED,
        request_id=refusal.request_id,
        attributes=refusal.audit_attributes(),
    )
