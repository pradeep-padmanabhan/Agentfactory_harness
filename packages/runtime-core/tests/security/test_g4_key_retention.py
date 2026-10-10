"""G4 (0.4.2): subject-key retention covers every legitimate paused run; only an explicit,
audited customer revocation ends a key version early; expired and revoked keys fail closed.
"""

from datetime import datetime, timedelta
from typing import Any

import pytest
from pydantic import ValidationError

from panasa_runtime_core.contracts import AuditEvent, AuditEventType, ReviewStatus
from panasa_runtime_core.contracts.hitl import MAX_APPROVAL_TIMEOUT_HOURS
from panasa_runtime_core.contracts.subject import (
    MIN_SAFETY_MARGIN,
    HmacSubjectBinder,
    KeyRetentionPolicy,
    RevocableSubjectKeyRing,
    revoke_subject_key,
)
from panasa_runtime_core.errors import AuthorizationError
from panasa_runtime_core.framework import ResumeInput
from panasa_runtime_core.testing import key_ring_kit
from panasa_runtime_core.testing.builders import NOW, make_ctx
from panasa_runtime_core.testing.engine_kit import SETTINGS, Harness, _pause_graph
from panasa_runtime_core.testing.kits import ContractViolationError
from panasa_runtime_core.testing.reference_engine import ReferenceEngine
from panasa_runtime_core.testing.subject import TEST_RETENTION_POLICY, TestSubjectKeyRing

HOUR = timedelta(hours=1)
APPROVED = ResumeInput(review_id="review-1", status=ReviewStatus.APPROVED)


class Clock:
    def __init__(self) -> None:
        self.now = NOW

    def __call__(self) -> datetime:
        return self.now


class RecordingAudit:
    def __init__(self, *, fail: bool = False) -> None:
        self.events: list[AuditEvent] = []
        self.fail = fail

    async def write(self, event: AuditEvent) -> None:
        if self.fail:
            raise OSError("audit store unavailable")
        self.events.append(event)


# --- policy -------------------------------------------------------------------------------


def test_default_policy_covers_the_longest_permitted_approval() -> None:
    policy = KeyRetentionPolicy()
    longest = timedelta(hours=MAX_APPROVAL_TIMEOUT_HOURS)
    assert policy.max_approval_lifetime == longest
    assert policy.minimum_retention == longest + policy.max_resume_window + policy.safety_margin
    assert policy.covers_approval_timeout(MAX_APPROVAL_TIMEOUT_HOURS)


def test_checkpoint_and_resume_expiry_are_part_of_the_calculation() -> None:
    short_approval = KeyRetentionPolicy(
        max_approval_lifetime=48 * HOUR,
        max_resume_window=12 * HOUR,
        max_checkpoint_lifetime=10 * 24 * HOUR,
        safety_margin=MIN_SAFETY_MARGIN,
    )
    assert short_approval.minimum_retention == 10 * 24 * HOUR + MIN_SAFETY_MARGIN
    long_approval = short_approval.model_copy(update={"max_checkpoint_lifetime": 24 * HOUR})
    assert long_approval.minimum_retention == 48 * HOUR + 12 * HOUR + MIN_SAFETY_MARGIN
    assert short_approval.covers_approval_timeout(48)
    assert not short_approval.covers_approval_timeout(49)


@pytest.mark.parametrize(
    "overrides",
    [
        {"safety_margin": MIN_SAFETY_MARGIN - timedelta(seconds=1)},
        {"max_approval_lifetime": timedelta(hours=MAX_APPROVAL_TIMEOUT_HOURS + 1)},
        {"max_approval_lifetime": timedelta(0)},
        {"max_checkpoint_lifetime": timedelta(0)},
        {"max_resume_window": -HOUR},
    ],
)
def test_policy_bounds(overrides: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        KeyRetentionPolicy(**overrides)


def test_binder_refuses_a_ring_with_insufficient_retention() -> None:
    short = TestSubjectKeyRing(retention=TEST_RETENTION_POLICY.minimum_retention - HOUR)
    with pytest.raises(ValueError, match="retention"):
        HmacSubjectBinder(short, retention=TEST_RETENTION_POLICY)
    with pytest.raises(ContractViolationError, match="retention"):
        key_ring_kit.check_key_ring_retention(short, TEST_RETENTION_POLICY)


def test_binder_requires_a_policy() -> None:
    with pytest.raises(TypeError):
        HmacSubjectBinder(TestSubjectKeyRing(), retention=None)  # type: ignore[arg-type]


def test_test_ring_is_revocable() -> None:
    assert isinstance(TestSubjectKeyRing(), RevocableSubjectKeyRing)


# --- rotation keeps legitimate paused runs ------------------------------------------------


async def _paused(clock: Clock) -> tuple[Harness, Any, Any, TestSubjectKeyRing, HmacSubjectBinder]:
    ring = TestSubjectKeyRing(clock=clock)
    binder = HmacSubjectBinder(ring, retention=TEST_RETENTION_POLICY)
    h = Harness(lambda s, p: ReferenceEngine(s, p))
    spec, steps = _pause_graph(h)
    await h.engine.run(spec, steps, h.initial("run-g4"), await h.ctx(binder=binder), SETTINGS)
    return h, spec, steps, ring, binder


async def test_rotation_never_invalidates_a_paused_run_within_retention() -> None:
    clock = Clock()
    h, spec, steps, ring, binder = await _paused(clock)
    ring.rotate()
    clock.now += TEST_RETENTION_POLICY.minimum_retention - timedelta(seconds=1)
    ring.rotate()  # further rotations do not shorten the earlier version's retention
    outcome = await h.engine.resume(
        spec, steps, "run-g4", APPROVED, await h.ctx(binder=binder), SETTINGS
    )
    assert outcome.state.execution.iteration == 2
    assert h.calls["after_pause"] == 1


async def test_expired_key_version_fails_closed() -> None:
    clock = Clock()
    h, spec, steps, ring, binder = await _paused(clock)
    ring.rotate()
    clock.now += TEST_RETENTION_POLICY.minimum_retention
    with pytest.raises(AuthorizationError):
        await h.engine.resume(spec, steps, "run-g4", APPROVED, await h.ctx(binder=binder), SETTINGS)
    assert "after_pause" not in h.calls


async def test_current_version_never_expires() -> None:
    clock = Clock()
    h, spec, steps, _ring, binder = await _paused(clock)
    clock.now += timedelta(days=3650)
    outcome = await h.engine.resume(
        spec, steps, "run-g4", APPROVED, await h.ctx(binder=binder), SETTINGS
    )
    assert h.calls["after_pause"] == 1 and outcome.state.execution.iteration == 2


# --- explicit revocation ------------------------------------------------------------------


async def _revoke(ring: TestSubjectKeyRing, audit: RecordingAudit, version: int = 1) -> None:
    await revoke_subject_key(
        ring,
        version,
        audit=audit,
        tenant_id="tenant-a",
        agent_id="agent-a",
        revoked_by="customer-admin-1",
        reason_code="key_compromised",
        now=NOW,
    )


async def test_revocation_invalidates_paused_runs_and_is_audited() -> None:
    clock = Clock()
    h, spec, steps, ring, binder = await _paused(clock)
    ring.rotate()
    audit = RecordingAudit()
    await _revoke(ring, audit)
    [event] = audit.events
    assert event.event_type is AuditEventType.SUBJECT_KEY_REVOKED
    assert event.principal_id == "customer-admin-1"
    assert dict(event.attributes) == {"key_version": 1, "reason_code": "key_compromised"}
    with pytest.raises(AuthorizationError):
        await h.engine.resume(spec, steps, "run-g4", APPROVED, await h.ctx(binder=binder), SETTINGS)
    assert "after_pause" not in h.calls


async def test_current_version_cannot_be_revoked_without_rotation() -> None:
    ring = TestSubjectKeyRing()
    audit = RecordingAudit()
    with pytest.raises(ValueError, match="rotate"):
        await _revoke(ring, audit)
    assert audit.events == [] and ring.key(1) is not None


async def test_audit_failure_never_undoes_a_revocation() -> None:
    ring = TestSubjectKeyRing()
    ring.rotate()
    with pytest.raises(OSError):
        await _revoke(ring, RecordingAudit(fail=True))
    assert ring.key(1) is None


def test_revoked_expired_and_unknown_versions_never_match() -> None:
    clock = Clock()
    ring = TestSubjectKeyRing(clock=clock)
    binder = HmacSubjectBinder(ring, retention=TEST_RETENTION_POLICY)
    sc = make_ctx()
    v1 = binder.bind(sc, "run-1")
    ring.rotate()
    v2 = binder.bind(sc, "run-1")
    ring.rotate()
    assert binder.matches(sc, "run-1", v1) and binder.matches(sc, "run-1", v2)
    ring.revoke(2)
    assert not binder.matches(sc, "run-1", v2)
    clock.now += TEST_RETENTION_POLICY.minimum_retention
    assert not binder.matches(sc, "run-1", v1)
    assert not binder.matches(sc, "run-1", "hmac-sha256:v99:" + "0" * 64)
