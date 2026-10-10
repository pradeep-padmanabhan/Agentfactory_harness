"""C4A-3 preparation and C4A-1 fresh check: every refused resume has one reason; the audit
event carries reason and correlation only; revocation on another replica blocks resume at
once."""

from datetime import timedelta
from typing import Any

import pytest
from panasa_runtime_core.config import to_requirements
from panasa_runtime_core.contracts import AuditEventType
from panasa_runtime_core.contracts.common import utc_now
from panasa_runtime_core.errors import AuthorizationError, CheckpointError
from panasa_runtime_core.registry import RuntimeEnvironment
from panasa_runtime_core.testing.builders import make_ctx

from agent_harness.key_ring import KeyVersionState
from agent_harness.resume_refusal import (
    ResumeForbiddenError,
    ResumeRefusal,
    ResumeRefusalReason,
    ResumeRefusedError,
    build_resume_refused_event,
    classify_resume_refusal,
)
from agent_harness.revocation import GuaranteedAuditSink, revoke_subject_key_version
from tests.helpers import RecordingAudit, World, registry
from tests.security.test_resume import V1, V2, Run, _Alerts, _Outbox, _start, _world

R = ResumeRefusalReason


async def _refusal(run: Run, runtime: Any, paused: Any, **ctx: Any) -> BaseException:
    with pytest.raises((CheckpointError, AuthorizationError)) as info:
        await run.resume(runtime, paused, **ctx)
    assert "after_pause" not in run.calls
    return info.value


async def _paused(world: World | None = None) -> tuple[World, Any, Run, Any]:
    world = world or _world()
    runtime, run = await _start(world), Run()
    return world, runtime, run, await run.start(runtime)


async def test_checkpoint_expired() -> None:
    world, runtime, run, paused = await _paused()
    world.clock.now = runtime.lifetimes.checkpoint_expires_at(paused.execution.updated_at)
    error = await _refusal(run, runtime, paused)
    assert isinstance(error, ResumeRefusedError) and error.reason is R.CHECKPOINT_EXPIRED


async def test_identity_mismatch() -> None:
    _, runtime, run, paused = await _paused()
    error = await _refusal(run, runtime, paused, tenant_id="tenant-b")
    assert classify_resume_refusal(error, None) is R.IDENTITY_MISMATCH


async def test_capability_environment_mismatch() -> None:
    _, runtime, _, paused = await _paused()
    caps = registry().resolve(
        to_requirements(runtime.definition.definition), RuntimeEnvironment.TEST
    )
    with pytest.raises(ResumeForbiddenError) as info:
        await runtime.resume_step_context(make_ctx(), caps, paused.execution)
    assert info.value.reason is R.CAPABILITY_ENVIRONMENT_MISMATCH


async def test_key_store_unavailable() -> None:
    world, runtime, run, paused = await _paused()
    world.store.fail_load = True
    error = await _refusal(run, runtime, paused)
    assert classify_resume_refusal(error, None) is R.SUBJECT_KEY_STORE_UNAVAILABLE


async def test_original_activation_invalid_and_definition_unavailable() -> None:
    world = World(V1, V2, clock=_world().clock)
    world.activate(
        V1, approved_at=utc_now() - timedelta(hours=1), not_after=utc_now() + timedelta(days=1)
    )
    world.activate(V2, approved_at=utc_now() - timedelta(hours=1))
    run = Run()
    paused = await run.start(await _start(world, V1))
    runtime_v2 = await _start(world, V2)
    world.clock.now += timedelta(days=2)
    error = await _refusal(run, runtime_v2, paused)
    assert classify_resume_refusal(error, None) is R.ACTIVATION_INVALID
    world.clock.now -= timedelta(days=2)
    world.source = type(world.source)()  # the original artifact is gone from the store
    world.source.put(V2)
    runtime_v2b = await _start(world, V2)
    error = await _refusal(run, runtime_v2b, paused)
    assert classify_resume_refusal(error, None) is R.DEFINITION_UNAVAILABLE


async def test_engine_subject_refusal_is_classified_by_key_state() -> None:
    _, runtime, run, paused = await _paused()
    error = await _refusal(run, runtime, paused, subject_id="user-2")
    state = runtime.binding_key_state(paused.subject_binding)
    assert state is KeyVersionState.CURRENT
    assert classify_resume_refusal(error, state) is R.SUBJECT_MISMATCH


async def test_revocation_on_another_replica_blocks_resume_immediately() -> None:
    """C4A-1: replica B's key cache is fresh (well inside its TTL), yet a revocation made
    by replica A is effective for B's next resume, because resume re-reads the store."""
    world = _world()
    replica_a, replica_b = await _start(world), await _start(world)
    run = Run()
    paused = await run.start(replica_b)
    world.store.rotate()
    await replica_a._ring.refresh()
    await revoke_subject_key_version(
        replica_a._ring,
        world.store,
        1,
        audit=GuaranteedAuditSink(RecordingAudit(), _Outbox(), _Alerts()),
        tenant_id="tenant-a",
        agent_id="agent-a",
        revoked_by="customer-admin",
        reason_code="key_compromised",
        now=world.clock(),
    )
    world.clock.now += timedelta(seconds=1)  # replica B's snapshot is still "fresh"
    error = await _refusal(run, replica_b, paused)
    state = replica_b.binding_key_state(paused.subject_binding)
    assert state is KeyVersionState.REVOKED
    assert classify_resume_refusal(error, state) is R.SUBJECT_KEY_REVOKED


async def test_audit_event_has_reason_and_correlation_only() -> None:
    _, _runtime, _run, paused = await _paused()
    sc = make_ctx(principal_id="backend-app", subject_id="user-SENTINEL")
    refusal = ResumeRefusal(
        run_id=paused.execution.run_id,
        reason=R.SUBJECT_KEY_REVOKED,
        definition_version=paused.execution.agent_version,
        request_id="req-1",
        key_state=KeyVersionState.REVOKED,
        key_version=1,
    )
    # Stand-in event type until Core draft.7 adds RUN_RESUME_REFUSED (separate review).
    event = build_resume_refused_event(
        refusal, sc, event_type=AuditEventType.AGENT_INVOKED, now=utc_now()
    )
    assert dict(event.attributes) == {
        "reason_code": "subject_key_revoked",
        "run_id": "run-1",
        "definition_version": "1",
        "key_state": "revoked",
        "key_version": 1,
    }
    text = event.model_dump_json()
    assert "SENTINEL" not in text and "hmac-sha256" not in text
    assert paused.subject_binding is not None and paused.subject_binding not in text
    assert event.request_id == "req-1" and event.principal_id == "backend-app"


def test_unknown_errors_default_to_checkpoint_mismatch() -> None:
    assert classify_resume_refusal(CheckpointError(), None) is R.CHECKPOINT_MISMATCH
    assert (
        classify_resume_refusal(AuthorizationError(), KeyVersionState.EXPIRED)
        is R.SUBJECT_KEY_EXPIRED
    )
    assert (
        classify_resume_refusal(AuthorizationError(), KeyVersionState.UNKNOWN)
        is R.SUBJECT_KEY_UNKNOWN
    )
