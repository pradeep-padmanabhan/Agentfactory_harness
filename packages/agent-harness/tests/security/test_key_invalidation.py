"""RP-5: provider-neutral key-cache invalidation across replicas.

Messages accelerate convergence but are never trusted: missed, delayed, duplicated or forged
messages cannot make a stale or revoked key usable, and an unreachable store fails closed."""

from datetime import timedelta
from typing import Any

import pytest
from panasa_runtime_core.errors import AuthorizationError, DependencyUnavailableError
from panasa_runtime_core.testing.builders import NOW, make_ctx

from agent_harness.invalidation import (
    InvalidationOutcome,
    KeyInvalidation,
    announce_key_change,
)
from agent_harness.key_ring import KeyVersionState
from agent_harness.resume_refusal import ResumeRefusalReason, ResumeRefusedError
from agent_harness.revocation import GuaranteedAuditSink, revoke_subject_key_version
from tests.helpers import RecordingAudit, key_bytes, registry
from tests.security.test_resume import Run, _Alerts, _Outbox, _start, _world


class Bus:
    """Deterministic in-process message bus double: records, can drop or delay."""

    def __init__(self, *, fail: bool = False) -> None:
        self.sent: list[KeyInvalidation] = []
        self.fail = fail

    async def publish(self, message: KeyInvalidation) -> None:
        if self.fail:
            raise OSError("bus unavailable")
        self.sent.append(message)


class Alerts:
    def __init__(self) -> None:
        self.codes: list[str] = []

    async def raise_alert(self, code: str, attributes: dict[str, str | int]) -> None:
        self.codes.append(code)


def _message(generation: int, event_id: str = "evt-1", kind: str = "rotated") -> dict[str, Any]:
    return {
        "event_id": event_id,
        "kind": kind,
        "key_version": 1,
        "generation": generation,
        "issued_at": NOW.isoformat(),
    }


async def _replicas() -> tuple[Any, Any, Any]:
    world = _world()
    return world, await _start(world), await _start(world)


async def _bound_version(runtime: Any) -> int:
    ctx = await runtime.step_context(make_ctx(), runtime.resolve_capabilities(registry()))
    binding = ctx.subject_binder.bind(ctx.security_context, "run-x")
    return int(binding.split(":")[1][1:])


# --- message contract ------------------------------------------------------------------------


def test_messages_never_carry_key_material() -> None:
    message = KeyInvalidation.model_validate(_message(2))
    assert set(KeyInvalidation.model_fields) == {
        "event_id",
        "kind",
        "key_version",
        "generation",
        "issued_at",
    }
    for extra in ({"material": key_bytes(1).hex()}, {"key": "x"}, {"secret_arn": "arn"}):
        with pytest.raises(ValueError):
            KeyInvalidation.model_validate({**_message(2), **extra})
    assert key_bytes(1).hex() not in message.model_dump_json()


async def test_published_on_revocation_with_store_generation() -> None:
    world, runtime, _ = await _replicas()
    world.store.rotate()
    await runtime._ring.refresh()
    bus = Bus()
    await revoke_subject_key_version(
        runtime._ring,
        world.store,
        1,
        audit=GuaranteedAuditSink(RecordingAudit(), _Outbox(), _Alerts()),
        tenant_id="tenant-a",
        agent_id="agent-a",
        revoked_by="customer-admin",
        reason_code="key_compromised",
        now=NOW,
        publisher=bus,
    )
    [message] = bus.sent
    assert message.kind == "revoked" and message.key_version == 1
    assert message.generation == await world.store.generation()


async def test_publish_failure_alerts_and_never_undoes_anything() -> None:
    world, _runtime, _ = await _replicas()
    world.store.rotate()
    alerts = Alerts()
    result = await announce_key_change(
        world.store,
        Bus(fail=True),
        kind="rotated",
        key_version=1,
        event_id="e1",
        now=NOW,
        alerts=alerts,
    )
    assert result is None and alerts.codes == ["key_invalidation_publish_failed"]


# --- delivered, duplicate, delayed, forged, invalid -----------------------------------------


async def test_delivered_message_drops_cache_and_next_use_reloads() -> None:
    world, _, replica_b = await _replicas()
    listener = replica_b.key_invalidation_listener()
    world.store.rotate()
    assert listener.handle(_message(await world.store.generation())) is InvalidationOutcome.APPLIED
    assert replica_b._ring.current_version() == 0  # nothing served until reload
    assert await _bound_version(replica_b) == 2


async def test_duplicate_messages_are_ignored() -> None:
    world, _, replica_b = await _replicas()
    listener = replica_b.key_invalidation_listener()
    world.store.rotate()
    generation = await world.store.generation()
    assert listener.handle(_message(generation)) is InvalidationOutcome.APPLIED
    await replica_b._ring.refresh()
    assert listener.handle(_message(generation)) is InvalidationOutcome.DUPLICATE
    assert replica_b._ring.current_version() == 2  # duplicate did not drop the cache


async def test_delayed_message_older_than_snapshot_is_already_reflected() -> None:
    world, _, replica_b = await _replicas()
    listener = replica_b.key_invalidation_listener()
    old_generation = await world.store.generation()
    world.store.rotate()
    await replica_b._ring.refresh()
    outcome = listener.handle(_message(old_generation, event_id="late"))
    assert outcome is InvalidationOutcome.ALREADY_REFLECTED
    assert replica_b._ring.current_version() == 2


async def test_forged_message_causes_a_reload_never_trust() -> None:
    _, _, replica_b = await _replicas()
    listener = replica_b.key_invalidation_listener()
    assert listener.handle(_message(10_000, event_id="forged")) is InvalidationOutcome.APPLIED
    assert await _bound_version(replica_b) == 1  # store unchanged: same key, still valid
    assert replica_b._ring.version_state(1) is KeyVersionState.CURRENT


@pytest.mark.parametrize(
    "bad", [None, "text", {"event_id": "x"}, {**_message(2), "generation": -1}]
)
async def test_invalid_messages_are_ignored_without_error(bad: object) -> None:
    _, _, replica_b = await _replicas()
    assert replica_b.key_invalidation_listener().handle(bad) is InvalidationOutcome.INVALID
    assert replica_b._ring.current_version() == 1


# --- missed messages: the authoritative generation check still holds -------------------------


async def test_missed_rotation_message_new_runs_use_the_new_current_key() -> None:
    world, _, replica_b = await _replicas()
    world.store.rotate()  # no message delivered to B; B's snapshot is well inside its TTL
    world.clock.now += timedelta(seconds=1)
    assert await _bound_version(replica_b) == 2


async def test_missed_revocation_message_revoked_key_never_used() -> None:
    world, replica_a, replica_b = await _replicas()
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
        publisher=None,  # nothing sent
    )
    world.clock.now += timedelta(seconds=1)
    assert await _bound_version(replica_b) == 2  # new runs: never the revoked version
    with pytest.raises(AuthorizationError):
        await run.resume(replica_b, paused)  # resumes: authoritative reload
    assert "after_pause" not in run.calls


async def test_delayed_revocation_message_arrives_after_resume_was_already_refused() -> None:
    world, replica_a, replica_b = await _replicas()
    run = Run()
    paused = await run.start(replica_b)
    world.store.rotate()
    await replica_a._ring.refresh()
    bus = Bus()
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
        publisher=bus,
    )
    with pytest.raises(AuthorizationError):
        await run.resume(replica_b, paused)
    late = bus.sent[0]
    assert (
        replica_b.key_invalidation_listener().handle(late) is InvalidationOutcome.ALREADY_REFLECTED
    )


# --- secret-store outage fails closed --------------------------------------------------------


async def test_store_outage_blocks_new_runs_and_resumes() -> None:
    world, _, replica_b = await _replicas()
    run = Run()
    paused = await run.start(replica_b)
    world.store.fail_generation = True
    with pytest.raises(DependencyUnavailableError):
        await replica_b.step_context(make_ctx(), replica_b.resolve_capabilities(registry()))
    assert replica_b._ring.current_version() == 0 and replica_b._ring.key(1) is None
    with pytest.raises(ResumeRefusedError) as info:
        await run.resume(replica_b, paused)
    assert info.value.reason is ResumeRefusalReason.SUBJECT_KEY_STORE_UNAVAILABLE
    world.store.fail_generation = False
    assert await _bound_version(replica_b) == 1  # recovers once the store is back


async def test_invalidated_cache_with_store_outage_serves_nothing() -> None:
    world, _, replica_b = await _replicas()
    replica_b.key_invalidation_listener().handle(_message(99))
    world.store.fail_load = True
    with pytest.raises(DependencyUnavailableError):
        await replica_b.step_context(make_ctx(), replica_b.resolve_capabilities(registry()))
    assert replica_b._ring.key(1) is None


async def test_current_version_cannot_be_revoked_from_an_invalidated_cache() -> None:
    """An invalidated cache reports no current version; revocation must still recognise
    the authoritative current version and refuse it."""
    world, replica_a, _ = await _replicas()
    replica_a.key_invalidation_listener().handle(_message(50, event_id="drop"))
    assert replica_a._ring.current_version() == 0
    with pytest.raises(ValueError, match="rotate"):
        await revoke_subject_key_version(
            replica_a._ring,
            world.store,
            1,
            audit=GuaranteedAuditSink(RecordingAudit(), _Outbox(), _Alerts()),
            tenant_id="tenant-a",
            agent_id="agent-a",
            revoked_by="customer-admin",
            reason_code="key_compromised",
            now=NOW,
        )
    assert world.store.revocations == []
