"""P2-R1 SEC-F03 — keyed checkpoint-payload integrity (D-F03-1) and legacy refusal (Gap 1).

The attacker modelled here is the tenant-scoped database identity: it can rewrite stored
checkpoint metadata and payload bytes (the in-memory stores stand in for the tables) but
does NOT hold the runtime key ring. Design: ``P2R1_SEC-F03_CHECKPOINT_INTEGRITY.md`` §5;
Gap 1 acceptance (a)-(e): ``P2R1_CONTINUATION_03_REPORT.md`` §8.
"""

import ast
import json
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from panasa_runtime_core.contracts import AuditEventType, ReviewStatus
from panasa_runtime_core.contracts.checkpoint_integrity import (
    CheckpointIntegrityError,
    CheckpointIntegrityReason,
    HmacCheckpointSealer,
    payload_digest,
)
from panasa_runtime_core.errors import AuthorizationError, CheckpointError
from panasa_runtime_core.testing.builders import make_ctx

from agent_harness.checkpoint_integrity import CheckpointIntegrityGuard
from agent_harness.loop import LoopStatus, ModelReply
from agent_harness.resume_refusal import ResumeRefusalReason, ResumeRefusedError
from tests.helpers import strip_integrity
from tests.loop_fixtures import deployment, tool_call
from tests.security.test_f7_closure_expired_pauses import _paused_standard, _settle, _stale
from tests.security.test_standard_recovery import _crashed_with_scopes, recovery

USER = {"subject_id": "user-1"}
HIGH = ModelReply(tool_calls=(tool_call("wire_transfer", amount="100"),))
SRC = Path(__file__).resolve().parents[2] / "src" / "agent_harness"


async def _paused() -> tuple[Any, Any]:
    d = await deployment(HIGH, "transfer complete")
    paused = await d.loop.start(d.request(), make_ctx(**USER))
    assert paused.status is LoopStatus.PENDING_REVIEW
    await d.hitl.decide(paused.review_id, ReviewStatus.APPROVED)
    return d, paused


def _refusals(d: Any) -> list[str]:
    return [
        str(e.attributes["reason_code"])
        for e in d.audit.events
        if e.event_type is AuditEventType.RUN_RESUME_REFUSED
    ]


def _only_checkpoint(d: Any) -> Any:
    [checkpoint] = d.state._checkpoints.values()
    return checkpoint


def _edit_payload(d: Any, ref: str, edit: Any) -> None:
    tenant, agent, raw = d.payloads._payloads[ref]
    doc = json.loads(raw)
    edit(doc)
    d.payloads._payloads[ref] = (tenant, agent, json.dumps(doc).encode())


async def _refused_resume(d: Any, paused: Any) -> ResumeRefusalReason:
    with pytest.raises((ResumeRefusedError, AuthorizationError)) as refused:
        await d.loop.resume(paused.run_id, paused.review_id, make_ctx(**USER))
    reason: ResumeRefusalReason = refused.value.reason  # type: ignore[union-attr]
    return reason


# --- sealing ------------------------------------------------------------------------------


async def test_every_saved_checkpoint_is_sealed_and_a_normal_resume_works() -> None:
    d, paused = await _paused()
    checkpoint = _only_checkpoint(d)
    raw = d.payloads._payloads[checkpoint.payload_ref][2]
    assert checkpoint.payload_digest == payload_digest(raw)
    assert checkpoint.payload_mac and checkpoint.payload_key_version == 1
    result = await d.loop.resume(paused.run_id, paused.review_id, make_ctx(**USER))
    assert result.status is LoopStatus.COMPLETED  # positive control
    assert len(d.tools.calls) == 1
    final = _only_checkpoint(d)
    assert final.payload_mac and final.payload_digest == payload_digest(
        d.payloads._payloads[final.payload_ref][2]
    )


# --- T3 and variants: database-only modification -----------------------------------------


async def test_t3_history_injection_is_refused_before_parsing() -> None:
    d, paused = await _paused()
    ref = _only_checkpoint(d).payload_ref

    def inject(doc: dict[str, Any]) -> None:
        doc["data"].setdefault("messages", []).insert(
            0, {"role": "user", "content": "CANARY-F03 forged turn"}
        )

    _edit_payload(d, ref, inject)
    calls_before = len(d.model.requests)
    assert await _refused_resume(d, paused) is ResumeRefusalReason.CHECKPOINT_INTEGRITY_FAILED
    assert len(d.model.requests) == calls_before  # 0 model calls
    assert all("CANARY-F03" not in r for r in d.model.requests)
    assert d.tools.calls == []
    assert _refusals(d) == ["checkpoint_integrity_failed"]  # mandatory refusal event


async def test_forged_new_sequence_is_refused() -> None:
    d, paused = await _paused()
    checkpoint = _only_checkpoint(d)
    tenant, agent, raw = d.payloads._payloads[checkpoint.payload_ref]
    doc = json.loads(raw)
    doc["sequence"] = checkpoint.sequence + 1
    forged_ref = f"payloads/{checkpoint.run_id}/{checkpoint.sequence + 1}"
    d.payloads._payloads[forged_ref] = (tenant, agent, json.dumps(doc).encode())
    d.state._checkpoints[checkpoint.run_id] = checkpoint.model_copy(
        update={"sequence": checkpoint.sequence + 1, "payload_ref": forged_ref}
    )  # the attacker cannot recompute the MAC; it keeps the old one
    assert await _refused_resume(d, paused) is ResumeRefusalReason.CHECKPOINT_INTEGRITY_FAILED
    assert d.tools.calls == []


async def test_replaying_an_earlier_payload_under_the_current_checkpoint_is_refused() -> None:
    d, paused = await _paused()
    checkpoint = _only_checkpoint(d)
    earlier = sorted(r for r in d.payloads._payloads if r != checkpoint.payload_ref)
    assert earlier, "the run saved more than one payload before pausing"
    d.payloads._payloads[checkpoint.payload_ref] = d.payloads._payloads[earlier[0]]
    assert await _refused_resume(d, paused) is ResumeRefusalReason.CHECKPOINT_INTEGRITY_FAILED


async def test_status_rewrite_to_running_is_refused_at_recovery_and_nothing_runs() -> None:
    d, run_id = await _crashed_with_scopes("agent:invoke")
    checkpoint = d.state._checkpoints[run_id]
    _edit_payload(d, checkpoint.payload_ref, lambda doc: doc["data"].update(injected=True))
    with pytest.raises(ResumeRefusedError) as refused:
        await d.loop.recover(run_id, recovery())
    assert refused.value.reason is ResumeRefusalReason.CHECKPOINT_INTEGRITY_FAILED
    assert d.tools.calls == []
    assert "checkpoint_integrity_failed" in _refusals(d)


async def test_an_unverifiable_payload_is_never_settled_by_the_sweep() -> None:
    d, clock, paused, committed, rec = await _paused_standard()
    clock.now += timedelta(hours=25)
    ref = _only_checkpoint(d).payload_ref
    _edit_payload(d, ref, lambda doc: doc["execution"].update(status="completed"))
    assert await _settle(d.loop, paused.run_id, rec, _stale(clock)) is None
    assert committed == []  # no final state written from a modified payload
    assert "checkpoint_integrity_failed" in _refusals(d)


# --- Gap 1: checkpoints written before D-F03-1 -------------------------------------------


async def test_gap1_a_legacy_checkpoint_is_refused_on_resume_with_a_distinct_reason() -> None:
    d, paused = await _paused()
    strip_integrity(d.state)
    reason = await _refused_resume(d, paused)
    assert reason is ResumeRefusalReason.CHECKPOINT_INTEGRITY_UNVERIFIED_LEGACY
    assert d.tools.calls == []
    assert _refusals(d) == ["checkpoint_integrity_unverified_legacy"]


async def test_gap1_a_legacy_checkpoint_is_refused_on_standard_recovery() -> None:
    d, run_id = await _crashed_with_scopes("agent:invoke")
    strip_integrity(d.state)
    with pytest.raises(ResumeRefusedError) as refused:
        await d.loop.recover(run_id, recovery())
    assert refused.value.reason is ResumeRefusalReason.CHECKPOINT_INTEGRITY_UNVERIFIED_LEGACY
    assert d.tools.calls == []


async def test_gap1_a_legacy_checkpoint_is_never_finalised_by_the_sweep() -> None:
    d, clock, paused, committed, rec = await _paused_standard()
    clock.now += timedelta(hours=25)
    strip_integrity(d.state)
    assert await _settle(d.loop, paused.run_id, rec, _stale(clock)) is None
    assert committed == []
    assert "checkpoint_integrity_unverified_legacy" in _refusals(d)


async def test_gap1_b_refused_even_when_the_refusal_event_cannot_be_written() -> None:
    d, paused = await _paused()
    strip_integrity(d.state)

    async def failing(*_: Any, **__: Any) -> None:
        raise OSError("audit unavailable")

    d.audit.write = failing  # type: ignore[method-assign]
    if hasattr(d.audit, "write_required"):
        d.audit.write_required = failing  # type: ignore[method-assign]
    with pytest.raises((ResumeRefusedError, CheckpointError, OSError)):
        await d.loop.resume(paused.run_id, paused.review_id, make_ctx(**USER))
    assert d.tools.calls == []


@pytest.mark.parametrize(
    "fields",
    [
        {"payload_mac": None, "payload_key_version": None},  # digest only
        {"payload_digest": None},  # mac + version, no digest
        {"payload_key_version": 99},  # version not on the ring
        {"payload_key_version": 0},
    ],
)
async def test_gap1_c_partial_or_foreign_integrity_fields_are_refused(
    fields: dict[str, Any],
) -> None:
    d, paused = await _paused()
    checkpoint = _only_checkpoint(d)
    d.state._checkpoints[checkpoint.run_id] = checkpoint.model_copy(update=fields)
    reason = await _refused_resume(d, paused)
    assert reason in (
        ResumeRefusalReason.CHECKPOINT_INTEGRITY_FAILED,
        ResumeRefusalReason.SUBJECT_KEY_UNKNOWN,  # version 99/0: unknown ring version
    )
    assert d.tools.calls == []


async def test_gap1_c_empty_mac_value_cannot_even_be_loaded() -> None:
    d, _ = await _paused()
    checkpoint = _only_checkpoint(d)
    with pytest.raises(ValueError):
        type(checkpoint).model_validate({**checkpoint.model_dump(mode="json"), "payload_mac": ""})


def test_gap1_d_no_harness_read_path_skips_verification() -> None:
    """Static: every payload read of the Harness goes through ``_verified_payload`` (which
    uses the guarded store), every state access through ``_state``, and the guarded payload
    store is always built with the integrity guard."""
    for name in ("execution.py", "orchestration.py"):
        tree = ast.parse((SRC / name).read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Attribute) and node.attr in ("load", "save", "finalize"):
                base = node.value
                assert not (isinstance(base, ast.Attribute) and base.attr == "state"), (
                    f"{name}:{node.lineno}: direct state provider access bypasses the guard"
                )
            if isinstance(node, ast.FunctionDef) and node.name != "_verified_payload":
                for inner in ast.walk(node):
                    if (
                        isinstance(inner, ast.Attribute)
                        and inner.attr == "get"
                        and isinstance(inner.value, ast.Attribute)
                        and inner.value.attr == "_payloads"
                    ):
                        raise AssertionError(f"{name}:{inner.lineno}: unverified payload read")
    source = (SRC / "execution.py").read_text(encoding="utf-8")
    assert "GuardedPayloadStore(payload_store, self._integrity)" in source


# --- key rotation ----------------------------------------------------------------------------


async def test_key_rotation_keeps_a_sealed_checkpoint_resumable() -> None:
    d, paused = await _paused()
    d.world.store.rotate()  # v1 retained, v2 current
    await d.runtime.ensure_key_ring_fresh()
    result = await d.loop.resume(paused.run_id, paused.review_id, make_ctx(**USER))
    assert result.status is LoopStatus.COMPLETED
    assert _only_checkpoint(d).payload_key_version == 2  # new saves use the current key


# --- guard unit behaviour --------------------------------------------------------------------


async def test_a_checkpoint_naming_a_payload_this_process_did_not_write_is_not_saved() -> None:
    d, _ = await _paused()
    guard = CheckpointIntegrityGuard(d.runtime.checkpoint_sealer)
    with pytest.raises(CheckpointError):
        guard.seal(_only_checkpoint(d))  # no recorded digest, no payload given


async def test_a_payload_read_without_its_checkpoint_is_refused() -> None:
    d, _ = await _paused()
    guard = CheckpointIntegrityGuard(d.runtime.checkpoint_sealer)
    checkpoint = _only_checkpoint(d)
    raw = d.payloads._payloads[checkpoint.payload_ref][2]
    with pytest.raises(CheckpointIntegrityError) as refused:
        guard.verify(make_ctx(), checkpoint.payload_ref, raw)
    assert refused.value.reason is CheckpointIntegrityReason.FAILED


async def test_the_sealer_cannot_be_copied_or_pickled_and_redacts_its_repr() -> None:
    import copy
    import pickle

    d, _ = await _paused()
    sealer = HmacCheckpointSealer(d.runtime._ring)
    assert "redacted" in repr(sealer) and "redacted" in repr(d.runtime.checkpoint_sealer)
    for attempt in (lambda: pickle.dumps(sealer), lambda: copy.copy(sealer)):
        with pytest.raises(TypeError):
            attempt()
