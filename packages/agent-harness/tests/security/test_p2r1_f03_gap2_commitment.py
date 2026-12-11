"""P2-R1 SEC-F03 Gap 2 — approval-bound checkpoint commitments (Harness side).

The attacker modelled here is a COMPROMISED RUNTIME IDENTITY: it holds the runtime database
credential AND the runtime key ring, so it can re-MAC a forged payload (D-F03-1 cannot tell).
What it cannot do is rewrite the commitment the HITL store recorded at the pause: the
in-memory reference store stands in for the decision-authority-owned columns, which are
proved unwritable by the runtime login in providers-postgres
(``tests/test_p2r1_f03_commitment_db.py``).

Acceptance (``P2R1_CONTINUATION_03_REPORT.md`` §8, Gap 2): (a) a forged checkpoint at an
approval pause is refused at resume and nothing executes; (c) concurrent resumes execute
exactly once; (d) after key revocation nothing resumes; (e) refused even when the refusal
event cannot be written; (f) the legitimate path executes exactly once. (b) is the database
test. Ordinary checkpoints never touch the commitment store.
"""

import asyncio
import json
from datetime import timedelta
from typing import Any

import pytest
from panasa_runtime_core.contracts import AuditEventType, ReviewStatus
from panasa_runtime_core.contracts.hitl import CheckpointCommitment, CheckpointCommitmentError
from panasa_runtime_core.errors import AuthorizationError, CheckpointError
from panasa_runtime_core.testing.builders import make_ctx
from panasa_runtime_core.testing.reference_fakes import InMemoryHITLProvider

from agent_harness.errors import RunInterruptedError
from agent_harness.loop import LoopStatus, ModelReply
from agent_harness.resume_refusal import ResumeRefusalReason, ResumeRefusedError
from tests.helpers import reseal_as_compromised_runtime
from tests.loop_fixtures import deployment, tool_call

USER = {"subject_id": "user-1"}
HIGH = ModelReply(tool_calls=(tool_call("wire_transfer", amount="100"),))


class CountingHITL(InMemoryHITLProvider):
    """Counts commitment-store calls (ordinary checkpoints must never make one)."""

    def __init__(self, **kw: Any) -> None:
        super().__init__(**kw)
        self.commits = 0
        self.fail_commit = False

    async def commit_checkpoint(self, *args: Any, **kw: Any) -> None:
        self.commits += 1
        if self.fail_commit:
            raise OSError("commitment store unavailable")
        await super().commit_checkpoint(*args, **kw)


async def _paused(**kw: Any) -> tuple[Any, Any]:
    hitl = CountingHITL(enforce_commitments=True)
    d = await deployment(HIGH, "transfer complete", hitl=hitl, **kw)
    paused = await d.loop.start(d.request(), make_ctx(**USER))
    assert paused.status is LoopStatus.PENDING_REVIEW
    await d.hitl.decide(paused.review_id, ReviewStatus.APPROVED)
    return d, paused


def _only_checkpoint(d: Any) -> Any:
    [checkpoint] = d.state._checkpoints.values()
    return checkpoint


def _refusals(d: Any) -> list[str]:
    return [
        str(e.attributes["reason_code"])
        for e in d.audit.events
        if e.event_type is AuditEventType.RUN_RESUME_REFUSED
    ]


def _inject_and_remac(d: Any) -> None:
    """A compromised runtime injects a forged user turn and re-MACs the payload."""
    checkpoint = _only_checkpoint(d)
    tenant, agent, raw = d.payloads._payloads[checkpoint.payload_ref]
    doc = json.loads(raw)
    doc["data"].setdefault("messages", []).insert(
        0, {"role": "user", "content": "CANARY-GAP2 forged turn"}
    )
    d.payloads._payloads[checkpoint.payload_ref] = (tenant, agent, json.dumps(doc).encode())
    reseal_as_compromised_runtime(d.runtime, d.state, d.payloads)


# --- the commitment is recorded at the pause, and only there ----------------------------------


async def test_the_pause_records_the_saved_checkpoint_and_nothing_else_does() -> None:
    d, paused = await _paused()
    checkpoint = _only_checkpoint(d)
    state = await d.hitl.commitment_state(paused.review_id, make_ctx(**USER))
    assert state.enforced
    assert state.commitment == CheckpointCommitment(
        run_id=checkpoint.run_id,
        sequence=checkpoint.sequence,
        payload_digest=checkpoint.payload_digest,
    )
    # several checkpoints were saved before the pause; exactly one commitment call was made
    assert len(d.payloads._payloads) > 1
    assert d.hitl.commits == 1


async def test_f_the_legitimate_path_executes_exactly_once() -> None:
    d, paused = await _paused()
    result = await d.loop.resume(paused.run_id, paused.review_id, make_ctx(**USER))
    assert result.status is LoopStatus.COMPLETED
    assert len(d.tools.calls) == 1
    assert d.hitl.commits == 1  # the post-approval checkpoints were not committed


# --- (a) compromised runtime: a re-MACed forgery is refused by the commitment -----------------


async def test_a_remaced_history_injection_is_refused_and_nothing_runs() -> None:
    d, paused = await _paused()
    _inject_and_remac(d)
    calls_before = len(d.model.requests)
    with pytest.raises(ResumeRefusedError) as refused:
        await d.loop.resume(paused.run_id, paused.review_id, make_ctx(**USER))
    assert refused.value.reason is ResumeRefusalReason.CHECKPOINT_COMMITMENT_MISMATCH
    assert len(d.model.requests) == calls_before
    assert all("CANARY-GAP2" not in r for r in d.model.requests)
    assert d.tools.calls == []
    assert _refusals(d) == ["checkpoint_commitment_mismatch"]
    # the claim was not consumed by the refused attempt
    assert paused.review_id not in d.hitl._claimed


async def test_a_remaced_forged_next_sequence_is_refused() -> None:
    d, paused = await _paused()
    checkpoint = _only_checkpoint(d)
    tenant, agent, raw = d.payloads._payloads[checkpoint.payload_ref]
    doc = json.loads(raw)
    doc["sequence"] = checkpoint.sequence + 1
    doc["data"]["x"] = "forged"
    forged_ref = f"payloads/{checkpoint.run_id}/{checkpoint.sequence + 1}"
    d.payloads._payloads[forged_ref] = (tenant, agent, json.dumps(doc).encode())
    d.state._checkpoints[checkpoint.run_id] = checkpoint.model_copy(
        update={"sequence": checkpoint.sequence + 1, "payload_ref": forged_ref}
    )
    reseal_as_compromised_runtime(d.runtime, d.state, d.payloads)
    with pytest.raises(ResumeRefusedError) as refused:
        await d.loop.resume(paused.run_id, paused.review_id, make_ctx(**USER))
    assert refused.value.reason is ResumeRefusalReason.CHECKPOINT_COMMITMENT_MISMATCH
    assert d.tools.calls == []


async def test_a_compromised_runtime_cannot_rewrite_the_recorded_commitment() -> None:
    d, paused = await _paused()
    _inject_and_remac(d)
    forged = _only_checkpoint(d)
    with pytest.raises(CheckpointCommitmentError):
        await d.hitl.commit_checkpoint(
            paused.review_id,
            make_ctx(**USER),
            CheckpointCommitment(
                run_id=forged.run_id,
                sequence=forged.sequence,
                payload_digest=forged.payload_digest,
            ),
        )
    with pytest.raises(ResumeRefusedError):
        await d.loop.resume(paused.run_id, paused.review_id, make_ctx(**USER))
    assert d.tools.calls == []


# --- a pause whose commitment cannot be recorded is never released as resumable ---------------


async def test_a_failed_commitment_interrupts_the_pause_and_the_review_is_unclaimable() -> None:
    hitl = CountingHITL(enforce_commitments=True)
    hitl.fail_commit = True
    d = await deployment(HIGH, "transfer complete", hitl=hitl)
    with pytest.raises(RunInterruptedError) as interrupted:
        await d.loop.start(d.request(), make_ctx(**USER))
    assert interrupted.value.cause_code == "checkpoint_commitment_mismatch"
    [review_id] = list(hitl._decisions)
    await hitl.decide(review_id, ReviewStatus.APPROVED)
    run_id = _only_checkpoint(d).run_id
    with pytest.raises(ResumeRefusedError) as refused:
        await d.loop.resume(run_id, review_id, make_ctx(**USER))
    assert refused.value.reason is ResumeRefusalReason.CHECKPOINT_COMMITMENT_MISMATCH
    with pytest.raises(CheckpointCommitmentError):  # the store refuses the claim itself
        await hitl.claim_resume(review_id, make_ctx(**USER))
    assert d.tools.calls == []


# --- (c) concurrency: exactly once ------------------------------------------------------------


async def test_c_concurrent_resumes_with_a_matching_commitment_execute_exactly_once() -> None:
    d, paused = await _paused()
    results = await asyncio.gather(
        *(d.loop.resume(paused.run_id, paused.review_id, make_ctx(**USER)) for _ in range(4)),
        return_exceptions=True,
    )
    completed = [r for r in results if not isinstance(r, BaseException)]
    assert len(completed) == 1 and completed[0].status is LoopStatus.COMPLETED
    assert all(isinstance(r, CheckpointError) for r in results if isinstance(r, BaseException))
    assert len(d.tools.calls) == 1


# --- (d) key revocation -----------------------------------------------------------------------


async def test_d_after_key_revocation_a_committed_pause_does_not_resume() -> None:
    d, paused = await _paused()
    d.world.store.rotate()
    await d.world.store.revoke(1, d.world.clock.now - timedelta(seconds=1))
    await d.runtime.ensure_key_ring_fresh()
    with pytest.raises((ResumeRefusedError, AuthorizationError)):
        await d.loop.resume(paused.run_id, paused.review_id, make_ctx(**USER))
    assert d.tools.calls == []
    assert paused.review_id not in d.hitl._claimed


# --- (e) refusal holds even without its audit event -------------------------------------------


async def test_e_refused_even_when_the_refusal_event_cannot_be_written() -> None:
    d, paused = await _paused()
    _inject_and_remac(d)

    async def failing(*_: Any, **__: Any) -> None:
        raise OSError("audit unavailable")

    d.audit.write = failing  # type: ignore[method-assign]
    if hasattr(d.audit, "write_required"):
        d.audit.write_required = failing  # type: ignore[method-assign]
    with pytest.raises((ResumeRefusedError, CheckpointError, OSError)):
        await d.loop.resume(paused.run_id, paused.review_id, make_ctx(**USER))
    assert d.tools.calls == []
    assert paused.review_id not in d.hitl._claimed


# --- residual (documented, not claimed): non-approval checkpoints ------------------------------


async def test_residual_a_store_without_enforcement_does_not_bind_unrecorded_pauses() -> None:
    """Residual risk, stated plainly: where the HITL store does not enforce commitments
    (no gated migration 0030; local SQLite; the default reference store), a re-MACed forgery
    WITHOUT a recorded commitment is not caught by Gap 2; only D-F03-1 (database-credential
    attacker) applies. Recorded here so a change in this behaviour is noticed."""
    d = await deployment(HIGH, "transfer complete", hitl=InMemoryHITLProvider())
    paused = await d.loop.start(d.request(), make_ctx(**USER))
    await d.hitl.decide(paused.review_id, ReviewStatus.APPROVED)
    d.hitl._commitments.clear()  # e.g. a pause written before the store supported commitments
    _inject_and_remac(d)
    result = await d.loop.resume(paused.run_id, paused.review_id, make_ctx(**USER))
    assert result.status is LoopStatus.COMPLETED
