"""D16F F7-D3 (AR-1124-5): one-way runtime revocation of customer signing keys.

Covers the document rules (revoke only, authenticated, tenant-scoped, no rollback/replay,
cumulative, fresh), staleness (missing, invalid, too old, expired), the approved limits, the
bound verifier, and enforcement at every point that re-verifies activation: new runs,
checkpoint resumes, sensitive (approval-gated) tool calls and in-progress runs."""

import base64
import json
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from panasa_runtime_core.config import SignatureAlgorithm
from panasa_runtime_core.contracts import ReviewStatus
from panasa_runtime_core.testing.builders import make_ctx

from agent_harness.errors import ActivationRefusedError, TrustAnchorError
from agent_harness.loop import LoopStatus, ModelReply
from agent_harness.resume_refusal import ResumeRefusalReason, ResumeRefusedError
from agent_harness.trust_revocation import (
    FORMAT,
    MAX_DOCUMENT_BYTES,
    RevocationState,
    TrustRevocationError,
    validate_limits,
)
from tests.helpers import EC_KEY_ID, ED_KEY_ID, Signer
from tests.loop_fixtures import Deployment, ScriptedModel, tool_call

ED = SignatureAlgorithm.ED25519
EC = SignatureAlgorithm.ECDSA_P256_SHA256
TENANT = "tenant-a"
USER = {"subject_id": "user-1"}
NOW = datetime(2026, 11, 24, 12, 0, tzinfo=UTC)


class Mono:
    def __init__(self) -> None:
        self.t = 1000.0

    def __call__(self) -> float:
        return self.t


def _iso(when: datetime) -> str:
    return when.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def payload(sequence: int, revoked: list[str], **over: Any) -> dict[str, Any]:
    body: dict[str, Any] = {
        "format": FORMAT,
        "tenant_id": TENANT,
        "sequence": sequence,
        "issued_at": _iso(NOW - timedelta(minutes=1)),
        "expires_at": None,
        "revoked_key_ids": revoked,
    }
    body.update(over)
    return body


def envelope(
    signer: Signer,
    body: Any,
    algorithm: SignatureAlgorithm = EC,
    alg_field: str | None = None,
    **over: Any,
) -> bytes:
    raw = body if isinstance(body, bytes) else json.dumps(body).encode()
    if algorithm is ED:
        signature, key_id = signer.ed.sign(raw), ED_KEY_ID
    else:
        signature, key_id = signer.ec.sign(raw, ec.ECDSA(hashes.SHA256())), EC_KEY_ID
    doc: dict[str, Any] = {
        "payload_b64": base64.b64encode(raw).decode(),
        "key_id": key_id,
        "algorithm": algorithm.value,
        "signature_b64": base64.b64encode(signature).decode(),
    }
    doc.update(over)
    if alg_field is not None:
        doc["algorithm"] = alg_field
    return json.dumps(doc).encode()


def state(**kw: Any) -> tuple[RevocationState, Mono]:
    mono = Mono()
    s = RevocationState(TENANT, monotonic=mono, now=lambda: NOW, **kw)
    return s, mono


# --- document rules ---------------------------------------------------------------------


async def test_a_valid_document_revokes_and_makes_the_host_fresh() -> None:
    signer, (s, _) = Signer(), state()
    assert s.stale and s.denial("any") == "trust_revocation_stale"
    assert await s.apply(envelope(signer, payload(1, [ED_KEY_ID])), signer.verifier()) == "applied"
    assert not s.stale and s.revoked == {ED_KEY_ID} and s.sequence == 1
    assert s.denial(ED_KEY_ID) == "trust_key_revoked" and s.denial(EC_KEY_ID) is None


async def test_a_document_can_never_add_trust() -> None:
    """There is no field for anchors or algorithms: such a document is refused, and a key
    unknown to the pinned anchors stays untrusted whatever the document says."""
    signer, (s, _) = Signer(), state()
    with_anchor = {**payload(1, []), "anchors": [{"key_id": "attacker"}]}
    with pytest.raises(TrustRevocationError, match="revocation_payload_malformed"):
        await s.apply(envelope(signer, with_anchor), signer.verifier())
    await s.apply(envelope(signer, payload(1, [])), signer.verifier())
    bound = signer.verifier().bind_revocations(s)
    assert not bound.trusts("attacker", EC)
    assert bound.key_algorithms() == {ED_KEY_ID: ED, EC_KEY_ID: EC}


@pytest.mark.parametrize(
    ("make", "reason"),
    [
        (
            lambda sg: envelope(sg, payload(1, []), signature_b64="AAAA"),
            "revocation_signature_invalid",
        ),
        (lambda sg: envelope(sg, payload(1, []), key_id="unknown"), "revocation_signature_invalid"),
        (lambda sg: envelope(sg, payload(1, []), alg_field="RSA"), "revocation_algorithm_unknown"),
        (lambda sg: envelope(sg, payload(1, []), extra=1), "revocation_document_malformed"),
        (lambda sg: b"{not json", "revocation_document_malformed"),
        (lambda sg: b"x" * (MAX_DOCUMENT_BYTES + 1), "revocation_document_too_large"),
        (lambda sg: envelope(sg, b"not json"), "revocation_payload_malformed"),
        (lambda sg: envelope(sg, payload(1, [], format="v0")), "revocation_format_unsupported"),
        (lambda sg: envelope(sg, payload(-1, [])), "revocation_sequence_invalid"),
        (lambda sg: envelope(sg, payload(True, [])), "revocation_sequence_invalid"),
        (lambda sg: envelope(sg, payload(1, [""])), "revocation_key_ids_invalid"),
        (lambda sg: envelope(sg, payload(1, "k")), "revocation_key_ids_invalid"),
        (
            lambda sg: envelope(sg, payload(1, [], issued_at="2026-11-24")),
            "revocation_issued_at_invalid",
        ),
        (
            lambda sg: envelope(sg, payload(1, [], tenant_id="tenant-b")),
            "revocation_tenant_mismatch",
        ),
        (
            lambda sg: envelope(sg, payload(1, [], issued_at=_iso(NOW + timedelta(hours=1)))),
            "revocation_issued_in_future",
        ),
        (
            lambda sg: envelope(sg, payload(1, [], expires_at=_iso(NOW - timedelta(seconds=1)))),
            "revocation_document_expired",
        ),
    ],
)
async def test_invalid_documents_are_refused_and_counted(make: Any, reason: str) -> None:
    signer, (s, _) = Signer(), state()
    with pytest.raises(TrustRevocationError) as refused:
        await s.apply(make(signer), signer.verifier())
    assert refused.value.reason == reason
    assert s.failures == 1 and s.last_failure == reason and s.stale  # never made fresh


async def test_rollback_replay_and_non_cumulative_documents_are_refused() -> None:
    signer, (s, _) = Signer(), state()
    v = signer.verifier()
    await s.apply(envelope(signer, payload(5, [ED_KEY_ID])), v)
    for doc, reason in (
        (payload(4, [ED_KEY_ID]), "revocation_sequence_rollback"),  # older document
        (payload(5, [ED_KEY_ID, "other"]), "revocation_sequence_reused"),  # same seq, new body
        (payload(6, []), "revocation_not_cumulative"),  # drops a revoked key
        (
            payload(6, [ED_KEY_ID], issued_at=_iso(NOW - timedelta(hours=2))),
            "revocation_issued_at_regressed",
        ),
    ):
        with pytest.raises(TrustRevocationError, match=reason):
            await s.apply(envelope(signer, doc), v)
    assert s.revoked == {ED_KEY_ID} and s.sequence == 5  # nothing was reversed
    # the very same document again is accepted as "unchanged" (refreshes freshness only)
    assert await s.apply(envelope(signer, payload(5, [ED_KEY_ID])), v) == "unchanged"


async def test_the_deployer_pinned_floor_survives_a_restart() -> None:
    """After a restart the in-memory set is gone; an older document (lower sequence than the
    pinned floor) is refused, so restoring an old secret version cannot un-revoke."""
    signer, (s, _) = Signer(), state(min_sequence=7)
    with pytest.raises(TrustRevocationError, match="revocation_sequence_below_floor"):
        await s.apply(envelope(signer, payload(6, [])), signer.verifier())
    assert s.stale
    assert await s.apply(envelope(signer, payload(7, [ED_KEY_ID])), signer.verifier()) == "applied"


async def test_a_revoked_key_cannot_sign_further_documents_but_may_revoke_itself() -> None:
    signer, (s, _) = Signer(), state()
    v = signer.verifier()
    assert await s.apply(envelope(signer, payload(1, [EC_KEY_ID]), EC), v) == "applied"
    bound = v.bind_revocations(s)
    with pytest.raises(TrustRevocationError, match="revocation_signature_invalid"):
        await s.apply(envelope(signer, payload(2, [EC_KEY_ID, ED_KEY_ID]), EC), bound)
    assert await s.apply(envelope(signer, payload(2, [EC_KEY_ID]), ED), bound) == "applied"


# --- staleness and limits ---------------------------------------------------------------


async def test_failures_never_unrevoke_and_staleness_fails_closed_then_recovers() -> None:
    signer, (s, mono) = Signer(), state(max_stale_seconds=900)
    v = signer.verifier()
    await s.apply(envelope(signer, payload(1, [ED_KEY_ID])), v)
    s.record_failure("revocation_source_unavailable")
    mono.t += 899
    assert not s.stale and s.revoked == {ED_KEY_ID}
    mono.t += 2  # 901 s since the last successful application
    assert s.stale and s.denial(EC_KEY_ID) == "trust_revocation_stale"
    assert s.denial(ED_KEY_ID) == "trust_key_revoked"  # revocation outranks staleness
    # a stale host can still authenticate a new document (staleness does not block it)
    assert await s.apply(envelope(signer, payload(2, [ED_KEY_ID])), v.bind_revocations(s))
    assert not s.stale and s.denial(EC_KEY_ID) is None


async def test_an_expiring_document_makes_the_information_stale() -> None:
    signer, clock_now = Signer(), [NOW]
    s = RevocationState(TENANT, monotonic=Mono(), now=lambda: clock_now[0])
    await s.apply(
        envelope(signer, payload(1, [], expires_at=_iso(NOW + timedelta(minutes=10)))),
        signer.verifier(),
    )
    assert not s.stale
    clock_now[0] = NOW + timedelta(minutes=10)
    assert s.stale


def test_limits_are_bounded() -> None:
    assert validate_limits(60, 900) == []
    assert validate_limits(29, 900) == ["trust_revocation_poll_seconds_out_of_bounds"]
    assert validate_limits(60, 3601) == ["trust_revocation_max_stale_seconds_out_of_bounds"]
    assert validate_limits(60, 119) == ["trust_revocation_max_stale_seconds_out_of_bounds"]
    assert validate_limits(300, 500) == ["trust_revocation_max_stale_below_two_polls"]
    with pytest.raises(ValueError, match="min_sequence"):
        RevocationState(TENANT, min_sequence=-1)


def test_binding_is_one_way_and_once_only() -> None:
    signer, (s, _) = Signer(), state()
    base = signer.verifier()
    bound = base.bind_revocations(s)
    assert base.trusts(ED_KEY_ID, ED)  # the unbound verifier is unaffected
    assert not bound.trusts(ED_KEY_ID, ED)  # stale: nothing applied yet
    assert bound.revocation_denial(ED_KEY_ID) == "trust_revocation_stale"
    with pytest.raises(TrustAnchorError, match="revocations_already_bound"):
        bound.bind_revocations(s)
    assert "BEGIN" not in repr(bound) and "runtime_revocations=True" in repr(bound)


# --- enforcement points -----------------------------------------------------------------


async def _deployment(*replies: Any) -> tuple[Deployment, RevocationState, Signer, Mono]:
    d = Deployment(ScriptedModel(*replies))
    s, mono = state()
    signer = d.world.signer
    await s.apply(envelope(signer, payload(1, [])), signer.verifier())
    bound = signer.verifier().bind_revocations(s)
    original = d.world.deps
    d.world.deps = lambda **kw: original(**{"verifier": bound, **kw})  # type: ignore[method-assign]
    await d.start_runtime()
    return d, s, signer, mono


async def _revoke_activation_key(s: RevocationState, signer: Signer, sequence: int = 2) -> None:
    await s.apply(envelope(signer, payload(sequence, [ED_KEY_ID])), signer.verifier())


async def test_new_runs_are_refused_after_the_activation_key_is_revoked() -> None:
    d, s, signer, _ = await _deployment("first", "second")
    assert d.loop is not None
    await d.loop.start(d.request(), make_ctx(**USER))
    await _revoke_activation_key(s, signer)
    with pytest.raises(ActivationRefusedError) as refused:
        await d.loop.start(d.request(), make_ctx(**USER))
    assert refused.value.reasons == ("trust_key_revoked",)
    refusals = [e for e in d.world.audit.events if e.event_type.value == "agent.activation_refused"]
    assert refusals and refusals[-1].attributes["reason_codes"] == "trust_key_revoked"


async def test_new_runs_are_refused_while_revocation_information_is_stale() -> None:
    d, _, _, mono = await _deployment("first")
    assert d.loop is not None
    mono.t += 901  # the stale bound (900 s) elapses without a successful read
    with pytest.raises(ActivationRefusedError) as refused:
        await d.loop.start(d.request(), make_ctx(**USER))
    assert refused.value.reasons == ("trust_revocation_stale",)


async def test_checkpoint_resume_and_the_sensitive_tool_call_are_refused() -> None:
    d, s, signer, _ = await _deployment(ModelReply(tool_calls=(tool_call("wire_transfer"),)), "ok")
    assert d.loop is not None
    paused = await d.loop.start(d.request(), make_ctx(**USER))
    await d.hitl.decide(paused.review_id, ReviewStatus.APPROVED)
    await _revoke_activation_key(s, signer)
    with pytest.raises(ResumeRefusedError) as refused:
        await d.loop.resume(paused.run_id, paused.review_id, make_ctx(**USER))
    assert refused.value.reason is ResumeRefusalReason.ACTIVATION_INVALID
    assert d.tools.calls == []  # the approved high-risk call never ran
    reasons = [
        e.attributes["reason_codes"]
        for e in d.world.audit.events
        if e.event_type.value == "agent.activation_refused"
    ]
    assert reasons == ["trust_key_revoked"]


async def _bound_deployment(model: Any) -> tuple[Deployment, RevocationState]:
    d = Deployment(ScriptedModel(model))
    s, _ = state()
    await s.apply(envelope(d.world.signer, payload(1, [])), d.world.signer.verifier())
    bound = d.world.signer.verifier().bind_revocations(s)
    original = d.world.deps
    d.world.deps = lambda **kw: original(**{"verifier": bound, **kw})  # type: ignore[method-assign]
    await d.start_runtime()
    return d, s


def _revoke_now(s: RevocationState) -> None:
    """Test-only: the customer's (already authenticated) revocation lands while the model is
    answering. ScriptedModel callables are synchronous, so the state is updated directly."""
    s._revoked = s._revoked | {ED_KEY_ID}


async def test_in_progress_run_stops_at_its_next_tool_call() -> None:
    """Defined behaviour: a run already admitted finishes the model step in progress; the
    activation is re-verified before EVERY tool call (RV-1), so the next tool call is
    denied and the run fails closed. No tool runs under a revoked key."""
    holder: dict[str, RevocationState] = {}

    def revoke_then_call(_request: Any) -> ModelReply:
        _revoke_now(holder["s"])
        return ModelReply(tool_calls=(tool_call("lookup"),))

    d, s = await _bound_deployment(revoke_then_call)
    holder["s"] = s
    assert d.loop is not None
    result = await d.loop.start(d.request(), make_ctx(**USER))
    assert result.status is LoopStatus.FAILED
    assert d.tools.calls == []  # the tool call was denied before it ran
    assert "tool.denied" in [e.event_type.value for e in d.audit.events]


async def test_an_in_progress_run_without_further_tool_calls_completes() -> None:
    """The model step already in progress is not interrupted; no NEW run is admitted."""
    holder: dict[str, RevocationState] = {}

    def revoke_then_answer(_request: Any) -> ModelReply:
        _revoke_now(holder["s"])
        return ModelReply(text="final answer")

    d, s = await _bound_deployment(revoke_then_answer)
    holder["s"] = s
    assert d.loop is not None
    result = await d.loop.start(d.request(), make_ctx(**USER))
    assert result.status is LoopStatus.COMPLETED and result.response == "final answer"
    with pytest.raises(ActivationRefusedError):
        await d.loop.start(d.request(), make_ctx(**USER))
