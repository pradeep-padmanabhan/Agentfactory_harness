"""D16F F7-D3 / F7.1 (AR-1124-5, AR-1124-9): the revocation LEDGER verifier.

Covers: revoke-only entries; the separate revocation authority (F71-D2) and historical
verification across key rotation; whole-ledger integrity (incomplete listings, unexpected
objects, logical replacement, delete markers, gaps, regression, missing or changed entries,
chain, cumulative, sequence); bounded start-up reconstruction from checkpoints; document expiry
versus connectivity freshness (F71-D3) incl. frozen documents, failed polling, clock skew and
recovery; restart and replica consistency; activation-level revocation (F71-D4); and
enforcement at new runs, checkpoint resumes, sensitive tool calls and in-progress runs."""

import base64
import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from panasa_runtime_core.config import SignatureAlgorithm, activation_digest
from panasa_runtime_core.contracts import ReviewStatus
from panasa_runtime_core.testing.builders import make_ctx

from agent_harness.errors import ActivationRefusedError, TrustAnchorError
from agent_harness.loop import LoopStatus, ModelReply
from agent_harness.resume_refusal import ResumeRefusalReason, ResumeRefusedError
from agent_harness.signing import (
    USAGE_ACTIVATION,
    USAGE_REVOCATION,
    AsymmetricSignatureVerifier,
    TrustAnchor,
    load_trust_anchors,
)
from agent_harness.trust_revocation import (
    FORMAT,
    PROVIDER_TIMEOUT_SECONDS,
    RevocationState,
    TrustRevocationError,
    ledger_key,
    max_propagation_seconds,
    validate_limits,
)
from tests.helpers import EC_KEY_ID, ED_KEY_ID, Signer
from tests.loop_fixtures import Deployment, ScriptedModel, tool_call

ED = SignatureAlgorithm.ED25519
EC = SignatureAlgorithm.ECDSA_P256_SHA256
TENANT = "tenant-a"
USER = {"subject_id": "user-1"}
NOW = datetime(2026, 11, 24, 12, 0, tzinfo=UTC)


def _iso(when: datetime) -> str:
    return when.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def split_verifier(
    signer: Signer, *, retired_at: datetime | None = None
) -> AsymmetricSignatureVerifier:
    """F71-D2: the activation key (ED) and the revocation key (EC) are separate authorities."""
    return AsymmetricSignatureVerifier(
        [
            TrustAnchor(ED_KEY_ID, ED, signer.public_pem(ED), [USAGE_ACTIVATION]),
            TrustAnchor(EC_KEY_ID, EC, signer.public_pem(EC), [USAGE_REVOCATION], retired_at),
        ]
    )


@dataclass
class Obj:
    key: str
    version_count: int = 1
    delete_marker: bool = False


class Ledger:
    """The customer's ledger as the provider would report it (signing is customer-side)."""

    def __init__(self, signer: Signer, tenant: str = TENANT) -> None:
        self.signer = signer
        self.tenant = tenant
        self.bodies: dict[str, bytes] = {}
        self.payload_sha: dict[int, str] = {}
        self.fetched: list[str] = []

    def add(
        self,
        keys: list[str] | None = None,
        activations: list[str] | None = None,
        *,
        checkpoint: bool = False,
        issued: datetime = NOW - timedelta(minutes=1),
        validity: timedelta = timedelta(hours=24),
        algorithm: SignatureAlgorithm = EC,
        **over: Any,
    ) -> int:
        sequence = len(self.payload_sha) + 1
        body: dict[str, Any] = {
            "format": FORMAT,
            "tenant_id": self.tenant,
            "sequence": sequence,
            "previous_sha256": self.payload_sha.get(sequence - 1),
            "checkpoint": checkpoint,
            "issued_at": _iso(issued),
            "expires_at": _iso(issued + validity),
            "revoked_key_ids": keys or [],
            "revoked_activation_ids": activations or [],
        }
        body.update(over)
        raw = json.dumps(body).encode()
        self.put(sequence, raw, algorithm)
        self.payload_sha[sequence] = hashlib.sha256(raw).hexdigest()
        return sequence

    def put(self, sequence: int, payload: bytes, algorithm: SignatureAlgorithm = EC) -> None:
        if algorithm is ED:
            signature, key_id = self.signer.ed.sign(payload), ED_KEY_ID
        else:
            signature, key_id = self.signer.ec.sign(payload, ec.ECDSA(hashes.SHA256())), EC_KEY_ID
        self.bodies[ledger_key(self.tenant, sequence)] = json.dumps(
            {
                "payload_b64": base64.b64encode(payload).decode(),
                "key_id": key_id,
                "algorithm": algorithm.value,
                "signature_b64": base64.b64encode(signature).decode(),
            }
        ).encode()

    def listing(self) -> list[Obj]:
        return [Obj(k) for k in sorted(self.bodies)]

    async def fetch(self, keys: list[str]) -> Mapping[str, bytes]:
        self.fetched.extend(keys)
        return {k: self.bodies[k] for k in keys if k in self.bodies}


class Clock:
    def __init__(self) -> None:
        self.mono = 1000.0
        self.wall = NOW

    def monotonic(self) -> float:
        return self.mono

    def now(self) -> datetime:
        return self.wall

    def advance(self, seconds: float) -> None:
        self.mono += seconds
        self.wall += timedelta(seconds=seconds)


def state(clock: Clock | None = None, **kw: Any) -> tuple[RevocationState, Clock]:
    c = clock or Clock()
    return RevocationState(TENANT, monotonic=c.monotonic, now=c.now, **kw), c


async def apply(
    s: RevocationState, ledger: Ledger, v: AsymmetricSignatureVerifier, **kw: Any
) -> str:
    objects = kw.pop("objects", None)
    if objects is None:
        objects = ledger.listing()
    return await s.reconcile(objects, kw.pop("complete", True), ledger.fetch, v)


async def refused(
    s: RevocationState, ledger: Ledger, v: AsymmetricSignatureVerifier, **kw: Any
) -> str:
    with pytest.raises(TrustRevocationError) as info:
        await apply(s, ledger, v, **kw)
    return info.value.reason


# --- basic application, revoke-only ------------------------------------------------------


async def test_a_verified_ledger_revokes_keys_and_activations_and_makes_the_host_fresh() -> None:
    signer = Signer()
    v, ledger, (s, _) = split_verifier(signer), Ledger(signer), state()
    assert s.stale and s.denial("x") == "trust_revocation_stale"
    ledger.add(["compromised"], ["act-1"])
    assert await apply(s, ledger, v) == "applied"
    assert not s.stale and s.sequence == 1
    assert s.denial("compromised") == "trust_key_revoked" and s.denial(ED_KEY_ID) is None
    assert s.activation_denial("act-1") == "trust_activation_revoked"
    assert s.activation_denial("act-2") is None


async def test_an_entry_can_never_add_trust() -> None:
    signer = Signer()
    v, ledger, (s, _) = split_verifier(signer), Ledger(signer), state()
    ledger.add(anchors=[{"key_id": "attacker"}])
    assert await refused(s, ledger, v) == "revocation_payload_malformed"
    assert not v.bind_revocations(s).trusts("attacker", EC)


# --- F71-D2: separate authorities, historical verification -----------------------------


async def test_the_activation_key_cannot_sign_ledger_entries() -> None:
    signer = Signer()
    v, ledger, (s, _) = split_verifier(signer), Ledger(signer), state()
    ledger.add(algorithm=ED)  # signed by the ACTIVATION key
    assert await refused(s, ledger, v) == "revocation_signature_invalid"


def test_the_revocation_key_never_grants_activation() -> None:
    v = split_verifier(Signer())
    assert v.trusts(ED_KEY_ID, ED) and not v.trusts(EC_KEY_ID, EC)
    assert v.usage_summary() == {
        "activation": [ED_KEY_ID],
        "revocation": [EC_KEY_ID],
        "combined": [],
    }


def test_a_legacy_anchor_document_is_combined_usage_and_bad_usage_is_refused() -> None:
    pem = Signer().public_pem(EC).decode()
    entry = {"key_id": "k", "algorithm": EC.value, "public_key_pem": pem}
    v = load_trust_anchors(json.dumps({"anchors": [entry]}).encode())
    assert v.usage_summary()["combined"] == ["k"]
    with pytest.raises(TrustAnchorError, match="invalid_usage"):
        load_trust_anchors(json.dumps({"anchors": [{**entry, "usage": ["sign"]}]}).encode())
    with pytest.raises(TrustAnchorError, match="invalid_retired_at"):
        load_trust_anchors(json.dumps({"anchors": [{**entry, "retired_at": "2026"}]}).encode())


async def test_a_retired_revocation_key_verifies_only_historical_entries() -> None:
    signer = Signer()
    retired = NOW - timedelta(minutes=30)
    v, ledger, (s, _) = split_verifier(signer, retired_at=retired), Ledger(signer), state()
    ledger.add([], issued=NOW - timedelta(hours=2), checkpoint=True)  # before retirement
    assert await apply(s, ledger, v) == "applied"
    ledger.add(["k2"], issued=NOW - timedelta(minutes=1))  # after retirement
    assert await refused(s, ledger, v) == "revocation_signature_invalid"
    assert s.revoked == frozenset()  # nothing applied from the refused entry


async def test_a_key_revoked_earlier_cannot_sign_later_entries_but_may_revoke_itself() -> None:
    signer = Signer()
    v, ledger, (s, _) = split_verifier(signer), Ledger(signer), state()
    ledger.add([EC_KEY_ID])  # the revocation key revokes itself (compromise response)
    assert await apply(s, ledger, v) == "applied"
    ledger.add([EC_KEY_ID, "other"])  # ...and can sign nothing after that
    assert await refused(s, ledger, v) == "revocation_signature_invalid"
    s2, _ = state()  # a restarted host refuses the same chain: fail closed until recovery
    assert await refused(s2, ledger, v) == "revocation_signature_invalid"


async def test_a_compromised_activation_key_is_revoked_by_the_revocation_authority() -> None:
    signer = Signer()
    v, ledger, (s, _) = split_verifier(signer), Ledger(signer), state()
    ledger.add([ED_KEY_ID])  # the only ACTIVATION key is compromised
    await apply(s, ledger, v)
    bound = v.bind_revocations(s)
    assert not bound.trusts(ED_KEY_ID, ED)  # no activation can be trusted until rotation


# --- F71-D1: whole-ledger integrity -------------------------------------------------------


@pytest.mark.parametrize(
    ("mutate", "reason"),
    [
        (lambda objs: (objs, False), "ledger_listing_incomplete"),
        (
            lambda objs: ([*objs, Obj(f"revocations/{TENANT}/notes.txt")], True),
            "ledger_unexpected_object",
        ),
        (
            lambda objs: ([*objs, Obj("revocations/tenant-b/0000000003.json")], True),
            "ledger_unexpected_object",
        ),
        (
            lambda objs: ([Obj(objs[0].key, version_count=2), *objs[1:]], True),
            "ledger_object_replaced",
        ),
        (
            lambda objs: ([*objs[:-1], Obj(objs[-1].key, delete_marker=True)], True),
            "ledger_object_replaced",
        ),
        (lambda objs: ([], True), "ledger_empty"),
        (lambda objs: ([objs[0], objs[2]], True), "ledger_gap"),
    ],
)
async def test_listing_integrity_failures_fail_closed(mutate: Any, reason: str) -> None:
    signer = Signer()
    v, ledger, (s, _) = split_verifier(signer), Ledger(signer), state()
    for _ in range(3):
        ledger.add()
    objects, complete = mutate(ledger.listing())
    assert await refused(s, ledger, v, objects=objects, complete=complete) == reason
    assert s.stale and s.failures == 1


async def test_regression_and_changed_entries_are_detected() -> None:
    signer = Signer()
    v, ledger, (s, _) = split_verifier(signer), Ledger(signer), state()
    ledger.add(["k1"])
    ledger.add(["k1"])
    assert await apply(s, ledger, v) == "applied"
    assert await refused(s, ledger, v, objects=ledger.listing()[:1]) == "ledger_regressed"
    original = ledger.bodies[ledger_key(TENANT, 2)]
    ledger.put(2, json.dumps({"tampered": True}).encode())  # same key, different content
    assert await refused(s, ledger, v) == "ledger_entry_changed"
    ledger.bodies[ledger_key(TENANT, 2)] = original
    assert await apply(s, ledger, v) == "unchanged"
    assert s.revoked == {"k1"}


async def test_chain_cumulative_and_sequence_rules() -> None:
    signer = Signer()
    v = split_verifier(signer)
    early, late = NOW - timedelta(minutes=5), NOW - timedelta(hours=1)
    cases = [
        (
            lambda lg: (lg.add(["k1"]), lg.add(["k1"], previous_sha256="0" * 64)),
            "ledger_chain_broken",
        ),
        (lambda lg: (lg.add(["k1"]), lg.add([])), "revocation_not_cumulative"),
        (lambda lg: (lg.add([], ["a1"]), lg.add([], [])), "revocation_not_cumulative"),
        (lambda lg: (lg.add([]), lg.add([], sequence=5)), "ledger_sequence_mismatch"),
        (
            lambda lg: (lg.add([], issued=early), lg.add([], issued=late)),
            "revocation_issued_at_regressed",
        ),
    ]
    for build, reason in cases:
        ledger, (s, _) = Ledger(signer), state()
        build(ledger)
        assert await refused(s, ledger, v) == reason, reason


@pytest.mark.parametrize(
    ("over", "reason"),
    [
        ({"tenant_id": "tenant-b"}, "revocation_tenant_mismatch"),
        ({"format": "panasa.trust-revocations/v1"}, "revocation_format_unsupported"),
        ({"previous_sha256": "0" * 64}, "revocation_previous_invalid"),
        ({"checkpoint": "yes"}, "revocation_payload_malformed"),
        ({"revoked_key_ids": [""]}, "revocation_ids_invalid"),
    ],
)
async def test_entry_field_rules(over: dict[str, Any], reason: str) -> None:
    signer = Signer()
    v, ledger, (s, _) = split_verifier(signer), Ledger(signer), state()
    ledger.add(**over)
    assert await refused(s, ledger, v) == reason


async def test_validity_and_clock_skew_rules() -> None:
    signer = Signer()
    v = split_verifier(signer)
    for kwargs, reason in (
        ({"validity": timedelta(hours=25)}, "revocation_validity_invalid"),
        ({"validity": timedelta(0)}, "revocation_validity_invalid"),
        ({"issued": NOW + timedelta(minutes=10)}, "revocation_issued_in_future"),
    ):
        ledger, (s, _) = Ledger(signer), state()
        ledger.add(**kwargs)
        assert await refused(s, ledger, v) == reason
    ledger, (s, _) = Ledger(signer), state()
    ledger.add(issued=NOW + timedelta(minutes=4))  # within the 5-minute skew
    assert await apply(s, ledger, v) == "applied"


async def test_the_floor_is_enforced() -> None:
    signer = Signer()
    v, ledger, (s, _) = split_verifier(signer), Ledger(signer), state(min_sequence=3)
    ledger.add()
    ledger.add()
    assert await refused(s, ledger, v) == "ledger_below_floor"


# --- bounded reconstruction, restarts, replicas ---------------------------------------------


async def test_startup_reconstructs_from_the_latest_checkpoint_within_the_interval() -> None:
    signer = Signer()
    v, ledger = split_verifier(signer), Ledger(signer)
    ledger.add(["k1"], checkpoint=True)
    for _ in range(10):
        ledger.add(["k1"])
    ledger.add(["k1"], checkpoint=True)  # sequence 12
    for _ in range(4):
        ledger.add(["k1"])
    ledger.add(["k1", "k16"])  # sequence 17
    s, _ = state(checkpoint_interval=10)
    assert await apply(s, ledger, v) == "applied"
    assert s.sequence == 17 and s.revoked == {"k1", "k16"}
    assert len(ledger.fetched) <= 11  # bounded: at most interval + 1 entries read


async def test_without_a_checkpoint_in_the_window_startup_fails_closed() -> None:
    signer = Signer()
    v, ledger = split_verifier(signer), Ledger(signer)
    ledger.add(checkpoint=True)
    for _ in range(12):
        ledger.add()
    s, _ = state(checkpoint_interval=10)
    assert await refused(s, ledger, v) == "ledger_checkpoint_missing"


async def test_restarts_and_replicas_reach_the_same_state() -> None:
    signer = Signer()
    v, ledger = split_verifier(signer), Ledger(signer)
    ledger.add(["k1"], ["a1"])
    ledger.add(["k1", "k2"], ["a1"])
    replicas = [state()[0] for _ in range(3)]
    for r in replicas:
        await apply(r, ledger, v)
    assert {(r.revoked, r.revoked_activations, r.sequence) for r in replicas} == {
        (frozenset({"k1", "k2"}), frozenset({"a1"}), 2)
    }


async def test_a_new_entry_is_applied_incrementally_by_a_running_host() -> None:
    signer = Signer()
    v, ledger, (s, _) = split_verifier(signer), Ledger(signer), state()
    ledger.add(["k1"])
    await apply(s, ledger, v)
    ledger.fetched.clear()
    ledger.add(["k1", "k2"])
    assert await apply(s, ledger, v) == "applied"
    assert set(ledger.fetched) == {ledger_key(TENANT, 1), ledger_key(TENANT, 2)}
    assert s.revoked == {"k1", "k2"}


# --- F71-D3: two freshness clocks -----------------------------------------------------------


async def test_rereading_a_frozen_document_never_extends_its_validity() -> None:
    signer = Signer()
    v, ledger, (s, clock) = split_verifier(signer), Ledger(signer), state()
    ledger.add(validity=timedelta(hours=1))
    await apply(s, ledger, v)
    for _ in range(10):  # successful polls of the SAME entry for 70 minutes
        clock.advance(7 * 60)
        assert await apply(s, ledger, v) == "unchanged"
    assert not s.connectivity_stale and s.document_expired and s.stale
    assert s.denial(ED_KEY_ID) == "trust_revocation_expired"
    ledger.add(validity=timedelta(hours=1), issued=clock.wall)  # a heartbeat restores trust
    assert await apply(s, ledger, v) == "applied" and not s.stale


async def test_failed_polling_makes_connectivity_stale_and_never_unrevokes() -> None:
    signer = Signer()
    v, ledger, (s, clock) = split_verifier(signer), Ledger(signer), state(max_stale_seconds=900)
    ledger.add(["k1"])
    await apply(s, ledger, v)
    clock.advance(899)
    s.record_failure("ledger_unavailable")
    assert not s.stale and s.revoked == {"k1"}
    clock.advance(2)
    assert s.connectivity_stale and s.denial(ED_KEY_ID) == "trust_revocation_stale"
    assert s.denial("k1") == "trust_key_revoked"
    assert await apply(s, ledger, v) == "unchanged" and not s.stale  # recovery


def test_limits_and_propagation_bound() -> None:
    assert validate_limits(60, 900) == []
    assert validate_limits(29, 900) == ["trust_revocation_poll_seconds_out_of_bounds"]
    assert validate_limits(300, 500) == ["trust_revocation_max_stale_below_two_polls"]
    assert validate_limits(60, 900, 3599) == ["trust_revocation_max_validity_seconds_out_of_bounds"]
    assert validate_limits(60, 900, 86400, 5) == ["trust_ledger_checkpoint_interval_out_of_bounds"]
    assert max_propagation_seconds(60) == 60 + PROVIDER_TIMEOUT_SECONDS
    with pytest.raises(ValueError, match="min_sequence"):
        RevocationState(TENANT, min_sequence=-1)


async def test_propagation_within_one_poll_interval() -> None:
    """A published revocation is enforced at the next poll: at most one interval later."""
    signer = Signer()
    v, ledger, (s, clock) = split_verifier(signer), Ledger(signer), state()
    ledger.add([])
    await apply(s, ledger, v)
    ledger.add(["k9"], issued=clock.wall)  # published right after a poll
    clock.advance(60)  # the next poll
    await apply(s, ledger, v)
    assert s.denial("k9") == "trust_key_revoked"


def test_binding_is_one_way_and_once_only() -> None:
    signer = Signer()
    s, _ = state()
    base = split_verifier(signer)
    bound = base.bind_revocations(s)
    assert base.trusts(ED_KEY_ID, ED) and not bound.trusts(ED_KEY_ID, ED)  # stale until read
    with pytest.raises(TrustAnchorError, match="revocations_already_bound"):
        bound.bind_revocations(s)
    assert "BEGIN" not in repr(bound)


# --- enforcement points ------------------------------------------------------------------


async def _bound_deployment(
    *replies: Any,
) -> tuple[Deployment, RevocationState, Ledger, AsymmetricSignatureVerifier]:
    d = Deployment(ScriptedModel(*replies))
    signer = d.world.signer
    s, _ = state()
    s._now = lambda: datetime.now(UTC)  # the Harness clock runs in real time here
    v = split_verifier(signer)
    ledger = Ledger(signer)
    ledger.add([], issued=datetime.now(UTC) - timedelta(minutes=1))
    await apply(s, ledger, v)
    bound = v.bind_revocations(s)
    original = d.world.deps
    d.world.deps = lambda **kw: original(**{"verifier": bound, **kw})  # type: ignore[method-assign]
    await d.start_runtime()
    return d, s, ledger, v


async def _publish(
    s: RevocationState, ledger: Ledger, v: Any, keys: list[str], acts: list[str]
) -> None:
    ledger.add(keys, acts, issued=datetime.now(UTC) - timedelta(seconds=30))
    await apply(s, ledger, v)


def _refusal_reasons(d: Deployment) -> list[str]:
    return [
        e.attributes["reason_codes"]
        for e in d.world.audit.events
        if e.event_type.value == "agent.activation_refused"
    ]


async def test_new_runs_are_refused_after_the_activation_key_is_revoked() -> None:
    d, s, ledger, v = await _bound_deployment("first", "second")
    assert d.loop is not None
    await d.loop.start(d.request(), make_ctx(**USER))
    await _publish(s, ledger, v, [ED_KEY_ID], [])
    with pytest.raises(ActivationRefusedError) as info:
        await d.loop.start(d.request(), make_ctx(**USER))
    assert info.value.reasons == ("trust_key_revoked",)


async def test_an_individually_revoked_activation_is_refused_while_its_key_stays_valid() -> None:
    d, s, ledger, v = await _bound_deployment("first", "second")
    assert d.loop is not None
    record = d.world.activations.records[d.artifact.version].record
    await _publish(s, ledger, v, [], [activation_digest(record)])
    with pytest.raises(ActivationRefusedError) as info:
        await d.loop.start(d.request(), make_ctx(**USER))
    assert info.value.reasons == ("trust_activation_revoked",)
    assert v.bind_revocations(s).trusts(ED_KEY_ID, ED)  # the key itself is still trusted


async def test_new_runs_are_refused_when_trust_is_expired() -> None:
    d, s, _, _ = await _bound_deployment("first")
    assert d.loop is not None
    s._expires_at = datetime.now(UTC) - timedelta(seconds=1)  # the signed validity has lapsed
    with pytest.raises(ActivationRefusedError) as info:
        await d.loop.start(d.request(), make_ctx(**USER))
    assert info.value.reasons == ("trust_revocation_expired",)


async def test_checkpoint_resume_and_the_sensitive_tool_call_are_refused() -> None:
    d, s, ledger, v = await _bound_deployment(
        ModelReply(tool_calls=(tool_call("wire_transfer"),)), "ok"
    )
    assert d.loop is not None
    paused = await d.loop.start(d.request(), make_ctx(**USER))
    await d.hitl.decide(paused.review_id, ReviewStatus.APPROVED)
    await _publish(s, ledger, v, [ED_KEY_ID], [])
    with pytest.raises(ResumeRefusedError) as info:
        await d.loop.resume(paused.run_id, paused.review_id, make_ctx(**USER))
    assert info.value.reason is ResumeRefusalReason.ACTIVATION_INVALID
    assert d.tools.calls == [] and _refusal_reasons(d) == ["trust_key_revoked"]


def _revoke_now(s: RevocationState) -> None:
    """Test-only: an already-verified revocation lands while the model is answering
    (ScriptedModel callables are synchronous)."""
    s._revoked = s._revoked | {ED_KEY_ID}


async def test_in_progress_run_stops_at_its_next_tool_call() -> None:
    holder: dict[str, RevocationState] = {}

    def revoke_then_call(_request: Any) -> ModelReply:
        _revoke_now(holder["s"])
        return ModelReply(tool_calls=(tool_call("lookup"),))

    d, s, _, _ = await _bound_deployment(revoke_then_call)
    holder["s"] = s
    assert d.loop is not None
    result = await d.loop.start(d.request(), make_ctx(**USER))
    assert result.status is LoopStatus.FAILED and d.tools.calls == []
    assert "tool.denied" in [e.event_type.value for e in d.audit.events]
