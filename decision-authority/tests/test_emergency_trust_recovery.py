"""Emergency trust recovery drills (D16-C, 2026-11-12). Local and unwired; no customer system,
no persistent environment. Each drill plays an incident end to end and asserts the exposure
window, the fail-closed state during recovery, and the recovered state.

K-2 (operator-assertion trust, customer-signed documents):
* rollback across a workload RESTART (finding K2-F1) and the deployment version floor;
* trust-root key compromise: exposure, redeploy, the forged high version ignored, recovery;
* loss of every root key: replacement bootstrap, fail closed until a new signed document;
* operator-assertion (pa1) key compromise: removed at the next refresh;
* the trust parameter deleted: stale, fail closed, restored;
* a tampered bootstrap file at restart.

K-1 (customer approval key, activation trust):
* approval-key compromise: revoked, every decision refused (fail closed), a new checkpoint by
  a current key re-attests revocations, activations re-signed by the new key authorise."""

import base64
import hashlib
import json
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from panasa_runtime_core.config.activation import (
    ActivationRecord,
    SignatureAlgorithm,
    SignedActivationRecord,
    canonical_activation_payload,
)
from panasa_runtime_core.registry.descriptors import RuntimeEnvironment
from panasa_runtime_core.testing.builders import make_artifact

from panasa_decision_authority.activation_trust import ActivationTrust
from panasa_decision_authority.revocation_readiness import (
    ReadinessState,
    assess,
    authorised_when_ready,
)
from panasa_decision_authority.trust_distribution import (
    TrustFetcher,
    highest_signed_version,
    publish_signed,
)
from panasa_decision_authority.trust_signed import (
    RootTrust,
    SignedTrustCache,
    SignedTrustError,
)
from panasa_decision_authority.trust_v2 import MAX_STALENESS, TrustUnavailableError
from tests.test_c1_checkpoint_delivery import Approval
from tests.test_trust_distribution import NAME, FakeSSM, ReadOnly
from tests.test_trust_signed import (
    ENV,
    ISSUER,
    T0,
    TENANT,
    RootKey,
    document,
    root,
    root_bytes,
)

PROD = RuntimeEnvironment.PRODUCTION


def workload(trust: RootTrust, ssm: FakeSSM, *, floor: int = 0) -> TrustFetcher:
    """A (re)started runtime or Decision Authority: a fresh, in-memory cache."""
    cache = SignedTrustCache(ISSUER, trust, tenant_id=TENANT, environment=ENV, min_version=floor)
    return TrustFetcher(ReadOnly(ssm), NAME, ISSUER, cache=cache)


def publish(ssm: FakeSSM, trust: RootTrust, envelope: str, now: datetime = T0) -> int:
    return publish_signed(
        ssm, NAME, envelope, issuer=ISSUER, root=trust, tenant_id=TENANT, environment=ENV, now=now
    )


# --- K-2 ---------------------------------------------------------------------------------


def test_k2_f1_rollback_across_a_restart_is_closed_by_the_deployment_floor() -> None:
    signer = RootKey("root-1")
    trust = root(signer)
    ssm = FakeSSM()
    old = signer.sign(document(3))
    publish(ssm, trust, old)
    publish(ssm, trust, signer.sign(document(5)))
    running = workload(trust, ssm)
    running.start(T0)
    ssm.put(NAME, old)  # an SSM writer puts back an older GENUINE document
    running.refresh(T0)
    assert running.cache.version == 5 and running.alerts == ["version_rollback"]
    # the gap: a restarted workload has no memory of version 5
    restarted = workload(trust, ssm)
    restarted.start(T0)
    assert restarted.cache.version == 3  # accepted: why the floor exists (K2-F1)
    # the fix: the redeploy pins the floor next to the bootstrap digest
    floored = workload(trust, ssm, floor=5)
    with pytest.raises(TrustUnavailableError):
        floored.start(T0)
    assert floored.alerts == ["version_below_deployment_floor"]
    publish(ssm, trust, signer.sign(document(6)))
    floored.start(T0)
    assert floored.cache.version == 6


def test_root_key_compromise_drill() -> None:
    stolen, spare = RootKey("root-a"), RootKey("root-b")
    before = root(stolen, spare)
    ssm = FakeSSM()
    publish(ssm, before, stolen.sign(document(4)))
    victim = workload(before, ssm)
    victim.start(T0)
    # 1. exposure: the attacker holds the root key AND writes SSM
    ssm.put(NAME, stolen.sign(document(1000, kid="attacker-kid")))
    victim.refresh(T0)
    assert victim.cache.version == 1000  # accepted until the redeploy: the exposure window
    # 2. response: redeploy every workload with the compromised key removed and a floor
    after = RootTrust.from_bytes(root_bytes(spare))
    responders = workload(after, ssm, floor=5)
    with pytest.raises(TrustUnavailableError):
        responders.start(T0)  # the forged document no longer verifies: fail closed
    assert responders.alerts == ["unknown_root_key"]
    # 3. the forged 1000 cannot push the customer's next version out of reach
    assert (
        highest_signed_version(
            ssm, NAME, issuer=ISSUER, root=after, tenant_id=TENANT, environment=ENV
        )
        == 0
    )
    publish(ssm, after, spare.sign(document(5)))
    responders.start(T0)
    assert responders.cache.version == 5
    assert responders.key("attacker-kid", T0) is None and responders.key("oa-1", T0) is not None


def test_loss_of_every_root_key_needs_a_new_bootstrap(tmp_path: Path) -> None:
    lost = RootKey("root-lost")
    ssm = FakeSSM()
    publish(ssm, root(lost), lost.sign(document(7)))
    replacement = RootKey("root-new")
    raw = root_bytes(replacement)
    path = tmp_path / "trust-root.json"
    path.write_bytes(raw)
    pinned = hashlib.sha256(raw).hexdigest()  # the new digest, pinned in the redeploy
    new_trust = RootTrust.from_file(path, expected_sha256=pinned)
    restarted = workload(new_trust, ssm, floor=8)
    with pytest.raises(TrustUnavailableError):
        restarted.start(T0)  # everything signed by the lost key is refused
    publish(ssm, new_trust, replacement.sign(document(8)))
    restarted.start(T0)
    assert restarted.cache.version == 8


def test_operator_assertion_key_compromise_is_removed_at_the_next_refresh() -> None:
    signer = RootKey("root-1")
    trust = root(signer)
    ssm = FakeSSM()
    publish(ssm, trust, signer.sign(document(1, kid="oa-compromised")))
    runtime = workload(trust, ssm)
    runtime.start(T0)
    assert runtime.key("oa-compromised", T0) is not None
    publish(ssm, trust, signer.sign(document(2, kid="oa-replacement")))
    # until the next poll (at most POLL_INTERVAL) the old key is still served: K-2a's
    # registry revocation covers that window in the decision transaction
    assert runtime.key("oa-compromised", T0) is not None
    runtime.refresh(T0)
    assert runtime.key("oa-compromised", T0) is None
    assert runtime.key("oa-replacement", T0) is not None


def test_a_deleted_trust_parameter_fails_closed_after_staleness_and_recovers() -> None:
    signer = RootKey("root-1")
    trust = root(signer)
    ssm = FakeSSM()
    envelope = signer.sign(document(1))
    publish(ssm, trust, envelope)
    runtime = workload(trust, ssm)
    runtime.start(T0)
    ssm.down = True  # deleted or unreachable
    later = T0 + MAX_STALENESS - timedelta(seconds=1)
    runtime.refresh(later)
    assert runtime.key("oa-1", later) is not None  # last good, within staleness
    expired = T0 + MAX_STALENESS + timedelta(seconds=1)
    runtime.refresh(expired)
    with pytest.raises(TrustUnavailableError, match="document_stale"):
        runtime.key("oa-1", expired)
    ssm.down = False  # restored by the customer
    runtime.refresh(expired)
    assert runtime.key("oa-1", expired) is not None


def test_a_tampered_bootstrap_refuses_the_restart(tmp_path: Path) -> None:
    signer, intruder = RootKey("root-1"), RootKey("root-x")
    raw = root_bytes(signer)
    pinned = hashlib.sha256(raw).hexdigest()
    path = tmp_path / "trust-root.json"
    path.write_bytes(root_bytes(signer, intruder))  # someone adds a key on the volume
    with pytest.raises(SignedTrustError, match="bootstrap_digest_mismatch"):
        RootTrust.from_file(path, expected_sha256=pinned)


# --- K-1: customer approval-key compromise -----------------------------------------------


class ApprovalKey(Approval):
    def __init__(self, kid: str) -> None:
        super().__init__()
        self.kid = kid

    def entry(self) -> dict[str, str]:
        pem = self.key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        return {
            "key_id": self.kid,
            "algorithm": "ECDSA_P256_SHA256",
            "public_key_pem": pem.decode(),
        }

    def activation(self, artifact: Any) -> str:
        record = ActivationRecord.model_validate(
            {
                "tenant_id": artifact.tenant_id,
                "agent_id": artifact.agent_id,
                "version": artifact.version,
                "definition_hash": artifact.definition_hash,
                "environment": "production",
                "approved_by_ref": "approver",
                "approved_at": (T0 - timedelta(days=1)).isoformat(),
                "key_id": self.kid,
            }
        )
        signature = self.key.sign(canonical_activation_payload(record), ec.ECDSA(hashes.SHA256()))
        return SignedActivationRecord(
            record=record,
            algorithm=SignatureAlgorithm.ECDSA_P256_SHA256,
            signature_b64=base64.b64encode(signature).decode(),
        ).model_dump_json()


def anchors(tmp_path: Path, keys: list[ApprovalKey], revoked: list[str]) -> ActivationTrust:
    path = tmp_path / f"anchors-{len(keys)}-{len(revoked)}.json"
    path.write_text(
        json.dumps({"anchors": [k.entry() for k in keys], "revoked_key_ids": revoked}),
        encoding="utf-8",
    )
    return ActivationTrust.from_file(path)


def test_approval_key_compromise_drill(tmp_path: Path) -> None:
    from tests.test_c1_checkpoint_delivery import TENANT as C1_TENANT

    a, b = ApprovalKey("approval-a"), ApprovalKey("approval-b")
    a_tenant = C1_TENANT
    live = make_artifact(tenant_id=a_tenant, agent_id="agent-a", version=1)
    withdrawn = make_artifact(tenant_id=a_tenant, agent_id="agent-a", version=2)
    r_withdrawn = a.revocation(2)  # tenant C1, agent-a, version 2
    now = T0 + timedelta(minutes=10)
    ran_at = T0 + timedelta(minutes=5)

    def decide(trust: ActivationTrust, checkpoints: list[str], records: list[str], art: Any):  # type: ignore[no-untyped-def]
        readiness = assess(
            trust, checkpoints, [r_withdrawn], tenant=a_tenant, environment=PROD, now=now
        )
        ok, reason = authorised_when_ready(
            trust,
            readiness,
            records,
            tenant=a_tenant,
            agent="agent-a",
            version=art.version,
            definition_hash=art.definition_hash,
            environment=PROD,
            ran_at=ran_at,
        )
        return readiness.state, ok, reason

    checkpoint_a = a.checkpoint(1, T0, [r_withdrawn])
    before = anchors(tmp_path, [a], [])
    assert decide(before, [checkpoint_a], [a.activation(live)], live)[:2] == (
        ReadinessState.READY,
        True,
    )
    # 1. compromise: the customer revokes key A and adds key B (anchor file redeployed)
    during = anchors(tmp_path, [a, b], ["approval-a"])
    state, ok, reason = decide(during, [checkpoint_a], [a.activation(live)], live)
    assert (state, ok, reason) == (ReadinessState.NO_CHECKPOINT, False, "no_checkpoint")
    # 2. recovery: a checkpoint by key B re-attests the revocation A once signed
    checkpoint_b = b.checkpoint(2, T0 + timedelta(minutes=1), [r_withdrawn])
    state, ok, reason = decide(during, [checkpoint_a, checkpoint_b], [a.activation(live)], live)
    assert state is ReadinessState.READY
    assert (ok, reason) == (False, "activation_unauthorised")  # A's signature no longer counts
    assert decide(during, [checkpoint_b], [b.activation(live)], live)[1] is True  # re-signed
    # 3. the withdrawn version stays withdrawn although its revocation was signed by key A
    readiness = assess(
        during, [checkpoint_b], [r_withdrawn], tenant=a_tenant, environment=PROD, now=now
    )
    assert len(readiness.revoked) == 1
    assert decide(during, [checkpoint_b], [a.activation(withdrawn)], withdrawn)[1] is False
    # A revocation withdraws one activation RECORD (its digest), not a version: re-signing a
    # withdrawn version with key B would be a NEW approval. The runbook therefore re-signs
    # ONLY the versions that should stay valid.
    assert decide(during, [checkpoint_b], [b.activation(withdrawn)], withdrawn)[1] is True
