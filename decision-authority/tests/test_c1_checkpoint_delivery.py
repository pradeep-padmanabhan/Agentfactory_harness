"""C-1 signed checkpoint publication and delivery (D16-C, 2026-11-11): the approved cadence
(C1-D2: 15-minute publication, 60-minute validity, 5-minute delivery target) simulated minute
by minute against the Decision Authority's own readiness rules (``revocation_readiness``),
with ECDSA P-256 customer keys (K1-D1). Covers missing and delayed checkpoints, the complete
revocation-state commitment, and tenant/environment isolation. Pure functions: no database,
no customer system, no persistent environment."""

import base64
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from panasa_runtime_core.config.activation import SignatureAlgorithm
from panasa_runtime_core.registry.descriptors import RuntimeEnvironment

from panasa_decision_authority.activation_revocation import (
    ActivationRevocation,
    SignedActivationRevocation,
    canonical_revocation_payload,
    revocation_digest,
)
from panasa_decision_authority.activation_trust import ActivationTrust
from panasa_decision_authority.delivery import (
    CHECKPOINT_DELIVERY_TARGET,
    CHECKPOINT_PUBLISH_INTERVAL,
    CHECKPOINT_VALIDITY,
    checkpoint_cadence_defects,
)
from panasa_decision_authority.revocation_readiness import (
    DEFAULT_MAX_AGE,
    ReadinessState,
    RevocationCheckpoint,
    SignedRevocationCheckpoint,
    assess,
    canonical_checkpoint_payload,
)

TENANT = "tenant-c1"
PROD = RuntimeEnvironment.PRODUCTION
T0 = datetime(2026, 11, 11, 0, 0, tzinfo=UTC)
MINUTE = timedelta(minutes=1)


class Approval:
    """The customer approval system's signing key (in production: KMS, ECDSA P-256, DIGEST)."""

    kid = "approval-p256"

    def __init__(self) -> None:
        self.key = ec.generate_private_key(ec.SECP256R1())

    def trust(self, tmp_path: Path) -> ActivationTrust:
        pem = self.key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        path = tmp_path / "activation-trust.json"
        path.write_text(
            json.dumps(
                {
                    "anchors": [
                        {
                            "key_id": self.kid,
                            "algorithm": "ECDSA_P256_SHA256",
                            "public_key_pem": pem.decode(),
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )
        return ActivationTrust.from_file(path)

    def _sign(self, payload: bytes) -> str:
        return base64.b64encode(self.key.sign(payload, ec.ECDSA(hashes.SHA256()))).decode()

    def revocation(self, n: int, *, tenant: str = TENANT) -> str:
        r = ActivationRevocation.model_validate(
            {
                "tenant_id": tenant,
                "agent_id": "agent-a",
                "version": n,
                "environment": "production",
                "activation_digest": f"{n:064x}",
                "effective_from": T0.isoformat(),
                "revoked_by_ref": "approver",
                "revoked_at": T0.isoformat(),
                "reason_code": "withdrawn",
                "key_id": self.kid,
            }
        )
        return SignedActivationRevocation(
            revocation=r,
            algorithm=SignatureAlgorithm.ECDSA_P256_SHA256,
            signature_b64=self._sign(canonical_revocation_payload(r)),
        ).model_dump_json()

    def checkpoint(
        self,
        sequence: int,
        issued_at: datetime,
        revocations: list[str],
        *,
        tenant: str = TENANT,
        environment: str = "production",
        validity: timedelta = CHECKPOINT_VALIDITY,
    ) -> str:
        c = RevocationCheckpoint.model_validate(
            {
                "tenant_id": tenant,
                "environment": environment,
                "sequence": sequence,
                "issued_at": issued_at.isoformat(),
                "valid_until": (issued_at + validity).isoformat(),
                "revocation_digests": sorted(
                    revocation_digest(SignedActivationRevocation.model_validate_json(r).revocation)
                    for r in revocations
                ),
                "issuer_ref": "approval-system",
                "key_id": self.kid,
            }
        )
        return SignedRevocationCheckpoint(
            checkpoint=c,
            algorithm=SignatureAlgorithm.ECDSA_P256_SHA256,
            signature_b64=self._sign(canonical_checkpoint_payload(c)),
        ).model_dump_json()


def timeline(
    approval: Approval,
    trust: ActivationTrust,
    *,
    hours: int = 4,
    missed: frozenset[int] = frozenset(),
    delayed: dict[int, timedelta] | None = None,
) -> dict[int, ReadinessState]:
    """Readiness each minute. Publication ``i`` is issued at ``i * 15 min`` and becomes
    visible to the Decision Authority after the delivery target (or its own delay)."""
    delays = delayed or {}
    published = [
        (
            T0 + i * CHECKPOINT_PUBLISH_INTERVAL + delays.get(i, CHECKPOINT_DELIVERY_TARGET),
            approval.checkpoint(i + 1, T0 + i * CHECKPOINT_PUBLISH_INTERVAL, []),
        )
        for i in range(hours * 4 + 1)
        if i not in missed
    ]
    states = {}
    for minute in range(0, hours * 60):
        now = T0 + minute * MINUTE
        visible = [raw for at, raw in published if at <= now]
        states[minute] = assess(
            trust, visible, [], tenant=TENANT, environment=PROD, now=now, max_age=DEFAULT_MAX_AGE
        ).state
    return states


@pytest.fixture
def approval() -> Approval:
    return Approval()


def test_the_approved_cadence_is_consistent_with_the_decision_authority() -> None:
    assert (
        timedelta(minutes=15),
        timedelta(minutes=60),
        timedelta(minutes=5),
    ) == (CHECKPOINT_PUBLISH_INTERVAL, CHECKPOINT_VALIDITY, CHECKPOINT_DELIVERY_TARGET)
    assert CHECKPOINT_VALIDITY == DEFAULT_MAX_AGE  # the DA's default PANASA_DA_..._MAX_AGE
    assert (
        checkpoint_cadence_defects(
            publish_interval=CHECKPOINT_PUBLISH_INTERVAL,
            validity=CHECKPOINT_VALIDITY,
            max_age=DEFAULT_MAX_AGE,
            delivery_latency=CHECKPOINT_DELIVERY_TARGET,
        )
        == []
    )


def test_on_cadence_readiness_never_lapses_after_the_first_delivery(
    approval: Approval, tmp_path: Path
) -> None:
    states = timeline(approval, approval.trust(tmp_path))
    assert {states[m] for m in range(0, 5)} == {ReadinessState.NO_CHECKPOINT}  # before delivery
    assert {states[m] for m in range(5, 240)} == {ReadinessState.READY}


def test_two_missed_publications_are_tolerated(approval: Approval, tmp_path: Path) -> None:
    states = timeline(approval, approval.trust(tmp_path), missed=frozenset({4, 5}))
    assert {states[m] for m in range(5, 240)} == {ReadinessState.READY}


def test_three_missed_publications_make_readiness_stale_then_recover(
    approval: Approval, tmp_path: Path
) -> None:
    """Missing checkpoints: publication 3 (issued at 45 min) is the last before a gap of
    three; it expires at 105 min; publication 7 (issued at 105) is visible at 110."""
    states = timeline(approval, approval.trust(tmp_path), missed=frozenset({4, 5, 6}))
    stale = sorted(m for m, s in states.items() if s is ReadinessState.STALE)
    assert stale == list(range(105, 110))
    assert {states[m] for m in range(110, 240)} == {ReadinessState.READY}


def test_a_delayed_delivery_within_validity_does_not_lapse(
    approval: Approval, tmp_path: Path
) -> None:
    """Delayed checkpoints: publication 4 arrives 40 minutes late; the previous one covers it."""
    states = timeline(approval, approval.trust(tmp_path), delayed={4: timedelta(minutes=40)})
    assert {states[m] for m in range(5, 240)} == {ReadinessState.READY}


def test_a_long_outage_fails_closed_and_late_checkpoints_never_restore_readiness(
    approval: Approval, tmp_path: Path
) -> None:
    """Publications 2 to 9 (issued 30 to 135 min) are each delivered 2 hours late, after
    their own ``valid_until``: they never count. Publication 1 (issued 15) expires at 75;
    readiness stays stale until publication 10 (issued 150) arrives on time at 155."""
    delayed = {i: timedelta(hours=2) for i in range(2, 10)}
    states = timeline(approval, approval.trust(tmp_path), delayed=delayed)
    assert {states[m] for m in range(5, 75)} == {ReadinessState.READY}
    assert {states[m] for m in range(75, 155)} == {ReadinessState.STALE}
    assert {states[m] for m in range(155, 240)} == {ReadinessState.READY}


def test_the_checkpoint_commits_to_the_complete_revocation_state(
    approval: Approval, tmp_path: Path
) -> None:
    trust = approval.trust(tmp_path)
    r1, r2 = approval.revocation(1), approval.revocation(2)
    now = T0 + 10 * MINUTE
    c = approval.checkpoint(1, T0, [r1, r2])
    incomplete = assess(trust, [c], [r1], tenant=TENANT, environment=PROD, now=now)
    assert incomplete.state is ReadinessState.INCOMPLETE  # r2 withheld or not yet delivered
    assert len(incomplete.missing_revocations) == 1
    ready = assess(trust, [c], [r1, r2], tenant=TENANT, environment=PROD, now=now)
    assert ready.state is ReadinessState.READY and len(ready.revoked) == 2
    # a revocation never disappears by omission: a later checkpoint without r2 still keeps it
    later = approval.checkpoint(2, T0 + 5 * MINUTE, [r1])
    kept = assess(trust, [c, later], [r1, r2], tenant=TENANT, environment=PROD, now=now)
    assert kept.state is ReadinessState.READY and len(kept.revoked) == 2


def test_conflicting_checkpoints_for_one_sequence_refuse(
    approval: Approval, tmp_path: Path
) -> None:
    trust = approval.trust(tmp_path)
    a = approval.checkpoint(3, T0, [])
    b = approval.checkpoint(3, T0, [approval.revocation(9)])
    result = assess(trust, [a, b], [], tenant=TENANT, environment=PROD, now=T0 + MINUTE)
    assert result.state is ReadinessState.CONFLICT


@pytest.mark.parametrize("kwargs", [{"tenant": "tenant-other"}, {"environment": "development"}])
def test_another_tenants_or_environments_checkpoint_never_counts(
    approval: Approval, tmp_path: Path, kwargs: dict[str, Any]
) -> None:
    trust = approval.trust(tmp_path)
    foreign = approval.checkpoint(1, T0, [], **kwargs)
    result = assess(trust, [foreign], [], tenant=TENANT, environment=PROD, now=T0 + MINUTE)
    assert result.state is ReadinessState.NO_CHECKPOINT and result.ignored_checkpoints == 1


def test_a_checkpoint_signed_by_another_key_never_counts(
    approval: Approval, tmp_path: Path
) -> None:
    trust = approval.trust(tmp_path)
    impostor = Approval()  # same key id, another key (wrong-key rejection)
    raw = impostor.checkpoint(1, T0, [])
    result = assess(trust, [raw], [], tenant=TENANT, environment=PROD, now=T0 + MINUTE)
    assert result.state is ReadinessState.NO_CHECKPOINT and result.ignored_checkpoints == 1
