"""D16-C Decision B / B-1: revocation readiness (``revocation_readiness``), enforced by the
Decision Authority since 0023.
Distinguishes forged or invalid items, missing authoritative updates, expired synchronisation
freshness, trust-key rotation and revocation, and historical work with a valid earlier
activation. Every state but ``ready`` refuses."""

import ast
import base64
import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519
from panasa_runtime_core.config.activation import SignatureAlgorithm
from panasa_runtime_core.registry.descriptors import RuntimeEnvironment
from panasa_runtime_core.testing.builders import make_artifact

import panasa_decision_authority
from panasa_decision_authority.activation_revocation import (
    SignedActivationRevocation,
    revocation_digest,
)
from panasa_decision_authority.activation_trust import ActivationTrust
from panasa_decision_authority.revocation_readiness import (
    ReadinessState,
    RevocationCheckpoint,
    SignedRevocationCheckpoint,
    assess,
    authorised_when_ready,
    canonical_checkpoint_payload,
)
from tests.world import Customer

TENANT, AGENT, VERSION = "tenant-rr", "agent-a", 7
DEFINITION = make_artifact(tenant_id=TENANT, agent_id=AGENT, version=VERSION).definition_hash
DEV = RuntimeEnvironment.DEVELOPMENT
NOW = datetime(2026, 11, 10, 12, 0, tzinfo=UTC)
APPROVED = "2026-01-01T00:00:00+00:00"


@pytest.fixture
def customer() -> Customer:
    return Customer()


def _trust(tmp_path: Path, document: dict[str, Any]) -> ActivationTrust:
    path = tmp_path / "trust.json"
    path.write_text(json.dumps(document), encoding="utf-8")
    return ActivationTrust.from_file(path)


def checkpoint(
    customer: Customer,
    revocations: list[str],
    *,
    sequence: int = 1,
    issued_at: datetime = NOW - timedelta(minutes=5),
    valid_until: datetime = NOW + timedelta(minutes=55),
    tenant: str = TENANT,
    key: ed25519.Ed25519PrivateKey | None = None,
    kid: str | None = None,
) -> str:
    c = RevocationCheckpoint.model_validate(
        {
            "tenant_id": tenant,
            "environment": "development",
            "sequence": sequence,
            "issued_at": issued_at.isoformat(),
            "valid_until": valid_until.isoformat(),
            "revocation_digests": sorted(
                revocation_digest(SignedActivationRevocation.model_validate_json(r).revocation)
                for r in revocations
            ),
            "issuer_ref": "approval-system",
            "key_id": kid or customer.kid,
        }
    )
    signature = (key or customer.key).sign(canonical_checkpoint_payload(c))
    return SignedRevocationCheckpoint(
        checkpoint=c,
        algorithm=SignatureAlgorithm.ED25519,
        signature_b64=base64.b64encode(signature).decode("ascii"),
    ).model_dump_json()


def _assess(trust: ActivationTrust, checkpoints: list[str], revocations: list[str], **kw: Any):  # type: ignore[no-untyped-def]
    return assess(
        trust,
        checkpoints,
        revocations,
        tenant=TENANT,
        environment=DEV,
        now=kw.pop("now", NOW),
        **kw,
    )


def _decide(
    trust: ActivationTrust, readiness: Any, records: list[str], ran_at: datetime
) -> tuple[bool, str | None]:
    return authorised_when_ready(
        trust,
        readiness,
        records,
        tenant=TENANT,
        agent=AGENT,
        version=VERSION,
        definition_hash=DEFINITION,
        environment=DEV,
        ran_at=ran_at,
    )


def test_a_fresh_complete_checkpoint_is_ready_and_revocations_apply(
    customer: Customer, tmp_path: Path
) -> None:
    trust = _trust(tmp_path, customer.trust_document())
    record = customer.signed(TENANT, AGENT, VERSION, DEFINITION, approved_at=APPROVED)
    assert _decide(trust, _assess(trust, [checkpoint(customer, [])], []), [record], NOW) == (
        True,
        None,
    )
    revoked = customer.revocation(record, effective_from="2026-06-01T00:00:00+00:00")
    ready = _assess(trust, [checkpoint(customer, [revoked], sequence=2)], [revoked])
    assert ready.state is ReadinessState.READY and ready.sequence == 2
    # historical work with a valid earlier activation stays decidable; later work does not
    assert _decide(trust, ready, [record], datetime(2026, 3, 1, tzinfo=UTC)) == (True, None)
    assert _decide(trust, ready, [record], NOW) == (False, "activation_unauthorised")


def test_no_checkpoint_or_only_forged_checkpoints_refuse_everything(
    customer: Customer, tmp_path: Path
) -> None:
    trust = _trust(tmp_path, customer.trust_document())
    record = customer.signed(TENANT, AGENT, VERSION, DEFINITION, approved_at=APPROVED)
    assert _decide(trust, _assess(trust, [], []), [record], NOW) == (False, "no_checkpoint")
    forged = json.loads(checkpoint(customer, []))
    forged["checkpoint"]["sequence"] = 99  # signature no longer matches
    stranger = Customer()
    other_tenant = checkpoint(customer, [], tenant="tenant-other")
    for bad in (json.dumps(forged), checkpoint(stranger, []), other_tenant, "{nope"):
        readiness = _assess(trust, [bad], [])
        assert (
            readiness.state is ReadinessState.NO_CHECKPOINT and readiness.ignored_checkpoints == 1
        )
        assert _decide(trust, readiness, [record], datetime(2026, 3, 1, tzinfo=UTC)) == (
            False,
            "no_checkpoint",
        )  # even historical work: a missing revocation could reach back


def test_a_forged_checkpoint_cannot_mask_a_real_one(customer: Customer, tmp_path: Path) -> None:
    trust = _trust(tmp_path, customer.trust_document())
    real = checkpoint(customer, [])
    forged = json.loads(checkpoint(customer, [], sequence=5))
    forged["signature_b64"] = json.loads(real)["signature_b64"]
    readiness = _assess(trust, [real, json.dumps(forged)], [])
    assert readiness.state is ReadinessState.READY and readiness.sequence == 1


def test_a_missing_authoritative_update_is_incomplete(customer: Customer, tmp_path: Path) -> None:
    trust = _trust(tmp_path, customer.trust_document())
    record = customer.signed(TENANT, AGENT, VERSION, DEFINITION, approved_at=APPROVED)
    revoked = customer.revocation(record, effective_from=APPROVED)
    readiness = _assess(trust, [checkpoint(customer, [revoked])], [])  # not delivered
    assert readiness.state is ReadinessState.INCOMPLETE and len(readiness.missing_revocations) == 1
    assert _decide(trust, readiness, [record], NOW) == (False, "revocation_state_incomplete")


@pytest.mark.parametrize(
    "issued, valid, now",
    [
        (NOW - timedelta(minutes=61), NOW - timedelta(minutes=2), NOW),  # older than max_age
        (NOW - timedelta(minutes=30), NOW - timedelta(minutes=1), NOW),  # past valid_until
        (NOW + timedelta(minutes=10), NOW + timedelta(minutes=50), NOW),  # from the future
    ],
)
def test_expired_synchronisation_freshness_is_stale(
    customer: Customer, tmp_path: Path, issued: datetime, valid: datetime, now: datetime
) -> None:
    trust = _trust(tmp_path, customer.trust_document())
    record = customer.signed(TENANT, AGENT, VERSION, DEFINITION, approved_at=APPROVED)
    readiness = _assess(
        trust, [checkpoint(customer, [], issued_at=issued, valid_until=valid)], [], now=now
    )
    assert readiness.state is ReadinessState.STALE
    assert _decide(trust, readiness, [record], NOW) == (False, "revocation_state_stale")


def test_the_highest_sequence_decides_and_a_conflict_refuses(
    customer: Customer, tmp_path: Path
) -> None:
    trust = _trust(tmp_path, customer.trust_document())
    record = customer.signed(TENANT, AGENT, VERSION, DEFINITION, approved_at=APPROVED)
    revoked = customer.revocation(record, effective_from=APPROVED)
    old_fresh = checkpoint(customer, [], sequence=1)
    new = checkpoint(customer, [revoked], sequence=2)
    # an older checkpoint without the revocation cannot be replayed to hide it
    assert _assess(trust, [old_fresh, new], []).state is ReadinessState.INCOMPLETE
    assert _decide(trust, _assess(trust, [old_fresh, new], [revoked]), [record], NOW)[0] is False
    conflicting = checkpoint(customer, [], sequence=2, issued_at=NOW - timedelta(minutes=1))
    assert _assess(trust, [new, conflicting], [revoked]).state is ReadinessState.CONFLICT


def test_key_rotation_keeps_attested_revocations_and_retires_old_checkpoints(
    customer: Customer, tmp_path: Path
) -> None:
    """A revocation signed by key K1 stays in force after K1 is retired, because the current
    checkpoint (signed by K2) lists it. A checkpoint signed only by retired K1 counts as none."""
    rotated = Customer()  # its key becomes the customer's new key K2
    record = rotated.signed(TENANT, AGENT, VERSION, DEFINITION, approved_at=APPROVED)
    revoked_by_k1 = customer.revocation(record, effective_from=APPROVED)
    after_rotation = {
        "anchors": rotated.trust_document()["anchors"][:1],  # K1 (customer.kid) removed
        "revoked_key_ids": [customer.kid],
    }
    trust = _trust(tmp_path, after_rotation)
    # without readiness: the K1 revocation no longer verifies, and the activation would be
    # authorised again. With readiness: the K2 checkpoint re-attests it.
    from panasa_decision_authority.activation_trust import authorised

    live_rule = authorised(  # the rule the service enforces today (no readiness): GAP
        trust,
        [record],
        tenant=TENANT,
        agent=AGENT,
        version=VERSION,
        definition_hash=DEFINITION,
        environment=DEV,
        ran_at=NOW,
        stored_revocations=[revoked_by_k1],
    )
    assert live_rule is True  # documented residual risk until readiness is approved
    ready = _assess(trust, [checkpoint(rotated, [revoked_by_k1])], [revoked_by_k1])
    assert ready.state is ReadinessState.READY
    assert _decide(trust, ready, [record], NOW) == (False, "activation_unauthorised")
    only_k1 = _assess(trust, [checkpoint(customer, [revoked_by_k1])], [revoked_by_k1])
    assert only_k1.state is ReadinessState.NO_CHECKPOINT


def test_newer_revocations_count_only_when_verified(customer: Customer, tmp_path: Path) -> None:
    trust = _trust(tmp_path, customer.trust_document())
    record = customer.signed(TENANT, AGENT, VERSION, DEFINITION, approved_at=APPROVED)
    newer = customer.revocation(record, effective_from=APPROVED)  # after the checkpoint
    forged = json.loads(newer)
    forged["revocation"]["reason_code"] = "tampered"
    base = [checkpoint(customer, [])]
    assert _decide(trust, _assess(trust, base, [newer]), [record], NOW)[0] is False
    assert _decide(trust, _assess(trust, base, [json.dumps(forged)]), [record], NOW)[0] is True


def test_a_validity_window_longer_than_max_age_is_invalid(
    customer: Customer, tmp_path: Path
) -> None:
    """Contract §5: valid_until - issued_at <= max_age; a longer promise is not accepted."""
    trust = _trust(tmp_path, customer.trust_document())
    long = checkpoint(
        customer, [], issued_at=NOW - timedelta(minutes=1), valid_until=NOW + timedelta(hours=3)
    )
    readiness = _assess(trust, [long], [])
    assert readiness.state is ReadinessState.NO_CHECKPOINT and readiness.ignored_checkpoints == 1


def test_readiness_is_enforced_by_the_service() -> None:
    """B-1: the Decision Authority's decision path imports and applies it."""
    package = Path(panasa_decision_authority.__file__).parent
    tree = ast.parse((package / "app.py").read_text(encoding="utf-8"))
    imported = {n.module or "" for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
    assert "panasa_decision_authority.revocation_readiness" in imported
