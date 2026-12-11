"""P2-R1 SEC-F03 (D-F03-1): the Core checkpoint sealer binds every documented field, refuses
legacy and partial seals, honours rotation/revocation and never leaks key material."""

import copy
import pickle
from datetime import UTC, datetime
from typing import Any

import pytest

from panasa_runtime_core.contracts.checkpoint_integrity import (
    CheckpointIntegrityError,
    CheckpointIntegrityReason,
    HmacCheckpointSealer,
    payload_digest,
)
from panasa_runtime_core.contracts.state import Checkpoint
from panasa_runtime_core.testing.subject import TestSubjectKeyRing

PAYLOAD = b'{"sequence": 3, "data": {"messages": []}}'


def _checkpoint(**overrides: Any) -> Checkpoint:
    data: dict[str, Any] = {
        "run_id": "run-1",
        "tenant_id": "tenant-a",
        "agent_id": "agent-a",
        "agent_version": "1",
        "definition_hash": "sha256:" + "a" * 64,
        "schema_version": 1,
        "created_at": datetime(2026, 12, 10, tzinfo=UTC),
        "payload_ref": "payloads/run-1/3",
        "sequence": 3,
    }
    data.update(overrides)
    return Checkpoint.model_validate(data)


def _sealed(ring: TestSubjectKeyRing | None = None) -> tuple[HmacCheckpointSealer, Checkpoint]:
    sealer = HmacCheckpointSealer(ring or TestSubjectKeyRing())
    return sealer, sealer.seal(_checkpoint(), payload_digest(PAYLOAD))


def _reason(sealer: HmacCheckpointSealer, checkpoint: Checkpoint, payload: bytes) -> str:
    with pytest.raises(CheckpointIntegrityError) as refused:
        sealer.verify(checkpoint, payload)
    return refused.value.reason.value


def test_round_trip_verifies() -> None:
    sealer, sealed = _sealed()
    sealer.verify(sealed, PAYLOAD)
    assert sealed.payload_key_version == 1 and sealed.payload_digest == payload_digest(PAYLOAD)


def test_unsealed_checkpoint_bytes_are_unchanged() -> None:
    dumped = _checkpoint().model_dump_json()  # pre-P2R1 bytes identical
    assert not any(k in dumped for k in ("payload_digest", "payload_mac", "payload_key_version"))


@pytest.mark.parametrize(
    "field",
    [
        {"tenant_id": "tenant-b"},
        {"agent_id": "agent-b"},
        {"run_id": "run-2"},
        {"sequence": 4},
        {"payload_ref": "payloads/run-1/2"},
    ],
)
def test_every_bound_field_is_covered(field: dict[str, Any]) -> None:
    sealer, sealed = _sealed()
    assert (
        _reason(sealer, sealed.model_copy(update=field), PAYLOAD) == "checkpoint_integrity_failed"
    )


def test_modified_payload_is_refused() -> None:
    sealer, sealed = _sealed()
    assert _reason(sealer, sealed, PAYLOAD + b" ") == "checkpoint_integrity_failed"


def test_digest_replaced_with_the_forged_payloads_digest_is_refused() -> None:
    sealer, sealed = _sealed()
    forged = b'{"forged": true}'
    tampered = sealed.model_copy(update={"payload_digest": payload_digest(forged)})
    assert _reason(sealer, tampered, forged) == "checkpoint_integrity_failed"


def test_legacy_checkpoint_has_its_own_reason() -> None:
    sealer = HmacCheckpointSealer(TestSubjectKeyRing())
    assert _reason(sealer, _checkpoint(), PAYLOAD) == CheckpointIntegrityReason.UNVERIFIED_LEGACY


@pytest.mark.parametrize(
    "update",
    [
        {"payload_mac": None},
        {"payload_digest": None},
        {"payload_key_version": None},
        {"payload_key_version": 7},
    ],
)
def test_partial_or_foreign_seal_is_refused(update: dict[str, Any]) -> None:
    sealer, sealed = _sealed()
    assert (
        _reason(sealer, sealed.model_copy(update=update), PAYLOAD) == "checkpoint_integrity_failed"
    )


def test_rotation_keeps_old_seals_and_revocation_ends_them() -> None:
    ring = TestSubjectKeyRing()
    sealer, sealed = _sealed(ring)
    ring.rotate()
    sealer.verify(sealed, PAYLOAD)  # v1 retained
    assert sealer.seal(_checkpoint(), payload_digest(PAYLOAD)).payload_key_version == 2
    ring.revoke(1)
    assert _reason(sealer, sealed, PAYLOAD) == "checkpoint_integrity_failed"


def test_resealing_replaces_existing_fields() -> None:
    sealer, sealed = _sealed()
    moved = sealed.model_copy(update={"sequence": 4, "payload_ref": "payloads/run-1/4"})
    resealed = sealer.seal(moved, payload_digest(PAYLOAD))
    sealer.verify(resealed, PAYLOAD)
    assert resealed.payload_mac != sealed.payload_mac


def test_mac_key_differs_from_the_subject_binding_key() -> None:
    """Domain separation: the MAC is not an HMAC with the raw ring key."""
    import hashlib
    import hmac

    ring = TestSubjectKeyRing()
    _, sealed = _sealed(ring)
    raw_key = ring.key(1)
    assert raw_key is not None
    from panasa_runtime_core.contracts.checkpoint_integrity import _message

    unsealed = sealed.model_copy(
        update={"payload_digest": None, "payload_mac": None, "payload_key_version": None}
    )
    direct = hmac.new(raw_key, _message(unsealed, payload_digest(PAYLOAD)), hashlib.sha256)
    assert direct.hexdigest() != sealed.payload_mac


def test_sealer_protection() -> None:
    sealer = HmacCheckpointSealer(TestSubjectKeyRing())
    assert repr(sealer) == "HmacCheckpointSealer(keys=<redacted>)"
    for attempt in (lambda: pickle.dumps(sealer), lambda: copy.deepcopy(sealer)):
        with pytest.raises(TypeError):
            attempt()
    with pytest.raises(AttributeError):
        sealer._keys = None  # type: ignore[misc]


def test_unprotected_ring_is_refused() -> None:
    class Plain:
        def current_version(self) -> int:
            return 1

        def key(self, version: int) -> bytes | None:
            return b"k" * 32

        def retention_period(self) -> Any:
            return None

    with pytest.raises(TypeError):
        HmacCheckpointSealer(Plain())  # type: ignore[arg-type]
