"""Keyed checkpoint-payload integrity (P2-R1 SEC-F03, decision D-F03-1).

On every checkpoint save the runtime stores, in the checkpoint METADATA (inside the same
compare-and-set as today):

    payload_digest      = sha256(payload bytes)                     (hex)
    payload_mac         = HMAC-SHA256(K_payload, domain ‖ tenant ‖ agent ‖ run ‖ sequence
                                      ‖ payload_ref ‖ payload_digest) (hex)
    payload_key_version = the key-ring version K_payload was derived from

and on every load path (resume, standard recovery, specialist resume, cancellation and
terminal finalisation) it verifies them BEFORE the payload is parsed.

Key protection. ``K_payload`` is derived, with its own domain separator, from the SAME
protected key ring as the subject binder (``SubjectKeyRing``, customer secret store or
KMS, ``ProtectedKeyMaterial``). It is never stored in the database and no database function
computes it, so the tenant-scoped database identity (a leaked runtime DB credential WITHOUT
the runtime key store) cannot produce a valid MAC.

Explicitly NOT claimed: a compromised runtime process holds the key ring too and can MAC
its own forgery. That attacker is bounded by independent controls (signed tool allowlist,
exact-call approval, the decision authority incl. the approval-pause checkpoint commitment,
the database-authoritative journal and recovery identities). See
``docs/architecture/P2R1_SEC-F03_RESIDUAL_RISK.md``.

Legacy (Gap 1). A checkpoint written before this change carries none of the three fields.
It is refused with the distinct reason ``checkpoint_integrity_unverified_legacy``; there is
no fallback that accepts it and no back-signing (either would turn a possibly forged row
into a trusted one). A row with only SOME fields, empty values or a key version not on the
ring is refused as ``checkpoint_integrity_failed``.
"""

import hashlib
import hmac
import re
from enum import StrEnum
from typing import Any, Final, NoReturn

from panasa_runtime_core.contracts.state import Checkpoint
from panasa_runtime_core.contracts.subject import (
    MIN_KEY_BYTES,
    ProtectedKeyMaterial,
    SubjectKeyRing,
    _declares_protection,
)
from panasa_runtime_core.errors import CheckpointError

DOMAIN: Final = "panasa.checkpoint_payload.v1"
_KEY_DERIVATION: Final = b"panasa.checkpoint_payload.v1/key-derivation"
_HEX64: Final = re.compile(r"^[0-9a-f]{64}$")


class CheckpointIntegrityReason(StrEnum):
    FAILED = "checkpoint_integrity_failed"
    UNVERIFIED_LEGACY = "checkpoint_integrity_unverified_legacy"


class CheckpointIntegrityError(CheckpointError):
    """A checkpoint payload failed (or could not be given) integrity verification. Carries
    only the reason code: never a digest, a MAC, key material or payload content."""

    def __init__(self, reason: CheckpointIntegrityReason) -> None:
        self.reason = reason
        super().__init__()


def payload_digest(payload: bytes) -> str:
    return hashlib.sha256(payload).hexdigest()


def _field(value: str) -> bytes:
    data = value.encode("utf-8")
    return len(data).to_bytes(4, "big") + data


def _message(checkpoint: Checkpoint, digest: str) -> bytes:
    return b"".join(
        (
            _field(DOMAIN),
            _field(checkpoint.tenant_id),
            _field(checkpoint.agent_id),
            _field(checkpoint.run_id),
            _field(str(checkpoint.sequence)),
            _field(checkpoint.payload_ref),
            _field(digest),
        )
    )


def _derive(ring_key: bytes | None) -> bytes | None:
    if ring_key is None or len(ring_key) < MIN_KEY_BYTES:
        return None
    return hmac.new(ring_key, _KEY_DERIVATION, hashlib.sha256).digest()


class HmacCheckpointSealer(ProtectedKeyMaterial):
    """Seals and verifies checkpoint payloads. Holds the key RING, never a key; cannot be
    pickled or copied; accepts only a ring declaring the same protection."""

    __slots__ = ("_keys",)
    _keys: SubjectKeyRing

    def __init__(self, keys: SubjectKeyRing) -> None:
        if not isinstance(keys, SubjectKeyRing):
            raise TypeError("HmacCheckpointSealer requires a SubjectKeyRing")
        if not _declares_protection(keys):
            raise TypeError(
                "the key ring must refuse pickling and copying and redact its repr "
                "(inherit ProtectedKeyMaterial)"
            )
        object.__setattr__(self, "_keys", keys)

    def __setattr__(self, name: str, value: Any) -> NoReturn:
        raise AttributeError("HmacCheckpointSealer is immutable")

    def __repr__(self) -> str:
        return "HmacCheckpointSealer(keys=<redacted>)"

    def seal(self, checkpoint: Checkpoint, payload_sha256: str) -> Checkpoint:
        """A copy of ``checkpoint`` carrying the digest, MAC and key version. Any integrity
        fields already present (a copied, previously loaded checkpoint) are replaced."""
        if not _HEX64.fullmatch(payload_sha256):
            raise ValueError("payload digest must be a sha256 hex digest")
        version = self._keys.current_version()
        key = _derive(self._keys.key(version))
        if key is None:
            raise ValueError("checkpoint integrity key unavailable or too short")
        unsealed = checkpoint.model_copy(
            update={"payload_digest": None, "payload_mac": None, "payload_key_version": None}
        )
        mac = hmac.new(key, _message(unsealed, payload_sha256), hashlib.sha256).hexdigest()
        return unsealed.model_copy(
            update={
                "payload_digest": payload_sha256,
                "payload_mac": mac,
                "payload_key_version": version,
            }
        )

    def verify(self, checkpoint: Checkpoint, payload: bytes) -> None:
        """Raise ``CheckpointIntegrityError`` unless ``payload`` is the exact payload the
        runtime sealed for this checkpoint's tenant, agent, run, sequence and reference."""
        fields = (checkpoint.payload_digest, checkpoint.payload_mac, checkpoint.payload_key_version)
        if all(f is None for f in fields):
            raise CheckpointIntegrityError(CheckpointIntegrityReason.UNVERIFIED_LEGACY)
        digest, mac, version = fields
        if (
            not isinstance(digest, str)
            or not isinstance(mac, str)
            or not isinstance(version, int)
            or not _HEX64.fullmatch(digest)
            or not _HEX64.fullmatch(mac)
        ):
            raise CheckpointIntegrityError(CheckpointIntegrityReason.FAILED)
        key = _derive(self._keys.key(version))
        if key is None:  # unknown, expired or revoked version: fail closed
            raise CheckpointIntegrityError(CheckpointIntegrityReason.FAILED)
        actual = payload_digest(payload)
        expected = hmac.new(key, _message(checkpoint, digest), hashlib.sha256).hexdigest()
        if not (
            hmac.compare_digest(actual.encode("ascii"), digest.encode("ascii"))
            and hmac.compare_digest(expected.encode("ascii"), mac.encode("ascii"))
        ):
            raise CheckpointIntegrityError(CheckpointIntegrityReason.FAILED)
