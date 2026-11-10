"""Customer authorisation of an agent version (D16-C §4.2): a CUSTOMER-SIGNED activation record
(``panasa_runtime_core.config.activation.SignedActivationRecord``), verified with trust
anchors from this service's own read-only configuration.

Why: the Factory can write both a stored definition and its hash, so a recomputed hash
proves integrity, not authorisation. A signature by a customer key the Factory cannot change
does. Trust comes ONLY from the trust file (``PANASA_DA_ACTIVATION_TRUST``): never from the
database, a record's ``key_id`` (a selector) or the caller.

The trust file has the same shape as the runtime's activation trust (agent-harness
``signing``, which this service may not load)::

    {"anchors": [{"key_id": "...", "algorithm": "ED25519" | "ECDSA_P256_SHA256",
                  "public_key_pem": "-----BEGIN PUBLIC KEY-----..."}],
     "revoked_key_ids": ["..."]}

Public keys only (a private key is refused), one algorithm per key, revocation wins.

A version is authorised for a decision when ANY stored record for it:

* parses, names this tenant, agent and version, and this deployment's environment;
* carries the definition hash of the stored, self-consistent definition;
* was valid when the work ran: ``approved_at <= ran_at`` (with the runtime's clock skew) and
  ``ran_at < not_after`` when set. A retired version therefore stays resolvable for work it
  did while authorised; ``not_after`` is not compared with today;
* is signed by a trusted, unrevoked key with that key's single allowed algorithm, over the
  record's canonical bytes;
* is not withdrawn for that work by a customer-signed revocation this service verifies
  itself (``activation_revocation``, migration 0022): a verified revocation of the record's
  activation digest whose ``effective_from`` is at or before the time the work ran (judged
  with the clock skew towards the revocation).

Otherwise the decision is refused with a fixed code. Nothing about a record is logged."""

import base64
import binascii
import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Final

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from panasa_runtime_core.config.activation import (
    CLOCK_SKEW,
    SignatureAlgorithm,
    SignedActivationRecord,
    activation_digest,
    canonical_activation_payload,
)
from panasa_runtime_core.config.integrity import hashes_equal
from panasa_runtime_core.registry.descriptors import RuntimeEnvironment
from pydantic import ValidationError

from panasa_decision_authority.activation_revocation import (
    SignedActivationRevocation,
    canonical_revocation_payload,
)

MAX_ANCHORS: Final = 64
PUBLIC_PEM_HEADER: Final = "-----BEGIN PUBLIC KEY-----"


class TrustConfigurationError(ValueError):
    """The trust file is missing, unreadable or invalid (a reason code, never content)."""


@dataclass(frozen=True, slots=True)
class _Anchor:
    algorithm: SignatureAlgorithm
    key: ed25519.Ed25519PublicKey | ec.EllipticCurvePublicKey

    def verify(self, payload: bytes, signature: bytes) -> bool:
        try:
            if isinstance(self.key, ed25519.Ed25519PublicKey):
                self.key.verify(signature, payload)
            else:
                self.key.verify(signature, payload, ec.ECDSA(hashes.SHA256()))
        except (InvalidSignature, ValueError):
            return False
        return True


def _anchor(entry: Any) -> tuple[str, _Anchor]:
    if not isinstance(entry, dict) or set(entry) != {"key_id", "algorithm", "public_key_pem"}:
        raise TrustConfigurationError("invalid_anchor")
    key_id, pem = entry["key_id"], entry["public_key_pem"]
    if not isinstance(key_id, str) or not 0 < len(key_id) <= 128 or not isinstance(pem, str):
        raise TrustConfigurationError("invalid_anchor")
    try:
        algorithm = SignatureAlgorithm(entry["algorithm"])
    except ValueError:
        raise TrustConfigurationError("unknown_algorithm") from None
    if "PRIVATE KEY" in pem:
        raise TrustConfigurationError("private_key_not_allowed")
    if not pem.lstrip().startswith(PUBLIC_PEM_HEADER):
        raise TrustConfigurationError("not_a_public_key_pem")
    try:
        key = load_pem_public_key(pem.encode("ascii"))
    except (ValueError, TypeError, UnicodeEncodeError):
        raise TrustConfigurationError("unparsable_public_key") from None
    if algorithm is SignatureAlgorithm.ED25519:
        if not isinstance(key, ed25519.Ed25519PublicKey):
            raise TrustConfigurationError("key_type_does_not_match_algorithm")
        return key_id, _Anchor(algorithm, key)
    if not (isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP256R1)):
        raise TrustConfigurationError("key_type_does_not_match_algorithm")
    return key_id, _Anchor(algorithm, key)


class ActivationTrust:
    """The customer's activation trust anchors, read once from the configured file."""

    def __init__(self, anchors: dict[str, _Anchor], revoked: Iterable[str] = ()) -> None:
        self._revoked = frozenset(revoked)
        self._anchors = {k: a for k, a in anchors.items() if k not in self._revoked}

    @classmethod
    def from_file(cls, path: Path) -> "ActivationTrust":
        try:
            document = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            raise TrustConfigurationError("activation_trust_unreadable") from None
        if not isinstance(document, dict) or not set(document) <= {"anchors", "revoked_key_ids"}:
            raise TrustConfigurationError("invalid_activation_trust")
        entries, revoked = document.get("anchors"), document.get("revoked_key_ids", [])
        if not isinstance(entries, list) or not 0 < len(entries) <= MAX_ANCHORS:
            raise TrustConfigurationError("no_anchors")
        if not isinstance(revoked, list) or not all(isinstance(r, str) for r in revoked):
            raise TrustConfigurationError("invalid_revocations")
        anchors = dict(_anchor(entry) for entry in entries)
        if len(anchors) != len(entries):
            raise TrustConfigurationError("duplicate_key_id")
        return cls(anchors, revoked)

    def _verify(
        self, key_id: str, algorithm: SignatureAlgorithm, payload: bytes, signature_b64: str
    ) -> bool:
        anchor = self._anchors.get(key_id)
        if anchor is None or anchor.algorithm is not algorithm:
            return False  # unknown, revoked, or the key's algorithm is not this one
        try:
            signature = base64.b64decode(signature_b64, validate=True)
        except (binascii.Error, ValueError):
            return False
        return anchor.verify(payload, signature)

    def verifies_payload(
        self, key_id: str, algorithm: SignatureAlgorithm, payload: bytes, signature_b64: str
    ) -> bool:
        """Any domain-separated customer-signed payload (checkpoints, delivery manifests)."""
        return self._verify(key_id, algorithm, payload, signature_b64)

    def verifies(self, signed: SignedActivationRecord) -> bool:
        return self._verify(
            signed.record.key_id,
            signed.algorithm,
            canonical_activation_payload(signed.record),
            signed.signature_b64,
        )

    def verifies_revocation(self, signed: SignedActivationRevocation) -> bool:
        return self._verify(
            signed.revocation.key_id,
            signed.algorithm,
            canonical_revocation_payload(signed.revocation),
            signed.signature_b64,
        )


def record_defects(
    trust: ActivationTrust | None,
    raw: str,
    *,
    tenant: str,
    agent: str,
    version: int,
    definition_hash: str,
    environment: RuntimeEnvironment,
    ran_at: datetime | None,
    revoked: Mapping[str, datetime] | None = None,
) -> list[str]:
    """Every reason (fixed codes) this stored record does NOT authorise the work; empty when
    it does. ``trust=None`` (no trust anchors configured) always yields ``trust_not_configured``
    for the signature. ``revoked`` maps activation digests to the earliest ``effective_from``
    of a VERIFIED revocation (``effective_revocations``). Used by the decision path and by
    the read-only preflight."""
    try:
        signed = SignedActivationRecord.model_validate_json(raw)
    except (ValidationError, ValueError):
        return ["record_unparsable"]
    record, defects = signed.record, []
    if (record.tenant_id, record.agent_id, record.version) != (tenant, agent, version):
        defects.append("identity_mismatch")
    if record.environment is not environment:
        defects.append("environment_mismatch")
    if not definition_hash:
        defects.append("stored_definition_unverifiable")
    elif not hashes_equal(record.definition_hash, definition_hash):
        defects.append("definition_hash_mismatch")  # an approval of OTHER content
    if ran_at is None:
        defects.append("execution_time_unknown")
    else:
        if record.approved_at > ran_at + CLOCK_SKEW:
            defects.append("approved_after_the_work_ran")
        if record.not_after is not None and ran_at >= record.not_after:
            defects.append("expired_before_the_work_ran")
    if trust is None:
        defects.append("trust_not_configured")
    elif not trust.verifies(signed):
        defects.append("signature_untrusted_or_invalid")  # unknown/revoked key, bad signature
    if revoked:
        effective = revoked.get(activation_digest(record))
        if effective is not None and (ran_at is None or ran_at + CLOCK_SKEW >= effective):
            defects.append("activation_revoked")
    return defects


def revocation_defects(
    trust: ActivationTrust | None,
    raw: str,
    *,
    tenant: str,
    agent: str,
    version: int,
    environment: RuntimeEnvironment,
) -> list[str]:
    """Every reason (fixed codes) this stored revocation does NOT count; empty when it does."""
    try:
        signed = SignedActivationRevocation.model_validate_json(raw)
    except (ValidationError, ValueError):
        return ["revocation_unparsable"]
    revocation, defects = signed.revocation, []
    if (revocation.tenant_id, revocation.agent_id, revocation.version) != (tenant, agent, version):
        defects.append("identity_mismatch")
    if revocation.environment is not environment:
        defects.append("environment_mismatch")
    if trust is None:
        defects.append("trust_not_configured")
    elif not trust.verifies_revocation(signed):
        defects.append("signature_untrusted_or_invalid")
    return defects


def effective_revocations(
    trust: ActivationTrust | None,
    stored_revocations: Iterable[str],
    *,
    tenant: str,
    agent: str,
    version: int,
    environment: RuntimeEnvironment,
) -> dict[str, datetime]:
    """Activation digest -> earliest ``effective_from`` over the revocations this service
    verifies itself. Anything else is ignored (it cannot widen authorisation)."""
    revoked: dict[str, datetime] = {}
    for raw in stored_revocations:
        if revocation_defects(
            trust, raw, tenant=tenant, agent=agent, version=version, environment=environment
        ):
            continue
        revocation = SignedActivationRevocation.model_validate_json(raw).revocation
        current = revoked.get(revocation.activation_digest)
        if current is None or revocation.effective_from < current:
            revoked[revocation.activation_digest] = revocation.effective_from
    return revoked


def authorised(
    trust: ActivationTrust,
    stored_records: Iterable[str],
    *,
    tenant: str,
    agent: str,
    version: int,
    definition_hash: str,
    environment: RuntimeEnvironment,
    ran_at: datetime | None,
    stored_revocations: Iterable[str] = (),
) -> bool:
    """True when one stored record proves the customer authorised this exact version, in
    this environment, at the time the work ran, and no verified revocation withdraws it for
    that work (see the module docstring). Fails closed."""
    if ran_at is None or not definition_hash:
        return False
    revoked = effective_revocations(
        trust,
        stored_revocations,
        tenant=tenant,
        agent=agent,
        version=version,
        environment=environment,
    )
    return any(
        not record_defects(
            trust,
            raw,
            tenant=tenant,
            agent=agent,
            version=version,
            definition_hash=definition_hash,
            environment=environment,
            ran_at=ran_at,
            revoked=revoked,
        )
        for raw in stored_records
    )


__all__ = [
    "ActivationTrust",
    "TrustConfigurationError",
    "authorised",
    "effective_revocations",
    "record_defects",
    "revocation_defects",
]
