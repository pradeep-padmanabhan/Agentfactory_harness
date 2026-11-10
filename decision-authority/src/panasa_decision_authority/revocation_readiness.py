"""Revocation READINESS: fail closed on stale or incomplete revocation state (D16-C Decision B,
2026-11-10; B-1 implementation, contract D16C_B1_REVOCATION_CHECKPOINT_CONTRACT.md).
Enforced by the Decision Authority (``app``) on every decision and resolution; checkpoints
are stored by migration 0023. Storage-agnostic: it judges raw signed items handed to it.

The gap it closes: without it, the ABSENCE of a revocation row reads as "not revoked". If
delivery stalls or loses an update, the Decision Authority would keep authorising an
activation the customer has already withdrawn (fail open on revocation).

Mechanism: the customer's approval system periodically signs a ``RevocationCheckpoint`` for
one tenant and environment, with a key from the same customer trust anchors as activation
records:

* ``sequence``: monotonic per (tenant, environment);
* ``issued_at`` / ``valid_until``: freshness (the customer's promise to re-issue in time);
* ``revocation_digests``: the COMPLETE set of revocations in force at ``issued_at`` (each the
  ``revocation_digest`` of the revocation's canonical payload).

Domain-separated bytes: ``panasa.revocation-checkpoint.v1\\n`` + canonical JSON.

Assessment (``assess``), at decision time ``now``:

* forged or invalid (does not parse, names another tenant or environment, or its signature
  fails): IGNORED; it can never widen authorisation;
* no verified checkpoint at all: ``no_checkpoint``, refuse every decision;
* the highest verified checkpoint past ``valid_until``, older than ``max_age``, or issued in
  the future beyond the skew: ``revocation_state_stale`` (expired synchronisation
  freshness), refuse;
* the highest verified checkpoint lists a revocation that is not stored:
  ``revocation_state_incomplete`` (missing authoritative update), refuse;
* two verified checkpoints with the same sequence and different content:
  ``checkpoint_conflict``, refuse;
* fresh, complete and unambiguous: ``ready``, activations are judged normally.

Trust-key rotation and revocation: a revocation LISTED in the current verified checkpoint
counts by its digest even if its own signing key has since been rotated out or revoked: the
checkpoint (signed by a current key) re-attests it. Without that, retiring a customer key
would silently un-revoke every activation that key once revoked. A checkpoint signed by a
retired or revoked key does not verify, so it counts as no checkpoint (fail closed) until the
customer re-issues one with a current key. Revocations NEWER than the checkpoint still count
when they verify with current trust (they can only narrow).

Historical decisions: the readiness gate concerns the revocation STATE at decision time, not
when the work ran. With ``ready`` state, work that ran before a revocation's
``effective_from`` stays decidable under its earlier valid activation (the existing rule);
with any other state, every decision, historical or not, is refused, because a missing
revocation could have an early ``effective_from``. Decisions already recorded are never
reopened."""

import hashlib
import json
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Annotated, Final, Literal

from panasa_runtime_core.config.activation import CLOCK_SKEW, SignatureAlgorithm
from panasa_runtime_core.contracts.common import CoreModel, Identifier, TenantId
from panasa_runtime_core.registry.descriptors import RuntimeEnvironment
from pydantic import (
    AwareDatetime,
    Field,
    PositiveInt,
    StringConstraints,
    ValidationError,
)

from panasa_decision_authority.activation_revocation import (
    SignedActivationRevocation,
    revocation_digest,
)
from panasa_decision_authority.activation_trust import (
    ActivationTrust,
    record_defects,
    revocation_defects,
)

CHECKPOINT_DOMAIN: Final = b"panasa.revocation-checkpoint.v1\n"
DEFAULT_MAX_AGE: Final = timedelta(hours=1)
MAX_MAX_AGE: Final = timedelta(hours=24)
MAX_LISTED: Final = 10_000

Digest = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]


class RevocationCheckpoint(CoreModel):
    checkpoint_schema_version: Literal["1"] = "1"
    tenant_id: TenantId
    environment: RuntimeEnvironment
    sequence: PositiveInt
    issued_at: AwareDatetime
    valid_until: AwareDatetime
    revocation_digests: Annotated[list[Digest], Field(max_length=MAX_LISTED)]
    """The COMPLETE set in force, sorted and unique (canonical: one state, one list)."""
    issuer_ref: Identifier
    key_id: Identifier


class SignedRevocationCheckpoint(CoreModel):
    checkpoint: RevocationCheckpoint
    algorithm: SignatureAlgorithm
    signature_b64: Annotated[
        str, StringConstraints(min_length=1, max_length=1024, pattern=r"^[A-Za-z0-9+/=]+$")
    ]


def canonical_checkpoint_payload(checkpoint: RevocationCheckpoint) -> bytes:
    return CHECKPOINT_DOMAIN + json.dumps(
        checkpoint.model_dump(mode="json"),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


class ReadinessState(StrEnum):
    READY = "ready"
    NO_CHECKPOINT = "no_checkpoint"
    STALE = "revocation_state_stale"
    INCOMPLETE = "revocation_state_incomplete"
    CONFLICT = "checkpoint_conflict"


@dataclass(frozen=True, slots=True)
class Readiness:
    state: ReadinessState
    sequence: int | None = None
    ignored_checkpoints: int = 0
    missing_revocations: tuple[str, ...] = ()
    revoked: dict[str, datetime] = field(default_factory=dict)
    """Activation digest -> earliest effective_from, over attested and newer verified
    revocations (only meaningful when ``state`` is READY)."""


def checkpoint_defects(
    trust: ActivationTrust | None,
    raw: str,
    *,
    tenant: str,
    environment: RuntimeEnvironment,
    max_age: timedelta = DEFAULT_MAX_AGE,
) -> list[str]:
    try:
        signed = SignedRevocationCheckpoint.model_validate_json(raw)
    except (ValidationError, ValueError):
        return ["checkpoint_unparsable"]
    c, defects = signed.checkpoint, []
    if c.tenant_id != tenant:
        defects.append("identity_mismatch")
    if c.environment is not environment:
        defects.append("environment_mismatch")
    if c.valid_until <= c.issued_at or c.valid_until - c.issued_at > max_age:
        defects.append("invalid_validity_window")
    if c.revocation_digests != sorted(set(c.revocation_digests)):
        defects.append("revocation_digests_not_canonical")
    if trust is None:
        defects.append("trust_not_configured")
    elif not trust.verifies_payload(
        c.key_id, signed.algorithm, canonical_checkpoint_payload(c), signed.signature_b64
    ):
        defects.append("signature_untrusted_or_invalid")
    return defects


def _content_digest(c: RevocationCheckpoint) -> str:
    return hashlib.sha256(canonical_checkpoint_payload(c)).hexdigest()


def assess(
    trust: ActivationTrust | None,
    stored_checkpoints: Iterable[str],
    stored_revocations: Iterable[str],
    *,
    tenant: str,
    environment: RuntimeEnvironment,
    now: datetime,
    max_age: timedelta = DEFAULT_MAX_AGE,
) -> Readiness:
    """The revocation state of one tenant and environment at ``now``. Fails closed."""
    verified: list[RevocationCheckpoint] = []
    ignored = 0
    for raw in stored_checkpoints:
        if checkpoint_defects(trust, raw, tenant=tenant, environment=environment, max_age=max_age):
            ignored += 1
            continue
        verified.append(SignedRevocationCheckpoint.model_validate_json(raw).checkpoint)
    if not verified:
        return Readiness(ReadinessState.NO_CHECKPOINT, ignored_checkpoints=ignored)
    top = max(c.sequence for c in verified)
    latest = [c for c in verified if c.sequence == top]
    if len({_content_digest(c) for c in latest}) > 1:
        return Readiness(ReadinessState.CONFLICT, top, ignored)
    checkpoint = latest[0]
    if (
        checkpoint.valid_until <= now
        or now - checkpoint.issued_at > max_age
        or checkpoint.issued_at > now + CLOCK_SKEW
    ):
        return Readiness(ReadinessState.STALE, top, ignored)

    by_digest: dict[str, SignedActivationRevocation] = {}
    newer: list[SignedActivationRevocation] = []
    for raw in stored_revocations:
        try:
            signed = SignedActivationRevocation.model_validate_json(raw)
        except (ValidationError, ValueError):
            continue  # forged or invalid: ignored
        v = signed.revocation
        if v.tenant_id != tenant or v.environment is not environment:
            continue
        by_digest.setdefault(revocation_digest(v), signed)
    listed = set(checkpoint.revocation_digests)
    missing = tuple(sorted(listed - set(by_digest)))
    if missing:
        return Readiness(ReadinessState.INCOMPLETE, top, ignored, missing)
    for digest, signed in by_digest.items():
        if digest in listed:
            continue  # attested by the checkpoint: counts whatever its own key's state
        v = signed.revocation
        if not revocation_defects(
            trust,
            signed.model_dump_json(),
            tenant=tenant,
            agent=v.agent_id,
            version=v.version,
            environment=environment,
        ):
            newer.append(signed)
    revoked: dict[str, datetime] = {}
    for signed in [by_digest[d] for d in sorted(listed)] + newer:
        v = signed.revocation
        current = revoked.get(v.activation_digest)
        if current is None or v.effective_from < current:
            revoked[v.activation_digest] = v.effective_from
    return Readiness(ReadinessState.READY, top, ignored, (), revoked)


def authorised_when_ready(
    trust: ActivationTrust,
    readiness: Readiness,
    stored_records: Iterable[str],
    *,
    tenant: str,
    agent: str,
    version: int,
    definition_hash: str,
    environment: RuntimeEnvironment,
    ran_at: datetime | None,
) -> tuple[bool, str | None]:
    """(authorised, refusal reason). Any state but READY refuses every decision. With READY,
    the activation is judged as today, with the readiness revocations (which include those
    re-attested by the checkpoint)."""
    if readiness.state is not ReadinessState.READY:
        return False, readiness.state.value
    if ran_at is None or not definition_hash:
        return False, "activation_unauthorised"
    ok = any(
        not record_defects(
            trust,
            raw,
            tenant=tenant,
            agent=agent,
            version=version,
            definition_hash=definition_hash,
            environment=environment,
            ran_at=ran_at,
            revoked=readiness.revoked,
        )
        for raw in stored_records
    )
    return ok, None if ok else "activation_unauthorised"


__all__ = [
    "CHECKPOINT_DOMAIN",
    "Readiness",
    "ReadinessState",
    "RevocationCheckpoint",
    "SignedRevocationCheckpoint",
    "assess",
    "authorised_when_ready",
    "canonical_checkpoint_payload",
    "checkpoint_defects",
]
