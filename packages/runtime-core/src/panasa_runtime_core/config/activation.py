"""Customer-signed activation records (draft.4 §5; P3-F5, P3-F6; mandatory before production).

The customer's approval system signs an ``ActivationRecord`` with a CUSTOMER-CONTROLLED
asymmetric key. The runtime verifies it before loading a definition. Core defines only the
record, its canonical bytes, the Protocols and the checks: it holds no keys and no
cryptography (the standard library cannot verify asymmetric signatures). Verifiers are
adapters (e.g. KMS ``Verify``) configured by the customer.

Trust comes ONLY from the verifier's customer configuration. A key id inside the record is a
selector, never a reason to trust a key.
"""

import base64
import binascii
import hashlib
import json
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Annotated, Any, Final, Literal, NoReturn, Protocol, Self, runtime_checkable

from pydantic import (
    AwareDatetime,
    Field,
    PositiveInt,
    StringConstraints,
    TypeAdapter,
    model_validator,
)

from panasa_runtime_core.config.artifact import DefinitionHash, DefinitionPin
from panasa_runtime_core.config.errors import ActivationVerificationError
from panasa_runtime_core.config.integrity import hashes_equal
from panasa_runtime_core.config.runtime_config import RuntimeConfig
from panasa_runtime_core.contracts.auth import AgentIdentity
from panasa_runtime_core.contracts.common import AgentId, CoreModel, Identifier, TenantId
from panasa_runtime_core.registry.descriptors import RuntimeEnvironment

ACTIVATION_RECORD_SCHEMA_VERSION: Final = "1"
CLOCK_SKEW: Final = timedelta(minutes=5)
"""Tolerance for an ``approved_at`` slightly in the future (clock drift between systems)."""


class ActivationRecord(CoreModel):
    record_schema_version: Literal["1"] = ACTIVATION_RECORD_SCHEMA_VERSION
    tenant_id: TenantId
    agent_id: AgentId
    version: PositiveInt
    definition_hash: DefinitionHash
    environment: RuntimeEnvironment
    """Binds the approval to one environment (P3-F5): a production approval cannot start a
    development runtime and vice versa."""
    approved_by_ref: Identifier
    approved_at: AwareDatetime
    not_after: AwareDatetime | None = None
    key_id: Identifier
    """Selects a key from the verifier's configuration; never a source of trust."""


class SignatureAlgorithm(StrEnum):
    """Signature encodings (C4A-4, draft.7): ``ED25519`` is the raw 64-byte RFC 8032
    signature; ``ECDSA_P256_SHA256`` is the DER-encoded ``ECDSA-Sig-Value`` (as returned by
    AWS KMS, HSMs and OpenSSL). Raw ``r || s`` (IEEE P1363/JOSE) is not accepted."""

    ECDSA_P256_SHA256 = "ECDSA_P256_SHA256"
    ED25519 = "ED25519"


class SignedActivationRecord(CoreModel):
    record: ActivationRecord
    algorithm: SignatureAlgorithm
    signature_b64: Annotated[
        str, StringConstraints(min_length=1, max_length=1024, pattern=r"^[A-Za-z0-9+/=]+$")
    ]


def canonical_activation_payload(record: ActivationRecord) -> bytes:
    """The exact bytes that are signed: UTF-8 JSON, sorted keys, no whitespace."""
    return json.dumps(
        record.model_dump(mode="json"),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


@runtime_checkable
class SignatureVerifier(Protocol):
    """Adapter holding the CUSTOMER-CONFIGURED trust set: key ids, their public keys or KMS
    key references, and the single algorithm allowed per key."""

    @property
    def is_production_grade(self) -> bool:
        """False for test/development verifiers; they are refused in PRODUCTION."""
        ...

    def trusts(self, key_id: str, algorithm: SignatureAlgorithm) -> bool:
        """True only if the key is configured AND ``algorithm`` is the one allowed for it."""
        ...

    async def verify(
        self, key_id: str, algorithm: SignatureAlgorithm, payload: bytes, signature: bytes
    ) -> bool: ...


@runtime_checkable
class ActivationRecordSource(Protocol):
    """Customer-side store of signed activation records."""

    async def load(self, identity: AgentIdentity, version: int) -> SignedActivationRecord: ...


_ISSUE_TOKEN: Final = object()


class VerifiedActivation:
    """Proof that an activation record was verified for this runtime. Token-guarded,
    immutable, not picklable or copyable."""

    __slots__ = ("_record",)
    _record: ActivationRecord

    def __init__(self, token: object, record: ActivationRecord) -> None:
        if token is not _ISSUE_TOKEN:
            raise TypeError("VerifiedActivation is created by verify_activation only")
        object.__setattr__(self, "_record", record)

    def __setattr__(self, name: str, value: Any) -> NoReturn:
        raise AttributeError("VerifiedActivation is immutable")

    def __delattr__(self, name: str) -> NoReturn:
        raise AttributeError("VerifiedActivation is immutable")

    def __reduce__(self) -> NoReturn:
        raise TypeError("VerifiedActivation cannot be pickled; verify again")

    def __copy__(self) -> NoReturn:
        raise TypeError("VerifiedActivation cannot be copied")

    def __deepcopy__(self, memo: dict[int, Any]) -> NoReturn:
        raise TypeError("VerifiedActivation cannot be copied")

    @property
    def record(self) -> ActivationRecord:
        return self._record

    def to_pin(self) -> DefinitionPin:
        r = self._record
        return DefinitionPin(
            tenant_id=r.tenant_id,
            agent_id=r.agent_id,
            version=r.version,
            definition_hash=r.definition_hash,
        )


async def verify_activation(
    signed: SignedActivationRecord,
    verifier: SignatureVerifier | None,
    config: RuntimeConfig,
    now: datetime,
) -> VerifiedActivation:
    """Verify a signed activation record for this runtime. Fails closed on any problem.

    Raises ``ActivationVerificationError`` with reason codes only (never values). The caller
    emits the ``agent.activation_refused`` audit event with those codes.
    """
    reasons: list[str] = []
    record = signed.record
    if verifier is None:
        raise ActivationVerificationError(["verifier_missing"])
    if config.environment is RuntimeEnvironment.PRODUCTION and not verifier.is_production_grade:
        raise ActivationVerificationError(["verifier_not_production_grade"])
    if not verifier.trusts(record.key_id, signed.algorithm):
        raise ActivationVerificationError(["untrusted_key_or_algorithm"])
    try:
        signature = base64.b64decode(signed.signature_b64, validate=True)
    except (binascii.Error, ValueError):
        raise ActivationVerificationError(["invalid_record"]) from None
    try:
        valid = await verifier.verify(
            record.key_id, signed.algorithm, canonical_activation_payload(record), signature
        )
    except Exception:
        valid = False  # a verifier error never counts as a valid signature
    if not valid:
        raise ActivationVerificationError(["invalid_signature"])

    pin = config.pin
    if (record.tenant_id, record.agent_id, record.version) != (
        pin.tenant_id,
        pin.agent_id,
        pin.version,
    ):
        reasons.append("identity_mismatch")
    if not hashes_equal(record.definition_hash, pin.definition_hash):
        reasons.append("definition_hash_mismatch")
    if record.environment is not config.environment:
        reasons.append("environment_mismatch")
    if record.approved_at > now + CLOCK_SKEW:
        reasons.append("not_yet_valid")
    if record.not_after is not None and record.not_after <= now:
        reasons.append("expired")
    if reasons:
        raise ActivationVerificationError(reasons)
    return VerifiedActivation(_ISSUE_TOKEN, record)


# --- draft.9 (D9-6): authoritative activation status ------------------------------------


def activation_digest(record: ActivationRecord) -> str:
    """SHA-256 (hex) of the canonical record: the EXACT activation identity a status is about
    (tenant, agent, version, definition hash, environment, approval and key id)."""
    return hashlib.sha256(canonical_activation_payload(record)).hexdigest()


class ActivationState(StrEnum):
    ACTIVE = "active"
    REVOKED = "revoked"
    UNKNOWN = "unknown"


class KnownActivationStatus(CoreModel):
    """The status of one EXACT activation (identity + record digest): ACTIVE or REVOKED."""

    kind: Literal["known"] = "known"
    tenant_id: TenantId
    agent_id: AgentId
    version: PositiveInt
    definition_hash: DefinitionHash
    environment: RuntimeEnvironment
    activation_digest: Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
    state: ActivationState
    checked_at: AwareDatetime

    @model_validator(mode="after")
    def _known_state(self) -> Self:
        if self.state is ActivationState.UNKNOWN:
            raise ValueError("an unknown activation is reported as UnknownActivationStatus")
        return self


class UnknownReason(StrEnum):
    NOT_FOUND = "not_found"


class UnknownActivationStatus(CoreModel):
    """draft.10 (X10-2): the store answered and holds no activation for the identity.
    Distinct from a provider error (which raises) and never mistaken for ACTIVE."""

    kind: Literal["unknown"] = "unknown"
    tenant_id: TenantId
    agent_id: AgentId
    version: PositiveInt
    reason: UnknownReason
    checked_at: AwareDatetime


ActivationStatus = Annotated[
    KnownActivationStatus | UnknownActivationStatus, Field(discriminator="kind")
]
ACTIVATION_STATUS_ADAPTER: Final[TypeAdapter[ActivationStatus]] = TypeAdapter(ActivationStatus)


@runtime_checkable
class ActivationStatusProvider(Protocol):
    """Customer-side, STRONGLY CONSISTENT status of activations (D9-6).

    A read reflects every revocation committed before it, on every replica. Status reads are
    cheap and used before every new run, resume and approval-gated action; the signed record
    (``ActivationRecordSource``) is still verified at start-up. A provider that cannot answer
    RAISES (unavailable); a store that answers but holds no activation for the identity
    returns ``UnknownActivationStatus`` (draft.10, X10-2). Both refuse."""

    async def status(self, identity: AgentIdentity, version: int) -> ActivationStatus: ...


async def check_activation_status(
    provider: ActivationStatusProvider | None,
    activation: VerifiedActivation,
    now: datetime,
) -> KnownActivationStatus:
    """Fail-closed status check against the exact verified activation.

    Raises ``ActivationVerificationError`` (reason codes only) when the provider is missing,
    unreachable, answers UNKNOWN or REVOKED, answers for a different activation, or the
    verified record has expired."""
    if provider is None:
        raise ActivationVerificationError(["activation_status_unavailable"])
    record = activation.record
    try:
        status = await provider.status(
            AgentIdentity(tenant_id=record.tenant_id, agent_id=record.agent_id), record.version
        )
    except Exception:
        raise ActivationVerificationError(["activation_status_unavailable"]) from None
    reasons: list[str] = []
    if isinstance(status, UnknownActivationStatus):
        if (status.tenant_id, status.agent_id, status.version) != (
            record.tenant_id,
            record.agent_id,
            record.version,
        ):
            reasons.append("activation_status_mismatch")
        raise ActivationVerificationError([*reasons, "activation_status_unknown"])
    if not isinstance(status, KnownActivationStatus):
        raise ActivationVerificationError(["activation_status_unavailable"])
    if (
        (status.tenant_id, status.agent_id, status.version)
        != (record.tenant_id, record.agent_id, record.version)
        or not hashes_equal(status.definition_hash, record.definition_hash)
        or status.environment is not record.environment
        or not hashes_equal(status.activation_digest, activation_digest(record))
    ):
        reasons.append("activation_status_mismatch")
    if status.state is ActivationState.REVOKED:
        reasons.append("activation_revoked")
    if record.not_after is not None and record.not_after <= now:
        reasons.append("expired")
    if reasons:
        raise ActivationVerificationError(reasons)
    return status
