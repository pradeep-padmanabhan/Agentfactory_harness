"""draft.11 orchestrator delegation contracts (X11-3..X11-8).

A parent (orchestrator) Harness delegates to a version-pinned specialist that runs in its
OWN runtime and Harness. Every delegation carries a signed, short-lived
``DelegationAssertion``; the specialist validates it independently
(``verify_delegation_assertion``) before any work. The parent can only narrow authority
(``effective_delegation_authority``), never widen it.

Only ids, codes, counters and bounded UNTRUSTED text cross a delegation: never a
``SecurityContext``, user credential, secret or framework object.
"""

import base64
import binascii
import hashlib
import hmac
import json
from collections.abc import Mapping, Sequence
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Annotated, Final, Literal, Protocol, Self, runtime_checkable

from pydantic import (
    AwareDatetime,
    Field,
    NonNegativeFloat,
    NonNegativeInt,
    PositiveInt,
    StringConstraints,
    model_validator,
)

from panasa_runtime_core.config.activation import SignatureAlgorithm, SignatureVerifier
from panasa_runtime_core.config.agent_definition import (
    SPECIALIST_OUTPUT_MAX_CHARS,
    DelegableRisk,
    DelegationAcceptance,
    DelegationGrant,
)
from panasa_runtime_core.config.catalog import ToolRisk, risk_rank
from panasa_runtime_core.contracts.common import (
    CoreModel,
    Identifier,
    PrincipalId,
    ReviewId,
    RunId,
    SubjectId,
    TenantId,
)
from panasa_runtime_core.contracts.lineage import MAX_DELEGATION_DEPTH as MAX_DELEGATION_DEPTH
from panasa_runtime_core.contracts.lineage import RunLineage as RunLineage
from panasa_runtime_core.contracts.lineage import SpecialistPin as SpecialistPin
from panasa_runtime_core.contracts.security import (
    OperatorScope,
    PrincipalType,
    SecurityContext,
    Subject,
    SubjectSource,
)
from panasa_runtime_core.contracts.tools import ToolName
from panasa_runtime_core.errors import PolicyBlockedError

MAX_ASSERTION_LIFETIME: Final = timedelta(seconds=120)  # D11-3
ASSERTION_CLOCK_TOLERANCE: Final = timedelta(seconds=5)  # D11-3
DELEGATION_SCOPE: Final = "delegation:invoke"

Sha256Hex = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
DelegationKey = Annotated[str, StringConstraints(pattern=r"^dk1-[0-9a-f]{64}$")]
"""Stable LOGICAL delegation id (idempotency), deterministic for the parent (D11-3)."""
Nonce = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{32}$")]
LedgerRunRef = Annotated[str, StringConstraints(pattern=r"^lr1-v[0-9]{1,4}-[0-9a-f]{64}$")]
Base64UrlSignature = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9_-]{16,1024}$")]

_RISK_OF: Final[Mapping[str, ToolRisk]] = {
    "LOW": ToolRisk.LOW,
    "MEDIUM": ToolRisk.MEDIUM,
    "HIGH": ToolRisk.HIGH,
}


# X11-3 lineage (``SpecialistPin``, ``RunLineage``) lives in ``contracts.lineage``.


# --- X11-5 initiator authority (D11-2) --------------------------------------------------------


class InitiatorAuthority(CoreModel):
    """The ROOT caller's verified authority. Carries identifiers, never credentials (D11-5)."""

    principal_type: PrincipalType
    principal_id: PrincipalId
    subject_id: SubjectId | None = None
    subject_source: SubjectSource = SubjectSource.NONE
    max_risk: DelegableRisk = "MEDIUM"

    @model_validator(mode="after")
    def _subject(self) -> Self:
        if (self.subject_source is SubjectSource.NONE) != (self.subject_id is None):
            raise ValueError("subject_id must be set if and only if a subject source is set")
        if self.principal_type is PrincipalType.OPERATOR:
            raise ValueError("operators never initiate agent runs")
        return self


def is_recovery_principal(security_context: SecurityContext, tenant_id: str, agent_id: str) -> bool:
    """draft.14: a least-privilege RECOVERY principal for exactly this tenant/agent: an
    OPERATOR whose ONLY scope is ``run:recover``."""
    return (
        security_context.principal_type is PrincipalType.OPERATOR
        and security_context.scopes == frozenset({OperatorScope.RUN_RECOVER.value})
        and (security_context.tenant_id, security_context.agent_id) == (tenant_id, agent_id)
    )


def recovered_initiator_context(
    recovery: SecurityContext,
    initiator: "InitiatorAuthority",
    *,
    tenant_id: str,
    agent_id: str,
    now: datetime,
    scopes: Sequence[str] = (),
) -> SecurityContext:
    """draft.14: the context a crashed run continues under. It is rebuilt from the run's
    CHECKPOINTED initiator (never from request input) for a verified recovery principal.
    By default with NO scopes: the run keeps the authority recorded at start and gains
    nothing. The caller MUST still verify it against the run's stored subject binding.

    F3T-D3 (2026-11-13): a standard-run recovery passes the EFFECTIVE scopes, the
    intersection of the initiator's original and current scopes, which the caller has
    already computed and verified. The delegation scope and every operator scope (including
    the recovery principal's own ``run:recover``) are never carried into the rebuilt
    context, whatever the caller passes: recovery can narrow authority, never widen it or
    turn an initiator into a delegate or an operator."""
    from panasa_runtime_core.errors import AuthorizationError

    if not is_recovery_principal(recovery, tenant_id, agent_id):
        raise AuthorizationError()
    subject = None
    if initiator.subject_source is not SubjectSource.NONE:
        subject = Subject(
            subject_id=initiator.subject_id,
            source=initiator.subject_source,
            asserted_by=(
                initiator.principal_id
                if initiator.subject_source is SubjectSource.DELEGATED
                else None
            ),
        )
    return SecurityContext.issue(
        tenant_id=tenant_id,
        agent_id=agent_id,
        principal_id=initiator.principal_id,
        principal_type=initiator.principal_type,
        authenticated_at=now,
        scopes=tuple(sorted(set(scopes) - _NEVER_RECOVERED_SCOPES)),
        subject=subject,
    )


_NEVER_RECOVERED_SCOPES: Final = frozenset({DELEGATION_SCOPE, *(s.value for s in OperatorScope)})


def derive_initiator_authority(
    security_context: SecurityContext, high_risk_scopes: Sequence[str]
) -> InitiatorAuthority:
    """D11-2: HIGH only from VERIFIED scopes (issued by the authentication step, i.e. roles
    or server-side authorization), never from the principal type alone. Default MEDIUM."""
    verified = set(security_context.scopes)
    max_risk: DelegableRisk = "HIGH" if verified & set(high_risk_scopes) else "MEDIUM"
    subject = security_context.subject
    return InitiatorAuthority(
        principal_type=security_context.principal_type,
        principal_id=security_context.principal_id,
        subject_id=subject.subject_id,
        subject_source=subject.source,
        max_risk=max_risk,
    )


# --- X11-11 slice carried by the assertion ----------------------------------------------------


class EnvelopeSlice(CoreModel):
    """The run-tree budget reserved for ONE delegation (see ``contracts.run_tree``)."""

    steps: NonNegativeInt
    tokens: NonNegativeInt | None = None
    cost_usd: NonNegativeFloat | None = None
    deadline: AwareDatetime
    max_parallel: PositiveInt = Field(le=8)
    max_depth: NonNegativeInt = Field(le=MAX_DELEGATION_DEPTH)
    """Remaining delegation depth BELOW the receiving specialist."""
    hard_deadline: AwareDatetime | None = Field(default=None, exclude_if=lambda v: v is None)
    """draft.13 (D12-4): the absolute bound. ``deadline`` counts ACTIVE time only: a run
    extends it by the time it spent paused on human review, never past ``hard_deadline``
    (``effective_deadline``). Omitted when ``None`` (draft.12 slices are byte-identical)."""

    @model_validator(mode="after")
    def _hard_after_deadline(self) -> Self:
        if self.hard_deadline is not None and self.hard_deadline < self.deadline:
            raise ValueError("hard_deadline must not be before deadline")
        return self


def effective_deadline(
    deadline: datetime, hard_deadline: datetime | None, paused_seconds: float
) -> datetime:
    """draft.13 (D12-4): the active-time deadline extended by durable paused time, capped
    at the absolute bound. Pure; parents and specialists share it."""
    extended = deadline + timedelta(seconds=max(0.0, paused_seconds))
    return extended if hard_deadline is None else min(extended, hard_deadline)


# --- X11-6 assertion ----------------------------------------------------------------------


class DelegationOperation(StrEnum):
    DELEGATE = "delegate"
    STATUS = "status"
    CANCEL = "cancel"


class DelegationClaims(CoreModel):
    issuer: SpecialistPin
    audience: SpecialistPin
    tenant_id: TenantId
    operation: DelegationOperation
    delegation_key: DelegationKey
    nonce: Nonce
    request_digest: Sha256Hex
    lineage: RunLineage
    grant: DelegationGrant
    initiator: InitiatorAuthority
    envelope: EnvelopeSlice
    root_run_ref: LedgerRunRef
    issued_at: AwareDatetime
    expires_at: AwareDatetime

    @model_validator(mode="after")
    def _bounded(self) -> Self:
        lifetime = self.expires_at - self.issued_at
        if lifetime <= timedelta(0) or lifetime > MAX_ASSERTION_LIFETIME:
            raise ValueError("assertion lifetime must be within 0..120 seconds")
        if self.lineage.depth < 1 or self.lineage.parent != self.issuer:
            raise ValueError("the lineage must name the issuer as parent")
        if self.issuer.agent_id == self.audience.agent_id:
            raise ValueError("an agent cannot delegate to itself")
        return self


class DelegationAssertion(CoreModel):
    claims: DelegationClaims
    key_id: Identifier
    algorithm: SignatureAlgorithm
    signature: Base64UrlSignature

    def signature_bytes(self) -> bytes:
        padded = self.signature + "=" * (-len(self.signature) % 4)
        return base64.urlsafe_b64decode(padded)


def _canonical(document: object) -> bytes:
    return json.dumps(
        document, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


def canonical_delegation_payload(claims: DelegationClaims) -> bytes:
    """The exact bytes that are signed and verified (sorted-key JSON, UTF-8)."""
    return _canonical({"panasa_delegation_assertion": "v1", **claims.model_dump(mode="json")})


def encode_signature(signature: bytes) -> str:
    return base64.urlsafe_b64encode(signature).decode("ascii").rstrip("=")


def derive_delegation_key(
    key: bytes, tenant_id: str, parent_agent_id: str, parent_run_id: str, step: int, index: int
) -> str:
    """Stable logical delegation id: HMAC over length-prefixed fields with a dedicated
    domain label. Deterministic for the parent (same id after resume or restart),
    unpredictable to anyone without the key."""
    if not key:
        raise ValueError("delegation key material unavailable")
    derived = hmac.new(key, b"panasa:delegation-key:key:v1", hashlib.sha256).digest()
    fields = (tenant_id, parent_agent_id, parent_run_id, str(step), str(index))
    message = b"panasa:delegation-key:v1" + b"".join(
        len(f.encode("utf-8")).to_bytes(4, "big") + f.encode("utf-8") for f in fields
    )
    return "dk1-" + hmac.new(derived, message, hashlib.sha256).hexdigest()


# --- X11-7 request / result / reasons --------------------------------------------------------


class DelegationRequest(CoreModel):
    input: Annotated[str, StringConstraints(min_length=1, max_length=100_000)]
    input_trust: Literal["user", "untrusted_agent"]


def request_digest(operation: DelegationOperation, request: DelegationRequest | None) -> str:
    """Digest bound into the assertion. ``status``/``cancel`` carry no body."""
    body = None if request is None else request.model_dump(mode="json")
    return hashlib.sha256(_canonical({"operation": operation.value, "body": body})).hexdigest()


class DelegationStatus(StrEnum):
    COMPLETED = "completed"
    PENDING_REVIEW = "pending_review"
    DENIED = "denied"
    FAILED = "failed"
    LIMIT_EXCEEDED = "limit_exceeded"
    CANCELLED = "cancelled"


class DelegationReason(StrEnum):
    """Closed set; results and audit carry only these codes."""

    ASSERTION_INVALID = "assertion_invalid"
    ASSERTION_UNTRUSTED = "assertion_untrusted"
    ASSERTION_EXPIRED = "assertion_expired"
    ASSERTION_REPLAYED = "assertion_replayed"
    ISSUER_MISMATCH = "issuer_mismatch"
    PIN_MISMATCH = "pin_mismatch"
    TENANT_MISMATCH = "tenant_mismatch"
    OPERATION_MISMATCH = "operation_mismatch"
    DELEGATION_NOT_ACCEPTED = "delegation_not_accepted"
    REQUEST_TAMPERED = "request_tampered"
    REPLAY_CONFLICT = "replay_conflict"
    CYCLE_DETECTED = "cycle_detected"
    SUBJECT_NOT_ACCEPTED = "subject_not_accepted"
    DESTRUCTIVE_NOT_DELEGABLE = "destructive_not_delegable"
    DEPTH_EXCEEDED = "depth_exceeded"
    STEPS_EXHAUSTED = "steps_exhausted"
    TOKENS_EXHAUSTED = "tokens_exhausted"
    COST_EXHAUSTED = "cost_exhausted"
    DEADLINE_PASSED = "deadline_passed"
    PARALLELISM_EXCEEDED = "parallelism_exceeded"
    SPECIALIST_UNAVAILABLE = "specialist_unavailable"
    SPECIALIST_FAILED = "specialist_failed"
    SPECIALIST_INTERRUPTED = "specialist_interrupted"
    """draft.13: the specialist process stopped mid-run; settled once after its lease,
    never re-executed (``DelegationLedger.abandon_stale``)."""
    OUTPUT_REJECTED = "output_rejected"
    OUTPUT_TOO_LARGE = "output_too_large"
    REVIEW_REJECTED = "review_rejected"
    REVIEW_TIMED_OUT = "review_timed_out"
    NO_ROUTE = "no_route"


_R = DelegationReason
REASONS_BY_STATUS: Final[Mapping[DelegationStatus, frozenset[DelegationReason]]] = {
    DelegationStatus.DENIED: frozenset(
        {
            _R.ASSERTION_INVALID,
            _R.ASSERTION_UNTRUSTED,
            _R.ASSERTION_EXPIRED,
            _R.ASSERTION_REPLAYED,
            _R.ISSUER_MISMATCH,
            _R.PIN_MISMATCH,
            _R.TENANT_MISMATCH,
            _R.OPERATION_MISMATCH,
            _R.DELEGATION_NOT_ACCEPTED,
            _R.REQUEST_TAMPERED,
            _R.REPLAY_CONFLICT,
            _R.CYCLE_DETECTED,
            _R.SUBJECT_NOT_ACCEPTED,
            _R.DESTRUCTIVE_NOT_DELEGABLE,
        }
    ),
    DelegationStatus.LIMIT_EXCEEDED: frozenset(
        {
            _R.DEPTH_EXCEEDED,
            _R.STEPS_EXHAUSTED,
            _R.TOKENS_EXHAUSTED,
            _R.COST_EXHAUSTED,
            _R.DEADLINE_PASSED,
            _R.PARALLELISM_EXCEEDED,
        }
    ),
    DelegationStatus.FAILED: frozenset(
        {
            _R.SPECIALIST_UNAVAILABLE,
            _R.SPECIALIST_FAILED,
            _R.SPECIALIST_INTERRUPTED,
            _R.OUTPUT_REJECTED,
            _R.OUTPUT_TOO_LARGE,
        }
    ),
    DelegationStatus.COMPLETED: frozenset({_R.REVIEW_REJECTED, _R.REVIEW_TIMED_OUT, _R.NO_ROUTE}),
    DelegationStatus.CANCELLED: frozenset(),
    DelegationStatus.PENDING_REVIEW: frozenset(),
}


class DelegationUsage(CoreModel):
    input_tokens: NonNegativeInt = 0
    output_tokens: NonNegativeInt = 0
    cost_usd: NonNegativeFloat | None = None
    steps: NonNegativeInt = 0


class DelegationResult(CoreModel):
    """``output`` is UNTRUSTED_AGENT content (X11-12), at most 32 000 characters (D11-6:
    oversized output is never truncated; use ``completed_result`` which turns it into a
    typed FAILED/``output_too_large`` result)."""

    delegation_key: DelegationKey
    status: DelegationStatus
    child_run_id: RunId | None = None
    child_review_id: ReviewId | None = None
    output: Annotated[str, StringConstraints(max_length=SPECIALIST_OUTPUT_MAX_CHARS)] | None = None
    usage: DelegationUsage = Field(default_factory=DelegationUsage)
    reason: DelegationReason | None = None

    @model_validator(mode="after")
    def _combinations(self) -> Self:
        status, reason = self.status, self.reason
        if self.output is not None and (status is not DelegationStatus.COMPLETED or reason):
            raise ValueError("output only with a COMPLETED answer")
        if (self.child_review_id is not None) != (status is DelegationStatus.PENDING_REVIEW):
            raise ValueError("child_review_id only (and always) with PENDING_REVIEW")
        if status is DelegationStatus.PENDING_REVIEW and self.child_run_id is None:
            raise ValueError("a pending review names the child run")
        needs_reason = status in (
            DelegationStatus.DENIED,
            DelegationStatus.FAILED,
            DelegationStatus.LIMIT_EXCEEDED,
        )
        if needs_reason and reason is None:
            raise ValueError("this status needs a reason")
        if reason is not None and reason not in REASONS_BY_STATUS[status]:
            raise ValueError("the reason does not belong to this status")
        return self


def completed_result(
    delegation_key: str, child_run_id: str, output: str, usage: DelegationUsage
) -> DelegationResult:
    """D11-6: an answer above the limit becomes FAILED/``output_too_large``; never cut."""
    if len(output) > SPECIALIST_OUTPUT_MAX_CHARS:
        return DelegationResult(
            delegation_key=delegation_key,
            status=DelegationStatus.FAILED,
            child_run_id=child_run_id,
            usage=usage,
            reason=DelegationReason.OUTPUT_TOO_LARGE,
        )
    return DelegationResult(
        delegation_key=delegation_key,
        status=DelegationStatus.COMPLETED,
        child_run_id=child_run_id,
        output=output,
        usage=usage,
    )


# --- X11-6 specialist-side validation ---------------------------------------------------------


class DelegationRefusedError(PolicyBlockedError):
    """A delegation refused by the specialist before any work. ``reason`` is a code."""

    def __init__(self, reason: DelegationReason) -> None:
        self.reason = reason
        super().__init__()

    @property
    def status(self) -> DelegationStatus:
        for status, reasons in REASONS_BY_STATUS.items():
            if self.reason in reasons:
                return status
        return DelegationStatus.DENIED


@runtime_checkable
class DelegationTrustDomain(Protocol):
    """D11-5: customer-controlled signing keys per TENANT trust domain, with rotation
    (several valid key ids) and revocation (a revoked key id is never trusted)."""

    def tenant_of(self, key_id: str, algorithm: SignatureAlgorithm) -> str | None:
        """The tenant whose trust domain holds this NON-revoked key, for this algorithm."""
        ...

    async def verify(
        self, key_id: str, algorithm: SignatureAlgorithm, payload: bytes, signature: bytes
    ) -> bool: ...


class TenantKeyTrustDomain:
    """``DelegationTrustDomain`` over a customer-anchored ``SignatureVerifier`` plus the
    deployer-provisioned key → tenant binding."""

    def __init__(self, verifier: SignatureVerifier, key_tenants: Mapping[str, str]) -> None:
        self._verifier = verifier
        self._tenants = dict(key_tenants)

    def tenant_of(self, key_id: str, algorithm: SignatureAlgorithm) -> str | None:
        if not self._verifier.trusts(key_id, algorithm):
            return None
        return self._tenants.get(key_id)

    async def verify(
        self, key_id: str, algorithm: SignatureAlgorithm, payload: bytes, signature: bytes
    ) -> bool:
        return await self._verifier.verify(key_id, algorithm, payload, signature)


@runtime_checkable
class NonceCache(Protocol):
    async def remember(self, tenant_id: str, nonce: str, until: datetime) -> bool:
        """Atomically record ``nonce``. True the first time; False if already seen (replay).
        Entries may be forgotten only after ``until``."""
        ...


class VerifiedDelegation(CoreModel):
    claims: DelegationClaims
    acceptance: DelegationAcceptance


async def verify_delegation_assertion(
    assertion: DelegationAssertion,
    *,
    operation: DelegationOperation,
    received_digest: str,
    audience: SpecialistPin,
    tenant_id: str,
    acceptance: Sequence[DelegationAcceptance],
    trust: DelegationTrustDomain,
    nonces: NonceCache,
    now: datetime,
) -> VerifiedDelegation:
    """Ordered, independent specialist-side validation (contract §7 steps 1-13). Raises
    ``DelegationRefusedError`` with the FIRST failing reason; nothing executes on failure.
    Step 14 (idempotency) belongs to the caller's ``DelegationLedger``."""
    claims = assertion.claims
    reasons = DelegationReason
    # 2. trusted key for this algorithm, not revoked, bound to a tenant trust domain
    key_tenant = trust.tenant_of(assertion.key_id, assertion.algorithm)
    if key_tenant is None:
        raise DelegationRefusedError(reasons.ASSERTION_UNTRUSTED)
    # 3. signature over the canonical payload
    try:
        signature = assertion.signature_bytes()
    except (binascii.Error, ValueError):
        raise DelegationRefusedError(reasons.ASSERTION_INVALID) from None
    payload = canonical_delegation_payload(claims)
    try:
        valid = await trust.verify(assertion.key_id, assertion.algorithm, payload, signature)
    except Exception:
        valid = False
    if not valid:
        raise DelegationRefusedError(reasons.ASSERTION_INVALID)
    # 4. lifetime with tolerance
    if claims.issued_at > now + ASSERTION_CLOCK_TOLERANCE or now > (
        claims.expires_at + ASSERTION_CLOCK_TOLERANCE
    ):
        raise DelegationRefusedError(reasons.ASSERTION_EXPIRED)
    # 5. the key's trust domain is the claimed tenant (one key per tenant domain, D11-5)
    if key_tenant != claims.tenant_id:
        raise DelegationRefusedError(reasons.ISSUER_MISMATCH)
    # 6. exact audience pin
    if claims.audience != audience:
        raise DelegationRefusedError(reasons.PIN_MISMATCH)
    # 7. tenant isolation
    if claims.tenant_id != tenant_id:
        raise DelegationRefusedError(reasons.TENANT_MISMATCH)
    # 7b. bound operation (D11-5)
    if claims.operation is not operation:
        raise DelegationRefusedError(reasons.OPERATION_MISMATCH)
    # 8. specialist accepts this orchestrator
    entry = next((a for a in acceptance if a.orchestrator_agent_id == claims.issuer.agent_id), None)
    if entry is None:
        raise DelegationRefusedError(reasons.DELEGATION_NOT_ACCEPTED)
    # 9. exact request body
    if not hmac.compare_digest(claims.request_digest, received_digest):
        raise DelegationRefusedError(reasons.REQUEST_TAMPERED)
    # 10. single-use nonce
    if not await nonces.remember(
        claims.tenant_id, claims.nonce, claims.expires_at + ASSERTION_CLOCK_TOLERANCE
    ):
        raise DelegationRefusedError(reasons.ASSERTION_REPLAYED)
    # 11. lineage: cycle and depth
    if audience.agent_id in {pin.agent_id for pin in claims.lineage.ancestry}:
        raise DelegationRefusedError(reasons.CYCLE_DETECTED)
    if claims.lineage.depth > MAX_DELEGATION_DEPTH:
        raise DelegationRefusedError(reasons.DEPTH_EXCEEDED)
    # 12. envelope (only for new work)
    if operation is DelegationOperation.DELEGATE:
        envelope = claims.envelope
        if now >= envelope.deadline:
            raise DelegationRefusedError(reasons.DEADLINE_PASSED)
        if envelope.steps < 1:
            raise DelegationRefusedError(reasons.STEPS_EXHAUSTED)
        if envelope.tokens is not None and envelope.tokens < 1:
            raise DelegationRefusedError(reasons.TOKENS_EXHAUSTED)
        if envelope.cost_usd is not None and envelope.cost_usd <= 0:
            raise DelegationRefusedError(reasons.COST_EXHAUSTED)
    # 13. forwarded subject only if accepted (never a silent anonymous fallback)
    if claims.initiator.subject_id is not None and not entry.accept_delegated_subjects:
        raise DelegationRefusedError(reasons.SUBJECT_NOT_ACCEPTED)
    return VerifiedDelegation(claims=claims, acceptance=entry)


# --- X11-4/5 effective authority ---------------------------------------------------------------


class EffectiveAuthority(CoreModel):
    operations: frozenset[ToolName]
    max_risk: DelegableRisk
    allow_review_pause: bool


def narrow_grant(received: DelegationGrant, configured: DelegationGrant) -> DelegationGrant:
    """Monotonic narrowing for the next hop: the result never exceeds either input."""
    if received.operations == "specialist_definition":
        operations = configured.operations
    elif configured.operations == "specialist_definition":
        operations = received.operations
    else:
        operations = tuple(o for o in configured.operations if o in set(received.operations))
    rank = min(risk_rank(_RISK_OF[received.max_risk]), risk_rank(_RISK_OF[configured.max_risk]))
    max_risk = next(k for k, v in _RISK_OF.items() if risk_rank(v) == rank)
    return DelegationGrant(
        operations=operations,
        max_risk=max_risk,  # type: ignore[arg-type]
        allow_review_pause=received.allow_review_pause and configured.allow_review_pause,
    )


def effective_delegation_authority(
    specialist_operations: Mapping[str, ToolRisk],
    grant: DelegationGrant,
    acceptance: DelegationAcceptance,
    initiator: InitiatorAuthority,
) -> EffectiveAuthority:
    """child exposed ∩ grant ∩ risk ≤ min(grant, acceptance, initiator). DESTRUCTIVE never
    (D11-1). HIGH only if every side allows HIGH AND review pauses are allowed (the
    specialist's own HITL approval still applies at execution)."""
    ranks = [
        risk_rank(_RISK_OF[r]) for r in (grant.max_risk, acceptance.max_risk, initiator.max_risk)
    ]
    ceiling = min(ranks)
    if ceiling >= risk_rank(ToolRisk.HIGH) and not grant.allow_review_pause:
        ceiling = risk_rank(ToolRisk.MEDIUM)
    allowed_names = None if grant.operations == "specialist_definition" else set(grant.operations)
    operations = frozenset(
        name
        for name, risk in specialist_operations.items()
        if risk is not ToolRisk.DESTRUCTIVE
        and risk_rank(risk) <= ceiling
        and (allowed_names is None or name in allowed_names)
    )
    max_risk = next(k for k, v in _RISK_OF.items() if risk_rank(v) == ceiling)
    return EffectiveAuthority(
        operations=operations,
        max_risk=max_risk,  # type: ignore[arg-type]
        allow_review_pause=grant.allow_review_pause,
    )


# --- X11-8 idempotency ledger -----------------------------------------------------------------


class LedgerOutcome(StrEnum):
    NEW = "new"
    DUPLICATE = "duplicate"
    CONFLICT = "conflict"


class LedgerBegin(CoreModel):
    outcome: LedgerOutcome
    result: DelegationResult | None = None
    """Stored result for DUPLICATE (``None`` while the first execution is still running)."""


@runtime_checkable
class DelegationLedger(Protocol):
    """Specialist-side idempotency store, namespaced by (tenant, audience pin, key) and bound
    to the delegation's ``origin`` (``delegation_origin``: issuer pin and parent run)."""

    async def begin(
        self,
        tenant_id: str,
        audience: SpecialistPin,
        delegation_key: str,
        request_digest: str,
        origin: str,
    ) -> LedgerBegin:
        """ATOMIC: NEW exactly once per (tenant, audience, key); DUPLICATE for the same
        digest AND origin afterwards (never re-execute); CONFLICT otherwise."""
        ...

    async def record(
        self, tenant_id: str, audience: SpecialistPin, result: DelegationResult
    ) -> None:
        """Store (or replace) the current result for ``result.delegation_key``."""
        ...

    async def lookup(
        self, tenant_id: str, audience: SpecialistPin, delegation_key: str, origin: str
    ) -> DelegationResult | None:
        """The current result for (tenant, audience pin, key), or ``None`` if the key is
        unknown, belongs to another origin (no oracle) OR its first execution has not
        recorded a result yet. Used by ``status`` and ``cancel``, which carry no request
        body (D11-A3)."""
        ...

    async def abandon_stale(
        self,
        tenant_id: str,
        audience: SpecialistPin,
        delegation_key: str,
        origin: str,
        began_before: datetime,
        result: DelegationResult,
    ) -> DelegationResult | None:
        """draft.13: ATOMIC. If the key was begun by ``origin`` BEFORE ``began_before`` and
        still has no result (its execution died with the process), store ``result`` and
        return it; if a result is already stored, return that one unchanged. ``None`` for
        an unknown key, another origin, or an execution still inside its lease. The
        ledger records when each key began (its own clock)."""
        ...


def delegation_origin(claims: DelegationClaims) -> str:
    """Who a delegation belongs to: the exact issuer pin and the parent run (root and
    parent run ids). Status and cancel are answered only for the same origin."""
    lineage = claims.lineage
    return hashlib.sha256(
        _canonical(
            {
                "issuer": claims.issuer.model_dump(mode="json"),
                "root_run_id": lineage.root_run_id,
                "parent_run_id": lineage.parent_run_id,
            }
        )
    ).hexdigest()


def specialist_security_context_fields(
    claims: DelegationClaims, acceptance: DelegationAcceptance
) -> dict[str, object]:
    """What the SPECIALIST's own authentication step issues its ``SecurityContext`` from
    (D11-5): a SERVICE principal for the parent pin, the delegation scope, and the
    forwarded subject as DELEGATED only when accepted. Never a credential."""
    subject_id = claims.initiator.subject_id if acceptance.accept_delegated_subjects else None
    principal = f"agent:{claims.issuer.agent_id}@v{claims.issuer.version}"
    return {
        "tenant_id": claims.tenant_id,
        "agent_id": claims.audience.agent_id,
        "principal_id": principal,
        "principal_type": PrincipalType.SERVICE,
        "scopes": frozenset({DELEGATION_SCOPE}),
        "subject_id": subject_id,
        "subject_source": SubjectSource.DELEGATED if subject_id else SubjectSource.NONE,
        "asserted_by": principal if subject_id else None,
    }
