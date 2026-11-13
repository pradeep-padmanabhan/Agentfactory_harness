"""F-3T: classification of a CRASHED STANDARD run (policy
``docs/architecture/D16C_F3T_STANDARD_RUN_RECOVERY_POLICY.md``; implementation approved
2026-11-12, behind the runtime's default-off ``PANASA_RECOVER_STANDARD_RUNS``).

Pure: it judges the run's last checkpoint and the DURABLE tool-journal rows of the in-flight
step. Nothing in memory, no adapter call. Ambiguity is case D.

* **A, before any external side effect:** the crash was in ``prepare`` or ``model``, or in
  ``tools`` where NO pending call has a journal row, or where the rows that exist are a PREFIX
  of finished ``not_executed`` attempts.
* **C, confirmed failed side effect:** like A, but the prefix holds at least one finished
  ``failed`` attempt (a definite, evidence-backed rejection: no effect).
* **B, confirmed successful side effect:** a pending call's attempt FINISHED with success but
  the step was never checkpointed. Never re-executed; reconciliation as before.
* **D, unknown:** a ``started`` or ``unknown`` attempt (S6/S7), rows that are not a prefix,
  a HITL claim in flight (``resume`` or ``awaiting``), a delegated child run, any other step,
  or a journal that cannot be read. Never resent; reconciliation as before.

Only A and C are continued. For C (and ``not_executed`` prefixes) the recorded result is
REPLAYED to the model, never re-executed: a definite rejection is not transient (S14)."""

import hashlib
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Any, Final, Protocol, runtime_checkable

from panasa_runtime_core.contracts.common import RunId
from panasa_runtime_core.contracts.delegation import InitiatorAuthority
from panasa_runtime_core.contracts.security import SecurityContext
from panasa_runtime_core.contracts.tools import ToolOutcome, ToolResult
from panasa_runtime_core.framework.engine import RunState

from agent_harness.tool_journal import AttemptView

TOOL_REJECTED: Final = "tool_rejected"
TOOL_NOT_EXECUTED: Final = "tool_not_executed"
RECOVERABLE_STEPS: Final = frozenset({"prepare", "model"})


class RecoveryIdentityView(Protocol):
    """What a recovery identity record holds (identifiers only, never a token)."""

    @property
    def initiator(self) -> InitiatorAuthority: ...

    @property
    def agent_version(self) -> int: ...

    @property
    def definition_hash(self) -> str: ...

    @property
    def original_scopes(self) -> frozenset[str]: ...

    @property
    def scope_digest(self) -> str: ...


@runtime_checkable
class RecoveryIdentityStore(Protocol):
    """F3T-D2 (approved 2026-11-12, local): a short-lived, tenant-scoped record of WHO started a
    standard run, kept apart from the checkpoint (which holds no identity). PostgreSQL:
    ``panasa_providers_postgres.recovery_identity.PgRecoveryIdentityStore`` (gated 0024)."""

    async def record(
        self,
        security_context: SecurityContext,
        run_id: RunId,
        *,
        initiator: InitiatorAuthority,
        agent_version: int,
        definition_hash: str,
        original_scopes: Iterable[str],
        scope_digest: str,
    ) -> bool:
        """Write once; False if a DIFFERENT record exists, or the run was retired."""
        ...

    async def read(
        self, security_context: SecurityContext, run_id: RunId
    ) -> RecoveryIdentityView | None:
        """The UNEXPIRED record of this tenant and agent's run, or None."""
        ...

    async def retire(self, security_context: SecurityContext, run_id: RunId) -> None: ...


@dataclass(frozen=True, slots=True)
class CurrentAuthorization:
    """The customer's CURRENT view of the recorded initiator (IdP, credential registry,
    grants), obtained at recovery time, never from the run."""

    active: bool
    """The principal still exists and is enabled."""
    may_invoke: bool
    """It may still invoke THIS agent version."""
    scopes: frozenset[str]
    """Its verified scopes now."""


@runtime_checkable
class CurrentAuthorizationSource(Protocol):
    """Revalidation before recovery. None, an error or an inactive principal refuses."""

    async def current(
        self, recovery: SecurityContext, initiator: InitiatorAuthority, *, agent_version: int
    ) -> CurrentAuthorization | None: ...


@dataclass(frozen=True, slots=True)
class EffectiveAuthority:
    scopes: frozenset[str]
    max_risk: str


def verify_original(
    identity: "RecoveryIdentityView", high_risk_scopes: Iterable[str]
) -> str | None:
    """Independent reconstruction of the ORIGINAL authorisation from the record: the scopes
    must hash to the recorded digest, and the delegable risk derived from them (D11-2) must be
    the recorded one. Otherwise the record cannot be trusted: a reason code."""
    if scope_digest(identity.original_scopes) != identity.scope_digest:
        return "original_authorization_unverifiable"
    derived = "HIGH" if set(identity.original_scopes) & set(high_risk_scopes) else "MEDIUM"
    if derived != identity.initiator.max_risk:
        return "original_authorization_unverifiable"
    return None


def effective_authority(
    original: frozenset[str], current: CurrentAuthorization, high_risk_scopes: Iterable[str]
) -> EffectiveAuthority:
    """Effective recovery permissions = original ∩ current (never more than either)."""
    scopes = frozenset(original) & frozenset(current.scopes)
    risk = "HIGH" if scopes & set(high_risk_scopes) else "MEDIUM"
    return EffectiveAuthority(scopes, risk)


@dataclass
class RecoveryGrant:
    """F3T-D3: the authority a RECOVERED run executes under, held only while it executes.
    ``effective_scopes`` (original ∩ current at recovery) never grows; every revalidation
    can only keep or refuse it."""

    recovery: SecurityContext
    initiator: InitiatorAuthority
    agent_version: int
    effective_scopes: frozenset[str]


def revalidation_refusal(grant: RecoveryGrant, current: CurrentAuthorization | None) -> str | None:
    """F3T-D3: the customer's CURRENT authorisation, read again immediately before a
    privileged external operation of a recovered run. Missing, inactive, no longer allowed
    to invoke the agent, or no longer holding every effective scope (an authorisation changed
    during execution: conflicting) refuses. A WIDER current authorisation changes nothing."""
    if current is None or not current.active:
        return "principal_inactive"
    if not current.may_invoke:
        return "permission_removed"
    if not grant.effective_scopes <= frozenset(current.scopes):
        return "authorization_changed"
    return None


@dataclass
class _StoredIdentity:
    initiator: InitiatorAuthority
    agent_version: int
    definition_hash: str
    original_scopes: frozenset[str]
    scope_digest: str
    expires_at: datetime


class InMemoryRecoveryIdentityStore:
    """TEST ONLY: the PostgreSQL rules (write once, expiry at read, tenant/agent scoping)."""

    production_ready = False

    def __init__(self, clock: Callable[[], datetime], ttl: timedelta = timedelta(hours=6)) -> None:
        self.rows: dict[tuple[str, str, str], _StoredIdentity] = {}
        self.tombstones: set[tuple[str, str, str]] = set()
        self._clock = clock
        self._ttl = ttl

    async def record(
        self,
        security_context: SecurityContext,
        run_id: RunId,
        *,
        initiator: InitiatorAuthority,
        agent_version: int,
        definition_hash: str,
        original_scopes: Iterable[str],
        scope_digest: str,
    ) -> bool:
        key = (security_context.tenant_id, security_context.agent_id, run_id)
        if key in self.tombstones:
            return False  # a terminated run is never recoverable again
        row = _StoredIdentity(
            initiator,
            agent_version,
            definition_hash,
            frozenset(original_scopes),
            scope_digest,
            self._clock() + self._ttl,
        )
        existing = self.rows.get(key)
        if existing is None:
            self.rows[key] = row
            return True
        return (
            existing.initiator,
            existing.agent_version,
            existing.definition_hash,
            existing.scope_digest,
        ) == (initiator, agent_version, definition_hash, scope_digest)

    async def read(
        self, security_context: SecurityContext, run_id: RunId
    ) -> _StoredIdentity | None:
        row = self.rows.get((security_context.tenant_id, security_context.agent_id, run_id))
        return row if row is not None and row.expires_at > self._clock() else None

    async def retire(self, security_context: SecurityContext, run_id: RunId) -> None:
        key = (security_context.tenant_id, security_context.agent_id, run_id)
        self.tombstones.add(key)
        self.rows.pop(key, None)


def scope_digest(scopes: Iterable[str]) -> str:
    """SHA-256 of the initiator's verified scopes (sorted): binds the authorisation scope the
    run started with, without storing the scopes themselves."""
    return hashlib.sha256("\n".join(sorted(scopes)).encode("utf-8")).hexdigest()


def identity_defects(identity: RecoveryIdentityView, state: RunState) -> str | None:
    """A reason code when the record does not bind THIS run exactly (version, hash)."""
    execution = state.execution
    if str(identity.agent_version) != execution.agent_version:
        return "identity_version_mismatch"
    if identity.definition_hash != execution.definition_hash:
        return "identity_definition_mismatch"
    return None


def recovery_event_id(tenant_id: str, agent_id: str, run_id: str, sequence: int, phase: str) -> str:
    """Immutable event identity: the same recovery phase of the same checkpoint always has the
    same id, so a retried emission (after a crash, or a repeated sweep) is deduplicated by the
    audit store instead of adding a second event."""
    digest = hashlib.sha256(f"{tenant_id}|{agent_id}|{run_id}|{sequence}|{phase}".encode())
    return f"run-recovered-{phase}-{digest.hexdigest()[:32]}"


class RecoveryCase(StrEnum):
    BEFORE_SIDE_EFFECT = "A"
    CONFIRMED_SUCCESS = "B"
    CONFIRMED_FAILURE = "C"
    UNKNOWN = "D"


@dataclass(frozen=True, slots=True)
class Classification:
    case: RecoveryCase
    reason: str
    """A fixed code, for the audit event."""
    replay: Mapping[str, ToolResult]
    """call_id -> the recorded result to give the model instead of executing (A/C only)."""

    @property
    def continuable(self) -> bool:
        return self.case in (RecoveryCase.BEFORE_SIDE_EFFECT, RecoveryCase.CONFIRMED_FAILURE)


def _unknown(reason: str) -> Classification:
    return Classification(RecoveryCase.UNKNOWN, reason, {})


def pending_call_ids(state: RunState) -> list[str]:
    pending = state.data.get("pending")
    if not isinstance(pending, list):
        return []
    return [str(c.get("call_id")) for c in pending if isinstance(c, Mapping)]


def classify(state: RunState, attempts: Mapping[str, AttemptView] | None) -> Classification:
    """``attempts``: the journal rows for the pending call ids (absent id: no row), or None
    when no journal is available (then only a crash outside ``tools`` is classifiable)."""
    data: Mapping[str, Any] = state.data
    if state.resume is not None or "awaiting" in data:
        return _unknown("hitl_claim_in_flight")  # approved_resume_interrupted stays reconciled
    if state.execution.lineage is not None:
        return _unknown("delegated_run")
    if state.current_step in RECOVERABLE_STEPS:
        return Classification(RecoveryCase.BEFORE_SIDE_EFFECT, "crash_outside_tools", {})
    if state.current_step != "tools":
        return _unknown("unrecognised_step")
    calls = pending_call_ids(state)
    if not calls:
        return _unknown("tools_step_without_pending_calls")
    if attempts is None:
        return _unknown("journal_unavailable")
    replay: dict[str, ToolResult] = {}
    rejected = False
    seen_gap = False
    for call_id in calls:
        row = attempts.get(call_id)
        if row is None:
            seen_gap = True
            continue
        if seen_gap:
            return _unknown("journal_rows_not_a_prefix")  # calls run strictly in order
        if row.state != "finished":
            return _unknown(f"attempt_{row.state}")
        if row.failure_class == "failed":
            rejected = True
            replay[call_id] = ToolResult(
                call_id=call_id, outcome=ToolOutcome.ERROR, reason_code=TOOL_REJECTED
            )
        elif row.failure_class == "not_executed":
            outcome = (
                ToolOutcome.DENIED if row.outcome == ToolOutcome.DENIED.value else ToolOutcome.ERROR
            )
            replay[call_id] = ToolResult(
                call_id=call_id, outcome=outcome, reason_code=TOOL_NOT_EXECUTED
            )
        elif row.outcome == ToolOutcome.SUCCESS.value:
            return Classification(RecoveryCase.CONFIRMED_SUCCESS, "finished_not_checkpointed", {})
        else:
            return _unknown("finished_without_definite_class")
    if rejected:
        return Classification(RecoveryCase.CONFIRMED_FAILURE, "definite_rejection", replay)
    reason = "no_attempt_started" if not replay else "attempts_not_executed"
    return Classification(RecoveryCase.BEFORE_SIDE_EFFECT, reason, replay)


def call_ids_to_read(state: RunState) -> Sequence[str]:
    return pending_call_ids(state) if state.current_step == "tools" else []


__all__ = [
    "TOOL_NOT_EXECUTED",
    "TOOL_REJECTED",
    "Classification",
    "CurrentAuthorization",
    "CurrentAuthorizationSource",
    "EffectiveAuthority",
    "InMemoryRecoveryIdentityStore",
    "RecoveryCase",
    "RecoveryIdentityStore",
    "RecoveryIdentityView",
    "call_ids_to_read",
    "classify",
    "effective_authority",
    "identity_defects",
    "pending_call_ids",
    "recovery_event_id",
    "scope_digest",
    "verify_original",
]
