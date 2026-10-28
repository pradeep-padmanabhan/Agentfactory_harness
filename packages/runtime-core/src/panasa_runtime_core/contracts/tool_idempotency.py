"""Tool idempotency contracts (draft.16; D16-C tool idempotency plan revision 3).

Exactly-once external execution is NOT claimed. These names let the Harness:

- classify every tool failure into exactly three classes, with anything unclassified
  treated as ``UNKNOWN`` (``classify_tool_failure``);
- give one logical tool call a stable operation id and a derived idempotency key that an
  external system may use to deduplicate retries of THAT call (``tool_operation_id``,
  ``tool_idempotency_key``);
- identify a business operation across fresh calls, sessions and runs
  (``business_reference``) and bind duplicate approvals to the exact arguments
  (``tool_arguments_digest``).

A key protects one logical tool call only. Automatic retries additionally require an
approved, provider-specific capability record (``config.agent_definition``).
"""

import hashlib
import json
from collections.abc import Mapping, Sequence
from enum import StrEnum
from typing import Annotated, Any, Final, Literal, Protocol, runtime_checkable

from pydantic import AwareDatetime, PositiveInt, StringConstraints

from panasa_runtime_core.contracts.common import (
    CoreModel,
    Identifier,
    ReasonCode,
    VersionLabel,
)
from panasa_runtime_core.contracts.security import SecurityContext
from panasa_runtime_core.contracts.tools import (
    ToolCall,
    ToolOutcome,
    ToolProvider,
    ToolResult,
    tool_call_digest,
)

ToolOperationId = Annotated[str, StringConstraints(pattern=r"^op1-[0-9a-f]{64}$")]
IdempotencyKey = Annotated[str, StringConstraints(pattern=r"^ik1-[0-9a-f]{64}$")]
BusinessReference = Annotated[str, StringConstraints(pattern=r"^br1-[0-9a-f]{64}$")]
ArgumentsDigest = Annotated[str, StringConstraints(pattern=r"^sha256:[0-9a-f]{64}$")]

IDEMPOTENCY_KEY_DOMAIN: Final = "panasa-tool-idempotency/v1"


class ToolIdempotency(StrEnum):
    NONE = "none"
    """Default: never retried automatically; an uncertain outcome is reconciled."""
    KEYED = "keyed"
    """The external system deduplicates by idempotency key (approved capability)."""
    NATURAL = "natural"
    """Repeating has no additional effect (approved capability)."""


class ToolFailureClass(StrEnum):
    NOT_EXECUTED = "not_executed"
    """DEFINITE_NOT_EXECUTED: the adapter proves no external effect occurred."""
    FAILED = "failed"
    """DEFINITE_FAILED: the external system explicitly rejected it; no effect occurred."""
    UNKNOWN = "unknown"
    """Execution may have happened. The default for anything unclassified."""


TOOL_NOT_EXECUTED: Final = "tool_not_executed"
TOOL_REJECTED: Final = "tool_rejected"
TOOL_OUTCOME_UNKNOWN: Final = "tool_outcome_unknown"
TOOL_TRANSIENT: Final = "tool_transient"
DEFINITE_REASON_CODES: Final = frozenset({TOOL_NOT_EXECUTED, TOOL_REJECTED})
"""The ONLY ``ToolResult.reason_code`` values the Harness treats as definite failures."""


class ToolNotExecutedError(Exception):
    """Raised by an adapter ONLY when it can prove the request never reached the external
    system (for example a connection refused before any byte was written)."""


class ReconciliationAttemptActiveError(Exception):
    """A reconciliation resolution was refused because the item's attempt still holds a
    live owner lease: a request may be in flight right now, so releasing its business
    claim could allow a duplicate (D-3). Retry after the lease has expired."""


class ToolRejectedError(Exception):
    """Raised by an adapter ONLY when the external system explicitly confirmed a rejection
    with no effect, under a mapping recorded in the adapter's classification record."""


def classify_tool_failure(
    result: ToolResult | None = None, error: BaseException | None = None
) -> ToolFailureClass:
    """The single classification point. Exactly one of ``result`` or ``error``.

    - ``ToolNotExecutedError``, a ``DENIED`` result (the provider refused before
      executing) or reason code ``tool_not_executed`` → ``NOT_EXECUTED``;
    - ``ToolRejectedError`` or reason code ``tool_rejected`` → ``FAILED``;
    - everything else, including every other ``ERROR`` reason code and every other
      exception → ``UNKNOWN``.
    """
    if error is not None:
        if result is not None:
            raise ValueError("classify exactly one of result or error")
        if isinstance(error, ToolNotExecutedError):
            return ToolFailureClass.NOT_EXECUTED
        if isinstance(error, ToolRejectedError):
            return ToolFailureClass.FAILED
        return ToolFailureClass.UNKNOWN
    if result is None:
        raise ValueError("classify exactly one of result or error")
    if result.outcome is ToolOutcome.SUCCESS:
        raise ValueError("a successful result is not a failure")
    if result.outcome is ToolOutcome.DENIED:
        return ToolFailureClass.NOT_EXECUTED
    if result.outcome is ToolOutcome.ERROR:
        if result.reason_code == TOOL_NOT_EXECUTED:
            return ToolFailureClass.NOT_EXECUTED
        if result.reason_code == TOOL_REJECTED:
            return ToolFailureClass.FAILED
    return ToolFailureClass.UNKNOWN


def _canonical(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


def tool_operation_id(tenant_id: str, agent_id: str, run_id: str, call: ToolCall) -> str:
    """``op1-`` + SHA-256 over canonical ``[tenant_id, agent_id, run_id, tool_call_digest]``.

    Stable for one logical tool call; distinct per tenant, agent, run and call."""
    digest = hashlib.sha256(_canonical([tenant_id, agent_id, run_id, tool_call_digest(call)]))
    return "op1-" + digest.hexdigest()


def tool_idempotency_key(operation_id: str) -> str:
    """``ik1-`` + SHA-256(domain + operation_id): what an external system sees (D7).
    The internal operation id is never sent to a third party."""
    if not operation_id.startswith("op1-"):
        raise ValueError("not a tool operation id")
    digest = hashlib.sha256((IDEMPOTENCY_KEY_DOMAIN + operation_id).encode("utf-8"))
    return "ik1-" + digest.hexdigest()


def tool_arguments_digest(tool_name: str, arguments: Mapping[str, Any]) -> str:
    """``sha256:`` over canonical ``{tool_name, arguments}``. Unlike ``tool_call_digest`` it
    excludes ``call_id``, so a duplicate approval stays bound to the exact arguments even
    when the model issues a fresh call."""
    payload = {"tool_name": tool_name, "arguments": dict(arguments)}
    return "sha256:" + hashlib.sha256(_canonical(payload)).hexdigest()


def business_reference(
    tenant_id: str,
    scope_agent_id: str,
    operation_class: str,
    source: Literal["arguments", "caller"],
    values: Sequence[Any],
) -> str:
    """``br1-`` + SHA-256 over canonical ``[tenant, scope agent ("" for tenant scope),
    operation class, source, values]``."""
    digest = hashlib.sha256(
        _canonical([tenant_id, scope_agent_id, operation_class, source, list(values)])
    )
    return "br1-" + digest.hexdigest()


class ToolOperation(CoreModel):
    """One logical external operation and its current attempt (journal-durable)."""

    operation_id: ToolOperationId
    idempotency_key: IdempotencyKey
    idempotency: ToolIdempotency
    attempt: PositiveInt
    capability_id: Identifier | None = None
    capability_version: PositiveInt | None = None
    business_reference: BusinessReference | None = None


class AdapterIdentity(CoreModel):
    adapter_id: Identifier
    adapter_version: VersionLabel


class LookupResult(CoreModel):
    """A side-effect-free lookup of an operation by its key. ``authoritative`` is the
    adapter's claim; the Harness honours it only where the capability record says so."""

    status: Literal["executed", "not_executed", "unknown"]
    authoritative: bool
    evidence_code: ReasonCode


@runtime_checkable
class IdempotentToolProvider(ToolProvider, Protocol):
    """A ``ToolProvider`` that can send an operation with its idempotency key and look an
    operation up without side effects. Implementing it enables NOTHING by itself: automatic
    retries require an approved capability record that names this adapter."""

    def adapter_identity(self) -> AdapterIdentity: ...

    async def execute_operation(
        self, call: ToolCall, security_context: SecurityContext, operation: ToolOperation
    ) -> ToolResult: ...

    async def lookup_operation(
        self, call: ToolCall, security_context: SecurityContext, operation: ToolOperation
    ) -> LookupResult: ...


class AttemptLease(CoreModel):
    """Proof that THIS process owns a journalled attempt (plan §5.4). Times are DATABASE
    time. The owner nonce (the journal row's claim token) is opaque and never logged or
    audited."""

    owner_nonce: Annotated[str, StringConstraints(min_length=1, max_length=128)]
    attempt: PositiveInt
    lease_until: AwareDatetime
    db_now: AwareDatetime
    first_attempt_at: AwareDatetime
    last_attempt_at: AwareDatetime | None = None
    """When the latest attempt was recorded as sent (T1/T2); the takeover stale bound is
    measured from here."""

    def __repr__(self) -> str:
        return f"AttemptLease(attempt={self.attempt}, lease_until={self.lease_until.isoformat()})"


@runtime_checkable
class OperationJournal(Protocol):
    """Write-ahead journal with owner leases (plan §5.3). Every method that precedes an
    external attempt returns ``None`` unless ownership is CONFIRMED: ``None`` always means
    "not owned: do not execute"."""

    async def begin_operation(
        self,
        security_context: SecurityContext,
        run_id: str,
        call: ToolCall,
        operation: ToolOperation,
        lease_seconds: float,
    ) -> AttemptLease | None:
        """T1: exactly one owner per (run, call); attempt 1 recorded as sent."""
        ...

    async def record_attempt(
        self,
        security_context: SecurityContext,
        run_id: str,
        call_id: str,
        lease: AttemptLease,
        attempt: int,
        lease_seconds: float,
    ) -> AttemptLease | None:
        """T2: before attempt ``attempt`` (= lease.attempt + 1) is sent; or a lease renewal
        when ``attempt == lease.attempt``. Owner token required."""
        ...

    async def takeover(
        self,
        security_context: SecurityContext,
        run_id: str,
        call: ToolCall,
        operation: ToolOperation,
        lease_seconds: float,
    ) -> AttemptLease | None:
        """T3: transfer ownership of a keyed/natural attempt whose lease expired (same
        digest and operation id; no open reconciliation item). Sends NOTHING."""
        ...

    async def finish_operation(
        self,
        security_context: SecurityContext,
        run_id: str,
        call_id: str,
        lease: AttemptLease,
        outcome: ToolOutcome,
        failure_class: ToolFailureClass | None,
    ) -> None:
        """T4: owner token required; idempotent."""
        ...

    async def mark_unknown(
        self,
        security_context: SecurityContext,
        run_id: str,
        call_id: str,
        lease: AttemptLease,
        reason: ReasonCode,
    ) -> bool:
        """T5: in ONE transaction the attempt becomes ``unknown`` and its reconciliation
        item (carrying the key for keyed/natural operations) and its audited
        ``reconciliation.opened`` event are written. Owner token required. True once
        confirmed (idempotent)."""
        ...


class DuplicateApprovalRequest(CoreModel):
    """What a durable duplicate approval is bound to (plan §6.1). Recomputed from the
    verified definition and the CURRENT call immediately before execution."""

    review_id: Identifier
    run_id: Identifier
    call: ToolCall
    provider: Annotated[str, StringConstraints(min_length=1, max_length=512)]
    operation: Identifier
    business_reference: BusinessReference
    arguments_digest: ArgumentsDigest
    scope_agent: Annotated[str, StringConstraints(max_length=256)]
    operation_class: Identifier
    window_s: PositiveInt


@runtime_checkable
class BusinessOperationGuard(Protocol):
    """Generic business-level duplicate prevention (plan §6)."""

    async def claim(
        self,
        security_context: SecurityContext,
        *,
        reference: str,
        scope_agent: str,
        operation_class: str,
        run_id: str,
        call_id: str,
        window_s: int,
    ) -> Literal["claimed", "duplicate"]: ...

    async def consume_duplicate_approval(
        self, security_context: SecurityContext, request: DuplicateApprovalRequest
    ) -> bool:
        """In ONE transaction: revalidate the approved review and the approval's binding
        against ``request``, consume it once, and claim the reference for this call.
        False: refused (nothing executed)."""
        ...

    async def settle(
        self,
        security_context: SecurityContext,
        *,
        run_id: str,
        call_id: str,
        state: Literal["executed", "not_executed", "unknown"],
    ) -> None: ...


__all__ = [
    "DEFINITE_REASON_CODES",
    "IDEMPOTENCY_KEY_DOMAIN",
    "TOOL_NOT_EXECUTED",
    "TOOL_OUTCOME_UNKNOWN",
    "TOOL_REJECTED",
    "TOOL_TRANSIENT",
    "AdapterIdentity",
    "ArgumentsDigest",
    "AttemptLease",
    "BusinessOperationGuard",
    "BusinessReference",
    "DuplicateApprovalRequest",
    "IdempotencyKey",
    "IdempotentToolProvider",
    "LookupResult",
    "OperationJournal",
    "ReconciliationAttemptActiveError",
    "ToolFailureClass",
    "ToolIdempotency",
    "ToolNotExecutedError",
    "ToolOperation",
    "ToolOperationId",
    "ToolRejectedError",
    "business_reference",
    "classify_tool_failure",
    "tool_arguments_digest",
    "tool_idempotency_key",
    "tool_operation_id",
]
