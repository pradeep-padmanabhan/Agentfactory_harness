"""draft.11 parent-side delegation (authenticated runtime delegation slice).

``DelegationIssuer`` lets a PINNED orchestrator delegate ONE request to ONE of its pinned
specialists. It runs no model and no tool: H-6 still refuses every orchestrator run
(``start_delegation_issuer_runtime``), and the full routing/parallel graph, the parent-side
WAITING_ON_SPECIALISTS coordination and shared run-tree spending are later milestones.

For each call it:

- re-verifies the orchestrator's own activation NOW (as before every run and tool call);
- resolves the specialist pin, in the same tenant, to an APPROVED version with exactly the
  pinned hash (``SpecialistPinResolver``), before anything is sent;
- derives the STABLE logical delegation key (same parent run, step and index -> same key,
  so a retry is never a second delegation) and signs a FRESH assertion with a fresh nonce
  for every request, including status and cancel (D11-A3, D11-A5);
- carries the initiator's VERIFIED authority (D11-A2) and the definition's grant, never
  credentials (D11-5);
- treats transport failures as retryable ``specialist_unavailable`` and a result for
  another key as ``specialist_failed``;
- returns specialist output ONLY as an ``UNTRUSTED_AGENT`` context segment (X11-12);
- audits every request and outcome with the same correlation ids the specialist uses.
"""

import contextlib
import secrets
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Final, NoReturn

from panasa_runtime_core.config.agent_definition import SpecialistRef
from panasa_runtime_core.config.specialist_pins import SpecialistPinResolver
from panasa_runtime_core.contracts import (
    AuditEvent,
    AuditEventType,
    AuditResult,
    ContentTrust,
    ContextSegment,
    SecurityContext,
    ensure_agent_run_principal,
)
from panasa_runtime_core.contracts.common import CoreModel
from panasa_runtime_core.contracts.delegation import (
    DELEGATION_SCOPE,
    DelegationAssertion,
    DelegationClaims,
    DelegationOperation,
    DelegationReason,
    DelegationRequest,
    DelegationResult,
    DelegationStatus,
    EnvelopeSlice,
    InitiatorAuthority,
    derive_initiator_authority,
    request_digest,
)
from panasa_runtime_core.contracts.delegation_provider import DelegationProvider
from panasa_runtime_core.contracts.lineage import RunLineage, SpecialistPin
from panasa_runtime_core.contracts.run_tree import SliceRequest, TreeBudget, plan_slices
from panasa_runtime_core.errors import AuthorizationError
from panasa_runtime_core.registry import RuntimeEnvironment

from agent_harness.audit_integrity import require_audit_complete, write_audit
from agent_harness.delegation_signing import DelegationSigner, sign_assertion
from agent_harness.errors import ActivationRefusedError, HarnessStartupError
from agent_harness.run_identity import new_run_id
from agent_harness.runtime import HarnessRuntime

ASSERTION_LIFETIME: Final = timedelta(seconds=60)
"""Below the 120 s maximum (D11-A3), leaving room for the 5 s clock tolerance."""
_PARENT_TOKEN: Final = object()
_EVENT_FOR_STATUS: Final = {
    DelegationStatus.COMPLETED: AuditEventType.DELEGATION_COMPLETED,
    DelegationStatus.PENDING_REVIEW: AuditEventType.DELEGATION_PENDING,
    DelegationStatus.DENIED: AuditEventType.DELEGATION_DENIED,
    DelegationStatus.LIMIT_EXCEEDED: AuditEventType.DELEGATION_LIMIT_EXCEEDED,
    DelegationStatus.CANCELLED: AuditEventType.DELEGATION_CANCELLED,
    DelegationStatus.FAILED: AuditEventType.DELEGATION_COMPLETED,
}


class DelegationOutcome(CoreModel):
    """What the parent receives. Specialist text is available to the parent ONLY as the
    ``UNTRUSTED_AGENT`` segment (never the system position; the context guardrail applies
    when it enters a model context)."""

    result: DelegationResult
    specialist: SpecialistPin
    untrusted_output: ContextSegment | None = None


@dataclass(frozen=True, slots=True)
class ParentContext:
    """Who a delegation is issued for. Built only by the Harness: by ``begin`` for a
    standalone parent request, or by the orchestrator graph from its own Harness-written
    checkpoint (the initiator authority is fixed when the parent run starts)."""

    context: SecurityContext
    initiator: InitiatorAuthority
    key_version: int
    run_id: str
    run_ref: str
    started_at: datetime


class ParentRun:
    """One standalone parent request on behalf of a verified initiator. Process-local and
    immutable; created only by ``DelegationIssuer.begin`` (its authority cannot be forged)."""

    __slots__ = ("_parent",)
    _parent: ParentContext

    def __init__(self, token: object, parent: ParentContext) -> None:
        if token is not _PARENT_TOKEN:
            raise TypeError("ParentRun is created by DelegationIssuer.begin only")
        object.__setattr__(self, "_parent", parent)

    def __setattr__(self, name: str, value: Any) -> NoReturn:
        raise AttributeError("ParentRun is immutable")

    def __reduce__(self) -> NoReturn:
        raise TypeError("ParentRun cannot be pickled")

    @property
    def run_id(self) -> str:
        return self._parent.run_id

    @property
    def initiator(self) -> InitiatorAuthority:
        return self._parent.initiator

    @property
    def run_ref(self) -> str:
        """The parent's H-5 ledger reference: the ``tree_ref`` it opens in a tree-capping
        gateway (G-O1). A MAC of identifiers, not a secret."""
        return self._parent.run_ref


class DelegationIssuer:
    def __init__(
        self,
        *,
        runtime: HarnessRuntime,
        signer: DelegationSigner,
        transport: DelegationProvider,
        specialists: SpecialistPinResolver,
    ) -> None:
        if not isinstance(runtime, HarnessRuntime):
            raise TypeError("DelegationIssuer requires a HarnessRuntime")
        orchestration = runtime.definition.definition.capabilities.orchestration
        if orchestration is None or not orchestration.is_pinned:
            raise HarnessStartupError(["delegation_issuer_requires_pinned_orchestrator"])
        if runtime.environment is RuntimeEnvironment.PRODUCTION and (
            getattr(signer, "is_production_grade", False) is not True
        ):
            raise HarnessStartupError(["delegation_signer_not_production_grade"])
        self._runtime = runtime
        self._signer = signer
        self._transport = transport
        self._specialists = specialists
        self._refs = {ref.agent_id: ref for ref in orchestration.specialists}

    @property
    def issuer_pin(self) -> SpecialistPin:
        definition = self._runtime.definition
        d = definition.definition
        return SpecialistPin(
            agent_id=d.agent_id, version=d.version, definition_hash=definition.definition_hash
        )

    async def begin(self, security_context: SecurityContext) -> ParentRun:
        """Start one parent request for an authenticated initiator of THIS orchestrator."""
        ensure_agent_run_principal(security_context)
        d = self._runtime.definition.definition
        if (
            (security_context.tenant_id, security_context.agent_id) != (d.tenant_id, d.agent_id)
            or DELEGATION_SCOPE in security_context.scopes  # single hop in this slice
        ):
            raise AuthorizationError()
        await self._runtime.verify_activation_now(self._runtime.definition)
        run_id = new_run_id()
        return ParentRun(
            _PARENT_TOKEN,
            ParentContext(
                context=security_context,
                initiator=derive_initiator_authority(
                    security_context, d.identity.high_risk_initiator_scopes
                ),
                key_version=self._runtime.current_key_version(),
                run_id=run_id,
                run_ref=self._runtime.ledger_run_ref(d.tenant_id, d.agent_id, run_id),
                started_at=self._runtime.now(),
            ),
        )

    async def delegate(
        self,
        parent: ParentRun,
        agent_id: str,
        request: DelegationRequest,
        *,
        step: int = 0,
        index: int = 0,
    ) -> DelegationOutcome:
        return await self._call(
            DelegationOperation.DELEGATE, parent, agent_id, request, step, index
        )

    async def status(
        self, parent: ParentRun, agent_id: str, *, step: int = 0, index: int = 0
    ) -> DelegationOutcome:
        return await self._call(DelegationOperation.STATUS, parent, agent_id, None, step, index)

    async def cancel(
        self, parent: ParentRun, agent_id: str, *, step: int = 0, index: int = 0
    ) -> DelegationOutcome:
        return await self._call(DelegationOperation.CANCEL, parent, agent_id, None, step, index)

    # --- internals ----------------------------------------------------------------------

    async def _call(
        self,
        operation: DelegationOperation,
        parent: ParentRun,
        agent_id: str,
        request: DelegationRequest | None,
        step: int,
        index: int,
    ) -> DelegationOutcome:
        if not isinstance(parent, ParentRun):
            raise TypeError("a ParentRun from DelegationIssuer.begin is required")
        context = parent._parent
        key = self._runtime.delegation_key(context.key_version, context.run_id, step, index)
        return await self.send(operation, context, agent_id, key, request)

    async def send(
        self,
        operation: DelegationOperation,
        parent: ParentContext,
        agent_id: str,
        key: str,
        request: DelegationRequest | None,
        *,
        envelope: EnvelopeSlice | None = None,
    ) -> DelegationOutcome:
        """One delegation request for a Harness-built ``ParentContext``. ``envelope`` is the
        run-tree slice the orchestrator graph already reserved (write-ahead); without one the
        slice is computed from the definition limits (standalone slice)."""
        ref = self._refs.get(agent_id)
        if ref is None:
            # Only pinned specialists of this orchestrator; nothing is sent.
            return await self._local_refusal(
                operation, parent, key, None, DelegationStatus.DENIED, DelegationReason.PIN_MISMATCH
            )
        specialist = SpecialistPin(
            agent_id=ref.agent_id, version=ref.version, definition_hash=ref.definition_hash
        )
        try:
            await self._runtime.verify_activation_now(self._runtime.definition)
        except ActivationRefusedError:
            return await self._local_refusal(
                operation,
                parent,
                key,
                specialist,
                DelegationStatus.DENIED,
                DelegationReason.ASSERTION_UNTRUSTED,
            )
        if not await self._approved(ref):
            return await self._local_refusal(
                operation,
                parent,
                key,
                specialist,
                DelegationStatus.DENIED,
                DelegationReason.PIN_MISMATCH,
            )
        now = self._runtime.now()
        planned = envelope if envelope is not None else self._envelope(parent, ref, key, now)
        if isinstance(planned, DelegationReason):
            return await self._local_refusal(
                operation, parent, key, specialist, DelegationStatus.LIMIT_EXCEEDED, planned
            )
        envelope = planned
        assertion = await self._assertion(
            operation, parent, ref, specialist, key, request, envelope
        )
        lineage = assertion.claims.lineage
        await self._event(
            AuditEventType.DELEGATION_REQUESTED,
            parent,
            operation,
            specialist,
            lineage,
            AuditResult.ALLOWED,
            {"delegation_key": key},
        )
        if operation is DelegationOperation.DELEGATE:
            # P2-R1 D-F02-2: a delegation starts a specialist run (an external side effect);
            # it is never sent once a mandatory event of this request, including the
            # delegation.requested just written, is unconfirmed. STATUS is a lookup and CANCEL
            # only stops work, so neither is gated.
            require_audit_complete()
        try:
            if operation is DelegationOperation.DELEGATE and request is not None:
                result = await self._transport.delegate(assertion, request, parent.context)
            elif operation is DelegationOperation.STATUS:
                result = await self._transport.status(assertion, parent.context)
            else:
                result = await self._transport.cancel(assertion, parent.context)
            if not isinstance(result, DelegationResult) or result.delegation_key != key:
                result = _failed(key, DelegationReason.SPECIALIST_FAILED)
        except Exception:
            # Lost request or lost reply: retry with the SAME key is safe (idempotent).
            result = _failed(key, DelegationReason.SPECIALIST_UNAVAILABLE)
        await self._outcome_event(parent, operation, specialist, lineage, result)
        segment = None
        if result.status is DelegationStatus.COMPLETED and result.output is not None:
            segment = ContextSegment(
                trust=ContentTrust.UNTRUSTED_AGENT,
                content=result.output,
                source_ref=f"agent:{specialist.agent_id}@v{specialist.version}",
            )
        return DelegationOutcome(result=result, specialist=specialist, untrusted_output=segment)

    async def _approved(self, ref: SpecialistRef) -> bool:
        tenant = self._runtime.definition.definition.tenant_id
        try:
            record = await self._specialists.resolve_specialist_pin(
                tenant, ref.agent_id, ref.version
            )
        except Exception:
            return False
        return (
            record is not None
            and record.approved
            and record.tenant_id == tenant
            and (record.agent_id, record.version, record.definition_hash)
            == (ref.agent_id, ref.version, ref.definition_hash)
        )

    def _envelope(
        self, parent: ParentContext, ref: SpecialistRef, key: str, now: datetime
    ) -> EnvelopeSlice | DelegationReason:
        """One delegation's slice of the tree budget (single hop, no shared tree yet)."""
        orchestration = self._runtime.definition.definition.capabilities.orchestration
        if orchestration is None:
            raise HarnessStartupError(["delegation_issuer_requires_pinned_orchestrator"])
        limits = orchestration.limits
        cap = next((b for b in limits.specialist_budgets if b.agent_id == ref.agent_id), None)
        planned = plan_slices(
            TreeBudget.from_limits(limits, parent.started_at),
            [SliceRequest(delegation_key=key, agent_id=ref.agent_id, cap=cap)],
            now,
        )
        if planned.refused is not None:
            return planned.refused.reason
        return planned.slices[0]

    async def _assertion(
        self,
        operation: DelegationOperation,
        parent: ParentContext,
        ref: SpecialistRef,
        specialist: SpecialistPin,
        key: str,
        request: DelegationRequest | None,
        envelope: EnvelopeSlice,
    ) -> DelegationAssertion:
        issuer = self.issuer_pin
        now = self._runtime.now()
        claims = DelegationClaims(
            issuer=issuer,
            audience=specialist,
            tenant_id=self._runtime.definition.definition.tenant_id,
            operation=operation,
            delegation_key=key,
            nonce=secrets.token_hex(16),  # fresh for EVERY request (D11-A3)
            request_digest=request_digest(operation, request),
            lineage=RunLineage.root(parent.run_id).child(issuer, parent.run_id),
            grant=ref.grant,
            initiator=parent.initiator,
            envelope=envelope,
            root_run_ref=parent.run_ref,
            issued_at=now,
            expires_at=now + ASSERTION_LIFETIME,
        )
        return await sign_assertion(claims, self._signer)

    async def _local_refusal(
        self,
        operation: DelegationOperation,
        parent: ParentContext,
        key: str,
        specialist: SpecialistPin | None,
        status: DelegationStatus,
        reason: DelegationReason,
    ) -> DelegationOutcome:
        result = DelegationResult(delegation_key=key, status=status, reason=reason)
        pin = specialist or SpecialistPin(
            agent_id="unknown", version=1, definition_hash="sha256:" + "0" * 64
        )
        await self._outcome_event(parent, operation, specialist, None, result)
        return DelegationOutcome(result=result, specialist=pin)

    async def _outcome_event(
        self,
        parent: ParentContext,
        operation: DelegationOperation,
        specialist: SpecialistPin | None,
        lineage: RunLineage | None,
        result: DelegationResult,
    ) -> None:
        audit_result = {
            DelegationStatus.COMPLETED: AuditResult.SUCCESS,
            DelegationStatus.PENDING_REVIEW: AuditResult.PENDING,
            DelegationStatus.FAILED: AuditResult.ERROR,
            DelegationStatus.CANCELLED: AuditResult.SUCCESS,
        }.get(result.status, AuditResult.DENIED)
        attributes: dict[str, str | int] = {
            "delegation_key": result.delegation_key,
            "status": result.status.value,
        }
        if result.reason is not None:
            attributes["reason_code"] = result.reason.value
        if result.child_run_id is not None:
            attributes["child_run_id"] = result.child_run_id
        await self._event(
            _EVENT_FOR_STATUS[result.status],
            parent,
            operation,
            specialist,
            lineage,
            audit_result,
            attributes,
        )

    async def _event(
        self,
        event_type: AuditEventType,
        parent: ParentContext,
        operation: DelegationOperation,
        specialist: SpecialistPin | None,
        lineage: RunLineage | None,
        result: AuditResult,
        attributes: dict[str, str | int],
    ) -> None:
        d = self._runtime.definition.definition
        attrs = dict(attributes) | {
            "root_run_id": parent.run_id,
            "correlation_id": parent.run_id,
            "parent_run_id": parent.run_id,
            "depth": lineage.depth if lineage is not None else 1,
        }
        if specialist is not None:
            attrs |= {
                "specialist_agent": specialist.agent_id,
                "specialist_version": specialist.version,
            }
        # D16F F7.2: mandatory delegation audit (a failure is counted on the request and
        # blocks the release of a successful response); never raises here.
        with contextlib.suppress(Exception):
            await write_audit(
                self._runtime.audit,
                AuditEvent(
                    event_id=f"delegation-{uuid.uuid4().hex}",
                    timestamp=self._runtime.now(),
                    tenant_id=d.tenant_id,
                    agent_id=d.agent_id,
                    event_type=event_type,
                    principal_id=parent.context.principal_id,
                    action=f"delegation.{operation.value}",
                    resource=f"delegation:{attrs['delegation_key']}",
                    result=result,
                    attributes=attrs,
                ),
            )


def _failed(key: str, reason: DelegationReason) -> DelegationResult:
    return DelegationResult(delegation_key=key, status=DelegationStatus.FAILED, reason=reason)


__all__ = [
    "ASSERTION_LIFETIME",
    "DelegationIssuer",
    "DelegationOutcome",
    "ParentContext",
    "ParentRun",
]
