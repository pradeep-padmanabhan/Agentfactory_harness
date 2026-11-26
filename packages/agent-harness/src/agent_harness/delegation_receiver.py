"""draft.11 specialist-side delegation endpoint (authenticated runtime delegation slice).

``DelegationReceiver.receive`` is what the specialist runtime's delegation API calls for
every ``delegate`` / ``status`` / ``cancel`` request. In order, before any work:

1. Core ``verify_delegation_assertion`` (signature, trust domain and tenant, lifetime,
   exact audience pin, tenant, bound operation, acceptance, request digest, single-use
   nonce, lineage cycle and depth, envelope, subject acceptance).
2. The issuer pin must resolve, in the same tenant, to an APPROVED orchestrator version with
   that exact hash (``SpecialistPinResolver``; mandatory in production).
3. ``delegate``: the ``DelegationLedger`` admits a key exactly once per origin; a repeat
   returns the stored outcome and never re-executes; another body or origin is
   ``replay_conflict``.

The run's ``SecurityContext`` is issued here from the VERIFIED claims (the specialist's own
authentication step): a SERVICE principal for the parent pin, the ``delegation:invoke``
scope and a DELEGATED subject only when accepted. The run executes through the specialist's
own Harness loop (``start_delegated``) with the effective authority (DESTRUCTIVE never).
``status`` returns the stored outcome and, when the specialist's own human review has been
decided, resumes the paused run exactly once. Results are bounded (32,000 characters,
rejected not truncated); every refusal and outcome is audited with correlation ids and
reason codes only.
"""

import contextlib
import json
import uuid
from datetime import datetime, timedelta
from typing import Final

from panasa_runtime_core.config import exposed_operations
from panasa_runtime_core.config.specialist_pins import SpecialistPinResolver
from panasa_runtime_core.contracts import (
    AuditEvent,
    AuditEventType,
    AuditResult,
    AuditSink,
    SecurityContext,
)
from panasa_runtime_core.contracts.delegation import (
    DelegationAssertion,
    DelegationClaims,
    DelegationLedger,
    DelegationOperation,
    DelegationReason,
    DelegationRefusedError,
    DelegationRequest,
    DelegationResult,
    DelegationStatus,
    DelegationTrustDomain,
    DelegationUsage,
    EnvelopeSlice,
    LedgerOutcome,
    NonceCache,
    VerifiedDelegation,
    completed_result,
    delegation_origin,
    effective_delegation_authority,
    request_digest,
    specialist_security_context_fields,
    verify_delegation_assertion,
)
from panasa_runtime_core.contracts.lineage import SpecialistPin
from panasa_runtime_core.contracts.security import PrincipalType, Subject, SubjectSource
from panasa_runtime_core.errors import PanasaRuntimeError
from panasa_runtime_core.registry import RuntimeEnvironment

from agent_harness.audit_integrity import write_audit
from agent_harness.delegated_run import _GRANT_TOKEN, DelegatedRunGrant
from agent_harness.errors import HarnessStartupError
from agent_harness.execution import HarnessExecutionLoop
from agent_harness.loop import LoopRequest, LoopResult, LoopStatus
from agent_harness.resume_refusal import ResumeRefusalReason, ResumeRefusedError
from agent_harness.runtime import HarnessRuntime, _is_orchestrator

_EVENT_FOR_STATUS: Final = {
    DelegationStatus.COMPLETED: AuditEventType.DELEGATION_COMPLETED,
    DelegationStatus.PENDING_REVIEW: AuditEventType.DELEGATION_PENDING,
    DelegationStatus.DENIED: AuditEventType.DELEGATION_DENIED,
    DelegationStatus.LIMIT_EXCEEDED: AuditEventType.DELEGATION_LIMIT_EXCEEDED,
    DelegationStatus.CANCELLED: AuditEventType.DELEGATION_CANCELLED,
    DelegationStatus.FAILED: AuditEventType.DELEGATION_COMPLETED,
}
_RETRY_LATER: Final = frozenset(
    {ResumeRefusalReason.REVIEW_PENDING, ResumeRefusalReason.ALREADY_RESUMED}
)


INTERRUPTED_MARGIN: Final = timedelta(seconds=30)
"""draft.13: added to one engine call's timeout before a begun delegation is settled."""


class DelegationReceiver:
    def __init__(
        self,
        *,
        runtime: HarnessRuntime,
        loop: HarnessExecutionLoop,
        trust: DelegationTrustDomain,
        nonces: NonceCache,
        ledger: DelegationLedger,
        audit: AuditSink,
        issuers: SpecialistPinResolver | None = None,
        interrupted_after: timedelta | None = None,
    ) -> None:
        if not isinstance(runtime, HarnessRuntime) or not isinstance(loop, HarnessExecutionLoop):
            raise TypeError("DelegationReceiver requires the specialist's Harness runtime and loop")
        if _is_orchestrator(runtime.definition):
            raise HarnessStartupError(["delegation_receiver_requires_standard_agent"])
        if runtime.environment is RuntimeEnvironment.PRODUCTION and issuers is None:
            raise HarnessStartupError(["delegation_issuer_resolver_required"])
        self._runtime = runtime
        self._loop = loop
        # draft.13: a delegation begun this long ago without a result died with its process.
        self._interrupted_after = interrupted_after or (
            timedelta(seconds=loop.settings.timeout_seconds) + INTERRUPTED_MARGIN
        )
        self._trust = trust
        self._nonces = nonces
        self._ledger = ledger
        self._audit = audit
        self._issuers = issuers

    # --- endpoint -----------------------------------------------------------------------

    async def receive(
        self,
        operation: DelegationOperation,
        assertion: DelegationAssertion,
        request: DelegationRequest | None,
    ) -> DelegationResult:
        definition = self._runtime.definition
        d = definition.definition
        audience = SpecialistPin(
            agent_id=d.agent_id, version=d.version, definition_hash=definition.definition_hash
        )
        key = assertion.claims.delegation_key  # pattern-checked; trusted only after step 1
        try:
            if (operation is DelegationOperation.DELEGATE) != (request is not None):
                raise DelegationRefusedError(DelegationReason.REQUEST_TAMPERED)
            verified = await verify_delegation_assertion(
                assertion,
                operation=operation,
                received_digest=request_digest(operation, request),
                audience=audience,
                tenant_id=d.tenant_id,
                acceptance=d.identity.accept_delegation_from,
                trust=self._trust,
                nonces=self._nonces,
                now=self._runtime.now(),
            )
            await self._check_issuer(verified.claims)
        except DelegationRefusedError as refused:
            result = DelegationResult(
                delegation_key=key, status=refused.status, reason=refused.reason
            )
            await self._write(result, operation, None, principal="agent-runtime")
            return result
        if operation is DelegationOperation.DELEGATE and request is not None:
            return await self._delegate(verified, audience, request)
        if operation is DelegationOperation.STATUS:
            return await self._status(verified, audience)
        return await self._cancel(verified, audience)

    # --- operations ---------------------------------------------------------------------

    async def _delegate(
        self, verified: VerifiedDelegation, audience: SpecialistPin, request: DelegationRequest
    ) -> DelegationResult:
        claims = verified.claims
        tenant = claims.tenant_id
        origin = delegation_origin(claims)
        begin = await self._ledger.begin(
            tenant, audience, claims.delegation_key, claims.request_digest, origin
        )
        if begin.outcome is LedgerOutcome.CONFLICT:
            result = DelegationResult(
                delegation_key=claims.delegation_key,
                status=DelegationStatus.DENIED,
                reason=DelegationReason.REPLAY_CONFLICT,
            )
            await self._write(result, DelegationOperation.DELEGATE, claims)
            return result
        if begin.outcome is LedgerOutcome.DUPLICATE:
            # Never re-execute: the stored outcome, "not yet" while the first is running, or
            # (draft.13) a typed interruption once the first execution's lease has passed.
            return begin.result or await self._interrupted(claims, audience, origin)
        await self._event(
            AuditEventType.DELEGATION_RECEIVED,
            claims,
            DelegationOperation.DELEGATE,
            AuditResult.ALLOWED,
            {},
        )
        context = self._context(verified)
        now = self._runtime.now()
        operations = {
            op.model_visible_name: op.effective_risk
            for op in exposed_operations(self._runtime.definition.definition.capabilities.tools)
            if op.is_executable_at(now)
        }
        authority = effective_delegation_authority(
            operations, claims.grant, verified.acceptance, claims.initiator
        )
        grant = DelegatedRunGrant(_GRANT_TOKEN, verified, authority)
        try:
            outcome = await self._loop.start_delegated(
                LoopRequest(session_id=claims.delegation_key, message=request.input),
                grant,
                context,
            )
            result = _result_of(
                claims.delegation_key, outcome, claims.envelope, self._runtime.now()
            )
        except (PanasaRuntimeError, ValueError):
            result = DelegationResult(
                delegation_key=claims.delegation_key,
                status=DelegationStatus.FAILED,
                reason=DelegationReason.SPECIALIST_FAILED,
            )
        await self._ledger.record(tenant, audience, result)
        await self._write(result, DelegationOperation.DELEGATE, claims)
        return result

    async def _status(
        self, verified: VerifiedDelegation, audience: SpecialistPin
    ) -> DelegationResult:
        claims = verified.claims
        origin = delegation_origin(claims)
        stored = await self._ledger.lookup(
            claims.tenant_id, audience, claims.delegation_key, origin
        )
        if stored is None:
            return await self._interrupted(claims, audience, origin)
        if (
            stored.status is not DelegationStatus.PENDING_REVIEW
            or stored.child_run_id is None
            or stored.child_review_id is None
        ):
            return stored
        try:
            outcome = await self._loop.resume(
                stored.child_run_id, stored.child_review_id, self._context(verified)
            )
            result = _result_of(
                claims.delegation_key, outcome, stored_envelope(verified), self._runtime.now()
            )
        except ResumeRefusedError as refused:
            if refused.reason in _RETRY_LATER:
                current = await self._ledger.lookup(
                    claims.tenant_id, audience, claims.delegation_key, origin
                )
                return current or stored
            result = _failed(claims.delegation_key, stored.child_run_id)
        except (PanasaRuntimeError, ValueError):
            result = _failed(claims.delegation_key, stored.child_run_id)
        await self._ledger.record(claims.tenant_id, audience, result)
        await self._write(result, DelegationOperation.STATUS, claims)
        return result

    async def _interrupted(
        self, claims: DelegationClaims, audience: SpecialistPin, origin: str
    ) -> DelegationResult:
        """draft.13 specialist recovery: a delegation whose execution died with the
        specialist process is settled ONCE as FAILED/``specialist_interrupted`` after its
        lease (audited), never re-executed; inside the lease it is still "not yet"."""
        key = claims.delegation_key
        settled = await self._ledger.abandon_stale(
            claims.tenant_id,
            audience,
            key,
            origin,
            self._runtime.now() - self._interrupted_after,
            DelegationResult(
                delegation_key=key,
                status=DelegationStatus.FAILED,
                reason=DelegationReason.SPECIALIST_INTERRUPTED,
            ),
        )
        if settled is None:
            return _unavailable(key)
        if settled.reason is DelegationReason.SPECIALIST_INTERRUPTED:
            await self._write(settled, claims.operation, claims)
        return settled

    async def _cancel(
        self, verified: VerifiedDelegation, audience: SpecialistPin
    ) -> DelegationResult:
        claims = verified.claims
        stored = await self._ledger.lookup(
            claims.tenant_id, audience, claims.delegation_key, delegation_origin(claims)
        )
        if stored is None:
            return _unavailable(claims.delegation_key)
        if stored.status is not DelegationStatus.PENDING_REVIEW:
            return stored  # terminal outcomes are never changed
        result = DelegationResult(
            delegation_key=claims.delegation_key,
            status=DelegationStatus.CANCELLED,
            child_run_id=stored.child_run_id,
        )
        await self._ledger.record(claims.tenant_id, audience, result)
        await self._write(result, DelegationOperation.CANCEL, claims)
        return result

    # --- identity -----------------------------------------------------------------------

    async def _check_issuer(self, claims: DelegationClaims) -> None:
        """D11-A5: the issuer must be an APPROVED version of the accepted orchestrator with
        exactly the signed hash, in this tenant."""
        if self._issuers is None:
            return
        issuer = claims.issuer
        try:
            record = await self._issuers.resolve_specialist_pin(
                claims.tenant_id, issuer.agent_id, issuer.version
            )
        except Exception:
            record = None
        if (
            record is None
            or not record.approved
            or record.tenant_id != claims.tenant_id
            or (record.agent_id, record.version, record.definition_hash)
            != (issuer.agent_id, issuer.version, issuer.definition_hash)
        ):
            raise DelegationRefusedError(DelegationReason.ISSUER_MISMATCH)

    def _context(self, verified: VerifiedDelegation) -> SecurityContext:
        """The specialist's own authentication step for a verified delegation."""
        fields = specialist_security_context_fields(verified.claims, verified.acceptance)
        principal = str(fields["principal_id"])
        subject_id = fields["subject_id"]
        subject = (
            Subject(
                subject_id=str(subject_id),
                source=SubjectSource.DELEGATED,
                asserted_by=principal,
            )
            if subject_id is not None
            else Subject()
        )
        return SecurityContext.issue(
            tenant_id=str(fields["tenant_id"]),
            agent_id=str(fields["agent_id"]),
            principal_id=principal,
            principal_type=PrincipalType.SERVICE,
            authenticated_at=self._runtime.now(),
            scopes=sorted(fields["scopes"]),  # type: ignore[call-overload]
            subject=subject,
        )

    # --- audit (ids and codes only) -----------------------------------------------------

    async def _write(
        self,
        result: DelegationResult,
        operation: DelegationOperation,
        claims: DelegationClaims | None,
        *,
        principal: str | None = None,
    ) -> None:
        event_type = _EVENT_FOR_STATUS[result.status]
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
        await self._event(event_type, claims, operation, audit_result, attributes, principal)

    async def _event(
        self,
        event_type: AuditEventType,
        claims: DelegationClaims | None,
        operation: DelegationOperation,
        result: AuditResult,
        attributes: dict[str, str | int],
        principal: str | None = None,
    ) -> None:
        d = self._runtime.definition.definition
        attrs = dict(attributes)
        if claims is not None:
            lineage = claims.lineage
            attrs |= {
                "delegation_key": claims.delegation_key,
                "root_run_id": lineage.root_run_id,
                "correlation_id": lineage.correlation_id,
                "parent_run_id": lineage.parent_run_id or "",
                "depth": lineage.depth,
                "issuer_agent": claims.issuer.agent_id,
                "issuer_version": claims.issuer.version,
            }
        # D16F F7.2: mandatory delegation audit (a failure is counted on the request and
        # blocks the release of a successful response); never raises here.
        with contextlib.suppress(Exception):
            await write_audit(
                self._audit,
                AuditEvent(
                    event_id=f"delegation-{uuid.uuid4().hex}",
                    timestamp=self._runtime.now(),
                    tenant_id=d.tenant_id,
                    agent_id=d.agent_id,
                    event_type=event_type,
                    principal_id=principal
                    or (
                        f"agent:{claims.issuer.agent_id}@v{claims.issuer.version}"
                        if claims is not None
                        else "agent-runtime"
                    ),
                    action=f"delegation.{operation.value}",
                    resource=f"delegation:{attrs.get('delegation_key', 'unknown')}",
                    result=result,
                    attributes=attrs,
                ),
            )


def _unavailable(key: str) -> DelegationResult:
    return DelegationResult(
        delegation_key=key,
        status=DelegationStatus.FAILED,
        reason=DelegationReason.SPECIALIST_UNAVAILABLE,
    )


def _failed(key: str, child_run_id: str | None) -> DelegationResult:
    return DelegationResult(
        delegation_key=key,
        status=DelegationStatus.FAILED,
        child_run_id=child_run_id,
        reason=DelegationReason.SPECIALIST_FAILED,
    )


def stored_envelope(verified: VerifiedDelegation) -> EnvelopeSlice:
    """The slice a status call is judged against (the original delegation's own slice is
    enforced by the run itself; this one only classifies a limit failure)."""
    return verified.claims.envelope


def _usage(outcome: LoopResult) -> DelegationUsage:
    usage = outcome.usage
    return DelegationUsage(
        input_tokens=usage.input_tokens,
        output_tokens=usage.output_tokens,
        cost_usd=usage.cost_usd,
        steps=usage.steps,
    )


def _limit_reason(outcome: LoopResult, envelope: EnvelopeSlice, now: datetime) -> DelegationReason:
    """Which part of the run-tree slice the specialist ran out of (draft.12)."""
    usage = outcome.usage
    if now >= envelope.deadline:
        return DelegationReason.DEADLINE_PASSED
    if envelope.cost_usd is not None and (
        usage.cost_usd is None or usage.cost_usd >= envelope.cost_usd
    ):
        return DelegationReason.COST_EXHAUSTED
    if envelope.tokens is not None and usage.input_tokens + usage.output_tokens >= envelope.tokens:
        return DelegationReason.TOKENS_EXHAUSTED
    return DelegationReason.STEPS_EXHAUSTED


def _result_of(
    key: str, outcome: LoopResult, envelope: EnvelopeSlice, now: datetime
) -> DelegationResult:
    usage = _usage(outcome)
    if outcome.status is LoopStatus.COMPLETED:
        response = outcome.response
        text = response if isinstance(response, str) else json.dumps(response, sort_keys=True)
        # D11-A6: above 32,000 characters -> FAILED/output_too_large, never truncated.
        return completed_result(key, outcome.run_id, text, usage)
    if outcome.status is LoopStatus.PENDING_REVIEW and outcome.review_id is not None:
        return DelegationResult(
            delegation_key=key,
            status=DelegationStatus.PENDING_REVIEW,
            child_run_id=outcome.run_id,
            child_review_id=outcome.review_id,
            usage=usage,
        )
    if outcome.status is LoopStatus.CANCELLED:
        return DelegationResult(
            delegation_key=key,
            status=DelegationStatus.CANCELLED,
            child_run_id=outcome.run_id,
            usage=usage,
        )
    if outcome.error_code == "execution_limit_exceeded":
        return DelegationResult(
            delegation_key=key,
            status=DelegationStatus.LIMIT_EXCEEDED,
            child_run_id=outcome.run_id,
            usage=usage,
            reason=_limit_reason(outcome, envelope, now),
        )
    return DelegationResult(
        delegation_key=key,
        status=DelegationStatus.FAILED,
        child_run_id=outcome.run_id,
        usage=usage,
        reason=DelegationReason.SPECIALIST_FAILED,
    )


__all__ = ["DelegationReceiver"]
