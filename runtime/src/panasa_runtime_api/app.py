"""Runtime HTTP API (W2). Wire parity with the legacy agent runtime for ``/chat`` and
``/approvals/{id}/resume`` (DT-13); fixed error bodies; no content in any operator answer.

Authentication is the Harness-side step only (``RuntimeComposition.authenticate`` through
the registered Authenticator capability). The run id is never client-chosen (H-5): new
runs get a Harness id; resume takes the run from the review or wait record, never from the
request. ``POST /delegations`` carries no bearer credential: the signed, audience-pinned,
single-use delegation assertion IS the short-lived runtime-to-runtime credential (D11-3/4),
verified independently by this runtime's ``DelegationReceiver``.
"""

import asyncio
import contextlib
import json
import time
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from typing import Annotated, Any, Final, Literal

from agent_harness.audit_integrity import audit_scope
from agent_harness.errors import ActivationRefusedError, RunInterruptedError
from agent_harness.loop import LoopRequest, LoopResult, LoopStatus
from agent_harness.resume_refusal import ResumeRefusedError
from fastapi import FastAPI, Header, Request
from fastapi.responses import JSONResponse
from panasa_providers_local.delegation import decode_call
from panasa_runtime_core.contracts import (
    OperatorScope,
    ReviewStatus,
    SecurityContext,
    require_operator_scope,
)
from panasa_runtime_core.contracts.hitl import CheckpointCommitmentError
from panasa_runtime_core.contracts.operator_assertion import (
    HEADER,
    AssertionRefusal,
    DecisionAuthorityRequiredError,
    OperatorAction,
    OperatorAssertionError,
    VerifiedOperator,
    check_binding,
    verified_operator,
)
from panasa_runtime_core.contracts.tool_idempotency import ReconciliationAttemptActiveError
from panasa_runtime_core.errors import (
    AuthorizationError,
    CheckpointError,
    DependencyUnavailableError,
    PanasaRuntimeError,
)
from panasa_runtime_core.registry import RuntimeEnvironment
from pydantic import BaseModel, ConfigDict, Field

from panasa_runtime_api import __version__
from panasa_runtime_api.composition import RuntimeComposition

MAX_BODY_BYTES: Final = 256 * 1024
CORRELATION_HEADER: Final = "X-Correlation-ID"
"""D16F F7.2 (P1-6): one correlation id per request: the caller's if well formed
(``^[A-Za-z0-9._-]{8,64}$``), otherwise generated; set as every audit event's
``request_id`` and echoed in the response. Never derived from content."""
MESSAGE_MAX_CHARS: Final = 32_000


class ChatRequest(BaseModel):
    """Legacy ``ChatRequest`` (agent runtime ``POST /chat``)."""

    model_config = ConfigDict(extra="forbid")
    message: str = Field(min_length=1, max_length=MESSAGE_MAX_CHARS)
    session_id: str = Field(min_length=1, max_length=128)
    user_id: str | None = Field(default=None, max_length=128)
    business_reference: str | None = Field(
        default=None, min_length=1, max_length=256, pattern=r"^[A-Za-z0-9][A-Za-z0-9._:/-]*$"
    )
    """draft.16 (N7): optional caller reference for business duplicate prevention. Never
    placed in a prompt; only its tenant-scoped digest is ever audited."""


class Decision(BaseModel):
    """A reviewer decision BOUND to the review it decides (D16-C decision 3): the run, this
    runtime's agent version, the operation and the reviewer. A binding that does not
    match the stored review is refused (409 ``approval_binding_mismatch``)."""

    model_config = ConfigDict(extra="forbid")
    decision: Literal["approved", "rejected"]
    run_id: str = Field(min_length=1, max_length=256)
    agent_version: int = Field(ge=1)
    tool_name: str = Field(min_length=1, max_length=256)
    reviewer_id: str | None = Field(default=None, min_length=1, max_length=256)
    """D-1 migration only: if present it MUST equal the verified subject of the
    ``Panasa-Operator-Assertion``; it is never recorded (the verified subject is)."""


class Resolution(BaseModel):
    """What a human established about an unknown tool outcome."""

    model_config = ConfigDict(extra="forbid")
    resolution: Literal["executed", "not_executed", "dismissed"]
    reviewer_id: str | None = Field(default=None, min_length=1, max_length=256)
    """As ``Decision.reviewer_id``: must equal the verified subject; never recorded."""


_REFUSAL_STATUS: Final = {
    AssertionRefusal.REQUIRED: 401,
    AssertionRefusal.INVALID: 401,
    AssertionRefusal.REPLAYED: 401,
    AssertionRefusal.BINDING_MISMATCH: 403,
    AssertionRefusal.REVIEWER_MISMATCH: 403,
    AssertionRefusal.NOT_AUTHORISED: 403,
    AssertionRefusal.SELF_APPROVAL: 403,
    AssertionRefusal.TRUST_UNAVAILABLE: 503,
}


def _fixed(status: int, detail: str) -> JSONResponse:
    return JSONResponse({"detail": detail}, status_code=status)


RUNTIME_BUSY: Final = "runtime_busy"
RUN_INTERRUPTED: Final = "run_interrupted"
DEPENDENCY_UNAVAILABLE: Final = "dependency_unavailable"
RETRY_AFTER_SECONDS: Final = "1"


def _interrupted(error: RunInterruptedError) -> JSONResponse:
    """D16F F7.1 (F71-D8): execution-phase-aware failure of a run request.

    - Nothing of the run executed (before its first side-effect boundary): ``retry_safe``
      true. A connection-budget or cluster connection exhaustion is ``runtime_busy`` with
      ``Retry-After``; any other store failure is ``dependency_unavailable`` (no hint).
    - Past the boundary (a tool call started, a review or delegation was created, a resume
      claimed its review): ``run_interrupted`` with the run id, ``retry_safe`` false and NO
      ``Retry-After``. Recovery goes through the durable tool journal and reconciliation,
      never through a client or automatic replay."""
    if error.side_effects_possible:
        return JSONResponse(
            {"detail": RUN_INTERRUPTED, "run_id": error.run_id, "retry_safe": False},
            status_code=503,
        )
    if _connection_budget_exhausted(error):
        return JSONResponse(
            {"detail": RUNTIME_BUSY, "retry_safe": True},
            status_code=503,
            headers={"Retry-After": RETRY_AFTER_SECONDS},
        )
    return JSONResponse({"detail": DEPENDENCY_UNAVAILABLE, "retry_safe": True}, status_code=503)


def _connection_budget_exhausted(error: BaseException) -> bool:
    """D16F-F2-R5: the dependency failure was the tenant's database connection budget (no
    connection free within the acquire timeout; nothing executed). Only possible with a
    budgeted pool (the shared tenant runtime); every other dependency failure is unchanged."""
    try:
        from panasa_providers_postgres.pools import PoolExhaustedError
    except ImportError:  # PostgreSQL stores not installed: no budget exists
        return False
    seen: BaseException | None = error
    for _ in range(8):  # the store failure is the Harness error's cause/context
        if seen is None:
            return False
        if isinstance(seen, PoolExhaustedError):
            return True
        seen = seen.__cause__ or seen.__context__
    return False


UNAUTHORIZED: Final = "Unauthorized"
FORBIDDEN: Final = "Forbidden"
NOT_FOUND: Final = "Not found"


def _bearer(authorization: str | None) -> str | None:
    if not authorization or not authorization.startswith("Bearer "):
        return None
    token = authorization.removeprefix("Bearer ").strip()
    return token or None


def chat_response(result: LoopResult, session_id: str) -> JSONResponse:
    """Legacy ``ChatResponse``: 202 while paused for review."""
    pending = result.status is LoopStatus.PENDING_REVIEW
    response = result.response
    body: dict[str, Any] = {
        "response": "" if response is None else str(response),
        "session_id": session_id,
        "run_id": result.run_id,
        "hitl_pending": pending,
        "approval_review_id": result.review_id if pending else None,
        "approval_status": "pending" if pending else None,
        "status": result.status.value,
        "error_code": result.error_code,
        "usage": {
            "input_tokens": result.usage.input_tokens,
            "output_tokens": result.usage.output_tokens,
            "cost_usd": result.usage.cost_usd,
            "steps": result.usage.steps,
        },
        # draft.15 (Step 6): optional; empty for every non-RAG answer.
        "citations": [c.model_dump(mode="json") for c in result.citations],
        "evidence_status": result.evidence_status,
        "stage_ms": dict(result.stage_ms),  # Step 6.10: numbers only
    }
    return JSONResponse(body, status_code=202 if pending else 200)


def _summaries(events: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """Run summaries from audit events: ids, codes, timestamps and counters only (R30)."""
    runs: dict[str, dict[str, Any]] = {}
    lineage: dict[str, dict[str, Any]] = {}
    for event in events:
        attributes = event.get("attributes") or {}
        child = attributes.get("child_run_id")
        if isinstance(child, str) and isinstance(attributes.get("root_run_id"), str):
            lineage[child] = {
                "root_run_id": attributes.get("root_run_id"),
                "parent_run_id": attributes.get("parent_run_id"),
                "delegation_key": attributes.get("delegation_key"),
            }
        run_id = attributes.get("run_id")
        if not isinstance(run_id, str):
            resource = event.get("resource")
            run_id = resource if isinstance(resource, str) and resource.startswith("run-") else None
        if run_id is None:
            continue
        run = runs.setdefault(
            run_id,
            {
                "run_id": run_id,
                "started_at": event.get("timestamp"),
                "updated_at": event.get("timestamp"),
                "status": "running",
                "events": [],
            },
        )
        run["updated_at"] = event.get("timestamp")
        code = attributes.get("reason_code")
        run["events"].append(
            {
                "event_type": event.get("event_type"),
                "result": event.get("result"),
                "reason_code": code if isinstance(code, str) else None,
                "at": event.get("timestamp"),
            }
        )
        if event.get("event_type") == "agent.invoked" and isinstance(attributes.get("status"), str):
            run["status"] = attributes["status"]
    for run_id, links in lineage.items():
        if run_id in runs:
            runs[run_id]["lineage"] = links
    return runs


def _with_states(
    runs: dict[str, dict[str, Any]], states: list[dict[str, Any]]
) -> dict[str, dict[str, Any]]:
    """D16F F7.2: merge each run's latest DURABLE state (codes only) into the audit view, so
    an interrupted or unresolved run stays visible to an authorised operator even when its
    audit could not be written. Adds the optional fields ``state_status``, ``finalized`` and
    ``unresolved``; a run known only from its checkpoint is listed with ``audited: false``."""
    for state in states:
        run_id = state.get("run_id")
        if not isinstance(run_id, str):
            continue
        run = runs.get(run_id)
        if run is None:
            run = runs[run_id] = {
                "run_id": run_id,
                "started_at": state.get("saved_at"),
                "updated_at": state.get("saved_at"),
                "status": state.get("status") or "unknown",
                "events": [],
                "audited": False,
            }
        finalized = bool(state.get("finalized"))
        run["state_status"] = state.get("status")
        run["finalized"] = finalized
        run["unresolved"] = (
            not finalized
            and state.get("pending_kind") is None
            and (state.get("status") in ("running", "completed", "failed", "cancelled"))
        )
    return runs


def create_app(
    composition: RuntimeComposition, *, recovery_interval: float | None = None
) -> FastAPI:
    c = composition
    with contextlib.suppress(ImportError):  # the optional postgres extra
        from panasa_providers_postgres.redaction import install_log_redaction

        install_log_redaction()  # D16F B7-A: no credential in any log record

    @contextlib.asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        task = None
        sweeps_needed = (
            c.orchestrator is not None
            or c.providers.stores.reconciliation is not None
            or hasattr(c.providers.state, "run_states")  # F7.2: terminal-state sweep
        )
        if sweeps_needed and recovery_interval:

            async def sweep() -> None:
                # The first pass runs at start-up; each stage is isolated from the others
                # and every run inside a stage from the other runs (F7.2). B6: one pass, one
                # authoritative instant; terminal settlement only after recovery decided.
                while True:
                    with contextlib.suppress(Exception):
                        await c.sweep_pass()
                    await asyncio.sleep(recovery_interval)

            task = asyncio.create_task(sweep())
        yield
        if task is not None:
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task
        # D16F-F2-R4: the server has stopped accepting and drained in-flight requests before
        # lifespan shutdown; release what the composition owns (borrowed pools are kept).
        await c.aclose()

    app = FastAPI(
        title="Panasa Agent Runtime",
        version=__version__,
        lifespan=lifespan,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )

    @app.middleware("http")
    async def bounded_body(request: Request, call_next: Callable[[Request], Awaitable[Any]]) -> Any:
        length = request.headers.get("content-length")
        if length is not None and (not length.isdigit() or int(length) > MAX_BODY_BYTES):
            return _fixed(413, "Request too large")
        # F7.2 (P1-6): the request's audit scope (correlation id, mandatory-audit accounting)
        with audit_scope(request.headers.get(CORRELATION_HEADER)) as scope:
            response = await call_next(request)
        response.headers[CORRELATION_HEADER] = scope.correlation_id
        return response

    async def agent_context(authorization: str | None) -> SecurityContext | None:
        token = _bearer(authorization)
        return None if token is None else await c.authenticate(token)

    def operator_context(authorization: str | None) -> SecurityContext | None:
        token = _bearer(authorization)
        return None if token is None else c.authenticate_operator(token)

    def verified_human(
        assertion: str | None,
        *,
        action: OperatorAction,
        resource: str,
        decision: str,
        reviewer_id: str | None,
        run_id: str | None = None,
        tool_name: str | None = None,
    ) -> VerifiedOperator:
        """D-1: the human behind an operator call, from a verified ``pa1`` assertion only
        (signature, issuer, audience, lifetime, then every binding). The grant, separation
        of duties and single use are checked by the store, in the decision's transaction.
        Raises ``OperatorAssertionError``."""
        claims = c.assertions.verify(assertion, time.time())
        check_binding(
            claims,
            tenant_id=c.tenant_id,
            agent_id=c.agent_id,
            version=c.runtime.definition.definition.version,
            action=action,
            resource=resource,
            decision=decision,
            run_id=run_id,
            tool_name=tool_name,
        )
        if reviewer_id is not None and reviewer_id != claims.sub:
            raise OperatorAssertionError(AssertionRefusal.REVIEWER_MISMATCH)
        return verified_operator(claims, uuid.uuid4().hex, assertion)

    def _identity_refused(error: OperatorAssertionError) -> JSONResponse:
        return _fixed(_REFUSAL_STATUS[error.refusal], error.refusal.value)

    def _refused(error: Exception) -> JSONResponse:
        if isinstance(error, RunInterruptedError):
            return _interrupted(error)
        if isinstance(error, ResumeRefusedError):
            return _fixed(409, error.reason.value)
        if isinstance(error, AuthorizationError):
            return _fixed(403, FORBIDDEN)
        if isinstance(error, ActivationRefusedError):
            return _fixed(503, "Agent not active")
        if isinstance(error, CheckpointError | LookupError):
            return _fixed(404, NOT_FOUND)
        if isinstance(error, DependencyUnavailableError) and _connection_budget_exhausted(error):
            # backpressure before execution (nothing ran): retry later. AR-1120-1: callers
            # retry a bounded number of times, and only idempotent operations (or operations
            # covered by an idempotency contract) are retried automatically.
            return JSONResponse(
                {"detail": RUNTIME_BUSY},
                status_code=503,
                headers={"Retry-After": RETRY_AFTER_SECONDS},
            )
        if isinstance(error, OSError):
            # F7.2 (P0-3): a store failure that never reached a run (e.g. looking up the
            # review or wait of a resume): nothing of any run executed, so it is retry-safe
            # backpressure, never an unhandled 500. A failure inside a run is classified
            # by the Harness (``RunInterruptedError``) before it gets here.
            if _connection_budget_exhausted(error):
                return JSONResponse(
                    {"detail": RUNTIME_BUSY, "retry_safe": True},
                    status_code=503,
                    headers={"Retry-After": RETRY_AFTER_SECONDS},
                )
            return JSONResponse(
                {"detail": DEPENDENCY_UNAVAILABLE, "retry_safe": True}, status_code=503
            )
        return _fixed(500, "Agent execution failed")

    # --- health -------------------------------------------------------------------------

    @app.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok", "agent_id": c.agent_id}

    @app.get("/ready")
    async def ready() -> dict[str, Any]:
        d = c.runtime.definition
        return {
            "status": "ready",
            "agent_id": d.definition.agent_id,
            "version": d.definition.version,
            "definition_hash": d.definition_hash,
            "role": c.role,
            "engine": c.engine,
            "engine_factory": type(getattr(c.loop, "_engine_factory", None)).__name__,
            "accepts_delegations": c.receiver is not None,
            "environment": c.runtime.environment.value,
        }

    @app.get("/config")
    async def config() -> dict[str, Any]:
        d = c.runtime.definition.definition
        return {
            "agent_id": d.agent_id,
            "version": d.version,
            "role": c.role,
            "name": d.name,
        }

    # --- agent API (legacy wire shapes) --------------------------------------------------

    @app.post("/chat")
    async def chat(
        body: ChatRequest, authorization: Annotated[str | None, Header()] = None
    ) -> JSONResponse:
        ctx = await agent_context(authorization)
        if ctx is None:
            return _fixed(401, UNAUTHORIZED)
        try:
            result = await c.loop.start(
                LoopRequest(
                    session_id=body.session_id,
                    message=body.message,
                    business_reference=body.business_reference,
                ),
                ctx,
            )
        except (PanasaRuntimeError, LookupError, OSError) as error:
            return _refused(error)
        return chat_response(result, body.session_id)

    @app.post("/approvals/{review_id}/resume")
    async def resume(
        review_id: str, authorization: Annotated[str | None, Header()] = None
    ) -> JSONResponse:
        ctx = await agent_context(authorization)
        if ctx is None:
            return _fixed(401, UNAUTHORIZED)
        try:
            orchestrator = c.orchestrator
            if orchestrator is not None and c.waits is not None and review_id.startswith("SWAIT-"):
                run_id = await c.waits.run_id_of(review_id, c.tenant_id, c.agent_id)
                if run_id is None:
                    return _fixed(404, NOT_FOUND)
                result = await orchestrator.resume_specialists(run_id, ctx)
            else:
                run_id = await c.providers.hitl.run_id_of(review_id, c.tenant_id, c.agent_id)
                if run_id is None:
                    return _fixed(404, NOT_FOUND)
                result = await c.loop.resume(run_id, review_id, ctx)
        except (PanasaRuntimeError, LookupError, OSError) as error:
            return _refused(error)
        return chat_response(result, result.run_id)

    @app.post("/runs/{run_id}/cancel")
    async def cancel(run_id: str, authorization: Annotated[str | None, Header()] = None) -> Any:
        ctx = await agent_context(authorization)
        if ctx is None:
            return _fixed(401, UNAUTHORIZED)
        orchestrator = c.orchestrator
        if orchestrator is None:
            return _fixed(404, NOT_FOUND)
        try:
            result = await orchestrator.cancel(run_id, ctx)
        except (PanasaRuntimeError, LookupError, OSError) as error:
            return _refused(error)
        return chat_response(result, result.run_id)

    # --- runtime-to-runtime delegation -------------------------------------------------

    @app.post("/delegations")
    async def delegations(request: Request) -> JSONResponse:
        receiver = c.receiver
        if receiver is None:
            return _fixed(404, NOT_FOUND)
        raw = await request.body()
        if len(raw) > MAX_BODY_BYTES:
            return _fixed(413, "Request too large")
        try:
            operation, assertion, body = decode_call(raw)
        except Exception:
            return _fixed(400, "Malformed delegation")
        result = await receiver.receive(operation, assertion, body)
        return JSONResponse(json.loads(result.model_dump_json()))

    # --- operator API (OPERATOR principal; hitl:decide, run:read) -------------------------

    @app.get("/operator/reviews")
    async def reviews(authorization: Annotated[str | None, Header()] = None) -> Any:
        ctx = operator_context(authorization)
        if ctx is None:
            return _fixed(401, UNAUTHORIZED)
        try:
            require_operator_scope(
                ctx, OperatorScope.HITL_DECIDE, tenant_id=c.tenant_id, agent_id=c.agent_id
            )
        except AuthorizationError:
            return _fixed(403, FORBIDDEN)
        items = await c.providers.hitl.list_reviews(c.tenant_id, c.agent_id)
        return {
            "items": [
                {
                    "review_id": r.review_id,
                    "run_id": r.run_id,
                    "kind": r.kind,
                    "tool_name": r.tool_name,
                    "status": r.status,
                    "expires_at": r.expires_at,
                    "claimed": r.claimed,
                    "requested_at": r.requested_at,
                    "decided_at": r.decided_at,
                }
                for r in items
            ]
        }

    @app.post("/operator/reviews/{review_id}/decision")
    async def decide(
        review_id: str,
        body: Decision,
        authorization: Annotated[str | None, Header()] = None,
        assertion: Annotated[str | None, Header(alias=HEADER)] = None,
    ) -> Any:
        """D-1: the operator token proves the calling service; the ``pa1`` assertion proves
        the human. Both are required; there is no fallback to a body identity."""
        ctx = operator_context(authorization)
        if ctx is None:
            return _fixed(401, UNAUTHORIZED)
        try:
            require_operator_scope(
                ctx,
                OperatorScope.HITL_DECIDE,
                tenant_id=c.tenant_id,
                agent_id=c.agent_id,
                resource=review_id,
            )
        except AuthorizationError:
            return _fixed(403, FORBIDDEN)
        if c.runtime.environment is RuntimeEnvironment.PRODUCTION:
            # P2-R1 D-F25-1: a production runtime never records a human decision itself;
            # decisions go through the Decision Authority (no runtime fallback, no write)
            return _fixed(410, "decision_authority_required")
        decide_verified = getattr(c.providers.hitl, "decide_verified", None)
        if decide_verified is None:
            # A store that cannot commit the nonce, decision and audit atomically (the SQLite
            # development store) never records an operator decision.
            return _fixed(503, "operator_decisions_unavailable")
        try:
            operator = verified_human(
                assertion,
                action=OperatorAction.HITL_DECIDE,
                resource=review_id,
                decision=body.decision,
                reviewer_id=body.reviewer_id,
                run_id=body.run_id,
                tool_name=body.tool_name,
            )
        except OperatorAssertionError as error:
            return _identity_refused(error)
        stored = next(
            (
                r
                for r in await c.providers.hitl.list_reviews(c.tenant_id, c.agent_id)
                if r.review_id == review_id
            ),
            None,
        )
        if stored is None:
            return _fixed(404, NOT_FOUND)
        if (body.run_id, body.agent_version, body.tool_name) != (
            stored.run_id,
            c.runtime.definition.definition.version,
            stored.tool_name,
        ):
            return _fixed(409, "approval_binding_mismatch")
        status = ReviewStatus.APPROVED if body.decision == "approved" else ReviewStatus.REJECTED
        try:
            decided = await decide_verified(
                review_id, status, operator, c.runtime.definition.definition.version
            )
        except OperatorAssertionError as error:
            return _identity_refused(error)
        except DecisionAuthorityRequiredError:
            return _fixed(410, "decision_authority_required")  # D-B: no runtime fallback
        except CheckpointCommitmentError:
            return _fixed(409, CheckpointCommitmentError.code)  # P2-R1 SEC-F03 Gap 2
        except Exception:
            return _fixed(503, "audit_unavailable")
        if not decided:
            return _fixed(409, "already_decided")
        return {"review_id": review_id, "status": status.value}

    # --- reconciliation of unknown tool outcomes (D16-C recovery review) ----------------

    @app.get("/operator/reconciliations")
    async def reconciliations(authorization: Annotated[str | None, Header()] = None) -> Any:
        ctx = operator_context(authorization)
        if ctx is None:
            return _fixed(401, UNAUTHORIZED)
        try:
            require_operator_scope(
                ctx, OperatorScope.RUN_READ, tenant_id=c.tenant_id, agent_id=c.agent_id
            )
        except AuthorizationError:
            return _fixed(403, FORBIDDEN)
        store = c.providers.stores.reconciliation
        items = [] if store is None else await store.items()
        return {"items": [item.summary() for item in items]}

    @app.post("/operator/reconciliations/{item_id}/resolution")
    async def resolve_reconciliation(
        item_id: str,
        body: Resolution,
        authorization: Annotated[str | None, Header()] = None,
        assertion: Annotated[str | None, Header(alias=HEADER)] = None,
    ) -> Any:
        """A human records what happened to an unknown outcome. Nothing is re-executed.

        F-10: the resolution and its ``reconciliation.resolved`` audit event commit in ONE
        transaction in the store; if the audit cannot be persisted nothing is recorded and
        the request is refused (503), so a resolution never exists without its audit."""
        ctx = operator_context(authorization)
        if ctx is None:
            return _fixed(401, UNAUTHORIZED)
        try:
            require_operator_scope(
                ctx,
                OperatorScope.HITL_DECIDE,
                tenant_id=c.tenant_id,
                agent_id=c.agent_id,
                resource=item_id,
            )
        except AuthorizationError:
            return _fixed(403, FORBIDDEN)
        store = c.providers.stores.reconciliation
        if store is None:
            return _fixed(404, NOT_FOUND)
        try:
            operator = verified_human(
                assertion,
                action=OperatorAction.RECONCILIATION_RESOLVE,
                resource=item_id,
                decision=body.resolution,
                reviewer_id=body.reviewer_id,
            )
        except OperatorAssertionError as error:
            return _identity_refused(error)
        known = {item.item_id: item for item in await store.items()}
        if item_id not in known:
            return _fixed(404, NOT_FOUND)
        try:
            resolved = await store.resolve(
                item_id,
                body.resolution,
                operator,
                c.runtime.now(),
                version=c.runtime.definition.definition.version,
            )
        except OperatorAssertionError as error:
            return _identity_refused(error)
        except ReconciliationAttemptActiveError:
            # D-3: an attempt may still be in flight; nothing was recorded. Retry later.
            return _fixed(409, "attempt_in_progress")
        except DecisionAuthorityRequiredError:
            return _fixed(410, "decision_authority_required")  # D-B: no runtime fallback
        except Exception:
            return _fixed(503, "audit_unavailable")
        if not resolved:
            return _fixed(409, "already_resolved")
        return {"item_id": item_id, "resolution": body.resolution}

    async def _runs(ctx: SecurityContext | None) -> dict[str, dict[str, Any]] | JSONResponse:
        if ctx is None:
            return _fixed(401, UNAUTHORIZED)
        try:
            require_operator_scope(
                ctx, OperatorScope.RUN_READ, tenant_id=c.tenant_id, agent_id=c.agent_id
            )
        except AuthorizationError:
            return _fixed(403, FORBIDDEN)
        try:
            events = await c.providers.stores.audit_events()
            states = await c.providers.stores.run_states()
        except OSError as error:  # incl. PoolExhaustedError (F7.1 performance finding 2)
            if _connection_budget_exhausted(error):
                return JSONResponse(
                    {"detail": RUNTIME_BUSY, "retry_safe": True},
                    status_code=503,
                    headers={"Retry-After": RETRY_AFTER_SECONDS},
                )
            return _fixed(503, "dependency_unavailable")
        return _with_states(_summaries(events), states)

    @app.get("/operator/runs")
    async def runs(authorization: Annotated[str | None, Header()] = None) -> Any:
        found = await _runs(operator_context(authorization))
        if isinstance(found, JSONResponse):
            return found
        return {"items": sorted(found.values(), key=lambda r: str(r["started_at"]))}

    @app.get("/operator/runs/{run_id}")
    async def run(run_id: str, authorization: Annotated[str | None, Header()] = None) -> Any:
        found = await _runs(operator_context(authorization))
        if isinstance(found, JSONResponse):
            return found
        if run_id not in found:
            return _fixed(404, NOT_FOUND)
        return found[run_id]

    return app


__all__ = ["ChatRequest", "chat_response", "create_app"]
