"""The Decision Authority's HTTP API (D16-C D-B; ``D16C_DB_FINAL_REVIEW.md`` §4).

The ONLY service that records operator decisions and reconciliation resolutions for a tenant
in ``authority_enabled`` or ``authority_enforced``. One instance per tenant deployment.

* Transport (``__main__``): HTTPS with MUTUAL TLS. Only a client certificate issued by the
  dedicated private CA (which issues only to the Factory) completes the handshake.
* Authorisation: the signed ``pa1`` assertion in ``Panasa-Operator-Assertion``. The caller
  being the Factory does not authorise a decision; the assertion does, and every check is
  made here and in the database transaction: signature, issuer, audience, lifetime, every
  binding, K-2a key status, single use, separation of duties, current grant.
* Bindings never come from the request body: a review binds to the run, tool and agent
  version recorded on its row; a resolution to the run, tool and ORIGINAL agent version
  persisted with the item (ACT-1), verified against the stored definition artifact.
* Customer authorisation (§4.2): the bound version must carry a customer-signed activation
  record verified with this service's own trust anchors (``activation_trust``), valid in
  this environment when the work ran, and not withdrawn for that work by a customer-signed
  revocation (0022) this service verifies itself; otherwise ``409 review_version_unauthorised`` /
  ``item_version_unauthorised`` and nothing is recorded.
* Revocation readiness (B-1, 0023): before that, the tenant's revocation state must be READY:
  a fresh, unambiguous customer-signed checkpoint whose listed revocations are all present
  (``revocation_readiness``). Otherwise ``503 no_checkpoint`` / ``revocation_state_stale`` /
  ``revocation_state_incomplete`` / ``checkpoint_conflict`` and nothing is recorded.
* ``request_id`` (32 hex, chosen by the Factory) identifies the REQUEST: a retry with the
  same assertion and ``request_id`` after a lost acknowledgement returns the committed result;
  the same assertion with any other ``request_id`` is a replay.

Responses carry fixed codes only. Nothing about a request is logged."""

import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Final, Literal

from fastapi import FastAPI, Header
from fastapi.responses import JSONResponse
from panasa_providers_postgres.decision_authority import DecisionAuthorityStore
from panasa_providers_postgres.operator_identity import TenantNotEnabledError
from panasa_providers_postgres.redaction import install_log_redaction
from panasa_runtime_core.contracts import ReviewStatus
from panasa_runtime_core.contracts.common import utc_now
from panasa_runtime_core.contracts.hitl import CheckpointCommitmentError
from panasa_runtime_core.contracts.operator_assertion import (
    AssertionRefusal,
    OperatorAction,
    OperatorAssertionClaims,
    OperatorAssertionError,
    check_binding,
    verified_operator,
)
from panasa_runtime_core.contracts.tool_idempotency import ReconciliationAttemptActiveError
from panasa_runtime_core.registry.descriptors import RuntimeEnvironment
from pydantic import BaseModel, ConfigDict, StringConstraints

from panasa_decision_authority.activation_trust import ActivationTrust
from panasa_decision_authority.revocation_readiness import (
    DEFAULT_MAX_AGE,
    ReadinessState,
    assess,
    authorised_when_ready,
)
from panasa_decision_authority.trust import TrustFile

REQUEST_ID = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{32}$")]
IDENTIFIER = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")]

STATUS: Final = {
    AssertionRefusal.REQUIRED: 401,
    AssertionRefusal.INVALID: 401,
    AssertionRefusal.REPLAYED: 401,
    AssertionRefusal.BINDING_MISMATCH: 403,
    AssertionRefusal.REVIEWER_MISMATCH: 403,
    AssertionRefusal.NOT_AUTHORISED: 403,
    AssertionRefusal.SELF_APPROVAL: 403,
    AssertionRefusal.TRUST_UNAVAILABLE: 503,
}


class ReviewDecision(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tenant_id: IDENTIFIER
    agent_id: IDENTIFIER
    review_id: IDENTIFIER
    decision: Literal["approved", "rejected"]
    request_id: REQUEST_ID


class Resolution(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tenant_id: IDENTIFIER
    agent_id: IDENTIFIER
    item_id: IDENTIFIER
    resolution: Literal["executed", "not_executed", "dismissed"]
    request_id: REQUEST_ID


def _fixed(status: int, code: str) -> JSONResponse:
    return JSONResponse(status_code=status, content={"detail": code})


READINESS_REFUSALS: Final = frozenset(
    s.value for s in ReadinessState if s is not ReadinessState.READY
)


def create_app(
    tenant_id: str,
    store: DecisionAuthorityStore,
    trust: TrustFile,
    *,
    activation: ActivationTrust,
    environment: RuntimeEnvironment,
    health: Callable[[], Any] | None = None,
    now: Callable[[], float] = time.time,
    revocation_max_age: timedelta = DEFAULT_MAX_AGE,
) -> FastAPI:
    install_log_redaction()  # D16F B7-A: no credential in any log record
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    def verify(token: str | None, agent_id: str) -> OperatorAssertionClaims:
        return trust.verify(token, tenant_id, agent_id, now())

    async def customer_authorised(
        agent_id: str, version: int, definition_hash: str, ran_at: datetime | None
    ) -> str | None:
        """None when authorised. Otherwise the refusal: a revocation-readiness state (B-1,
        0023: no fresh, complete, unambiguous customer checkpoint; answered 503) or
        ``unauthorised`` (no valid, unrevoked customer activation for the work; 409).

        §4.2 + B-1: the tenant's revocation state must be READY at decision time; then a
        customer-signed activation record for exactly this version, in this environment,
        valid when the work ran and not withdrawn by an effective revocation."""
        checkpoints, revocations = await store.revocation_state(environment.value)
        readiness = assess(
            activation,
            checkpoints,
            revocations,
            tenant=tenant_id,
            environment=environment,
            now=datetime.fromtimestamp(now(), UTC),
            max_age=revocation_max_age,
        )
        if readiness.state is not ReadinessState.READY:
            return readiness.state.value
        ok, _ = authorised_when_ready(
            activation,
            readiness,
            await store.activation_records(agent_id, version),
            tenant=tenant_id,
            agent=agent_id,
            version=version,
            definition_hash=definition_hash,
            environment=environment,
            ran_at=ran_at,
        )
        return None if ok else "unauthorised"

    @app.post("/v1/decisions/reviews")
    async def decide_review(
        body: ReviewDecision,
        panasa_operator_assertion: Annotated[str | None, Header()] = None,
    ) -> Any:
        if body.tenant_id != tenant_id:
            return _fixed(404, "not_found")  # another tenant's deployment: reveal nothing
        try:
            claims = verify(panasa_operator_assertion, body.agent_id)
            binding = await store.review_binding(body.agent_id, body.review_id)
            if binding is None:
                return _fixed(404, "not_found")
            check_binding(
                claims,
                tenant_id=tenant_id,
                agent_id=body.agent_id,
                version=binding.agent_version,
                action=OperatorAction.HITL_DECIDE,
                resource=body.review_id,
                decision=body.decision,
                run_id=binding.run_id,
                tool_name=binding.tool_name,
            )
            definition = await store.definition_hash(body.agent_id, binding.agent_version)
            if definition is None:
                return _fixed(409, "review_version_unregistered")
            if not definition:
                return _fixed(409, "review_version_unverifiable")
            refusal = await customer_authorised(
                body.agent_id, binding.agent_version, definition, binding.requested_at
            )
            if refusal in READINESS_REFUSALS:
                return _fixed(503, str(refusal))  # B-1: revocation state not ready
            if refusal is not None:
                return _fixed(409, "review_version_unauthorised")  # no customer authorisation
            operator = verified_operator(claims, body.request_id, panasa_operator_assertion)
            status = ReviewStatus(body.decision)
            recorded = await store.decide(body.agent_id, body.review_id, status, operator, binding)
        except OperatorAssertionError as error:
            return _fixed(STATUS[error.refusal], error.refusal.value)
        except TenantNotEnabledError:
            return _fixed(403, "tenant_not_enabled")
        except CheckpointCommitmentError:
            # P2-R1 SEC-F03 Gap 2: the run's stored checkpoint is not the one this review
            # committed to at its pause (or it has no commitment): nothing recorded
            return _fixed(409, CheckpointCommitmentError.code)
        except Exception:  # database or audit failure: nothing recorded (fail closed)
            return _fixed(503, "decision_store_unavailable")
        if not recorded:
            return _fixed(409, "already_decided")
        return {"recorded": True, "decided_by": claims.sub}

    @app.post("/v1/decisions/reconciliations")
    async def resolve_item(
        body: Resolution,
        panasa_operator_assertion: Annotated[str | None, Header()] = None,
    ) -> Any:
        if body.tenant_id != tenant_id:
            return _fixed(404, "not_found")
        try:
            claims = verify(panasa_operator_assertion, body.agent_id)
            # ACT-1: the binding comes from the database only: the ORIGINAL agent version
            # persisted with the item and its attempt, verified against the stored definition
            binding = await store.item_binding(body.agent_id, body.item_id)
            if binding is None:
                return _fixed(404, "not_found")
            if isinstance(binding, str):
                return _fixed(409, binding)  # missing/inconsistent/unverifiable: fail closed
            check_binding(
                claims,
                tenant_id=tenant_id,
                agent_id=body.agent_id,
                version=binding.agent_version,
                action=OperatorAction.RECONCILIATION_RESOLVE,
                resource=body.item_id,
                decision=body.resolution,
                run_id=binding.run_id,
                tool_name=binding.tool_name,
            )
            refusal = await customer_authorised(
                body.agent_id, binding.agent_version, binding.definition_hash, binding.executed_at
            )
            if refusal in READINESS_REFUSALS:
                return _fixed(503, str(refusal))  # B-1: revocation state not ready
            if refusal is not None:
                return _fixed(409, "item_version_unauthorised")  # no customer authorisation
            operator = verified_operator(claims, body.request_id, panasa_operator_assertion)
            recorded = await store.resolve(
                body.agent_id,
                body.item_id,
                body.resolution,
                operator,
                binding.agent_version,
                utc_now(),
            )
        except OperatorAssertionError as error:
            return _fixed(STATUS[error.refusal], error.refusal.value)
        except TenantNotEnabledError:
            return _fixed(403, "tenant_not_enabled")
        except ReconciliationAttemptActiveError:
            return _fixed(409, "attempt_in_progress")  # D-3: retry later; nothing recorded
        except Exception:
            return _fixed(503, "decision_store_unavailable")
        if not recorded:
            return _fixed(409, "already_resolved")
        return {"recorded": True, "resolved_by": claims.sub}

    @app.get("/v1/health")
    async def healthcheck() -> Any:
        if not trust.readable():
            return _fixed(503, "identity_trust_unavailable")
        if health is not None:
            try:
                await health()
            except Exception:
                return _fixed(503, "decision_store_unavailable")
        return {"status": "ok"}

    return app


__all__ = ["Resolution", "ReviewDecision", "create_app"]
