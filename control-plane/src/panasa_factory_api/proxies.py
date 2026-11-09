"""Factory proxies to the local runtimes (B8). The Factory never executes a model or a tool:
the playground goes through the agent's LIVE runtime ``POST /chat`` (Runtime HTTP API ->
Harness); HITL and runs use the runtime OPERATOR API (``hitl:decide``, ``run:read``) with
the operator credential the deployer gave that runtime. Answers carry ids, codes and
counters only (R30): never tool arguments, prompts or messages from other users.
"""

import hashlib
import time
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Final

from panasa_runtime_core.contracts.operator_assertion import HEADER, OperatorAction

from panasa_factory_api.accounts import Principal
from panasa_factory_api.agents import AgentService, now_iso
from panasa_factory_api.audit import FactoryAudit
from panasa_factory_api.decision_authority_client import (
    DecisionAuthoritySettings,
    DecisionAuthorityUnavailableError,
    post,
)
from panasa_factory_api.errors import ApiError, conflict, not_found
from panasa_factory_api.offload import off
from panasa_factory_api.pgdb import PgBridge
from panasa_factory_api.review_authority import ReviewAuthority
from panasa_factory_api.runtime_client import RuntimeUnavailableError, call
from panasa_factory_api.supervisor import RuntimeHandle, Supervisor

_RUN_STATUS: Final = {
    "completed": "SUCCESS",
    "failed": "FAILED",
    "cancelled": "FAILED",
    "pending_review": "HITL_PENDING",
    "running": "RUNNING",
}
_PLAYGROUND_NOTE: Final = (
    "Only total latency is measured separately locally; other latencies are reported as 0."
)


_REFUSALS: Final = {
    "reviewer_not_authorised": "you are not authorised to decide reviews of this agent version",
    "self_approval_refused": "a review cannot be decided by the person who started the run",
}
_RUNTIME_IDENTITY_REFUSALS: Final = frozenset(
    {
        "identity_assertion_required",
        "identity_assertion_invalid",
        "identity_assertion_replayed",
        "identity_binding_mismatch",
        "reviewer_mismatch",
        "reviewer_not_authorised",
        "self_approval_refused",
    }
)


def _runtime_refusal(status: int, answer: Any) -> str | None:
    """D-1: the runtime's own independent refusal of the human (grant revoked meanwhile,
    separation of duties, a rejected assertion)."""
    detail = answer.get("detail") if isinstance(answer, Mapping) else None
    if status in (401, 403) and detail in _RUNTIME_IDENTITY_REFUSALS:
        return str(detail)
    return None


def _unavailable() -> ApiError:
    return ApiError(503, "runtime_unavailable")


def _authority_unavailable() -> ApiError:
    return ApiError(503, "decision_authority_unavailable")


@dataclass(frozen=True, slots=True)
class _Pin:
    """An agent version to authorise and audit against, running or not (ACT-1)."""

    agent_id: str
    version: int


RUNTIME_RECORDED: Final = "runtime_recorded"


class Proxies:
    def __init__(
        self,
        db: PgBridge,
        agents: AgentService,
        supervisor: Supervisor,
        audit: FactoryAudit,
        authority: ReviewAuthority,
        decider: DecisionAuthoritySettings | None = None,
    ) -> None:
        self._db = db
        self._agents = agents
        self._supervisor = supervisor
        self._audit = audit
        self._authority = authority
        self._decider = decider  # D-B: the Decision Authority (mutual TLS), if configured

    # --- D16-C D-B: who records this tenant's decisions -----------------------------------

    def _enforced(self, tenant: str) -> bool:
        """True when this tenant's decisions belong to its Decision Authority. Read from
        the database (written only by security administration), never from configuration
        or availability: an outage can never route a decision back to the runtime."""
        with self._db.connect(tenant) as db:
            row = db.execute(
                "SELECT state FROM panasa.decision_enforcement WHERE tenant_id = ?", (tenant,)
            ).fetchone()
        return row is not None and row[0] != RUNTIME_RECORDED

    def _require_active_key(self, tenant: str) -> None:
        """K-2a: never sign with a key the authoritative registry does not show ACTIVE."""
        issuer, kid = self._supervisor.operator_signing_key()
        with self._db.connect(tenant) as db:
            row = db.execute("SELECT panasa.signing_key_status(?, ?)", (issuer, kid)).fetchone()
        if row is None or row[0] != "active":
            raise ApiError(503, "operator_signing_key_not_active")

    async def _via_authority(
        self, path: str, body: dict[str, Any], assertion: str
    ) -> tuple[int, Any]:
        if self._decider is None:
            raise _authority_unavailable()  # enforced, but no authority configured: refuse
        try:
            return await off(post, self._decider, path, body, assertion)
        except DecisionAuthorityUnavailableError:
            raise _authority_unavailable() from None

    def _live(self, tenant: str, agent_id: str) -> RuntimeHandle:
        agent = self._agents.agent(tenant, agent_id)  # 404 for unknown / foreign agents
        live = agent["live_version"]
        if live is None:
            raise conflict("agent_not_deployed")
        handle = self._supervisor.handle(tenant, agent_id, int(live))
        if handle is None:
            raise _unavailable()
        return handle

    # --- playground ----------------------------------------------------------------------

    async def playground(
        self, principal: Principal, agent_id: str, body: Mapping[str, Any], mock: bool
    ) -> dict[str, Any]:
        handle = await off(self._live, principal.tenant_id, agent_id)
        message = body.get("message")
        if not isinstance(message, str) or not message.strip() or len(message) > 32_000:
            raise ApiError(
                422,
                [{"field": "message", "message": "1..32000 characters", "code": "invalid_value"}],
            )
        client_session = body.get("session_id")
        if client_session is not None and (
            not isinstance(client_session, str) or len(client_session) > 128
        ):
            raise ApiError(
                422,
                [{"field": "session_id", "message": "at most 128 characters", "code": "invalid"}],
            )
        session = (
            client_session
            or "pg-"
            + hashlib.sha256(
                f"{principal.user_id}|{agent_id}|{time.time_ns()}".encode()
            ).hexdigest()[:12]
        )
        # FC-14: the runtime session key is derived per user, never the client's string.
        runtime_session = (
            "pgs-"
            + hashlib.sha256(
                f"{principal.tenant_id}|{principal.user_id}|{agent_id}|{session}".encode()
            ).hexdigest()[:40]
        )
        overrides = body.get("overrides")
        if isinstance(overrides, Mapping) and any(
            overrides.get(k) not in (None, False)
            for k in ("disable_guardrails", "temperature", "clear_memory")
        ):
            await off(
                self._audit.write,
                "playground.override_ignored",
                tenant_id=principal.tenant_id,
                actor=principal.user_id,
                result="denied",
                agent_id=agent_id,
            )
        started = time.monotonic()
        try:
            status, reply = await call(
                handle.url,
                "POST",
                "/chat",
                # D13-11: the run is started by THIS verified user, with only the runtime
                # scopes on their account record (never a role, never a caller value).
                token=handle.principal_token(
                    principal.tenant_id, principal.user_id, principal.runtime_scopes
                ),
                body={"message": message, "session_id": runtime_session},
            )
        except RuntimeUnavailableError:
            raise _unavailable() from None
        total_ms = int((time.monotonic() - started) * 1000)
        if status not in (200, 202) or not isinstance(reply, Mapping):
            raise ApiError(502, {"error": "runtime_error", "message": "The agent runtime failed."})
        run_status = _RUN_STATUS.get(str(reply.get("status")), "FAILED")
        raw_usage = reply.get("usage")
        usage: Mapping[str, Any] = raw_usage if isinstance(raw_usage, Mapping) else {}
        text = str(reply.get("response") or "")
        if run_status == "HITL_PENDING":
            text = f"Approval required — review {reply.get('approval_review_id')} in HITL Reviews."
        blocked = reply.get("error_code") == "policy_blocked" or (
            run_status == "SUCCESS" and "blocked" in str(reply.get("error_code") or "")
        )
        await off(self._remember, principal.tenant_id, agent_id, handle.version, reply)
        await off(self._record_initiator, principal, agent_id, handle.version, reply.get("run_id"))
        return {
            "session_id": session,
            "blocked": blocked,
            "message": text,
            "run_status": run_status,
            "run_id": reply.get("run_id"),
            "approval_review_id": reply.get("approval_review_id"),
            "overrides_applied": False,
            # Step 6 (draft.15): KB evidence actually supplied to the model, re-checked
            # against the caller's permissions by the runtime; empty for non-RAG answers.
            "citations": _citations(reply.get("citations")),
            "evidence_status": reply.get("evidence_status"),
            "metrics": {
                "latency": _latency(reply.get("stage_ms"), total_ms),
                "tokens": {
                    "input_tokens": usage.get("input_tokens"),
                    "output_tokens": usage.get("output_tokens"),
                    "kb_context_tokens": None,
                    "memory_context_tokens": None,
                },
                "estimated_cost_usd": usage.get("cost_usd"),
                "guardrail_decisions": [],
                "tool_calls": [],
                "kb_retrievals": len(_citations(reply.get("citations")))
                if reply.get("evidence_status") is not None
                else None,
                "memory": {"session_entries": 0, "long_term_entries_used": 0},
                "routing_decision": None,
                "routing_note": _PLAYGROUND_NOTE,
            },
        }

    def _record_initiator(
        self, principal: Principal, agent_id: str, version: int, run_id: Any
    ) -> None:
        """D13-11: a run started from the playground belongs to its verified user; a later
        resume (after any reviewer's decision) is made as that user, never as another."""
        if not isinstance(run_id, str) or not run_id:
            return
        with self._db.transaction(principal.tenant_id) as db:
            db.execute(
                "INSERT INTO playground_runs VALUES (?, ?, ?, ?, ?) ON CONFLICT DO NOTHING",
                (principal.tenant_id, agent_id, version, run_id, principal.user_id),
            )

    def _initiator(self, tenant: str, run_id: Any) -> str | None:
        if not isinstance(run_id, str):
            return None
        with self._db.connect(tenant) as db:
            row = db.execute(
                "SELECT user_id FROM playground_runs WHERE tenant_id = ? AND run_id = ?",
                (tenant, run_id),
            ).fetchone()
        return None if row is None else str(row[0])

    def _resume_token(self, tenant: str, handle: RuntimeHandle, run_id: Any) -> str:
        """The initiating user (no runtime scopes: a resume never re-derives or widens
        authority); a run the Factory did not start resumes with the runtime's service
        credential, as before."""
        user = self._initiator(tenant, run_id)
        if user is None:
            return handle.agent_token()
        return handle.principal_token(tenant, user, ())

    def _remember(self, tenant: str, agent_id: str, version: int, reply: Mapping[str, Any]) -> None:
        """Orchestrator runs paused on specialists: their wait id, so a later specialist
        decision can resume the parent (no caller ever supplies these ids)."""
        wait = reply.get("approval_review_id")
        if isinstance(wait, str) and wait.startswith("SWAIT-"):
            with self._db.transaction(tenant) as db:
                db.execute(
                    "INSERT INTO parent_waits VALUES (?, ?, ?, ?, ?, 'open') "
                    "ON CONFLICT DO NOTHING",
                    (tenant, agent_id, version, wait, reply.get("run_id")),
                )

    # --- HITL ----------------------------------------------------------------------------

    async def _reviews_of(self, tenant: str, handle: RuntimeHandle) -> list[dict[str, Any]]:
        try:
            status, body = await call(
                handle.url, "GET", "/operator/reviews", token=handle.operator_token()
            )
        except RuntimeUnavailableError:
            return []
        if status != 200 or not isinstance(body, Mapping):
            return []
        return [dict(i) for i in body.get("items") or [] if isinstance(i, Mapping)]

    async def reviews(self, principal: Principal) -> list[dict[str, Any]]:
        tenant = principal.tenant_id
        names: dict[str, str] = {}
        out: list[dict[str, Any]] = []
        decisions = await off(self._decisions, tenant)
        for handle in await off(self._supervisor.running, tenant):
            if handle.agent_id not in names:
                agent = await off(self._agents.agent, tenant, handle.agent_id)
                names[handle.agent_id] = str(agent["name"])
            for item in await self._reviews_of(tenant, handle):
                decided = decisions.get(str(item.get("review_id")))
                status = str(item.get("status") or "pending").lower()
                out.append(
                    {
                        "review_id": item.get("review_id"),
                        "tenant_id": tenant,
                        "agent_id": handle.agent_id,
                        "agent_version": handle.version,
                        "agent_name": names[handle.agent_id],
                        "run_id": item.get("run_id"),
                        "kind": item.get("kind"),
                        "reason": "tool_approval",
                        "trigger_condition": "tool_approval",
                        "context_summary": f"Tool '{item.get('tool_name')}' requires approval",
                        "status": status,
                        "requested_at": item.get("requested_at"),
                        "expires_at": item.get("expires_at"),
                        "resolved_at": item.get("decided_at"),
                        "resolved_by": decided[0] if decided else None,
                        "decision_reason": decided[1] if decided else None,
                    }
                )
        out.sort(key=lambda r: str(r.get("requested_at") or ""), reverse=True)
        return out

    async def _refused_by_runtime(
        self,
        event: str,
        principal: Principal,
        handle: "RuntimeHandle | _Pin",
        resource: str,
        refusal: str,
    ) -> None:
        await off(
            self._audit.write,
            event,
            tenant_id=principal.tenant_id,
            actor=principal.user_id,
            result="denied",
            agent_id=handle.agent_id,
            review_id=resource,
            version=handle.version,
            reason_code=refusal,
        )
        raise ApiError(
            403,
            [
                {
                    "field": "review_id",
                    "message": _REFUSALS.get(refusal, "refused by the runtime"),
                    "code": refusal,
                }
            ],
        )

    async def _items_of(self, handle: RuntimeHandle) -> list[dict[str, Any]]:
        try:
            status, body = await call(
                handle.url, "GET", "/operator/reconciliations", token=handle.operator_token()
            )
        except RuntimeUnavailableError:
            return []
        if status != 200 or not isinstance(body, Mapping):
            return []
        return [dict(i) for i in body.get("items") or [] if isinstance(i, Mapping)]

    async def resolve(
        self, principal: Principal, agent_id: str, item_id: str, resolution: str
    ) -> dict[str, Any]:
        """D-1: a human records what happened to an unknown tool outcome, through the
        same authority as a review decision (grant for this agent version; never the
        person who started the run), then a signed assertion for exactly this item and
        resolution. The runtime re-checks all of it independently. Nothing is re-executed."""
        tenant = principal.tenant_id
        if resolution not in ("executed", "not_executed", "dismissed"):
            raise ApiError(422, "invalid_resolution")
        if await off(self._enforced, tenant):
            return await self._resolve_via_authority(principal, agent_id, item_id, resolution)
        for handle in await off(self._supervisor.running, tenant):
            if handle.agent_id != agent_id:
                continue
            match = next(
                (i for i in await self._items_of(handle) if i.get("item_id") == item_id), None
            )
            if match is None:
                continue
            requester = await off(self._initiator, tenant, match.get("run_id"))
            refusal = await off(self._refusal, principal, handle, requester)
            if refusal is not None:
                await off(
                    self._audit.write,
                    "reconciliation.resolution.refused",
                    tenant_id=tenant,
                    actor=principal.user_id,
                    result="denied",
                    agent_id=handle.agent_id,
                    review_id=item_id,
                    version=handle.version,
                    reason_code=refusal,
                )
                raise ApiError(
                    403, [{"field": "item_id", "message": _REFUSALS[refusal], "code": refusal}]
                )
            await off(self._require_active_key, tenant)
            assertion = await off(
                self._supervisor.operator_assertion,
                handle,
                tenant,
                principal.user_id,
                OperatorAction.RECONCILIATION_RESOLVE,
                item_id,
                resolution,
            )
            try:  # runtime_recorded: the runtime records it (the enforced path is above)
                status, answer = await call(
                    handle.url,
                    "POST",
                    f"/operator/reconciliations/{item_id}/resolution",
                    token=handle.operator_token(),
                    body={"resolution": resolution},
                    headers={HEADER: assertion},
                )
            except RuntimeUnavailableError:
                raise _unavailable() from None
            runtime_refusal = _runtime_refusal(status, answer)
            if runtime_refusal is not None:
                await self._refused_by_runtime(
                    "reconciliation.resolution.refused", principal, handle, item_id, runtime_refusal
                )
            if status == 409:
                detail = answer.get("detail") if isinstance(answer, Mapping) else None
                raise conflict(
                    "attempt_in_progress" if detail == "attempt_in_progress" else "already_resolved"
                )
            if status != 200:
                raise _unavailable()
            await off(
                self._audit.write,
                "reconciliation.resolution.recorded",
                tenant_id=tenant,
                actor=principal.user_id,
                result="success",
                agent_id=handle.agent_id,
                review_id=item_id,
                decision=resolution,
            )
            return {"item_id": item_id, "resolution": resolution}
        raise not_found()  # unknown OR another tenant's item: identical answer

    def _item_binding(
        self, tenant: str, agent_id: str, item_id: str
    ) -> tuple[str, str | None, int | None, bool] | None:
        """ACT-1: an item's run, tool, the ORIGINAL agent version persisted with it (0020)
        and whether it is already resolved, read with the Factory's own login. Needs no
        running runtime, so an item of an older or retired version can still be resolved."""
        with self._db.connect(tenant) as db:
            row = db.execute(
                "SELECT run_id, tool_name, agent_version, resolution IS NOT NULL FROM "
                "panasa.reconciliation_items WHERE tenant_id = ? AND agent_id = ? AND "
                "item_id = ?",
                (tenant, agent_id, item_id),
            ).fetchone()
        if row is None:
            return None
        return str(row[0]), row[1], None if row[2] is None else int(row[2]), bool(row[3])

    async def _resolve_via_authority(
        self, principal: Principal, agent_id: str, item_id: str, resolution: str
    ) -> dict[str, Any]:
        """D-B + ACT-1: an enforced tenant's resolution, recorded only by its Decision
        Authority. The version, run and tool come from the item's own row; the grant and
        separation of duties are checked for THAT version before anything is signed, and the
        Decision Authority re-checks everything against the database independently."""
        tenant = principal.tenant_id
        binding = await off(self._item_binding, tenant, agent_id, item_id)
        if binding is None:
            raise not_found()  # unknown OR another tenant's item: identical answer
        run_id, tool_name, version, resolved = binding
        if resolved:
            raise conflict("already_resolved")  # append-only: nothing is signed
        if version is None:  # predates 0020, or attempt and review disagree: fail closed
            await off(
                self._audit.write,
                "reconciliation.resolution.refused",
                tenant_id=tenant,
                actor=principal.user_id,
                result="denied",
                agent_id=agent_id,
                review_id=item_id,
                reason_code="item_version_missing",
            )
            raise conflict("item_version_missing")
        pin = _Pin(agent_id, version)
        requester = await off(self._initiator, tenant, run_id)
        refusal = await off(self._refusal, principal, pin, requester)
        if refusal is not None:
            await off(
                self._audit.write,
                "reconciliation.resolution.refused",
                tenant_id=tenant,
                actor=principal.user_id,
                result="denied",
                agent_id=agent_id,
                review_id=item_id,
                version=version,
                reason_code=refusal,
            )
            raise ApiError(
                403, [{"field": "item_id", "message": _REFUSALS[refusal], "code": refusal}]
            )
        await off(self._require_active_key, tenant)
        assertion = await off(
            self._supervisor.operator_assertion_for,
            tenant,
            agent_id,
            version,
            principal.user_id,
            OperatorAction.RECONCILIATION_RESOLVE,
            item_id,
            resolution,
            run_id,
            tool_name,
        )
        status, answer = await self._via_authority(
            "/v1/decisions/reconciliations",
            {
                "tenant_id": tenant,
                "agent_id": agent_id,
                "item_id": item_id,
                "resolution": resolution,
                "request_id": uuid.uuid4().hex,
            },
            assertion,
        )
        authority_refusal = _runtime_refusal(status, answer)
        if authority_refusal is not None:
            await self._refused_by_runtime(
                "reconciliation.resolution.refused", principal, pin, item_id, authority_refusal
            )
        detail = answer.get("detail") if isinstance(answer, Mapping) else None
        if status == 404:
            raise not_found()
        if status == 409:
            if isinstance(detail, str) and detail.startswith("item_version_"):
                raise conflict(detail)
            raise conflict(
                "attempt_in_progress" if detail == "attempt_in_progress" else "already_resolved"
            )
        if status != 200:
            raise _authority_unavailable()
        await off(
            self._audit.write,
            "reconciliation.resolution.recorded",
            tenant_id=tenant,
            actor=principal.user_id,
            result="success",
            agent_id=agent_id,
            review_id=item_id,
            decision=resolution,
            version=version,
        )
        return {"item_id": item_id, "resolution": resolution}

    def _decisions(self, tenant: str) -> dict[str, tuple[str, str | None]]:
        with self._db.connect(tenant) as db:
            rows = db.execute(
                "SELECT review_id, decided_by, reason FROM hitl_decisions WHERE tenant_id = ?",
                (tenant,),
            ).fetchall()
        return {r[0]: (r[1], r[2]) for r in rows}

    async def decide(
        self, principal: Principal, review_id: str, approve: bool, reason: str | None
    ) -> dict[str, Any]:
        tenant = principal.tenant_id
        # only THIS tenant's runtimes
        for handle in await off(self._supervisor.running, tenant):
            items = await self._reviews_of(tenant, handle)
            match = next((i for i in items if i.get("review_id") == review_id), None)
            if match is None:
                continue
            run_id = str(match.get("run_id") or "")
            tool_name = str(match.get("tool_name") or "")
            requester = await off(self._initiator, tenant, run_id)
            refusal = await off(self._refusal, principal, handle, requester)
            if refusal is not None:
                await off(
                    self._audit.write,
                    "hitl.decision.refused",
                    tenant_id=tenant,
                    actor=principal.user_id,
                    result="denied",
                    agent_id=handle.agent_id,
                    review_id=review_id,
                    version=handle.version,
                    reason_code=refusal,
                )
                raise ApiError(
                    403, [{"field": "review_id", "message": _REFUSALS[refusal], "code": refusal}]
                )
            decision = "approved" if approve else "rejected"
            await off(self._require_active_key, tenant)
            # D-1: signed only now, after authentication, the grant and separation checks
            assertion = await off(
                self._supervisor.operator_assertion,
                handle,
                tenant,
                principal.user_id,
                OperatorAction.HITL_DECIDE,
                review_id,
                decision,
                run_id,
                tool_name or None,
            )
            unavailable = _unavailable
            if await off(self._enforced, tenant):
                # D-B: only the Decision Authority records it; it binds the run, tool and
                # version from the stored review itself. No runtime fallback.
                unavailable = _authority_unavailable
                status, answer = await self._via_authority(
                    "/v1/decisions/reviews",
                    {
                        "tenant_id": tenant,
                        "agent_id": handle.agent_id,
                        "review_id": review_id,
                        "decision": decision,
                        "request_id": uuid.uuid4().hex,
                    },
                    assertion,
                )
            else:
                try:
                    status, answer = await call(
                        handle.url,
                        "POST",
                        f"/operator/reviews/{review_id}/decision",
                        token=handle.operator_token(),
                        # bound to exactly the review the reviewer was authorised for: the
                        # runtime refuses a binding that does not match its stored review
                        body={
                            "decision": decision,
                            "run_id": run_id,
                            "agent_version": handle.version,
                            "tool_name": tool_name,
                        },
                        headers={HEADER: assertion},
                    )
                except RuntimeUnavailableError:
                    raise _unavailable() from None
            runtime_refusal = _runtime_refusal(status, answer)
            if runtime_refusal is not None:
                await self._refused_by_runtime(
                    "hitl.decision.refused", principal, handle, review_id, runtime_refusal
                )
            if status == 409:
                detail = answer.get("detail") if isinstance(answer, Mapping) else None
                if detail == "approval_binding_mismatch":
                    raise conflict("approval_binding_mismatch")
                if isinstance(detail, str) and detail.startswith("review_version_"):
                    raise conflict(detail)  # §4.2: no customer authorisation for the version
                raise conflict("review_already_decided")
            if status != 200:
                raise unavailable()
            await off(
                self._record_decision,
                tenant,
                review_id,
                handle,
                principal,
                approve,
                reason,
                (run_id, tool_name, requester),
            )
            outcome = await self._resume_after_decision(
                tenant, handle, review_id, match.get("run_id")
            )
            await off(
                self._audit.write,
                "hitl.decision.recorded",
                tenant_id=tenant,
                actor=principal.user_id,
                result="success",
                agent_id=handle.agent_id,
                review_id=review_id,
                decision="approved" if approve else "rejected",
                resumed=outcome,
            )
            reviews = [r for r in await self.reviews(principal) if r["review_id"] == review_id]
            return reviews[0] if reviews else {"review_id": review_id}
        raise not_found()  # unknown OR another tenant's review: identical answer

    def _refusal(
        self, principal: Principal, handle: "RuntimeHandle | _Pin", requester: str | None
    ) -> str | None:
        """Why this reviewer may not decide this review, or ``None``."""
        if not self._authority.authorised(
            principal.tenant_id, principal.user_id, handle.agent_id, handle.version
        ):
            return "reviewer_not_authorised"
        if requester is not None and requester == principal.user_id:
            return "self_approval_refused"
        return None

    def _record_decision(
        self,
        tenant: str,
        review_id: str,
        handle: RuntimeHandle,
        principal: Principal,
        approve: bool,
        reason: str | None,
        binding: tuple[str, str, str | None],
    ) -> None:
        run_id, tool_name, requester = binding
        with self._db.transaction(tenant) as db:
            db.execute(
                "INSERT INTO hitl_decisions (tenant_id, review_id, agent_id, version, "
                "decided_by, status, reason, decided_at, run_id, tool_name, requested_by, "
                "reviewer_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
                "ON CONFLICT DO NOTHING",
                (
                    tenant,
                    review_id,
                    handle.agent_id,
                    handle.version,
                    principal.email,
                    "approved" if approve else "rejected",
                    (reason or "")[:500] or None,
                    now_iso(),
                    run_id,
                    tool_name,
                    requester,
                    principal.user_id,
                ),
            )

    async def _resume_after_decision(
        self, tenant: str, handle: RuntimeHandle, review_id: str, run_id: Any = None
    ) -> str:
        """Legacy approve-then-resume. A normal run resumes on its own runtime; a delegated
        specialist run is resumed only by its parent orchestrator (status call), so every
        open parent wait of the tenant is retried (each resumes at most once)."""
        try:
            status, _ = await call(
                handle.url,
                "POST",
                f"/approvals/{review_id}/resume",
                token=await off(self._resume_token, tenant, handle, run_id),
            )
        except RuntimeUnavailableError:
            return "runtime_unavailable"
        if status in (200, 202):
            return "resumed"
        resumed = []
        for wait in await off(self._open_waits, tenant):
            parent = await off(self._supervisor.handle, tenant, wait["agent_id"], wait["version"])
            if parent is None:
                continue
            try:
                parent_status, _ = await call(
                    parent.url,
                    "POST",
                    f"/approvals/{wait['wait_id']}/resume",
                    token=await off(self._resume_token, tenant, parent, wait["run_id"]),
                )
            except RuntimeUnavailableError:
                continue
            if parent_status in (200, 202):
                await off(self._close_wait, tenant, str(wait["wait_id"]))
                resumed.append(wait["wait_id"])
        return "parent_resumed" if resumed else "awaiting_parent"

    def _open_waits(self, tenant: str) -> list[dict[str, Any]]:
        with self._db.connect(tenant) as db:
            rows = db.execute(
                "SELECT agent_id, version, wait_id, run_id FROM parent_waits WHERE "
                "tenant_id = ? AND status = 'open'",
                (tenant,),
            ).fetchall()
        return [
            {"agent_id": r[0], "version": int(r[1]), "wait_id": r[2], "run_id": r[3]} for r in rows
        ]

    def _close_wait(self, tenant: str, wait_id: str) -> None:
        with self._db.transaction(tenant) as db:
            db.execute(
                "UPDATE parent_waits SET status = 'resumed' WHERE tenant_id = ? AND wait_id = ?",
                (tenant, wait_id),
            )

    # --- runs ------------------------------------------------------------------------------

    async def runs(self, principal: Principal, agent_id: str) -> list[dict[str, Any]]:
        tenant = principal.tenant_id
        await off(self._agents.agent, tenant, agent_id)  # 404 unknown/foreign
        out: list[dict[str, Any]] = []
        for handle in await off(self._supervisor.running, tenant):
            if handle.agent_id != agent_id:
                continue
            try:
                status, body = await call(
                    handle.url, "GET", "/operator/runs", token=handle.operator_token()
                )
            except RuntimeUnavailableError:
                continue
            if status != 200 or not isinstance(body, Mapping):
                continue
            for item in body.get("items") or []:
                if isinstance(item, Mapping):
                    out.append(_run_record(tenant, agent_id, handle.version, item))
        out.sort(key=lambda r: r["started_at"] or "", reverse=True)
        return out


def _ms_between(start: Any, end: Any) -> int | None:
    try:
        return max(
            0,
            int(
                (datetime.fromisoformat(end) - datetime.fromisoformat(start)).total_seconds() * 1000
            ),
        )
    except (TypeError, ValueError):
        return None


def _run_record(
    tenant: str, agent_id: str, version: int, item: Mapping[str, Any]
) -> dict[str, Any]:
    events = [e for e in item.get("events") or [] if isinstance(e, Mapping)]
    started = item.get("started_at")
    status = _RUN_STATUS.get(str(item.get("status")), "RUNNING")
    if (
        any(e.get("event_type") == "human.approval.requested" for e in events)
        and status == "RUNNING"
    ):
        status = "HITL_PENDING"
    raw_links = item.get("lineage")
    links: Mapping[str, Any] = raw_links if isinstance(raw_links, Mapping) else {}
    lineage = {
        "root_run_id": links.get("root_run_id"),
        "parent_run_id": links.get("parent_run_id"),
    }
    activity = []
    steps = []
    for index, event in enumerate(events):
        code = event.get("reason_code")
        kind = str(event.get("event_type"))
        failed = event.get("result") in ("error", "denied")
        activity.append(
            {
                "level": "ERROR"
                if event.get("result") == "error"
                else "WARNING"
                if failed
                else "INFO",
                "message": kind + (f" ({code})" if code else ""),
                "occurred_at": event.get("at"),
                "elapsed_ms": _ms_between(started, event.get("at")),
            }
        )
        if kind.startswith(("tool.", "agent.delegation.", "agent.orchestration.")):
            steps.append(
                {
                    "step_id": f"s{index}",
                    "name": kind,
                    "component": kind.split(".")[0]
                    if not kind.startswith("agent.")
                    else "delegation",
                    "status": "FAILED" if failed else "SUCCESS",
                    "start_offset_ms": _ms_between(started, event.get("at")) or 0,
                    "duration_ms": None,
                    "model_id": None,
                    "input_tokens": None,
                    "output_tokens": None,
                    "cost_usd": None,
                    "retry_count": None,
                    "error": None,
                    "rag": None,
                }
            )
    return {
        "run_id": item.get("run_id"),
        "agent_id": agent_id,
        "tenant_id": tenant,
        "version": version,
        "trigger": "MANUAL",
        "status": status,
        "started_at": started,
        "duration_ms": _ms_between(started, item.get("updated_at")),
        "cost_usd": None,
        "schedule_expression": None,
        "activity": activity,
        "steps": steps,
        "spans": [],
        "ragas_scores": None,
        "error_category": None,
        "is_seed_data": False,
        "lineage": lineage,
    }


def summary(records: list[dict[str, Any]], window_days: int) -> dict[str, Any]:
    total = len(records)
    successes = sum(1 for r in records if r["status"] == "SUCCESS")
    errors = sum(1 for r in records if r["status"] == "FAILED")
    durations = [r["duration_ms"] for r in records if r["duration_ms"] is not None]
    return {
        "window_days": window_days,
        "total_runs": total,
        "success_rate": (successes / total) if total else None,
        "avg_latency_ms": (sum(durations) / len(durations)) if durations else None,
        "error_count": errors,
        "total_tokens": 0,
        "estimated_cost_usd": 0.0,
    }


def _latency(raw: Any, total_ms: int) -> dict[str, Any]:
    """Legacy UI latency fields from the runtime's Harness stage timings (Step 6.10)."""
    stages = raw if isinstance(raw, Mapping) else {}

    def ms(*names: str) -> int:
        return round(sum(float(stages[n]) for n in names if isinstance(stages.get(n), int | float)))

    return {
        "guardrail_ms": ms("input_controls", "context_controls", "output_controls"),
        "retrieval_ms": ms("retrieval", "memory"),
        "llm_ms": ms("model"),
        "total_ms": total_ms,
        "stages_ms": {
            str(k): round(float(v), 3)
            for k, v in stages.items()
            if isinstance(v, int | float) and not isinstance(v, bool)
        },
    }


_CITATION_KEYS: Final = frozenset(
    {"citation_id", "kb_id", "document_id", "document_title", "chunk_ref", "location", "score"}
)


def _citations(raw: Any) -> list[dict[str, Any]]:
    """Only the documented citation fields pass through (never anything else a runtime
    might add)."""
    if not isinstance(raw, list):
        return []
    return [
        {k: v for k, v in item.items() if k in _CITATION_KEYS}
        for item in raw[:50]
        if isinstance(item, Mapping)
    ]
