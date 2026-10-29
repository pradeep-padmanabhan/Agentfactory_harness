"""Business-level duplicate prevention and durable duplicate approvals (tool idempotency
plan revision 3, §6 and §6.1).

A tool call's idempotency key protects ONE logical call. A business operation (for example
"pay invoice 42 to payee P") can be requested again by a fresh model call, a repeated user
request or a resumed session. The policy names what identifies it; ``claim`` records the
first owner of that reference under a unique key, so any other call is a duplicate.

A duplicate may proceed only with a durable approval bound to the tenant, provider,
operation, business reference and argument digest. ``consume_duplicate_approval``
revalidates everything and consumes the approval exactly once IN THE SAME TRANSACTION that
claims the reference for this call. Nothing here is payment-specific.

Every row is tenant-bound by row-level security through the runtime's own credential; no
application role can delete a row.
"""

from typing import Any, Literal

from panasa_runtime_core.contracts import SecurityContext
from panasa_runtime_core.contracts.tool_idempotency import (
    DuplicateApprovalRequest,
    tool_arguments_digest,
)
from panasa_runtime_core.contracts.tools import tool_call_digest

from panasa_providers_postgres.pools import TenantPools, retry_ambiguous, tenant_tx

Claim = Literal["claimed", "duplicate"]


class PgBusinessOperations:
    production_ready = True

    def __init__(self, pools: TenantPools) -> None:
        self._pools = pools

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
    ) -> Claim:
        """``claimed`` for the first owner (and for its own retry); ``duplicate`` while
        another call holds the reference: claimed, executed within the window, or unknown
        (blocked until reconciliation resolves it). A reference released by a definite
        failure, or executed and past its window, can be claimed again."""
        tenant, agent = security_context.tenant_id, security_context.agent_id

        async def once() -> Claim:
            async with tenant_tx(self._pools, tenant) as db:
                inserted = await db.fetchval(
                    "INSERT INTO panasa.business_operations (tenant_id, scope_agent, "
                    "operation_class, reference, generation, agent_id, run_id, call_id, state, "
                    "claimed_at, expires_at) VALUES ($1, $2, $3, $4, '', $5, $6, $7, 'claimed', "
                    "clock_timestamp(), clock_timestamp() + make_interval(secs => $8)) "
                    "ON CONFLICT DO NOTHING RETURNING 1",
                    tenant,
                    scope_agent,
                    operation_class,
                    reference,
                    agent,
                    run_id,
                    call_id,
                    float(window_s),
                )
                if inserted is not None:
                    return "claimed"
                mine = await db.fetchval(
                    "SELECT reference FROM panasa.business_operations WHERE tenant_id = $1 "
                    "AND agent_id = $2 AND run_id = $3 AND call_id = $4",
                    tenant,
                    agent,
                    run_id,
                    call_id,
                )
                if mine is not None:
                    return "claimed" if mine == reference else "duplicate"
                retaken = await db.fetchval(
                    "UPDATE panasa.business_operations SET agent_id = $5, run_id = $6, "
                    "call_id = $7, state = 'claimed', claimed_at = clock_timestamp(), "
                    "expires_at = clock_timestamp() + make_interval(secs => $8), "
                    "settled_at = NULL WHERE tenant_id = $1 AND scope_agent = $2 AND "
                    "operation_class = $3 AND reference = $4 AND generation = '' AND "
                    "(state = 'not_executed' OR (state = 'executed' AND "
                    "expires_at < clock_timestamp())) RETURNING 1",
                    tenant,
                    scope_agent,
                    operation_class,
                    reference,
                    agent,
                    run_id,
                    call_id,
                    float(window_s),
                )
                return "claimed" if retaken is not None else "duplicate"

        return await retry_ambiguous(once)

    async def consume_duplicate_approval(
        self, security_context: SecurityContext, request: DuplicateApprovalRequest
    ) -> bool:
        """One transaction: revalidate, consume once, claim. False refuses the call."""
        tenant, agent = security_context.tenant_id, security_context.agent_id
        call = request.call
        if request.arguments_digest != tool_arguments_digest(call.tool_name, call.arguments):
            return False  # the binding is recomputed from THIS call: arguments changed

        async def once() -> bool:
            async with tenant_tx(self._pools, tenant) as db:
                review = await db.fetchrow(
                    "SELECT run_id, digest, status, claimed, decided_by, decided_at, requested_by, "
                    "expires_at, expires_at > clock_timestamp() AS current FROM panasa.reviews "
                    "WHERE tenant_id = $1 AND agent_id = $2 AND review_id = $3 FOR UPDATE",
                    tenant,
                    agent,
                    request.review_id,
                )
                if (
                    review is None
                    or review["status"] != "approved"
                    or not review["claimed"]
                    or review["run_id"] != request.run_id
                    or review["digest"] != tool_call_digest(call)
                    or review["decided_by"] is None
                    # D-1 two-person rule: the approver is never the requester (an unknown
                    # requester cannot prove it)
                    or review["requested_by"] is None
                    or review["decided_by"] == review["requested_by"]
                    or review["decided_at"] is None
                    or not review["current"]
                ):
                    return False
                await db.execute(
                    "INSERT INTO panasa.duplicate_approvals (tenant_id, agent_id, approval_id, "
                    "review_id, provider, tool_name, operation, business_reference, "
                    "arguments_digest, approved_by, approved_at, expires_at) VALUES ($1, $2, "
                    "$3, $3, $4, $5, $6, $7, $8, $9, $10, $11) ON CONFLICT DO NOTHING",
                    tenant,
                    agent,
                    request.review_id,
                    request.provider,
                    call.tool_name,
                    request.operation,
                    request.business_reference,
                    request.arguments_digest,
                    review["decided_by"],
                    review["decided_at"],
                    review["expires_at"],
                )
                approval = await db.fetchrow(
                    "SELECT provider, tool_name, operation, business_reference, "
                    "arguments_digest, consumed_run_id, consumed_call_id, "
                    "expires_at > clock_timestamp() AS current FROM panasa.duplicate_approvals "
                    "WHERE tenant_id = $1 AND agent_id = $2 AND approval_id = $3 FOR UPDATE",
                    tenant,
                    agent,
                    request.review_id,
                )
                if approval is None or not _binding_matches(approval, request):
                    return False
                consumed = (approval["consumed_run_id"], approval["consumed_call_id"])
                if consumed == (request.run_id, call.call_id):
                    return True  # this call's own committed consumption (ambiguous retry)
                if consumed != (None, None) or not approval["current"]:
                    return False  # single use; expired
                holder = await db.fetchrow(
                    "SELECT run_id, call_id FROM panasa.business_operations WHERE "
                    "tenant_id = $1 AND scope_agent = $2 AND operation_class = $3 AND "
                    "reference = $4 AND generation = ''",
                    tenant,
                    request.scope_agent,
                    request.operation_class,
                    request.business_reference,
                )
                if holder is None or (holder["run_id"], holder["call_id"]) == (
                    request.run_id,
                    call.call_id,
                ):
                    return False  # no longer the duplicate it was approved for
                await db.execute(
                    "UPDATE panasa.duplicate_approvals SET consumed_run_id = $4, "
                    "consumed_call_id = $5, consumed_at = clock_timestamp() WHERE "
                    "tenant_id = $1 AND agent_id = $2 AND approval_id = $3 AND "
                    "consumed_run_id IS NULL",
                    tenant,
                    agent,
                    request.review_id,
                    request.run_id,
                    call.call_id,
                )
                await db.execute(
                    "INSERT INTO panasa.business_operations (tenant_id, scope_agent, "
                    "operation_class, reference, generation, agent_id, run_id, call_id, state, "
                    "claimed_at, expires_at) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'claimed', "
                    "clock_timestamp(), clock_timestamp() + make_interval(secs => $9))",
                    tenant,
                    request.scope_agent,
                    request.operation_class,
                    request.business_reference,
                    request.review_id,
                    agent,
                    request.run_id,
                    call.call_id,
                    float(request.window_s),
                )
                return True

        result: bool = await retry_ambiguous(once)
        return result

    async def settle(
        self,
        security_context: SecurityContext,
        *,
        run_id: str,
        call_id: str,
        state: Literal["executed", "not_executed", "unknown"],
    ) -> None:
        """Settle this call's claim. Only a ``claimed`` row changes; an ``unknown`` row is
        settled by the reconciliation resolution, never by the runtime."""
        if state not in ("executed", "not_executed", "unknown"):
            raise ValueError("unknown business operation state")
        tenant, agent = security_context.tenant_id, security_context.agent_id

        async def once() -> None:
            async with tenant_tx(self._pools, tenant) as db:
                await db.execute(
                    "UPDATE panasa.business_operations SET state = $5, "
                    "settled_at = clock_timestamp() WHERE tenant_id = $1 AND agent_id = $2 "
                    "AND run_id = $3 AND call_id = $4 AND state = 'claimed'",
                    tenant,
                    agent,
                    run_id,
                    call_id,
                    state,
                )

        await retry_ambiguous(once)


def _binding_matches(row: Any, request: DuplicateApprovalRequest) -> bool:
    return bool(
        row["provider"] == request.provider
        and row["tool_name"] == request.call.tool_name
        and row["operation"] == request.operation
        and row["business_reference"] == request.business_reference
        and row["arguments_digest"] == request.arguments_digest
    )


__all__ = ["Claim", "PgBusinessOperations"]
