"""A separate OS PROCESS for the concurrency tests: connects with its own tenant credential,
waits for a shared start instant, performs ONE journal or guard operation and prints the
outcome as JSON. Run as ``python -m tests.journal_worker`` with the request on stdin."""

import asyncio
import json
import secrets
import sys
import time
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from panasa_runtime_core.contracts import ReviewStatus
from panasa_runtime_core.contracts.operator_assertion import (
    OperatorAction,
    OperatorAssertionError,
    VerifiedOperator,
)
from panasa_runtime_core.contracts.tool_idempotency import (
    AttemptLease,
    ReconciliationAttemptActiveError,
    ToolIdempotency,
    ToolOperation,
    tool_idempotency_key,
    tool_operation_id,
)
from panasa_runtime_core.testing.builders import make_call, make_ctx

from panasa_providers_postgres.business_operations import PgBusinessOperations
from panasa_providers_postgres.operator_identity import prune_expired_nonces
from panasa_providers_postgres.pools import SingleTenantPools
from panasa_providers_postgres.runtime_stores import PgHITLProvider
from panasa_providers_postgres.settings import DatabaseSettings
from panasa_providers_postgres.tool_journal import PgReconciliation, PgToolJournal
from tests.assertion_signing import sign


async def main(request: dict[str, Any]) -> dict[str, Any]:
    settings = DatabaseSettings(**request["settings"])
    tenant = request["tenant"]
    pools = SingleTenantPools(tenant, settings, application_name="race", max_size=1)
    sc = make_ctx(tenant_id=tenant)
    call = make_call(request["call_id"], "pay", amount="10")
    op_id = tool_operation_id(tenant, sc.agent_id, request["run_id"], call)
    operation = ToolOperation(
        operation_id=op_id,
        idempotency_key=tool_idempotency_key(op_id),
        idempotency=ToolIdempotency.KEYED,
        attempt=1,
    )
    try:
        await pools.pool(tenant)  # connect BEFORE the start instant
        delay = request["start_at"] - time.time()
        if delay > 0:
            await asyncio.sleep(delay)
        at = time.time()
        kind = request["kind"]
        if kind == "begin":
            lease = await PgToolJournal(pools).begin_operation(
                sc, request["run_id"], call, operation, 30
            )
            return {"won": lease is not None, "at": at}
        if kind == "takeover":
            lease = await PgToolJournal(pools).takeover(sc, request["run_id"], call, operation, 30)
            return {"won": lease is not None, "at": at}
        if kind == "renew_send":  # the stalled owner records its next attempt (D-3)
            stale = AttemptLease.model_validate(request["lease"])
            lease = await PgToolJournal(pools).record_attempt(
                sc, request["run_id"], call.call_id, stale, stale.attempt + 1, 30
            )
            return {"won": lease is not None, "at": at}
        if kind == "prune":  # D-1 retention: concurrent sweepers in separate processes
            deleted = await prune_expired_nonces(pools, tenant, sc.agent_id, batch=50)
            return {"won": deleted > 0, "deleted": deleted, "at": at}
        reconciliation = PgReconciliation(pools, tenant, sc.agent_id)
        if kind == "detect":
            opened = await reconciliation.detect(
                datetime.fromtimestamp(time.time() + 3600, UTC), datetime.now(UTC)
            )
            return {"won": any(i.run_id == request["run_id"] for i in opened), "at": at}
        if kind == "decide_same":  # every process presents the SAME decision assertion
            raw = request["operator"]
            operator = VerifiedOperator(
                subject=raw["subject"],
                issuer=raw["issuer"],
                nonce=raw["nonce"],
                action=OperatorAction.HITL_DECIDE,
                resource=request["review_id"],
                decision="approved",
                expires_at=datetime.now(UTC) + timedelta(seconds=60),
                key_id="oa-test",
                request_token=uuid.uuid4().hex,
                assertion=raw["assertion"],  # the SAME signed assertion in every process
            )
            hitl = PgHITLProvider(pools, tenant, sc.agent_id)
            try:
                decided = await hitl.decide_verified(
                    request["review_id"], ReviewStatus.APPROVED, operator, 1
                )
            except OperatorAssertionError as error:
                return {"won": False, "refusal": error.refusal.value, "at": at}
            return {"won": decided, "at": at}
        if kind in ("resolve", "resolve_same"):
            # "resolve": this process's OWN assertion; "resolve_same": every process presents
            # the SAME assertion (one nonce), each as its own request
            raw = request["operator"]
            nonce = raw["nonce"] if kind == "resolve_same" else secrets.token_urlsafe(24)
            operator = VerifiedOperator(
                subject=raw["subject"],
                issuer=raw["issuer"],
                nonce=nonce,
                action=OperatorAction.RECONCILIATION_RESOLVE,
                resource=request["item_id"],
                decision="not_executed",
                expires_at=datetime.now(UTC) + timedelta(seconds=60),
                key_id="oa-test",
                request_token=uuid.uuid4().hex,
                assertion=raw["assertion"]
                if kind == "resolve_same"
                else sign(
                    subject=raw["subject"],
                    action=OperatorAction.RECONCILIATION_RESOLVE,
                    resource=request["item_id"],
                    decision="not_executed",
                    nonce=nonce,
                ),
            )
            try:
                resolved = await reconciliation.resolve(
                    request["item_id"], "not_executed", operator, datetime.now(UTC), version=1
                )
            except ReconciliationAttemptActiveError:
                return {"won": False, "active": True, "at": at}
            except OperatorAssertionError as error:
                return {"won": False, "refusal": error.refusal.value, "at": at}
            return {"won": resolved, "at": at}
        claim = await PgBusinessOperations(pools).claim(
            sc,
            reference=request["reference"],
            scope_agent="",
            operation_class="transfer",
            run_id=request["run_id"],
            call_id=request["call_id"],
            window_s=3600,
        )
        return {"won": claim == "claimed", "at": at}
    finally:
        await pools.close()


if __name__ == "__main__":
    print(json.dumps(asyncio.run(main(json.loads(sys.stdin.read())))))
