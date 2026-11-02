"""Adversarial direct SQL with the RUNTIME credential (D16-C D-1 follow-up: D-A P1, E-1).

A holder of the runtime's database credential skips every check the runtime's code makes.
These tests attack the tables directly with exactly that credential (the tenant's own
runtime login role, in a normal tenant transaction) and record:

* what the DATABASE now refuses (migration 0014): deleting a review; rewriting who asked,
  who started the work, what was approved, the approval window, a duplicate approval's
  business binding or an operation's reference; granting itself review authority;
  altering or backdating decision evidence; and changing a decision or a resolution once
  recorded (a rejected review can never become approved);
* what REMAINS POSSIBLE until D-B (a separate decision authority with its own database
  principal): recording a NEW decision, resolution or duplicate approval directly. Those
  writes are asserted to succeed, not hidden, and the detective verifier (run with the
  Factory's credential and public keys only) is shown to report every one of them.

E-1 (the end-user subject a caller names) is covered at the end."""

import dataclasses
import secrets
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from typing import Any

import asyncpg
import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519
from panasa_runtime_core.contracts import HITLRequest, ReviewKind, ReviewStatus, utc_now
from panasa_runtime_core.contracts.operator_assertion import (
    AssertionRefusal,
    OperatorAction,
    OperatorAssertionError,
)
from panasa_runtime_core.contracts.tool_idempotency import (
    ToolIdempotency,
    ToolOperation,
    tool_idempotency_key,
    tool_operation_id,
)
from panasa_runtime_core.testing.builders import make_call, make_ctx

from panasa_providers_postgres.business_operations import PgBusinessOperations
from panasa_providers_postgres.decision_evidence import (
    EvidenceProblem,
    verify_decision_evidence,
)
from panasa_providers_postgres.pools import ResolvedTenantPools, tenant_tx
from panasa_providers_postgres.runtime_stores import PgHITLProvider
from panasa_providers_postgres.tool_journal import PgReconciliation, PgToolJournal
from tests.assertion_signing import ISSUER, check_signature, sign
from tests.conftest import ProvisionedDatabase
from tests.operator_identity_helpers import grant, operator
from tests.test_runtime_stores import tenant_pools
from tests.test_tool_idempotency import _ref, _request

CTX = make_ctx(tenant_id="tenant-byp")  # principal "backend-app", names end user "user-1"
VERSION = 1
REVIEWER = "reviewer-byp"
RESOLVER = "resolver-byp"


@pytest.fixture
async def pools(database: ProvisionedDatabase) -> AsyncIterator[ResolvedTenantPools]:
    for user in (REVIEWER, RESOLVER):
        await grant(database, CTX.tenant_id, user, CTX.agent_id)
    p = tenant_pools(database)  # the RUNTIME credential
    yield p
    await p.close()


async def _review(pools: ResolvedTenantPools, run: str, ctx: Any = CTX) -> tuple[Any, str]:
    # stamped with its agent version, as every production runtime does
    hitl = PgHITLProvider(pools, ctx.tenant_id, ctx.agent_id, version=VERSION)
    review = await hitl.request_review(
        HITLRequest(
            security_context=ctx,
            run_id=run,
            kind=ReviewKind.TOOL_APPROVAL,
            trigger_code="tool_approval",
            tool_call=make_call(f"c-{run}", "pay"),
        )
    )
    return hitl, review.review_id


def _decision(subject: str, review_id: str, run: str, decision: str = "approved") -> Any:
    """A genuine verified operator, bound exactly as the runtime route binds it."""
    return operator(
        subject,
        review_id,
        decision,
        action=OperatorAction.HITL_DECIDE,
        tenant=CTX.tenant_id,
        agent=CTX.agent_id,
        version=VERSION,
        run=run,
        tool="pay",
    )


def _resolution(subject: str, item_id: str, resolution: str = "executed") -> Any:
    return operator(subject, item_id, resolution, tenant=CTX.tenant_id, agent=CTX.agent_id)


async def _decided(pools: ResolvedTenantPools, run: str, status: str = "approved") -> str:
    hitl, review_id = await _review(pools, run)
    assert await hitl.decide_verified(
        review_id, ReviewStatus(status), _decision(REVIEWER, review_id, run, status), VERSION
    )
    return review_id


async def _unknown_item(pools: ResolvedTenantPools, run: str, ctx: Any = CTX) -> str:
    journal = PgToolJournal(pools)
    call = make_call(f"c-{run}", "pay")
    op_id = tool_operation_id(ctx.tenant_id, ctx.agent_id, run, call)
    op = ToolOperation(
        operation_id=op_id,
        idempotency_key=tool_idempotency_key(op_id),
        idempotency=ToolIdempotency.KEYED,
        attempt=1,
        capability_id="cap-pay-invoke",
        capability_version=1,
    )
    lease = await journal.begin_operation(ctx, run, call, op, 30)
    assert lease is not None
    assert await journal.mark_unknown(ctx, run, call.call_id, lease, "tool_outcome_unknown")
    items = await PgReconciliation(pools, ctx.tenant_id, ctx.agent_id).items()
    return next(i.item_id for i in items if i.run_id == run)


async def _sql(pools: ResolvedTenantPools, sql: str, *args: Any) -> str:
    """Direct SQL as the runtime credential, in a normal tenant transaction."""
    async with tenant_tx(pools, CTX.tenant_id) as db:
        result: str = await db.execute(sql, *args)
        return result


async def _findings(database: ProvisionedDatabase) -> dict[str, set[EvidenceProblem]]:
    """The detective verifier, run with the tenant's FACTORY credential (read-only here)."""
    factory = tenant_pools(database, "factory")
    try:
        findings = await verify_decision_evidence(
            factory, CTX.tenant_id, CTX.agent_id, issuer=ISSUER, check_signature=check_signature
        )
    finally:
        await factory.close()
    by_resource: dict[str, set[EvidenceProblem]] = {}
    for finding in findings:
        by_resource.setdefault(finding.resource, set()).add(finding.problem)
    return by_resource


# --- refused by the database (migration 0014) -----------------------------------------------


async def test_the_runtime_credential_cannot_delete_a_review(pools: ResolvedTenantPools) -> None:
    _, review_id = await _review(pools, "run-del")
    with pytest.raises(asyncpg.InsufficientPrivilegeError):
        await _sql(pools, "DELETE FROM panasa.reviews WHERE review_id = $1", review_id)


@pytest.mark.parametrize(
    "table, column",
    [
        ("reviews", "requested_by"),  # who asked: separation of duties
        ("reviews", "requested_subject"),  # E-1
        ("reviews", "digest"),  # what was approved
        ("reviews", "run_id"),
        ("reviews", "tool_name"),
        ("reviews", "kind"),
        ("reviews", "expires_at"),  # the approval window
        ("reviews", "agent_version"),
        ("tool_attempts", "initiated_by"),  # who started the work
        ("tool_attempts", "initiated_subject"),
        ("tool_attempts", "call_digest"),
        ("tool_attempts", "operation_id"),
        ("tool_attempts", "capability_id"),
        ("reconciliation_items", "run_id"),
        ("reconciliation_items", "call_id"),
        ("reconciliation_items", "review_id"),
        ("reconciliation_items", "kind"),
        ("duplicate_approvals", "business_reference"),  # the approval's binding
        ("duplicate_approvals", "arguments_digest"),
        ("duplicate_approvals", "approved_by"),
        ("duplicate_approvals", "expires_at"),
        ("duplicate_approvals", "review_id"),
        ("business_operations", "reference"),
        ("business_operations", "operation_class"),
        ("business_operations", "generation"),
        ("operator_assertion_nonces", "request_token"),
        ("operator_decision_evidence", "assertion"),  # evidence is append-only
        ("operator_decision_evidence", "recorded_at"),
    ],
)
async def test_identity_and_binding_columns_cannot_be_rewritten(
    pools: ResolvedTenantPools, table: str, column: str
) -> None:
    """A column UPDATE privilege is checked before any row is touched: self-assignment on
    no rows is still refused."""
    with pytest.raises(asyncpg.InsufficientPrivilegeError):
        await _sql(pools, f"UPDATE panasa.{table} SET {column} = {column} WHERE false")


async def test_the_runtime_credential_cannot_grant_itself_review_authority(
    pools: ResolvedTenantPools,
) -> None:
    for sql in (
        "INSERT INTO panasa.review_grants (tenant_id, user_id, agent_id, version, granted_by, "
        "granted_at) VALUES ('tenant-byp', 'attacker', 'agent-a', 0, 'x', 'now')",
        "DELETE FROM panasa.review_grants WHERE false",
        "UPDATE panasa.review_grants SET user_id = user_id WHERE false",
    ):
        with pytest.raises(asyncpg.InsufficientPrivilegeError):
            await _sql(pools, sql)


async def test_decision_evidence_cannot_be_deleted_or_backdated(
    pools: ResolvedTenantPools,
) -> None:
    review_id = await _decided(pools, "run-ev-imm")
    with pytest.raises(asyncpg.InsufficientPrivilegeError):
        await _sql(
            pools, "DELETE FROM panasa.operator_decision_evidence WHERE resource = $1", review_id
        )
    with pytest.raises(asyncpg.InsufficientPrivilegeError):  # database time is authoritative
        await _sql(
            pools,
            "INSERT INTO panasa.operator_decision_evidence (tenant_id, agent_id, issuer, nonce, "
            "action, resource, subject, decision, key_id, assertion, recorded_at) VALUES "
            "('tenant-byp', 'agent-a', 'i', $1, 'hitl.decide', 'x', 's', 'approved', 'k', "
            "'pa1.a.b', now() - interval '1 day')",
            secrets.token_urlsafe(24),
        )


@pytest.mark.parametrize(
    "start, sql",
    [
        ("rejected", "UPDATE panasa.reviews SET status = 'approved' WHERE review_id = $1"),
        ("approved", "UPDATE panasa.reviews SET status = 'rejected' WHERE review_id = $1"),
        (
            "rejected",  # a fresh decision token does not reopen a decided review
            "UPDATE panasa.reviews SET status = 'approved', decision_token = 'f' || "
            "decision_token WHERE review_id = $1",
        ),
        ("approved", "UPDATE panasa.reviews SET decided_by = 'attacker' WHERE review_id = $1"),
        ("approved", "UPDATE panasa.reviews SET decided_at = now() WHERE review_id = $1"),
        ("approved", "UPDATE panasa.reviews SET decision_token = 'x' WHERE review_id = $1"),
        ("timed_out", "UPDATE panasa.reviews SET status = 'approved' WHERE review_id = $1"),
        ("claimed", "UPDATE panasa.reviews SET claimed = false WHERE review_id = $1"),
        ("claimed", "UPDATE panasa.reviews SET claim_token = 'x' WHERE review_id = $1"),
    ],
)
async def test_a_recorded_decision_or_claim_is_final(
    pools: ResolvedTenantPools, start: str, sql: str
) -> None:
    run = f"run-final-{uuid.uuid4().hex[:8]}"
    if start == "timed_out":
        _, review_id = await _review(pools, run)
        await _sql(
            pools,
            "UPDATE panasa.reviews SET status = 'timed_out', decided_at = now() WHERE "
            "review_id = $1",
            review_id,
        )  # the expiry latch: a permitted transition
    else:
        review_id = await _decided(pools, run, "rejected" if start == "rejected" else "approved")
        if start == "claimed":
            hitl = PgHITLProvider(pools, CTX.tenant_id, CTX.agent_id, version=VERSION)
            assert await hitl.claim_resume(review_id, CTX)
    with pytest.raises(asyncpg.CheckViolationError):
        await _sql(pools, sql, review_id)


@pytest.mark.parametrize(
    "sql",
    [
        "UPDATE panasa.reconciliation_items SET resolution = 'not_executed' WHERE item_id = $1",
        "UPDATE panasa.reconciliation_items SET resolved_by = 'attacker' WHERE item_id = $1",
        "UPDATE panasa.reconciliation_items SET resolved_at = now() WHERE item_id = $1",
        "UPDATE panasa.reconciliation_items SET resolution = NULL, resolved_by = NULL, "
        "resolved_at = NULL WHERE item_id = $1",
    ],
)
async def test_a_recorded_resolution_is_final(pools: ResolvedTenantPools, sql: str) -> None:
    item_id = await _unknown_item(pools, f"run-rfinal-{uuid.uuid4().hex[:8]}")
    reconciliation = PgReconciliation(pools, CTX.tenant_id, CTX.agent_id)
    assert await reconciliation.resolve(
        item_id, "executed", _resolution(RESOLVER, item_id), utc_now(), version=VERSION
    )
    with pytest.raises(asyncpg.CheckViolationError):
        await _sql(pools, sql, item_id)


async def test_a_direct_resolution_must_name_its_resolver(pools: ResolvedTenantPools) -> None:
    item_id = await _unknown_item(pools, "run-anon")
    with pytest.raises(asyncpg.CheckViolationError):
        await _sql(
            pools,
            "UPDATE panasa.reconciliation_items SET resolution = 'executed' WHERE item_id = $1",
            item_id,
        )


@pytest.mark.parametrize(
    "decided",
    [
        "status = 'approved'",
        "decision_token = 'x'",
        "decided_by = 'reviewer-byp'",
        "decided_at = now()",
        "claimed = true",
    ],
)
async def test_a_review_cannot_be_inserted_already_decided(
    pools: ResolvedTenantPools, decided: str
) -> None:
    """An INSERT would otherwise bypass every UPDATE guard: a review is born pending."""
    column, value = (part.strip() for part in decided.split("=", 1))
    status = "'approved'" if column == "status" else "'pending'"
    extra = "" if column == "status" else f", {column}"
    extra_value = "" if column == "status" else f", {value}"
    with pytest.raises(asyncpg.CheckViolationError):
        await _sql(
            pools,
            "INSERT INTO panasa.reviews (tenant_id, agent_id, review_id, run_id, kind, status, "
            f"requested_at, expires_at, agent_version, requested_by{extra}) VALUES ($1, $2, $3, "
            f"'run-ins', 'tool_approval', {status}, now(), now() + interval '1 hour', 1, "
            f"'backend-app'{extra_value})",
            CTX.tenant_id,
            CTX.agent_id,
            f"TAPR-ins-{uuid.uuid4().hex[:8]}",
        )


async def test_a_reconciliation_item_cannot_be_inserted_already_resolved(
    pools: ResolvedTenantPools,
) -> None:
    with pytest.raises(asyncpg.CheckViolationError):
        await _sql(
            pools,
            "INSERT INTO panasa.reconciliation_items (tenant_id, agent_id, item_id, kind, run_id, "
            "detected_at, resolution, resolved_by, resolved_at) VALUES ($1, $2, 'RI-ins', "
            "'tool_outcome_unknown', 'run-ins', now(), 'executed', 'resolver-byp', now())",
            CTX.tenant_id,
            CTX.agent_id,
        )


async def test_an_unknown_business_outcome_cannot_be_released_directly(
    pools: ResolvedTenantPools, database: ProvisionedDatabase
) -> None:
    """Freeing the business reference of an UNKNOWN outcome would let a duplicate execute.
    The database refuses it unless the matching item is resolved; a directly recorded
    resolution (still possible until D-B) is what the verifier then reports."""
    run = "run-release"
    ref = _ref(CTX.tenant_id, "inv-release")
    guard = PgBusinessOperations(pools)
    claim = {"reference": ref, "scope_agent": "", "operation_class": "transfer", "window_s": 3600}
    assert await guard.claim(CTX, run_id=run, call_id=f"c-{run}", **claim) == "claimed"
    item_id = await _unknown_item(pools, run)
    release = (
        "UPDATE panasa.business_operations SET state = 'not_executed', settled_at = now() "
        "WHERE reference = $1"
    )
    with pytest.raises(asyncpg.CheckViolationError):
        await _sql(pools, release, ref)
    assert await guard.claim(CTX, run_id="run-dup", call_id="c-dup", **claim) == "duplicate"
    await _sql(
        pools,
        "UPDATE panasa.reconciliation_items SET resolution = 'not_executed', resolved_by = $2, "
        "resolved_at = now() WHERE item_id = $1",
        item_id,
        RESOLVER,
    )
    assert await _sql(pools, release, ref) == "UPDATE 1"
    assert (await _findings(database))[item_id] == {EvidenceProblem.MISSING_EVIDENCE}


# --- the genuine path is clean ---------------------------------------------------------------


async def test_genuine_decisions_and_resolutions_carry_verifiable_evidence(
    pools: ResolvedTenantPools, database: ProvisionedDatabase
) -> None:
    approved = await _decided(pools, "run-clean-a")
    rejected = await _decided(pools, "run-clean-r", "rejected")
    item_id = await _unknown_item(pools, "run-clean-i")
    assert await PgReconciliation(pools, CTX.tenant_id, CTX.agent_id).resolve(
        item_id,
        "not_executed",
        _resolution(RESOLVER, item_id, "not_executed"),
        utc_now(),
        version=VERSION,
    )
    findings = await _findings(database)
    assert {approved, rejected, item_id}.isdisjoint(findings)
    async with tenant_tx(pools, CTX.tenant_id) as db:
        row = await db.fetchrow(
            "SELECT subject, decision, recorded_at FROM panasa.operator_decision_evidence "
            "WHERE resource = $1",
            approved,
        )
    assert (row["subject"], row["decision"]) == (REVIEWER, "approved")
    assert abs(row["recorded_at"] - datetime.now(UTC)) < timedelta(minutes=5)  # database time


async def test_a_decision_without_its_assertion_is_refused_and_records_nothing(
    pools: ResolvedTenantPools,
) -> None:
    hitl, review_id = await _review(pools, "run-noev")
    genuine = _decision(REVIEWER, review_id, "run-noev")
    bare = dataclasses.replace(genuine, assertion=None)
    with pytest.raises(OperatorAssertionError) as raised:
        await hitl.decide_verified(review_id, ReviewStatus.APPROVED, bare, VERSION)
    assert raised.value.refusal is AssertionRefusal.REQUIRED
    async with tenant_tx(pools, CTX.tenant_id) as db:
        assert (
            await db.fetchval("SELECT status FROM panasa.reviews WHERE review_id = $1", review_id)
            == "pending"
        )
        assert (
            await db.fetchval(
                "SELECT count(*) FROM panasa.operator_assertion_nonces WHERE nonce = $1",
                genuine.nonce,
            )
            == 0
        )
    # the same assertion WITH its evidence is still usable
    assert await hitl.decide_verified(review_id, ReviewStatus.APPROVED, genuine, VERSION)


# --- still possible until D-B, and detected -----------------------------------------------


async def test_a_direct_approval_is_still_possible_and_is_detected(
    pools: ResolvedTenantPools, database: ProvisionedDatabase
) -> None:
    """OPEN UNTIL D-B: the runtime credential can still approve a pending review for a
    granted reviewer who is not the requester. The verifier reports it."""
    _, review_id = await _review(pools, "run-forge")
    assert (
        await _sql(
            pools,
            "UPDATE panasa.reviews SET status = 'approved', decided_at = now(), "
            "decision_token = $2, decided_by = $3 WHERE review_id = $1",
            review_id,
            uuid.uuid4().hex,
            REVIEWER,
        )
        == "UPDATE 1"
    )
    assert (await _findings(database))[review_id] == {EvidenceProblem.MISSING_EVIDENCE}


async def test_forged_or_misbound_evidence_is_detected(
    pools: ResolvedTenantPools, database: ProvisionedDatabase
) -> None:
    """The writer adds an evidence row too: signed with a key the deployment never trusted,
    or a genuinely signed assertion for a DIFFERENT decision (here: a rejection)."""
    attacker = ed25519.Ed25519PrivateKey.generate()
    cases = {
        "forged": (EvidenceProblem.INVALID_ASSERTION, {"key": attacker}),
        "misbound": (EvidenceProblem.BINDING_MISMATCH, {"decision": "rejected"}),
    }
    expected: dict[str, set[EvidenceProblem]] = {}
    for label, (problem, overrides) in cases.items():
        run = f"run-{label}"
        _, review_id = await _review(pools, run)
        nonce = secrets.token_urlsafe(24)
        token = sign(
            subject=REVIEWER,
            action=OperatorAction.HITL_DECIDE,
            resource=review_id,
            decision=overrides.pop("decision", "approved"),
            nonce=nonce,
            tenant=CTX.tenant_id,
            agent=CTX.agent_id,
            run=run,
            tool="pay",
            **overrides,
        )
        await _forge_decision(pools, review_id, REVIEWER, nonce, token)
        expected[review_id] = {problem}
    findings = await _findings(database)
    assert {k: findings.get(k) for k in expected} == expected


@pytest.mark.parametrize(
    "decider, problem",
    [
        ("reviewer-ungranted", EvidenceProblem.NO_CURRENT_GRANT),
        (CTX.principal_id, EvidenceProblem.SEPARATION_VIOLATED),  # the requester
        ("user-1", EvidenceProblem.SEPARATION_VIOLATED),  # the end user it named (E-1)
    ],
)
async def test_a_genuine_assertion_the_runtime_would_refuse_is_detected_when_written_directly(
    pools: ResolvedTenantPools, database: ProvisionedDatabase, decider: str, problem: str
) -> None:
    """A real, correctly bound assertion for a human the runtime would REFUSE (no grant;
    self-approval). Written directly, the signature and bindings verify; the verifier's
    grant and separation checks still report it."""
    run = f"run-ref-{uuid.uuid4().hex[:8]}"
    _, review_id = await _review(pools, run)
    nonce = secrets.token_urlsafe(24)
    token = sign(
        subject=decider,
        action=OperatorAction.HITL_DECIDE,
        resource=review_id,
        decision="approved",
        nonce=nonce,
        tenant=CTX.tenant_id,
        agent=CTX.agent_id,
        run=run,
        tool="pay",
    )
    await _forge_decision(pools, review_id, decider, nonce, token)
    assert problem in (await _findings(database))[review_id]


async def _forge_decision(
    pools: ResolvedTenantPools, review_id: str, decider: str, nonce: str, token: str
) -> None:
    async with tenant_tx(pools, CTX.tenant_id) as db:
        await db.execute(
            "INSERT INTO panasa.operator_decision_evidence (tenant_id, agent_id, issuer, nonce, "
            "action, resource, subject, decision, key_id, assertion) VALUES ($1, $2, $3, $4, "
            "'hitl.decide', $5, $6, 'approved', 'oa-test', $7)",
            CTX.tenant_id,
            CTX.agent_id,
            ISSUER,
            nonce,
            review_id,
            decider,
            token,
        )
        await db.execute(
            "UPDATE panasa.reviews SET status = 'approved', decided_at = now(), "
            "decision_token = $2, decided_by = $3 WHERE review_id = $1",
            review_id,
            uuid.uuid4().hex,
            decider,
        )


async def test_a_direct_resolution_is_still_possible_and_is_detected(
    pools: ResolvedTenantPools, database: ProvisionedDatabase
) -> None:
    item_id = await _unknown_item(pools, "run-res-forge")
    assert (
        await _sql(
            pools,
            "UPDATE panasa.reconciliation_items SET resolution = 'executed', resolved_by = $2, "
            "resolved_at = now() WHERE item_id = $1",
            item_id,
            RESOLVER,
        )
        == "UPDATE 1"
    )
    assert (await _findings(database))[item_id] == {EvidenceProblem.MISSING_EVIDENCE}


async def test_a_direct_duplicate_approval_for_an_unapproved_review_is_refused(
    pools: ResolvedTenantPools, database: ProvisionedDatabase
) -> None:
    """Pre-inserting an approval row for a review nobody approved. Since 0016 the
    DATABASE refuses it (an approval only copies an approved, claimed review's recorded
    decision); before, consumption refused it and the verifier reported it."""
    _, review_id = await _review(pools, "run-dup-forge")
    call = make_call("c-run-dup-forge", "pay")
    ref = _ref(CTX.tenant_id, "inv-byp")
    request = _request(review_id, "run-dup-forge", call, ref)
    with pytest.raises(asyncpg.CheckViolationError):
        await _sql(
            pools,
            "INSERT INTO panasa.duplicate_approvals (tenant_id, agent_id, approval_id, review_id, "
            "provider, tool_name, operation, business_reference, arguments_digest, approved_by, "
            "approved_at, expires_at) VALUES ($1, $2, $3, $3, $4, 'pay', 'invoke', $5, $6, $7, "
            "now(), now() + interval '1 hour')",
            CTX.tenant_id,
            CTX.agent_id,
            review_id,
            request.provider,
            ref,
            request.arguments_digest,
            REVIEWER,
        )
    assert not await PgBusinessOperations(pools).consume_duplicate_approval(CTX, request)
    assert review_id not in await _findings(database)  # nothing was written


# --- E-1: the end user a caller names -------------------------------------------------------


async def test_e1_the_named_end_user_is_recorded_but_never_verified(
    pools: ResolvedTenantPools,
) -> None:
    _, review_id = await _review(pools, "run-e1-rec")
    await _unknown_item(pools, "run-e1-rec-i")
    async with tenant_tx(pools, CTX.tenant_id) as db:
        review = await db.fetchrow(
            "SELECT requested_by, requested_subject, requested_subject_source FROM "
            "panasa.reviews WHERE review_id = $1",
            review_id,
        )
        attempt = await db.fetchrow(
            "SELECT initiated_by, initiated_subject, initiated_subject_source FROM "
            "panasa.tool_attempts WHERE run_id = 'run-e1-rec-i'"
        )
    assert tuple(review) == ("backend-app", "user-1", "delegated")
    assert tuple(attempt) == ("backend-app", "user-1", "delegated")


async def test_e1_a_reviewer_who_is_the_named_end_user_is_refused(
    pools: ResolvedTenantPools, database: ProvisionedDatabase
) -> None:
    await grant(database, CTX.tenant_id, "user-1", CTX.agent_id)
    hitl, review_id = await _review(pools, "run-e1-rev")
    with pytest.raises(OperatorAssertionError) as raised:
        await hitl.decide_verified(
            review_id,
            ReviewStatus.APPROVED,
            _decision("user-1", review_id, "run-e1-rev"),
            VERSION,
        )
    assert raised.value.refusal is AssertionRefusal.SELF_APPROVAL
    # a different reviewer may decide it
    assert await hitl.decide_verified(
        review_id, ReviewStatus.APPROVED, _decision(REVIEWER, review_id, "run-e1-rev"), VERSION
    )


async def test_e1_a_resolver_who_is_the_named_end_user_is_refused(
    pools: ResolvedTenantPools, database: ProvisionedDatabase
) -> None:
    await grant(database, CTX.tenant_id, "user-1", CTX.agent_id)
    item_id = await _unknown_item(pools, "run-e1-res")
    reconciliation = PgReconciliation(pools, CTX.tenant_id, CTX.agent_id)
    with pytest.raises(OperatorAssertionError) as raised:
        await reconciliation.resolve(
            item_id, "executed", _resolution("user-1", item_id), utc_now(), version=VERSION
        )
    assert raised.value.refusal is AssertionRefusal.SELF_APPROVAL
    assert await reconciliation.resolve(
        item_id, "executed", _resolution(RESOLVER, item_id), utc_now(), version=VERSION
    )


async def test_e1_without_a_named_end_user_nothing_more_is_refused(
    pools: ResolvedTenantPools, database: ProvisionedDatabase
) -> None:
    """The absence of a named subject never refuses: a request that names nobody records
    nothing, and a reviewer called "user-1" may decide it."""
    anonymous = make_ctx(tenant_id=CTX.tenant_id, subject_id=None)
    await grant(database, CTX.tenant_id, "user-1", CTX.agent_id)
    hitl, review_id = await _review(pools, "run-e1-anon", anonymous)
    async with tenant_tx(pools, CTX.tenant_id) as db:
        assert (
            await db.fetchval(
                "SELECT requested_subject FROM panasa.reviews WHERE review_id = $1", review_id
            )
            is None
        )
    assert await hitl.decide_verified(
        review_id, ReviewStatus.APPROVED, _decision("user-1", review_id, "run-e1-anon"), VERSION
    )
