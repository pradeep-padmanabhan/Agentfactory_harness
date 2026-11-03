"""The Decision Authority as a REAL process: mutual TLS, the signed assertion, single use,
bindings from recorded rows, K-2a, tenant scope, fail-closed trust, replay, recovery and
concurrent decisions, on real PostgreSQL (D16-C D-B, R1-R5, R7, R10)."""

import asyncio
import json
import secrets
import ssl
import time
import uuid
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import pytest
from panasa_providers_postgres.pools import tenant_tx
from panasa_providers_postgres.runtime_stores import PgHITLProvider
from panasa_providers_postgres.tool_journal import PgReconciliation, PgToolJournal
from panasa_runtime_core.contracts import HITLRequest, ReviewKind
from panasa_runtime_core.contracts.operator_assertion import OperatorAction
from panasa_runtime_core.contracts.tool_idempotency import (
    ToolIdempotency,
    ToolOperation,
    tool_idempotency_key,
    tool_operation_id,
)
from panasa_runtime_core.testing.builders import make_call, make_ctx

from tests.world import AGENT, ISSUER, VERSION, Authority, Database, Pki, Signer

TENANT, OFF = "tenant-da", "tenant-da-off"  # OFF stays runtime_recorded
REVIEWERS = ("reviewer-1", "reviewer-2", "reviewer-3")
REASON = "cut-over approved for the test"
DECIDE, RESOLVE = OperatorAction.HITL_DECIDE, OperatorAction.RECONCILIATION_RESOLVE


def run(coroutine: Any) -> Any:
    return asyncio.run(coroutine)


class World:
    def __init__(self, root: Path) -> None:
        self.root = root
        self.database = Database((TENANT, OFF))
        self.pki = Pki(root / "pki")
        self.signer = Signer()
        self.authority = Authority(root, self.database, TENANT, self.pki)
        self.off = Authority(root / "off", self.database, OFF, self.pki)

    async def setup(self) -> None:
        await self.database.create()
        await self.database.secadmin(
            "SELECT panasa.register_signing_key($1, $2)", ISSUER, self.signer.kid
        )
        for tenant in (TENANT, OFF):
            factory = self.database.pools(tenant, "factory")
            try:
                async with tenant_tx(factory, tenant) as db:
                    for user in REVIEWERS:
                        await db.execute(
                            "INSERT INTO panasa.review_grants (tenant_id, user_id, agent_id, "
                            "version, granted_by, granted_at) VALUES ($1, $2, $3, 0, "
                            "'admin-grantor', 'now')",
                            tenant,
                            user,
                            AGENT,
                        )
                    await db.execute(
                        "INSERT INTO panasa.approved_agents (tenant_id, agent_id, version, "
                        "definition_hash, approved) VALUES ($1, $2, $3, $4, true)",
                        tenant,
                        AGENT,
                        VERSION,
                        "sha256:" + secrets.token_hex(32),
                    )
            finally:
                await factory.close()
        await self.database.secadmin(
            "SELECT panasa.set_decision_enforcement($1, 'authority_enabled', $2)", TENANT, REASON
        )
        for authority in (self.authority, self.off):
            authority.root.mkdir(parents=True, exist_ok=True)
            authority.trust.write_text(json.dumps(self.signer.trust_document()), "utf-8")

    async def review(self, tenant: str = TENANT) -> tuple[str, str]:
        run_id = "run-" + uuid.uuid4().hex[:8]
        pools = self.database.pools(tenant, "runtime")
        try:
            review = await PgHITLProvider(pools, tenant, AGENT, version=VERSION).request_review(
                HITLRequest(
                    security_context=make_ctx(tenant_id=tenant),
                    run_id=run_id,
                    kind=ReviewKind.TOOL_APPROVAL,
                    trigger_code="tool_approval",
                    tool_call=make_call(f"c-{run_id}", "pay"),
                )
            )
        finally:
            await pools.close()
        return review.review_id, run_id

    async def unknown_item(self) -> str:
        run_id = "run-" + uuid.uuid4().hex[:8]
        ctx, call = make_ctx(tenant_id=TENANT), make_call(f"c-{run_id}", "pay")
        op_id = tool_operation_id(TENANT, AGENT, run_id, call)
        op = ToolOperation(
            operation_id=op_id,
            idempotency_key=tool_idempotency_key(op_id),
            idempotency=ToolIdempotency.KEYED,
            attempt=1,
            capability_id="cap-pay-invoke",
            capability_version=1,
        )
        pools = self.database.pools(TENANT, "runtime")
        try:
            journal = PgToolJournal(pools)
            lease = await journal.begin_operation(ctx, run_id, call, op, 30)
            assert lease is not None
            assert await journal.mark_unknown(ctx, run_id, call.call_id, lease, "unknown")
            items = await PgReconciliation(pools, TENANT, AGENT).items()
        finally:
            await pools.close()
        return next(i.item_id for i in items if i.run_id == run_id)

    async def status(self, review_id: str) -> tuple[str, str | None]:
        pools = self.database.pools(TENANT, "runtime")
        try:
            async with tenant_tx(pools, TENANT) as db:
                row = await db.fetchrow(
                    "SELECT status, decided_by FROM panasa.reviews WHERE review_id = $1",
                    review_id,
                )
        finally:
            await pools.close()
        return row["status"], row["decided_by"]

    def decide(
        self,
        review_id: str,
        run_id: str,
        reviewer: str = "reviewer-1",
        *,
        assertion: str | None = None,
        request_id: str | None = None,
        tenant: str = TENANT,
        authority: Authority | None = None,
        **claims: Any,
    ) -> tuple[int, Any]:
        token = assertion or self.signer.assertion(
            tenant, reviewer, DECIDE, review_id, "approved", run=run_id, tool="pay", **claims
        )
        body = {
            "tenant_id": tenant,
            "agent_id": AGENT,
            "review_id": review_id,
            "decision": "approved",
            "request_id": request_id or uuid.uuid4().hex,
        }
        return (authority or self.authority).call(
            "POST", "/v1/decisions/reviews", body, assertion=token
        )


@pytest.fixture(scope="module")
def world(tmp_path_factory: pytest.TempPathFactory) -> Iterator[World]:
    w = World(tmp_path_factory.mktemp("da"))
    run(w.setup())
    w.authority.start()
    w.off.start()
    try:
        yield w
    finally:
        w.authority.stop()
        w.off.stop()
        run(w.database.drop())


# --- mutual TLS -----------------------------------------------------------------------------


@pytest.mark.parametrize("client", [None, "rogue"])
def test_only_the_factory_client_certificate_completes_the_handshake(
    world: World, client: str | None
) -> None:
    """No certificate (an agent runtime, anyone on the network) or one from another CA:
    refused at the TLS handshake, before any request is read."""
    with pytest.raises((ssl.SSLError, ConnectionError, OSError)):
        world.authority.call("GET", "/v1/health", client=client)
    assert world.authority.call("GET", "/v1/health")[0] == 200


# --- decisions ------------------------------------------------------------------------------


def test_a_verified_decision_is_recorded_once_and_a_lost_acknowledgement_is_recognised(
    world: World,
) -> None:
    review_id, run_id = run(world.review())
    token, request_id = (
        world.signer.assertion(
            TENANT, "reviewer-1", DECIDE, review_id, "approved", run=run_id, tool="pay"
        ),
        uuid.uuid4().hex,
    )
    assert world.decide(review_id, run_id, assertion=token, request_id=request_id) == (
        200,
        {"recorded": True, "decided_by": "reviewer-1"},
    )
    assert run(world.status(review_id)) == ("approved", "reviewer-1")
    # the SAME request retried (lost acknowledgement): its own commit, recognised
    assert world.decide(review_id, run_id, assertion=token, request_id=request_id)[0] == 200
    # the same assertion as ANOTHER request: a replay
    assert world.decide(review_id, run_id, assertion=token) == (
        401,
        {"detail": "identity_assertion_replayed"},
    )


@pytest.mark.parametrize(
    "claims, status, code",
    [
        ({"run": "run-other"}, 403, "identity_binding_mismatch"),
        ({"tool": "other_tool"}, 403, "identity_binding_mismatch"),
        ({"v": VERSION + 1}, 403, "identity_binding_mismatch"),
        ({"dec": "rejected"}, 403, "identity_binding_mismatch"),
        ({"exp": 1}, 401, "identity_assertion_invalid"),
        ({"iss": "panasa-factory:someone-else"}, 401, "identity_assertion_invalid"),
    ],
)
def test_an_assertion_for_anything_else_is_refused_and_nothing_is_recorded(
    world: World, claims: dict[str, Any], status: int, code: str
) -> None:
    review_id, run_id = run(world.review())
    if "exp" in claims:
        claims = {"iat": 0, "exp": 1}
    if "dec" in claims:
        token = world.signer.assertion(
            TENANT, "reviewer-1", DECIDE, review_id, "rejected", run=run_id, tool="pay"
        )
        assert world.decide(review_id, run_id, assertion=token) == (status, {"detail": code})
    else:
        base: dict[str, Any] = {"run": run_id, "tool": "pay", **claims}
        token = world.signer.assertion(TENANT, "reviewer-1", DECIDE, review_id, "approved", **base)
        assert world.decide(review_id, run_id, assertion=token) == (status, {"detail": code})
    assert run(world.status(review_id)) == ("pending", None)


def test_identity_rules_are_enforced_by_the_authority(world: World) -> None:
    review_id, run_id = run(world.review())
    for reviewer, code in [
        ("backend-app", "self_approval_refused"),  # the requester
        ("user-1", "self_approval_refused"),  # the end user it named (E-1)
        ("nobody-granted", "reviewer_not_authorised"),
    ]:
        assert world.decide(review_id, run_id, reviewer) == (403, {"detail": code})
    assert world.decide(review_id, run_id, assertion="not-an-assertion") == (
        401,
        {"detail": "identity_assertion_invalid"},
    )
    assert run(world.status(review_id)) == ("pending", None)


def test_a_tenant_not_enabled_and_another_tenant_are_refused(world: World) -> None:
    review_id, run_id = run(world.review(OFF))
    assert world.decide(review_id, run_id, tenant=OFF, authority=world.off) == (
        403,
        {"detail": "tenant_not_enabled"},
    )
    # this tenant's authority asked about another tenant: nothing revealed
    assert world.decide(review_id, run_id, tenant=OFF)[0] == 404


def test_a_revoked_key_is_refused_at_the_next_decision(world: World) -> None:
    review_id, run_id = run(world.review())
    other = Signer()
    run(world.database.secadmin("SELECT panasa.register_signing_key($1, $2)", ISSUER, other.kid))
    document = world.signer.trust_document()
    document["keys"].update(other.trust_document()["keys"])
    world.authority.trust.write_text(json.dumps(document), "utf-8")
    try:
        run(
            world.database.secadmin(
                "SELECT panasa.revoke_signing_key($1, $2, $3)", ISSUER, other.kid, REASON
            )
        )
        token = other.assertion(
            TENANT, "reviewer-1", DECIDE, review_id, "approved", run=run_id, tool="pay"
        )
        # the key is still in the (cached, published) trust document: verifiable, NOT valid
        assert world.decide(review_id, run_id, assertion=token) == (
            401,
            {"detail": "identity_assertion_invalid"},
        )
    finally:
        world.authority.trust.write_text(json.dumps(world.signer.trust_document()), "utf-8")
    assert run(world.status(review_id)) == ("pending", None)


def test_an_unreadable_trust_document_fails_closed(world: World) -> None:
    review_id, run_id = run(world.review())
    saved = world.authority.trust.read_bytes()
    world.authority.trust.write_text("{not json", "utf-8")
    try:
        assert world.authority.call("GET", "/v1/health")[0] == 503
        assert world.decide(review_id, run_id) == (503, {"detail": "identity_trust_unavailable"})
    finally:
        world.authority.trust.write_bytes(saved)
    assert run(world.status(review_id)) == ("pending", None)


def test_concurrent_decisions_on_one_review_record_exactly_one(world: World) -> None:
    review_id, run_id = run(world.review())
    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(lambda r: world.decide(review_id, run_id, r)[0], REVIEWERS * 2))
    assert results.count(200) == 1
    assert set(results) <= {200, 409}


def test_a_restarted_authority_recognises_its_committed_decision(world: World) -> None:
    """Recovery: the acknowledgement is lost and the DA restarts; the Factory's retry with
    the same assertion and request id gets the committed result, nothing twice."""
    review_id, run_id = run(world.review())
    token = world.signer.assertion(
        TENANT, "reviewer-2", DECIDE, review_id, "approved", run=run_id, tool="pay"
    )
    request_id = uuid.uuid4().hex
    assert world.decide(review_id, run_id, assertion=token, request_id=request_id)[0] == 200
    world.authority.stop()
    world.authority.start()
    assert world.decide(review_id, run_id, assertion=token, request_id=request_id)[0] == 200
    assert run(world.status(review_id)) == ("approved", "reviewer-2")


# --- resolutions --------------------------------------------------------------------------


def _resolve(world: World, item_id: str, **claims: Any) -> tuple[int, Any]:
    token = world.signer.assertion(TENANT, "reviewer-1", RESOLVE, item_id, "not_executed", **claims)
    body = {
        "tenant_id": TENANT,
        "agent_id": AGENT,
        "item_id": item_id,
        "resolution": "not_executed",
        "request_id": uuid.uuid4().hex,
    }
    return world.authority.call("POST", "/v1/decisions/reconciliations", body, assertion=token)


def test_a_resolution_binds_to_a_factory_approved_version(world: World) -> None:
    item_id = run(world.unknown_item())
    assert _resolve(world, item_id, v=VERSION + 7) == (
        403,
        {"detail": "identity_binding_mismatch"},
    )
    assert _resolve(world, item_id) == (200, {"recorded": True, "resolved_by": "reviewer-1"})
    assert _resolve(world, item_id)[0] == 409  # already resolved


def test_the_running_authority_records_its_heartbeat_with_its_own_login(world: World) -> None:
    """The global contract's readiness proof (the PROPOSED 0018, applied here to this
    throwaway database only): written by the process holding the tenant's decider
    credential, at database time. Until 0018 exists the beat fails silently and serving
    is unaffected (every other test in this module runs without it)."""
    run(world.database.apply_proposed_heartbeat())

    async def heartbeat() -> Any:
        factory = world.database.pools(TENANT, "factory")
        try:
            async with tenant_tx(factory, TENANT) as db:
                return await db.fetchrow(
                    "SELECT login, clock_timestamp() - seen_at < interval '2 minutes' AS fresh "
                    "FROM panasa.decision_authority_heartbeats"
                )
        finally:
            await factory.close()

    row = None
    for _ in range(50):  # the test authority beats every second
        row = run(heartbeat())
        if row is not None:
            break
        time.sleep(0.2)
    assert row is not None and row["fresh"]
    assert row["login"] == world.database.credentials[(TENANT, "decider")].role
