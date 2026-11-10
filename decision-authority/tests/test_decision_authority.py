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
from datetime import UTC, datetime, timedelta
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
from panasa_runtime_core.registry.descriptors import RuntimeEnvironment
from panasa_runtime_core.testing.builders import make_artifact, make_call, make_ctx

from panasa_decision_authority.activation_trust import ActivationTrust, authorised
from tests.world import (
    AGENT,
    ISSUER,
    VERSION,
    Authority,
    Customer,
    Database,
    Pki,
    Signer,
    store_activation,
    store_checkpoint,
    store_revocation,
)

TENANT, OFF = "tenant-da", "tenant-da-off"  # OFF stays runtime_recorded
UNAUTHORISED = VERSION + 2  # a stored definition, but no customer activation record
REVOCABLE = VERSION + 3  # authorised, then revoked by the customer (0022; its own test)
REVIEWERS = ("reviewer-1", "reviewer-2", "reviewer-3")
REASON = "cut-over approved for the test"
DECIDE, RESOLVE = OperatorAction.HITL_DECIDE, OperatorAction.RECONCILIATION_RESOLVE


def run(coroutine: Any) -> Any:
    return asyncio.run(coroutine)


class World:
    """``contracted=False``: the per-tenant cut-over only (TENANT authority_enabled).
    ``contracted=True``: the SAME suite after the global contract (0019, activated) has revoked
    every runtime decision privilege (CT-1): TENANT is authority_enforced with a live
    heartbeat, and OFF is a tenant registered AFTER the contract (runtime_recorded, so its
    authority must refuse, and its runtime holds no decision privilege either)."""

    def __init__(self, root: Path, *, contracted: bool = False) -> None:
        self.root = root
        self.contracted = contracted
        self.items: dict[str, tuple[str, int | None]] = {}
        self.definitions: dict[tuple[str, int], str] = {}  # item -> (run, version ran under)
        self.database = Database((TENANT,) if contracted else (TENANT, OFF))
        self.pki = Pki(root / "pki")
        self.signer = Signer()
        self.customer = Customer()  # signs activation records (§4.2)
        self.sequences: dict[str, int] = {}  # B-1: per-tenant checkpoint sequence
        self.in_force: dict[str, list[str]] = {}  # revocations each checkpoint lists
        self.authority = Authority(root, self.database, TENANT, self.pki)
        self.off = Authority(root / "off", self.database, OFF, self.pki)

    async def setup(self) -> None:
        await self.database.create()
        await self.database.secadmin(
            "SELECT panasa.register_signing_key($1, $2)", ISSUER, self.signer.kid
        )
        await self.seed(TENANT)
        if not self.contracted:
            await self.seed(OFF)
        await self.database.secadmin(
            "SELECT panasa.set_decision_enforcement($1, 'authority_enabled', $2)", TENANT, REASON
        )
        for authority in (self.authority, self.off):
            authority.root.mkdir(parents=True, exist_ok=True)
            authority.trust.write_text(json.dumps(self.signer.trust_document()), "utf-8")
            (authority.root / "activation_trust.json").write_text(
                json.dumps(self.customer.trust_document()), "utf-8"
            )

    async def contract(self) -> None:
        """With TENANT's authority running: enforce, await its heartbeat (the contract's
        precondition), apply the contract, then register OFF as a late tenant."""
        await self.database.secadmin(
            "SELECT panasa.set_decision_enforcement($1, 'authority_enforced', $2)", TENANT, REASON
        )
        for _ in range(100):
            rows = await self.database.superuser(
                "SELECT ready FROM panasa.decision_authority_readiness()"
            )
            if rows and all(r["ready"] for r in rows):
                break
            await asyncio.sleep(0.2)
        await self.database.apply_contract()
        await self.database.provision_tenant(OFF)
        await self.seed(OFF)

    async def seed(self, tenant: str) -> None:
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
                # ACT-1: the Factory's stored definitions of an older and a newer version
                # (a resolution binds to the version its item ran under, verified here)
                for version in (VERSION, VERSION + 1, UNAUTHORISED, REVOCABLE):
                    artifact = make_artifact(tenant_id=tenant, agent_id=AGENT, version=version)
                    self.definitions[(tenant, version)] = artifact.definition_hash
                    await db.execute(
                        "INSERT INTO panasa.agent_versions (tenant_id, agent_id, version, "
                        "identity, configuration, artifact, definition_hash, config_hash, "
                        "change_description, changed_by, created_at, version_status) VALUES "
                        "($1, $2, $3, '{}', '{}', $4, $5, $6, 'test', 'test', "
                        "'2026-11-07T00:00:00Z', 'LIVE')",
                        tenant,
                        AGENT,
                        version,
                        artifact.model_dump_json(),
                        artifact.definition_hash,
                        "0" * 64,
                    )
        finally:
            await factory.close()
        # the customer authorised VERSION and VERSION + 1; UNAUTHORISED has no record. Stored
        # through the tenant's relay login (0022: the only writer of customer approvals).
        relay = self.database.pools(tenant, "relay")
        try:
            for version in (VERSION, VERSION + 1, REVOCABLE):
                await store_activation(
                    relay,
                    tenant,
                    self.customer.signed(
                        tenant, AGENT, version, self.definitions[(tenant, version)]
                    ),
                )
            await self.publish_checkpoint(tenant, relay)
        finally:
            await relay.close()

    async def publish_checkpoint(
        self, tenant: str, relay: Any | None = None, *, extra: list[str] | None = None, **kw: Any
    ) -> str:
        """B-1: the customer publishes its next checkpoint (complete set in force)."""
        self.sequences[tenant] = self.sequences.get(tenant, 0) + 1
        signed = self.customer.checkpoint(
            tenant,
            self.in_force.get(tenant, []) + (extra or []),
            kw.pop("sequence", self.sequences[tenant]),
            **kw,
        )
        own = relay is None
        pools = relay or self.database.pools(tenant, "relay")
        try:
            await store_checkpoint(pools, tenant, signed)
        finally:
            if own:
                await pools.close()
        return signed

    async def revoke(self, tenant: str, signed_revocation: str, *, attest: bool = True) -> None:
        """Store a customer revocation and (``attest``) publish a checkpoint listing it."""
        relay = self.database.pools(tenant, "relay")
        try:
            await store_revocation(relay, tenant, signed_revocation)
        finally:
            await relay.close()
        if attest:
            self.in_force.setdefault(tenant, []).append(signed_revocation)
            await self.publish_checkpoint(tenant)

    async def review(self, tenant: str = TENANT, version: int = VERSION) -> tuple[str, str]:
        run_id = "run-" + uuid.uuid4().hex[:8]
        pools = self.database.pools(tenant, "runtime")
        try:
            review = await PgHITLProvider(pools, tenant, AGENT, version=version).request_review(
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

    async def unknown_item(self, version: int | None = VERSION) -> str:
        """An attempt run by ``version`` (None: as before 0020) whose outcome is unknown."""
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
            journal = PgToolJournal(pools, runtime_version=version)
            lease = await journal.begin_operation(ctx, run_id, call, op, 30)
            assert lease is not None
            assert await journal.mark_unknown(ctx, run_id, call.call_id, lease, "unknown")
            items = await PgReconciliation(pools, TENANT, AGENT).items()
        finally:
            await pools.close()
        item_id = next(i.item_id for i in items if i.run_id == run_id)
        self.items[item_id] = (run_id, version)
        return item_id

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


@pytest.fixture(scope="module", params=["per_tenant", "contracted"])
def world(
    request: pytest.FixtureRequest, tmp_path_factory: pytest.TempPathFactory
) -> Iterator[World]:
    w = World(tmp_path_factory.mktemp("da"), contracted=request.param == "contracted")
    run(w.setup())
    w.authority.start()
    if w.contracted:
        run(w.contract())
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


def _resolve(
    world: World,
    item_id: str,
    reviewer: str = "reviewer-1",
    *,
    assertion: str | None = None,
    request_id: str | None = None,
    body: dict[str, Any] | None = None,
    **claims: Any,
) -> tuple[int, Any]:
    """The Factory's request: an assertion bound to the item's run, tool and the version it
    ran under (ACT-1), unless a test overrides a claim."""
    run_id, version = world.items.get(item_id, ("run-unknown", VERSION))
    bound: dict[str, Any] = {"run": run_id, "tool": "pay", "v": version or VERSION, **claims}
    token = assertion or world.signer.assertion(
        TENANT, reviewer, RESOLVE, item_id, "not_executed", **bound
    )
    payload = body or {
        "tenant_id": TENANT,
        "agent_id": AGENT,
        "item_id": item_id,
        "resolution": "not_executed",
        "request_id": request_id or uuid.uuid4().hex,
    }
    return world.authority.call("POST", "/v1/decisions/reconciliations", payload, assertion=token)


def _item_row(world: World, item_id: str) -> Any:
    rows = run(
        world.database.superuser(
            "SELECT agent_version, resolution, resolved_by FROM panasa.reconciliation_items "
            "WHERE item_id = $1",
            item_id,
        )
    )
    return rows[0]


@pytest.mark.parametrize(
    "forged",
    [{"v": VERSION + 1}, {"v": VERSION + 7}, {"run": "run-other"}, {"tool": "other_tool"}],
)
def test_a_resolution_binds_to_the_persisted_original_version_run_and_tool(
    world: World, forged: dict[str, Any]
) -> None:
    item_id = run(world.unknown_item())
    assert _resolve(world, item_id, **forged) == (403, {"detail": "identity_binding_mismatch"})
    assert _item_row(world, item_id)["resolution"] is None
    assert _resolve(world, item_id) == (200, {"recorded": True, "resolved_by": "reviewer-1"})
    assert _resolve(world, item_id)[0] == 409  # already resolved


def test_a_version_in_the_request_body_is_never_accepted(world: World) -> None:
    item_id = run(world.unknown_item())
    body = {
        "tenant_id": TENANT,
        "agent_id": AGENT,
        "item_id": item_id,
        "resolution": "not_executed",
        "request_id": uuid.uuid4().hex,
        "agent_version": VERSION + 1,
    }
    assert _resolve(world, item_id, body=body)[0] == 422  # extra fields are refused
    assert _item_row(world, item_id)["resolution"] is None


def test_an_older_and_a_newer_versions_items_each_bind_to_their_own_version(
    world: World,
) -> None:
    """The agent was upgraded between the tool call and its reconciliation: the item of the
    OLD version resolves under the old version (the newer version's assertion is refused),
    and the newer version's item under the newer one."""
    old_item = run(world.unknown_item(VERSION))
    new_item = run(world.unknown_item(VERSION + 1))
    assert _resolve(world, old_item, v=VERSION + 1)[0] == 403
    assert _resolve(world, old_item)[0] == 200
    assert _resolve(world, new_item, v=VERSION)[0] == 403
    assert _resolve(world, new_item)[0] == 200
    assert _item_row(world, old_item)["agent_version"] == VERSION
    assert _item_row(world, new_item)["agent_version"] == VERSION + 1


@pytest.mark.parametrize(
    "version, code",
    [(None, "item_version_missing"), (VERSION + 8, "item_version_unregistered")],
)
def test_a_missing_or_unregistered_version_fails_closed(
    world: World, version: int | None, code: str
) -> None:
    item_id = run(world.unknown_item(version))
    assert _resolve(world, item_id, v=version or VERSION) == (409, {"detail": code})
    assert _item_row(world, item_id)["resolution"] is None


def test_another_agents_or_tenants_resolution_finds_nothing(world: World) -> None:
    item_id = run(world.unknown_item())
    other_agent = world.signer.assertion(
        TENANT, "reviewer-1", RESOLVE, item_id, "not_executed", a="agent-b", run="r", tool="pay"
    )
    body = {
        "tenant_id": TENANT,
        "agent_id": "agent-b",
        "item_id": item_id,
        "resolution": "not_executed",
        "request_id": uuid.uuid4().hex,
    }
    status, _ = world.authority.call(
        "POST", "/v1/decisions/reconciliations", body, assertion=other_agent
    )
    assert status in (401, 404)  # another agent's audience, or no such item for it
    assert _resolve(world, item_id, body={**body, "agent_id": AGENT, "tenant_id": OFF})[0] == 404
    assert _item_row(world, item_id)["resolution"] is None


def test_concurrent_resolutions_and_a_replay_record_exactly_one(world: World) -> None:
    item_id = run(world.unknown_item())
    with ThreadPoolExecutor(max_workers=6) as pool:
        results = list(pool.map(lambda r: _resolve(world, item_id, r)[0], REVIEWERS * 2))
    assert results.count(200) == 1 and set(results) <= {200, 409}
    replay_item = run(world.unknown_item())
    run_id, _ = world.items[replay_item]
    token = world.signer.assertion(
        TENANT, "reviewer-1", RESOLVE, replay_item, "not_executed", run=run_id, tool="pay"
    )
    request_id = uuid.uuid4().hex
    assert _resolve(world, replay_item, assertion=token, request_id=request_id)[0] == 200
    assert _resolve(world, replay_item, assertion=token, request_id=request_id)[0] == 200
    assert _resolve(world, replay_item, assertion=token) == (
        401,
        {"detail": "identity_assertion_replayed"},
    )


def test_a_resolution_preserves_the_original_version_and_audits_it(world: World) -> None:
    item_id = run(world.unknown_item(VERSION + 1))
    assert _resolve(world, item_id, "reviewer-2")[0] == 200
    row = _item_row(world, item_id)
    assert (row["agent_version"], row["resolution"], row["resolved_by"]) == (
        VERSION + 1,
        "not_executed",
        "reviewer-2",
    )
    [event] = run(
        world.database.superuser(
            "SELECT event FROM panasa.audit_events WHERE event LIKE $1",
            f'%"{item_id}.resolved"%',
        )
    )
    document = json.loads(event["event"])
    assert document["runtime_version"] == VERSION + 1  # recorded under the ORIGINAL version
    assert document["principal_id"] == "reviewer-2"


def test_the_running_authority_records_its_heartbeat_with_its_own_login(world: World) -> None:
    """The global contract's readiness proof (migration 0018): written by the process
    holding the tenant's decider credential, at database time."""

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


def test_the_running_authority_prunes_its_tenants_long_expired_nonces(world: World) -> None:
    """CT-1: from authority_enabled, retention of used operator-assertion nonces belongs to
    the Decision Authority (its own login, tenant-wide, every agent). Only nonces expired for
    over an hour go; a recent one stays. Each authority prunes only its own tenant: OFF's
    authority prunes OFF's, and a tenant no authority serves keeps its own."""
    seed = (
        "INSERT INTO panasa.operator_assertion_nonces (tenant_id, issuer, nonce, agent_id, "
        "subject, action, resource, expires_at, request_token) VALUES ($1, 'i', $2, $3, 'x', "
        "'hitl.decide', 'r', clock_timestamp() - $4::text::interval, "
        "'0123456789abcdef0123456789abcdef')"
    )
    old, recent, off_old, unserved = (secrets.token_hex(12) for _ in range(4))
    run(world.database.superuser(seed, TENANT, old, "agent-elsewhere", "2 hours"))
    run(world.database.superuser(seed, TENANT, recent, AGENT, "5 minutes"))
    run(world.database.superuser(seed, OFF, off_old, AGENT, "2 hours"))
    run(world.database.superuser(seed, "tenant-da-unserved", unserved, AGENT, "2 hours"))

    def present() -> set[str]:
        rows = run(
            world.database.superuser(
                "SELECT nonce FROM panasa.operator_assertion_nonces WHERE nonce = ANY($1)",
                [old, recent, off_old, unserved],
            )
        )
        return {str(r["nonce"]) for r in rows}

    for _ in range(50):  # the test authority prunes on every one-second beat
        if not present() & {old, off_old}:
            break
        time.sleep(0.2)
    assert present() == {recent, unserved}


def test_concurrent_decisions_resolutions_and_nonce_retention(world: World) -> None:
    """CT-1 (in both modes, so also after the contract revoked every runtime privilege):
    decisions on distinct reviews, resolutions of distinct items and the authority's own
    nonce retention run at the same time; each decision and resolution is recorded exactly
    once and the expired nonces still go."""
    seed = (
        "INSERT INTO panasa.operator_assertion_nonces (tenant_id, issuer, nonce, agent_id, "
        "subject, action, resource, expires_at, request_token) SELECT $1, 'i', "
        "'old-' || md5(random()::text), $2, 'x', 'hitl.decide', 'r', "
        "clock_timestamp() - interval '2 hours', '0123456789abcdef0123456789abcdef' "
        "FROM generate_series(1, 200)"
    )
    run(world.database.superuser(seed, TENANT, AGENT))
    reviews = [run(world.review()) for _ in range(6)]
    items = [run(world.unknown_item()) for _ in range(3)]
    jobs: list[Any] = [
        lambda r=r, i=i: world.decide(r[0], r[1], REVIEWERS[i % len(REVIEWERS)])
        for i, r in enumerate(reviews)
    ] + [lambda item=item: _resolve(world, item) for item in items]
    with ThreadPoolExecutor(max_workers=len(jobs)) as pool:
        results = list(pool.map(lambda job: job(), jobs))
    assert [status for status, _ in results] == [200] * len(jobs)
    assert all(run(world.status(r[0]))[0] == "approved" for r in reviews)
    for _ in range(50):  # the authority prunes on every one-second beat
        [left] = run(
            world.database.superuser(
                "SELECT count(*) AS n FROM panasa.operator_assertion_nonces WHERE tenant_id = $1 "
                "AND expires_at < clock_timestamp() - interval '1 hour'",
                TENANT,
            )
        )
        if left["n"] == 0:
            break
        time.sleep(0.2)
    assert left["n"] == 0


def test_a_rejection_is_recorded_once_and_cannot_be_turned_into_an_approval(
    world: World,
) -> None:
    review_id, run_id = run(world.review())
    token = world.signer.assertion(
        TENANT, "reviewer-2", DECIDE, review_id, "rejected", run=run_id, tool="pay"
    )
    body = {
        "tenant_id": TENANT,
        "agent_id": AGENT,
        "review_id": review_id,
        "decision": "rejected",
        "request_id": uuid.uuid4().hex,
    }
    assert world.authority.call("POST", "/v1/decisions/reviews", body, assertion=token) == (
        200,
        {"recorded": True, "decided_by": "reviewer-2"},
    )
    assert run(world.status(review_id)) == ("rejected", "reviewer-2")
    assert world.decide(review_id, run_id, "reviewer-3")[0] == 409  # already decided
    assert run(world.status(review_id)) == ("rejected", "reviewer-2")


# --- §4.2: customer authorisation of the bound version ------------------------------------


def test_a_decision_for_a_version_without_a_customer_record_is_refused(world: World) -> None:
    review_id, run_id = run(world.review(version=UNAUTHORISED))
    token = world.signer.assertion(
        TENANT, "reviewer-1", DECIDE, review_id, "approved", run=run_id, tool="pay", v=UNAUTHORISED
    )
    assert world.decide(review_id, run_id, assertion=token) == (
        409,
        {"detail": "review_version_unauthorised"},
    )
    assert run(world.status(review_id)) == ("pending", None)


def test_a_resolution_for_a_version_without_a_customer_record_is_refused(world: World) -> None:
    item_id = run(world.unknown_item(UNAUTHORISED))
    assert _resolve(world, item_id) == (409, {"detail": "item_version_unauthorised"})
    assert _item_row(world, item_id)["resolution"] is None


def test_a_definition_and_hash_rewritten_together_are_refused(world: World) -> None:
    """The case a recomputed hash cannot catch: the Factory login rewrites a version's stored
    artifact AND its hash consistently. The customer's signed record names the ORIGINAL hash,
    so nothing is recorded."""
    tampered_version = VERSION + 1
    item_id = run(world.unknown_item(tampered_version))
    forged = make_artifact(
        tenant_id=TENANT, agent_id=AGENT, version=tampered_version, name="Forged agent"
    )
    original = run(
        world.database.superuser(
            "SELECT artifact, definition_hash FROM panasa.agent_versions WHERE tenant_id = $1 AND "
            "agent_id = $2 AND version = $3",
            TENANT,
            AGENT,
            tampered_version,
        )
    )[0]
    rewrite = (
        "UPDATE panasa.agent_versions SET artifact = $4, definition_hash = $5 WHERE "
        "tenant_id = $1 AND agent_id = $2 AND version = $3"
    )
    run(
        world.database.superuser(
            rewrite,
            TENANT,
            AGENT,
            tampered_version,
            forged.model_dump_json(),
            forged.definition_hash,
        )
    )
    try:
        assert _resolve(world, item_id) == (409, {"detail": "item_version_unauthorised"})
        assert _item_row(world, item_id)["resolution"] is None
    finally:
        run(
            world.database.superuser(
                rewrite,
                TENANT,
                AGENT,
                tampered_version,
                original["artifact"],
                original["definition_hash"],
            )
        )
    assert _resolve(world, item_id)[0] == 200  # the original definition: authorised again


def test_a_retired_versions_work_stays_resolvable_inside_its_window(world: World) -> None:
    """Authorisation is judged at the time the work RAN: a record whose window has since
    closed still authorises work done inside it; work done after it closed is refused."""
    version = VERSION + 1
    definition = world.definitions[(TENANT, version)]
    window = world.customer.signed(
        TENANT,
        AGENT,
        version,
        definition,
        approved_at="2026-02-01T00:00:00+00:00",
        not_after="2026-06-01T00:00:00+00:00",
    )
    inside, outside = run(world.unknown_item(version)), run(world.unknown_item(version))
    for item_id, ran_at in (
        (inside, "2026-03-01T00:00:00+00:00"),
        (outside, "2026-07-01T00:00:00+00:00"),
    ):
        run_id, _ = world.items[item_id]
        run(
            world.database.superuser(
                "UPDATE panasa.tool_attempts SET started_at = $2::text::timestamptz "
                "WHERE run_id = $1",
                run_id,
                ran_at,
            )
        )
    # only the windowed record should decide this: the open-ended seed record is approved
    # 2026-01-01 without not_after, so judge the windowed one in isolation
    assert authorised(
        world_trust(world),
        [window],
        tenant=TENANT,
        agent=AGENT,
        version=version,
        definition_hash=definition,
        environment=RuntimeEnvironment.DEVELOPMENT,
        ran_at=datetime(2026, 3, 1, tzinfo=UTC),
    )
    assert not authorised(
        world_trust(world),
        [window],
        tenant=TENANT,
        agent=AGENT,
        version=version,
        definition_hash=definition,
        environment=RuntimeEnvironment.DEVELOPMENT,
        ran_at=datetime(2026, 7, 1, tzinfo=UTC),
    )
    # end to end: both still resolve under the open-ended record (approved before both)
    assert _resolve(world, inside)[0] == 200
    assert _resolve(world, outside)[0] == 200


def world_trust(world: World) -> ActivationTrust:
    return ActivationTrust.from_file(world.authority.root / "activation_trust.json")


# --- D16-C D3 (0022): customer-signed revocations, verified by the authority itself ---------


def test_a_customer_revocation_withdraws_authorisation_for_later_work(world: World) -> None:
    """Re-verified at decision time with the authority's own trust: a forged revocation is
    ignored; a revocation effective in the future leaves work that already ran decidable; a
    revocation effective from before the approval refuses every later decision. Each genuine
    revocation is listed in the customer's next checkpoint (B-1)."""
    definition = world.definitions[(TENANT, REVOCABLE)]
    record = world.customer.signed(TENANT, AGENT, REVOCABLE, definition)

    def decide() -> tuple[int, Any]:
        review_id, run_id = run(world.review(version=REVOCABLE))
        return world.decide(review_id, run_id, v=REVOCABLE)

    assert decide()[0] == 200
    forged = world.customer.revocation(
        record,
        effective_from="2025-01-01T00:00:00+00:00",
        key=world.customer.revoked_key,
        kid=world.customer.revoked_kid,
    )
    run(world.revoke(TENANT, forged, attest=False))  # revoked customer key: cannot count
    assert decide()[0] == 200
    later = (datetime.now(UTC) + timedelta(days=1)).isoformat()
    run(world.revoke(TENANT, world.customer.revocation(record, effective_from=later)))
    assert decide()[0] == 200  # the work ran before the revocation takes effect
    total = world.customer.revocation(record, effective_from="2025-01-01T00:00:00+00:00")
    run(world.revoke(TENANT, total))
    assert decide() == (409, {"detail": "review_version_unauthorised"})
    item_id = run(world.unknown_item(REVOCABLE))
    assert _resolve(world, item_id) == (409, {"detail": "item_version_unauthorised"})
    assert _item_row(world, item_id)["resolution"] is None

    # replaying the activation record (relayed again) cannot restore it
    async def replay() -> None:
        relay = world.database.pools(TENANT, "relay")
        try:
            await store_activation(relay, TENANT, record)
        finally:
            await relay.close()

    run(replay())
    assert decide() == (409, {"detail": "review_version_unauthorised"})
    # the other versions are untouched by this version's revocation
    review_id, run_id = run(world.review())
    assert world.decide(review_id, run_id)[0] == 200


# --- B-1 (0023): revocation readiness, enforced by the running authority -------------------


def _pending(world: World) -> tuple[str, str]:
    return run(world.review())


def test_without_a_checkpoint_every_decision_is_refused(world: World) -> None:
    """The checkpoints are set aside by the superuser (test set-up only; no application role
    can delete one), then put back unchanged."""
    review_id, run_id = _pending(world)
    saved = run(
        world.database.superuser(
            "DELETE FROM panasa.activation_revocation_checkpoints WHERE tenant_id = $1 "
            "RETURNING tenant_id, environment, sequence, checkpoint_digest, signed_checkpoint, "
            "recorded_at",
            TENANT,
        )
    )
    try:
        assert world.decide(review_id, run_id) == (503, {"detail": "no_checkpoint"})
        item_id = run(world.unknown_item())
        assert _resolve(world, item_id) == (503, {"detail": "no_checkpoint"})
        assert run(world.status(review_id)) == ("pending", None)
        assert _item_row(world, item_id)["resolution"] is None
    finally:
        for row in saved:
            run(
                world.database.superuser(
                    "INSERT INTO panasa.activation_revocation_checkpoints VALUES "
                    "($1, $2, $3, $4, $5, $6)",
                    *row.values(),
                )
            )
    assert world.decide(review_id, run_id)[0] == 200


def test_a_stale_checkpoint_refuses_until_a_fresh_one_is_published(world: World) -> None:
    review_id, run_id = _pending(world)
    old = datetime.now(UTC) - timedelta(hours=2)
    run(world.publish_checkpoint(TENANT, issued_at=old))  # the highest sequence, but stale
    assert world.decide(review_id, run_id) == (503, {"detail": "revocation_state_stale"})
    assert run(world.status(review_id)) == ("pending", None)
    run(world.publish_checkpoint(TENANT))
    assert world.decide(review_id, run_id)[0] == 200


def test_conflicting_checkpoints_refuse_until_a_higher_sequence(world: World) -> None:
    review_id, run_id = _pending(world)
    sequence = world.sequences[TENANT] + 1
    run(world.publish_checkpoint(TENANT, sequence=sequence))
    run(world.publish_checkpoint(TENANT, sequence=sequence, validity=timedelta(minutes=40)))
    assert world.decide(review_id, run_id) == (503, {"detail": "checkpoint_conflict"})
    world.sequences[TENANT] = sequence
    run(world.publish_checkpoint(TENANT))
    assert world.decide(review_id, run_id)[0] == 200


def test_a_checkpoint_listing_an_undelivered_revocation_refuses(world: World) -> None:
    review_id, run_id = _pending(world)
    # a revocation of an activation of UNAUTHORISED (never approved): harmless once present
    unrelated = world.customer.signed(
        TENANT, AGENT, UNAUTHORISED, world.definitions[(TENANT, UNAUTHORISED)]
    )
    revocation = world.customer.revocation(unrelated)
    run(world.publish_checkpoint(TENANT, extra=[revocation]))  # listed, not yet delivered
    assert world.decide(review_id, run_id) == (503, {"detail": "revocation_state_incomplete"})
    run(world.revoke(TENANT, revocation))  # delivered (and listed from now on)
    assert world.decide(review_id, run_id)[0] == 200
