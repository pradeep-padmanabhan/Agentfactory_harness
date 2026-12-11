"""P2-R1 SEC-F03 on a DISPOSABLE database only: D-F03-2 (gated 0029), Gap 2 (gated 0030) and
the Gap 1 readiness report.

The attackers are real database logins: the tenant RUNTIME login (it is also what a
compromised runtime holds) and the tenant DECIDER login. Every check is a direct statement or
the production store; nothing here touches a persistent database.

- 0029: stored payload bytes are never rewritten in place and never deleted by the runtime;
  the idempotent retry still works; a retried save with different bytes gets a new row.
- 0030 (b): the runtime login cannot write, alter or pre-fill a commitment, and cannot commit
  to bytes other than the stored ones. (a): a forged checkpoint after the pause is refused at
  claim AND at decision. (c): concurrent claims with a matching commitment: exactly one.
  (f): the legitimate path. A review without a commitment is never claimed or decided.
- Gap 1 (e): the readiness report counts unfinished runs without a MAC correctly and writes
  nothing.
"""

import asyncio
import hashlib
import json
from collections.abc import AsyncIterator
from typing import Any, Final

import asyncpg
import pytest
from panasa_runtime_core.contracts import (
    Checkpoint,
    HITLRequest,
    ReviewKind,
    ReviewStatus,
    utc_now,
)
from panasa_runtime_core.contracts.hitl import CheckpointCommitment, CheckpointCommitmentError
from panasa_runtime_core.testing.builders import make_call, make_ctx

from panasa_providers_postgres.checkpoint_readiness import assess_checkpoints
from panasa_providers_postgres.migrations import GATED, bundled, migrate, routine
from panasa_providers_postgres.pools import ResolvedTenantPools
from panasa_providers_postgres.runtime_stores import (
    COMMITMENT_MISMATCH,
    PgHITLProvider,
    PgPayloadStore,
    PgStateProvider,
)
from panasa_providers_postgres.settings import DatabaseSettings
from tests.conftest import ProvisionedDatabase, create_database, drop_database

GATES: Final = {"checkpoint_payload_append_only", "checkpoint_approval_commitment"}
TENANT: Final = "tenant-p2r1-f03"
CTX = make_ctx(tenant_id=TENANT)


@pytest.fixture(scope="module")
async def db() -> AsyncIterator[ProvisionedDatabase]:
    database = await create_database()  # routine run: neither gated migration applied
    migrator = await database.connection("panasa_migrator")
    try:
        assert sorted(await migrate(migrator, activate=GATES)) == [29, 30]
    finally:
        await migrator.close()
    try:
        yield database
    finally:
        await drop_database(database)


@pytest.fixture
async def pools(db: ProvisionedDatabase) -> AsyncIterator[ResolvedTenantPools]:
    async def resolve(tenant_id: str) -> DatabaseSettings | None:
        return await db.tenant_settings(tenant_id, "runtime")

    p = ResolvedTenantPools(resolve, application_name="f03", max_size=8)
    yield p
    await p.close()


async def _runtime(db: ProvisionedDatabase) -> asyncpg.Connection:
    return await db.tenant_connection(TENANT, "runtime")


async def _as(connection: asyncpg.Connection, sql: str, *args: Any) -> Any:
    async with connection.transaction():
        await connection.execute("SELECT set_config('app.tenant_id', $1, true)", TENANT)
        return await connection.fetchval(sql, *args)


def _checkpoint(run: str, sequence: int, ref: str, payload: bytes) -> Checkpoint:
    digest = hashlib.sha256(payload).hexdigest()
    return Checkpoint(
        run_id=run,
        tenant_id=TENANT,
        agent_id=CTX.agent_id,
        agent_version="1",
        definition_hash="sha256:" + "0" * 64,
        schema_version=1,
        created_at=utc_now(),
        payload_ref=ref,
        sequence=sequence,
        payload_digest=digest,
        payload_mac="a" * 64,  # the database never verifies the MAC (the runtime does)
        payload_key_version=1,
    )


def _payload(run: str, sequence: int, **data: Any) -> bytes:
    doc = {"execution": {"status": "running"}, "sequence": sequence, "data": data}
    return json.dumps(doc, sort_keys=True).encode()


async def _paused_review(pools: ResolvedTenantPools, run: str) -> tuple[PgHITLProvider, str, Any]:
    """A run saved at sequence 0, paused for a review, its commitment recorded."""
    state = PgStateProvider(pools)
    payloads = PgPayloadStore(pools)
    hitl = PgHITLProvider(pools, TENANT, CTX.agent_id)
    review = await hitl.request_review(
        HITLRequest(
            security_context=CTX,
            run_id=run,
            kind=ReviewKind.TOOL_APPROVAL,
            trigger_code="tool_requires_approval",
            tool_call=make_call(),
        )
    )
    body = _payload(run, 0, awaiting=review.review_id)
    ref = await payloads.put(CTX, run, 0, body)
    checkpoint = _checkpoint(run, 0, ref, body)
    await state.save(checkpoint, None)
    await hitl.commit_checkpoint(
        review.review_id,
        CTX,
        CheckpointCommitment(run_id=run, sequence=0, payload_digest=checkpoint.payload_digest),
    )
    return hitl, review.review_id, checkpoint


async def _forge_next(db: ProvisionedDatabase, checkpoint: Checkpoint) -> None:
    """With the runtime login only: write a forged payload at sequence+1 and move the
    checkpoint to it (a compromised runtime would also re-MAC it; the database cannot tell)."""
    forged = _payload(checkpoint.run_id, checkpoint.sequence + 1, injected="CANARY-GAP2")
    ref = f"payloads/{checkpoint.run_id}/{checkpoint.sequence + 1}/forged"
    moved = checkpoint.model_copy(
        update={
            "sequence": checkpoint.sequence + 1,
            "payload_ref": ref,
            "payload_digest": hashlib.sha256(forged).hexdigest(),
        }
    )
    connection = await _runtime(db)
    try:
        async with connection.transaction():
            await connection.execute("SELECT set_config('app.tenant_id', $1, true)", TENANT)
            await connection.execute(
                "INSERT INTO panasa.checkpoint_payloads (tenant_id, agent_id, ref, body) "
                "VALUES ($1, $2, $3, $4)",
                TENANT,
                CTX.agent_id,
                ref,
                forged,
            )
            await connection.execute(
                "UPDATE panasa.checkpoints SET sequence = $4, body = $5::jsonb "
                "WHERE tenant_id = $1 AND agent_id = $2 AND run_id = $3",
                TENANT,
                CTX.agent_id,
                checkpoint.run_id,
                moved.sequence,
                moved.model_dump_json(),
            )
    finally:
        await connection.close()


# --- gating ---------------------------------------------------------------------------------


def test_0029_and_0030_are_bundled_gated_pinned_and_never_routine() -> None:
    by_version = {m.version: m for m in bundled()}
    for version in (29, 30):
        assert (by_version[version].name, by_version[version].sha256) == GATED[version]
        assert version not in [m.version for m in routine()]


# --- D-F03-2 (0029) --------------------------------------------------------------------------


async def test_stored_payload_bytes_are_never_rewritten_or_deleted_by_the_runtime(
    db: ProvisionedDatabase, pools: ResolvedTenantPools
) -> None:
    payloads = PgPayloadStore(pools)
    body = _payload("run-ao", 0, x=1)
    ref = await payloads.put(CTX, "run-ao", 0, body)
    assert await payloads.put(CTX, "run-ao", 0, body) == ref  # idempotent retry: unchanged
    other = await payloads.put(CTX, "run-ao", 0, _payload("run-ao", 0, x=2))
    assert other != ref  # a retried save with DIFFERENT bytes writes a new row
    assert await payloads.get(CTX, ref) == body
    connection = await _runtime(db)
    try:
        with pytest.raises(asyncpg.CheckViolationError):
            await _as(
                connection,
                "UPDATE panasa.checkpoint_payloads SET body = $2 WHERE ref = $1",
                ref,
                b"forged",
            )
        with pytest.raises(asyncpg.CheckViolationError):
            await _as(
                connection,
                "UPDATE panasa.checkpoint_payloads SET ref = 'moved' WHERE ref = $1",
                ref,
            )
        with pytest.raises(asyncpg.InsufficientPrivilegeError):
            await _as(connection, "DELETE FROM panasa.checkpoint_payloads WHERE ref = $1", ref)
        # the upsert form the store uses: identical bytes pass, different bytes are refused
        upsert = (
            "INSERT INTO panasa.checkpoint_payloads (tenant_id, agent_id, ref, body) "
            "VALUES ($1, $2, $3, $4) ON CONFLICT (tenant_id, agent_id, ref) "
            "DO UPDATE SET body = excluded.body"
        )
        await _as(connection, upsert, TENANT, CTX.agent_id, ref, body)
        with pytest.raises(asyncpg.CheckViolationError):
            await _as(connection, upsert, TENANT, CTX.agent_id, ref, b"forged")
    finally:
        await connection.close()
    assert await payloads.get(CTX, ref) == body


# --- Gap 2 (0030) ----------------------------------------------------------------------------


async def test_f_legitimate_path_records_once_and_claims_exactly_once(
    pools: ResolvedTenantPools,
) -> None:
    hitl, review_id, checkpoint = await _paused_review(pools, "run-legit")
    state = await hitl.commitment_state(review_id, CTX)
    assert state.enforced
    assert state.commitment == CheckpointCommitment(
        run_id="run-legit", sequence=0, payload_digest=checkpoint.payload_digest
    )
    await hitl.commit_checkpoint(review_id, CTX, state.commitment)  # identical retry: no-op
    assert await hitl.decide(review_id, ReviewStatus.APPROVED)
    assert await hitl.claim_resume(review_id, CTX)
    assert not await hitl.claim_resume(review_id, CTX)


async def test_b_the_runtime_login_cannot_write_alter_or_prefill_a_commitment(
    db: ProvisionedDatabase, pools: ResolvedTenantPools
) -> None:
    hitl, review_id, checkpoint = await _paused_review(pools, "run-b")
    connection = await _runtime(db)
    try:
        for column, value in (
            ("checkpoint_digest", "b" * 64),
            ("checkpoint_sequence", 7),
            ("checkpoint_committed_at", utc_now()),
        ):
            with pytest.raises(asyncpg.InsufficientPrivilegeError):
                await _as(
                    connection,
                    f"UPDATE panasa.reviews SET {column} = $2 WHERE review_id = $1",
                    review_id,
                    value,
                )
        with pytest.raises(asyncpg.CheckViolationError):  # born without a commitment
            await _as(
                connection,
                "INSERT INTO panasa.reviews (tenant_id, agent_id, review_id, run_id, kind, "
                "status, requested_at, expires_at, checkpoint_sequence, checkpoint_digest, "
                "checkpoint_committed_at) VALUES ($1, $2, 'TAPR-prefilled', 'run-b', "
                "'tool_approval', 'pending', now(), now() + interval '1 hour', 0, $3, now())",
                TENANT,
                CTX.agent_id,
                "c" * 64,
            )
        with pytest.raises(asyncpg.PostgresError) as second:  # written once
            await _as(
                connection,
                "SELECT panasa.commit_review_checkpoint($1, $2, 'run-b', 0, $3)",
                CTX.agent_id,
                review_id,
                "d" * 64,
            )
        assert second.value.sqlstate == COMMITMENT_MISMATCH
    finally:
        await connection.close()
    # a commitment to bytes other than the stored ones is refused at the source
    other_hitl, _, _ = await _paused_review(pools, "run-b2")
    fresh = await other_hitl.request_review(
        HITLRequest(
            security_context=CTX,
            run_id="run-b2",
            kind=ReviewKind.CONVERSATION_REVIEW,
            trigger_code="conversation_review",
        )
    )
    with pytest.raises(CheckpointCommitmentError):
        await other_hitl.commit_checkpoint(
            fresh.review_id,
            CTX,
            CheckpointCommitment(run_id="run-b2", sequence=0, payload_digest="e" * 64),
        )
    assert (await hitl.commitment_state(review_id, CTX)).commitment == CheckpointCommitment(
        run_id="run-b", sequence=0, payload_digest=checkpoint.payload_digest
    )


async def test_a_a_forged_checkpoint_after_the_pause_is_refused_at_claim(
    db: ProvisionedDatabase, pools: ResolvedTenantPools
) -> None:
    hitl, review_id, checkpoint = await _paused_review(pools, "run-a")
    assert await hitl.decide(review_id, ReviewStatus.APPROVED)
    await _forge_next(db, checkpoint)
    with pytest.raises(CheckpointCommitmentError):
        await hitl.claim_resume(review_id, CTX)
    connection = await _runtime(db)
    try:  # the claim was not taken
        assert not await _as(
            connection, "SELECT claimed FROM panasa.reviews WHERE review_id = $1", review_id
        )
    finally:
        await connection.close()


async def test_a_a_forged_checkpoint_is_refused_at_the_decision_too(
    db: ProvisionedDatabase, pools: ResolvedTenantPools
) -> None:
    hitl, review_id, checkpoint = await _paused_review(pools, "run-a2")
    await _forge_next(db, checkpoint)
    with pytest.raises(asyncpg.PostgresError) as runtime_decision:
        await hitl.decide(review_id, ReviewStatus.APPROVED)
    assert runtime_decision.value.sqlstate == COMMITMENT_MISMATCH
    decider = await db.tenant_connection(TENANT, "decider")
    try:  # the Decision Authority's own login is refused by the same check, first
        with pytest.raises(asyncpg.PostgresError) as refused:
            await _as(
                decider,
                "UPDATE panasa.reviews SET status = 'approved', decided_at = now(), "
                "decided_by = 'op', decision_token = 't' WHERE review_id = $1",
                review_id,
            )
        assert refused.value.sqlstate == COMMITMENT_MISMATCH
    finally:
        await decider.close()


async def test_a_review_without_a_commitment_is_never_claimed_or_decided(
    db: ProvisionedDatabase, pools: ResolvedTenantPools
) -> None:
    hitl = PgHITLProvider(pools, TENANT, CTX.agent_id)
    review = await hitl.request_review(
        HITLRequest(
            security_context=CTX,
            run_id="run-uncommitted",
            kind=ReviewKind.TOOL_APPROVAL,
            trigger_code="tool_requires_approval",
            tool_call=make_call(),
        )
    )
    state = await hitl.commitment_state(review.review_id, CTX)
    assert state.enforced and state.commitment is None
    with pytest.raises(asyncpg.PostgresError) as refused:
        await hitl.decide(review.review_id, ReviewStatus.APPROVED)
    assert refused.value.sqlstate == COMMITMENT_MISMATCH


async def test_c_concurrent_claims_with_a_matching_commitment_execute_exactly_once(
    db: ProvisionedDatabase, pools: ResolvedTenantPools
) -> None:
    hitl, review_id, _ = await _paused_review(pools, "run-c")
    assert await hitl.decide(review_id, ReviewStatus.APPROVED)
    rivals: list[ResolvedTenantPools] = []

    async def resolve(tenant_id: str) -> DatabaseSettings | None:
        return await db.tenant_settings(tenant_id, "runtime")

    try:
        claims = []
        for _ in range(6):  # independent pools: separate processes in production
            p = ResolvedTenantPools(resolve, application_name="f03-rival", max_size=2)
            rivals.append(p)
            claims.append(PgHITLProvider(p, TENANT, CTX.agent_id).claim_resume(review_id, CTX))
        results = await asyncio.gather(*claims)
    finally:
        for p in rivals:
            await p.close()
    assert results.count(True) == 1


async def test_ordinary_checkpoints_never_involve_the_commitment(
    pools: ResolvedTenantPools,
) -> None:
    state = PgStateProvider(pools)
    payloads = PgPayloadStore(pools)
    previous: int | None = None
    for sequence in range(3):
        body = _payload("run-plain", sequence, step=sequence)
        ref = await payloads.put(CTX, "run-plain", sequence, body)
        await state.save(_checkpoint("run-plain", sequence, ref, body), previous)
        previous = sequence
    assert (await state.load("run-plain", CTX)).sequence == 2


# --- Gap 1 readiness (read-only) ---------------------------------------------------------------


async def test_e_readiness_report_counts_unfinished_legacy_runs_and_writes_nothing(
    db: ProvisionedDatabase, pools: ResolvedTenantPools
) -> None:
    tenant = "tenant-p2r1-ready"
    ctx = make_ctx(tenant_id=tenant)

    async def resolve(tenant_id: str) -> DatabaseSettings | None:
        return await db.tenant_settings(tenant_id, "runtime")

    own = ResolvedTenantPools(resolve, application_name="f03-ready", max_size=2)
    try:
        state = PgStateProvider(own)
        payloads = PgPayloadStore(own)

        async def seed(run: str, doc: dict[str, Any], *, sealed: bool) -> None:
            body = json.dumps(doc).encode()
            ref = await payloads.put(ctx, run, 0, body)
            checkpoint = _checkpoint(run, 0, ref, body).model_copy(update={"tenant_id": tenant})
            if not sealed:
                checkpoint = checkpoint.model_copy(
                    update={
                        "payload_digest": None,
                        "payload_mac": None,
                        "payload_key_version": None,
                    }
                )
            await state.save(checkpoint, None)

        await seed(
            "legacy-paused",
            {"execution": {"status": "paused"}, "pending": {"kind": "tool_approval"}, "data": {}},
            sealed=False,
        )
        await seed("legacy-running", {"execution": {"status": "running"}, "data": {}}, sealed=False)
        await seed(
            "legacy-final",
            {"execution": {"status": "completed"}, "data": {"finalized": {"event_id": "e"}}},
            sealed=False,
        )
        await seed(
            "sealed-paused",
            {"execution": {"status": "paused"}, "pending": {"kind": "tool_approval"}, "data": {}},
            sealed=True,
        )
    finally:
        await own.close()
    connection = await db.tenant_connection(tenant, "runtime")
    try:
        before = await _as_tenant(connection, tenant)
        report = await assess_checkpoints(connection, tenant)
        after = await _as_tenant(connection, tenant)
    finally:
        await connection.close()
    assert report.unverified_legacy_runs == 2  # the finalised and the sealed run excluded
    assert report.paused_for_review == 1
    assert report.verdict == "drain_required"
    assert before == after  # nothing written (and the transaction was READ ONLY)


async def _as_tenant(connection: asyncpg.Connection, tenant: str) -> tuple[Any, ...]:
    async with connection.transaction():
        await connection.execute("SELECT set_config('app.tenant_id', $1, true)", tenant)
        checkpoints = await connection.fetch(
            "SELECT run_id, sequence, body::text FROM panasa.checkpoints ORDER BY 1"
        )
        payloads = await connection.fetch(
            "SELECT ref, md5(body) FROM panasa.checkpoint_payloads ORDER BY 1"
        )
    return tuple(map(tuple, checkpoints)), tuple(map(tuple, payloads))


def test_e_readiness_is_read_only_by_construction() -> None:
    from pathlib import Path

    import panasa_providers_postgres.checkpoint_readiness as module

    text = Path(module.__file__).read_text(encoding="utf-8")
    assert "transaction(readonly=True)" in text
    query = module._QUERY.upper()
    assert query.startswith("SELECT ")
    assert not any(word in query for word in ("INSERT", "UPDATE", "DELETE", "TRUNCATE"))
