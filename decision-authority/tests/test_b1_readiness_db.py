"""B-1 (0023) on a disposable database, through the REAL relay login and the decider's
``DecisionAuthorityStore.revocation_state`` (the snapshot the running authority reads), judged
by ``assess`` and ``authorised_when_ready`` (exactly the authority's decision path minus HTTP).

Proves: the relay ingests checkpoints idempotently and rejects foreign or forged ones; replayed
and out-of-order records and checkpoints cannot restore authorisation; ordinary key retirement
cannot undo an effective revocation; historical work follows the effective-time policy; each
tenant sees only its own revocation state."""

import asyncio
import json
import secrets
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from panasa_providers_postgres.decision_authority import DecisionAuthorityStore
from panasa_runtime_core.registry.descriptors import RuntimeEnvironment
from panasa_runtime_core.testing.builders import make_artifact

from panasa_decision_authority.activation_trust import ActivationTrust
from panasa_decision_authority.relay import DirectorySource, relay
from panasa_decision_authority.revocation_readiness import (
    ReadinessState,
    assess,
    authorised_when_ready,
)
from tests.world import AGENT, Customer, Database

TENANT, OTHER = "tenant-b1-" + secrets.token_hex(3), "tenant-b1-o-" + secrets.token_hex(3)
DEV = RuntimeEnvironment.DEVELOPMENT
APPROVED = "2026-01-01T00:00:00+00:00"


def run(coroutine: Any) -> Any:
    return asyncio.run(coroutine)


@pytest.fixture(scope="module")
def database() -> Iterator[Database]:
    db = Database((TENANT, OTHER))
    run(db.create())
    try:
        yield db
    finally:
        run(db.drop())


def _trust(path: Path, document: dict[str, Any]) -> ActivationTrust:
    path.write_text(json.dumps(document), encoding="utf-8")
    return ActivationTrust.from_file(path)


def _relay(
    database: Database, tenant: str, folder: Path, trust: ActivationTrust, items: dict[str, str]
) -> Any:
    """Write the items (synchronously), then return the coroutine that relays them."""
    folder.mkdir(parents=True, exist_ok=True)
    for name, content in items.items():
        (folder / name).write_text(content, encoding="utf-8")
    return _relay_folder(database, tenant, folder, trust)


def _empty(folder: Path) -> None:
    for path in folder.iterdir():
        path.unlink()


async def _relay_folder(
    database: Database, tenant: str, folder: Path, trust: ActivationTrust
) -> Any:
    pools = database.pools(tenant, "relay")
    try:
        return await relay(pools, tenant, DirectorySource(folder), trust=trust, environment=DEV)
    finally:
        await asyncio.to_thread(_empty, folder)
        await pools.close()


async def _judge(
    database: Database,
    tenant: str,
    trust: ActivationTrust,
    version: int,
    definition: str,
    ran_at: datetime,
) -> tuple[Any, tuple[bool, str | None]]:
    pools = database.pools(tenant, "decider")
    try:
        store = DecisionAuthorityStore(pools, tenant)
        checkpoints, revocations = await store.revocation_state(DEV.value)
        records = await store.activation_records(AGENT, version)
    finally:
        await pools.close()
    readiness = assess(
        trust, checkpoints, revocations, tenant=tenant, environment=DEV, now=datetime.now(UTC)
    )
    return readiness, authorised_when_ready(
        trust,
        readiness,
        records,
        tenant=tenant,
        agent=AGENT,
        version=version,
        definition_hash=definition,
        environment=DEV,
        ran_at=ran_at,
    )


def _version(tenant: str) -> tuple[int, str]:
    version = 1 + secrets.randbelow(900_000)
    return version, make_artifact(tenant_id=tenant, agent_id=AGENT, version=version).definition_hash


SEQ: dict[str, int] = {}


def _next(tenant: str) -> int:
    SEQ[tenant] = SEQ.get(tenant, 0) + 1
    return SEQ[tenant]


def test_relay_ingests_checkpoints_idempotently_and_rejects_foreign_ones(
    database: Database, tmp_path: Path
) -> None:
    customer = Customer()
    trust = _trust(tmp_path / "t.json", customer.trust_document())
    signed = customer.checkpoint(TENANT, [], _next(TENANT))
    first = run(_relay(database, TENANT, tmp_path / "a", trust, {"c.json": signed}))
    again = run(_relay(database, TENANT, tmp_path / "a", trust, {"c.json": signed}))
    assert [(o.kind, o.result) for o in first] == [("revocation_checkpoint", "inserted")]
    assert [o.result for o in again] == ["duplicate"]
    forged = json.loads(customer.checkpoint(TENANT, [], 99))
    forged["checkpoint"]["sequence"] = 100
    rejected = run(
        _relay(
            database,
            TENANT,
            tmp_path / "b",
            trust,
            {
                "f.json": json.dumps(forged),
                "o.json": customer.checkpoint(OTHER, [], 1),
                "s.json": Customer().checkpoint(TENANT, [], 101),
                "w.json": customer.checkpoint(TENANT, [], 102, validity=timedelta(hours=30)),
            },
        )
    )
    assert [(o.result, list(o.reasons)) for o in rejected] == [
        ("rejected", ["signature_untrusted_or_invalid"]),
        ("rejected", ["tenant_mismatch"]),
        ("rejected", ["signature_untrusted_or_invalid"]),
        ("rejected", ["invalid_validity_window"]),
    ]


def test_replayed_and_out_of_order_items_cannot_restore_authorisation(
    database: Database, tmp_path: Path
) -> None:
    customer = Customer()
    trust = _trust(tmp_path / "t.json", customer.trust_document())
    version, definition = _version(TENANT)
    record = customer.signed(TENANT, AGENT, version, definition, approved_at=APPROVED)
    revocation = customer.revocation(record, effective_from=APPROVED)
    older = customer.checkpoint(TENANT, [], _next(TENANT))
    newer = customer.checkpoint(TENANT, [revocation], _next(TENANT))
    # out of order: the newer checkpoint first (incomplete), then the revocation, then the
    # record, then the OLDER checkpoint replayed, then everything again
    run(_relay(database, TENANT, tmp_path / "1", trust, {"n.json": newer}))
    readiness, _ = run(_judge(database, TENANT, trust, version, definition, datetime.now(UTC)))
    assert readiness.state is ReadinessState.INCOMPLETE
    run(_relay(database, TENANT, tmp_path / "2", trust, {"v.json": revocation}))
    run(_relay(database, TENANT, tmp_path / "3", trust, {"r.json": record}))
    run(_relay(database, TENANT, tmp_path / "4", trust, {"o.json": older}))
    run(
        _relay(
            database,
            TENANT,
            tmp_path / "5",
            trust,
            {"r.json": record, "v.json": revocation, "n.json": newer, "o.json": older},
        )
    )
    readiness, decision = run(
        _judge(database, TENANT, trust, version, definition, datetime.now(UTC))
    )
    assert readiness.state is ReadinessState.READY
    assert decision == (False, "activation_unauthorised")


def test_ordinary_key_retirement_cannot_undo_an_effective_revocation(
    database: Database, tmp_path: Path
) -> None:
    """Contract §8: the customer rotates from K1 to K2 (K1 removed from the anchors, not
    compromised). A revocation signed by K1 and listed in the K2 checkpoint stays effective."""
    k1, k2 = Customer(), Customer()
    both = {"anchors": k1.trust_document()["anchors"][:1] + k2.trust_document()["anchors"][:1]}
    before = _trust(tmp_path / "before.json", both)
    after = _trust(tmp_path / "after.json", {"anchors": k2.trust_document()["anchors"][:1]})
    version, definition = _version(TENANT)
    record = k2.signed(TENANT, AGENT, version, definition, approved_at=APPROVED)
    revocation = k1.revocation(record, effective_from=APPROVED)
    run(_relay(database, TENANT, tmp_path / "1", before, {"r.json": record, "v.json": revocation}))
    run(
        _relay(
            database,
            TENANT,
            tmp_path / "2",
            before,
            {"c.json": k2.checkpoint(TENANT, [revocation], _next(TENANT))},
        )
    )
    for trust in (before, after):  # before and after retiring K1
        readiness, decision = run(
            _judge(database, TENANT, trust, version, definition, datetime.now(UTC))
        )
        assert readiness.state is ReadinessState.READY
        assert decision == (False, "activation_unauthorised")


def test_historical_work_follows_the_effective_time_policy(
    database: Database, tmp_path: Path
) -> None:
    customer = Customer()
    trust = _trust(tmp_path / "t.json", customer.trust_document())
    version, definition = _version(TENANT)
    record = customer.signed(TENANT, AGENT, version, definition, approved_at=APPROVED)
    revocation = customer.revocation(record, effective_from="2026-06-01T00:00:00+00:00")
    run(
        _relay(
            database,
            TENANT,
            tmp_path / "1",
            trust,
            {
                "r.json": record,
                "v.json": revocation,
                "c.json": customer.checkpoint(TENANT, [revocation], _next(TENANT)),
            },
        )
    )
    _, earlier = run(
        _judge(database, TENANT, trust, version, definition, datetime(2026, 3, 1, tzinfo=UTC))
    )
    _, later = run(
        _judge(database, TENANT, trust, version, definition, datetime(2026, 7, 1, tzinfo=UTC))
    )
    assert earlier == (True, None)
    assert later == (False, "activation_unauthorised")
    # with no fresh checkpoint, even the earlier work is refused
    run(
        _relay(
            database,
            TENANT,
            tmp_path / "2",
            trust,
            {
                "s.json": customer.checkpoint(
                    TENANT,
                    [revocation],
                    _next(TENANT),
                    issued_at=datetime.now(UTC) - timedelta(hours=2),
                )
            },
        )
    )
    readiness, stale = run(
        _judge(database, TENANT, trust, version, definition, datetime(2026, 3, 1, tzinfo=UTC))
    )
    assert readiness.state is ReadinessState.STALE and stale == (False, "revocation_state_stale")
    run(
        _relay(
            database,
            TENANT,
            tmp_path / "3",
            trust,
            {"f.json": customer.checkpoint(TENANT, [revocation], _next(TENANT))},
        )
    )


def test_each_tenant_sees_only_its_own_revocation_state(database: Database, tmp_path: Path) -> None:
    customer = Customer()
    trust = _trust(tmp_path / "t.json", customer.trust_document())
    run(
        _relay(
            database,
            OTHER,
            tmp_path / "1",
            trust,
            {"c.json": customer.checkpoint(OTHER, [], _next(OTHER))},
        )
    )

    async def state(tenant: str) -> tuple[list[str], list[str]]:
        pools = database.pools(tenant, "decider")
        try:
            return await DecisionAuthorityStore(pools, tenant).revocation_state(DEV.value)
        finally:
            await pools.close()

    for tenant in (TENANT, OTHER):
        checkpoints, revocations = run(state(tenant))
        assert checkpoints
        for raw in checkpoints:
            assert json.loads(raw)["checkpoint"]["tenant_id"] == tenant
        for raw in revocations:
            assert json.loads(raw)["revocation"]["tenant_id"] == tenant
