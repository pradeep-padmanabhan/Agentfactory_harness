"""D16-C Decision C: the customer-controlled delivery adapter (``delivery``) for the relay.
Authentication (signed manifests), tenant/environment/channel binding, ordering (contiguous
sequence + hash chain; gaps stop), integrity (item digests), idempotency and replay
protection, conflicts, retries, audit evidence and recovery from a lost cursor. Uses a
disposable database and the tenant's real relay login."""

import asyncio
import base64
import hashlib
import json
import secrets
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from panasa_providers_postgres.decision_authority import DecisionAuthorityStore
from panasa_runtime_core.config.activation import SignatureAlgorithm
from panasa_runtime_core.registry.descriptors import RuntimeEnvironment
from panasa_runtime_core.testing.builders import make_artifact

from panasa_decision_authority.activation_trust import ActivationTrust
from panasa_decision_authority.delivery import (
    Cursor,
    DeliveryManifest,
    SignedDeliveryManifest,
    canonical_manifest_payload,
    deliver,
    manifest_digest,
    plan,
)
from panasa_decision_authority.relay import relay
from tests.world import AGENT, Customer, Database

TENANT = "tenant-dl-" + secrets.token_hex(3)
CHANNEL = "approvals-primary"
DEV = RuntimeEnvironment.DEVELOPMENT


def run(coroutine: Any) -> Any:
    return asyncio.run(coroutine)


@pytest.fixture(scope="module")
def database() -> Iterator[Database]:
    db = Database((TENANT,))
    run(db.create())
    try:
        yield db
    finally:
        run(db.drop())


@pytest.fixture
def customer() -> Customer:
    return Customer()


@pytest.fixture
def trust(customer: Customer, tmp_path: Path) -> ActivationTrust:
    path = tmp_path / "trust.json"
    path.write_text(json.dumps(customer.trust_document()), encoding="utf-8")
    return ActivationTrust.from_file(path)


def publish(
    folder: Path,
    customer: Customer,
    sequence: int,
    items: dict[str, str],
    previous: str | None,
    *,
    tenant: str = TENANT,
    environment: str = "development",
    channel: str = CHANNEL,
    signer: Customer | None = None,
    file: str | None = None,
) -> str:
    """The CUSTOMER's approval system publishing a batch (test support only)."""
    folder.mkdir(parents=True, exist_ok=True)
    for name, content in items.items():
        (folder / name).write_text(content, encoding="utf-8")
    m = DeliveryManifest.model_validate(
        {
            "tenant_id": tenant,
            "environment": environment,
            "channel": channel,
            "sequence": sequence,
            "previous_manifest_digest": previous,
            "created_at": datetime.now(UTC).isoformat(),
            "items": [
                {"name": n, "sha256": hashlib.sha256(c.encode("utf-8")).hexdigest()}
                for n, c in items.items()
            ],
            "key_id": (signer or customer).kid,
        }
    )
    signature = (signer or customer).key.sign(canonical_manifest_payload(m))
    signed = SignedDeliveryManifest(
        manifest=m,
        algorithm=SignatureAlgorithm.ED25519,
        signature_b64=base64.b64encode(signature).decode("ascii"),
    )
    (folder / (file or f"manifest-{sequence:06d}.json")).write_text(
        signed.model_dump_json(), encoding="utf-8"
    )
    return manifest_digest(m)


def _version() -> tuple[int, str]:
    version = 1000 + secrets.randbelow(900_000)
    return version, make_artifact(tenant_id=TENANT, agent_id=AGENT, version=version).definition_hash


async def _deliver(
    database: Database, folder: Path, cursor: Path, trust: ActivationTrust, **kw: Any
) -> Any:
    pools = database.pools(TENANT, "relay")
    try:
        return await deliver(
            pools, TENANT, folder, cursor, channel=CHANNEL, trust=trust, environment=DEV, **kw
        )
    finally:
        await pools.close()


async def _records(database: Database, version: int) -> list[str]:
    pools = database.pools(TENANT, "decider")
    try:
        return await DecisionAuthorityStore(pools, TENANT).activation_records(AGENT, version)
    finally:
        await pools.close()


async def _delivery_audit(database: Database) -> list[dict[str, Any]]:
    rows = await database.superuser(
        "SELECT event FROM panasa.audit_events WHERE tenant_id = $1 ORDER BY sequence", TENANT
    )
    return [
        e
        for e in (json.loads(r["event"]) for r in rows)
        if str(e.get("type", "")).startswith("activation.delivery.")
    ]


def test_manifests_apply_in_order_and_a_rerun_is_a_replay(
    database: Database, customer: Customer, trust: ActivationTrust, tmp_path: Path
) -> None:
    folder, cursor = tmp_path / "out", tmp_path / "cursor.json"
    v1, h1 = _version()
    v2, h2 = _version()
    d1 = publish(folder, customer, 1, {"a.json": customer.signed(TENANT, AGENT, v1, h1)}, None)
    publish(folder, customer, 2, {"b.json": customer.signed(TENANT, AGENT, v2, h2)}, d1)
    before_files = sorted(p.name for p in folder.iterdir())
    audit_before = len(run(_delivery_audit(database)))
    report = run(_deliver(database, folder, cursor, trust))
    assert report.applied == (1, 2) and report.stopped is None
    assert [o.result for o in report.outcomes] == ["inserted", "inserted"]
    assert Cursor.load(cursor, CHANNEL).sequence == 2
    again = run(_deliver(database, folder, cursor, trust))
    assert again.applied == () and again.skipped_replays == (1, 2)
    assert len(run(_records(database, v1))) == 1 and len(run(_records(database, v2))) == 1
    audit = run(_delivery_audit(database))[audit_before:]
    assert [e["type"] for e in audit] == [
        "activation.delivery.applied",
        "activation.delivery.applied",
        "activation.delivery.replay",
        "activation.delivery.replay",
    ]
    assert sorted(p.name for p in folder.iterdir()) == before_files  # never writes the source


def test_a_gap_stops_ingestion_until_the_missing_batch_arrives(
    database: Database, customer: Customer, trust: ActivationTrust, tmp_path: Path
) -> None:
    folder, cursor = tmp_path / "out", tmp_path / "cursor.json"
    v1, h1 = _version()
    v2, h2 = _version()
    v3, h3 = _version()
    r2 = customer.signed(TENANT, AGENT, v2, h2)
    d1 = publish(folder, customer, 1, {"a.json": customer.signed(TENANT, AGENT, v1, h1)}, None)
    staged = tmp_path / "staged"
    d2 = publish(staged, customer, 2, {"b.json": r2}, d1)
    publish(folder, customer, 3, {"c.json": customer.signed(TENANT, AGENT, v3, h3)}, d2)
    report = run(_deliver(database, folder, cursor, trust))
    assert report.applied == (1,) and report.stopped == "delivery_gap"
    assert run(_records(database, v3)) == []  # nothing after the gap
    for path in staged.iterdir():  # the missing batch arrives
        (folder / path.name).write_bytes(path.read_bytes())
    report = run(_deliver(database, folder, cursor, trust))
    assert report.applied == (2, 3) and report.stopped is None


def test_an_altered_item_rejects_the_whole_manifest(
    database: Database, customer: Customer, trust: ActivationTrust, tmp_path: Path
) -> None:
    folder, cursor = tmp_path / "out", tmp_path / "cursor.json"
    v1, h1 = _version()
    v2, h2 = _version()
    publish(
        folder,
        customer,
        1,
        {
            "a.json": customer.signed(TENANT, AGENT, v1, h1),
            "b.json": customer.signed(TENANT, AGENT, v2, h2),
        },
        None,
    )
    (folder / "b.json").write_text(customer.signed(TENANT, AGENT, v2, h1), encoding="utf-8")
    report = run(_deliver(database, folder, cursor, trust))
    assert report.applied == () and report.stopped == "item_digest_mismatch"
    assert run(_records(database, v1)) == []  # nothing from the manifest was applied
    assert not cursor.exists()
    assert run(_delivery_audit(database))[-1]["reasons"] == ["item_digest_mismatch"]


@pytest.mark.parametrize(
    "variant, reason",
    [
        ("stranger", "signature_untrusted_or_invalid"),
        ("other_tenant", "tenant_mismatch"),
        ("other_environment", "environment_mismatch"),
        ("other_channel", "channel_mismatch"),
    ],
)
def test_a_manifest_not_bound_to_this_relay_is_rejected(
    customer: Customer, trust: ActivationTrust, tmp_path: Path, variant: str, reason: str
) -> None:
    folder = tmp_path / "out"
    v1, h1 = _version()
    kwargs: dict[str, Any] = {
        "stranger": {"signer": Customer()},
        "other_tenant": {"tenant": "tenant-other"},
        "other_environment": {"environment": "production"},
        "other_channel": {"channel": "another-channel"},
    }[variant]
    publish(folder, customer, 1, {"a.json": customer.signed(TENANT, AGENT, v1, h1)}, None, **kwargs)
    batches = plan(folder, Cursor(CHANNEL, 0, None), trust=trust, tenant=TENANT, environment=DEV)
    assert [(b.verdict, b.reasons) for b in batches] == [("rejected", (reason,))]


def test_a_broken_chain_and_conflicting_sequences_are_refused(
    customer: Customer, trust: ActivationTrust, tmp_path: Path
) -> None:
    v1, h1 = _version()
    item = {"a.json": customer.signed(TENANT, AGENT, v1, h1)}
    broken = tmp_path / "broken"
    d1 = publish(broken, customer, 1, item, None)
    publish(broken, customer, 2, item, "0" * 64)  # does not chain to manifest 1
    verdicts = plan(broken, Cursor(CHANNEL, 0, None), trust=trust, tenant=TENANT, environment=DEV)
    assert [(b.verdict, b.reasons) for b in verdicts] == [
        ("apply", ()),
        ("rejected", ("chain_broken",)),
    ]
    conflict = tmp_path / "conflict"
    publish(conflict, customer, 1, item, None, file="manifest-000001-a.json")
    publish(conflict, customer, 1, {"z.json": item["a.json"]}, None, file="manifest-000001-b.json")
    verdicts = plan(conflict, Cursor(CHANNEL, 0, None), trust=trust, tenant=TENANT, environment=DEV)
    assert [b.verdict for b in verdicts] == ["replay_conflict"]  # neither is applied
    # a different manifest re-using an APPLIED sequence (cursor at 1, other digest)
    replayed = tmp_path / "replayed"
    publish(replayed, customer, 1, {"z.json": item["a.json"]}, None)
    verdicts = plan(replayed, Cursor(CHANNEL, 1, d1), trust=trust, tenant=TENANT, environment=DEV)
    assert [(b.verdict, b.reasons) for b in verdicts] == [
        ("replay_conflict", ("sequence_conflict",))
    ]


def test_a_transient_failure_retries_and_never_moves_the_cursor_early(
    database: Database, customer: Customer, trust: ActivationTrust, tmp_path: Path
) -> None:
    folder, cursor = tmp_path / "out", tmp_path / "cursor.json"
    v1, h1 = _version()
    publish(folder, customer, 1, {"a.json": customer.signed(TENANT, AGENT, v1, h1)}, None)
    calls = {"n": 0}

    async def flaky(*args: Any, **kw: Any) -> Any:
        calls["n"] += 1
        if calls["n"] == 1:
            raise ConnectionError("database restarting")
        return await relay(*args, **kw)

    async def no_sleep(_: float) -> None:
        return None

    with pytest.raises(ConnectionError):  # one attempt: fails, cursor untouched
        run(_deliver(database, folder, cursor, trust, relay_fn=flaky))
    assert not cursor.exists() and run(_records(database, v1)) == []
    calls["n"] = 0
    report = run(
        _deliver(database, folder, cursor, trust, relay_fn=flaky, attempts=3, sleep=no_sleep)
    )
    assert report.applied == (1,) and calls["n"] == 2


def test_a_lost_cursor_recovers_by_idempotent_reapplication(
    database: Database, customer: Customer, trust: ActivationTrust, tmp_path: Path
) -> None:
    folder, cursor = tmp_path / "out", tmp_path / "cursor.json"
    v1, h1 = _version()
    v2, h2 = _version()
    d1 = publish(folder, customer, 1, {"a.json": customer.signed(TENANT, AGENT, v1, h1)}, None)
    publish(folder, customer, 2, {"b.json": customer.signed(TENANT, AGENT, v2, h2)}, d1)
    assert run(_deliver(database, folder, cursor, trust)).applied == (1, 2)
    cursor.unlink()  # lost
    report = run(_deliver(database, folder, cursor, trust))
    assert report.applied == (1, 2)
    assert {o.result for o in report.outcomes} == {"duplicate"}  # nothing changed
    assert Cursor.load(cursor, CHANNEL).sequence == 2
    assert len(run(_records(database, v1))) == 1


def test_the_delivery_adapter_is_not_wired_into_the_relay_cli_or_the_service() -> None:
    import ast

    import panasa_decision_authority

    package = Path(panasa_decision_authority.__file__).parent
    for module in package.glob("*.py"):
        if module.name == "delivery.py":
            continue
        tree = ast.parse(module.read_text(encoding="utf-8"))
        imported = {n.module or "" for n in ast.walk(tree) if isinstance(n, ast.ImportFrom)}
        assert not any(m.endswith("delivery") for m in imported), module.name


class _EventuallyConsistent:
    """A ManifestStore over a directory that hides chosen items, like an object store whose
    upload of a batch is not yet complete (manifest visible, item not)."""

    def __init__(self, folder: Path, hidden: set[str]) -> None:
        from panasa_decision_authority.delivery import DirectoryStore

        self.inner = DirectoryStore(folder)
        self.hidden = hidden

    def manifests(self) -> list[str]:
        return self.inner.manifests()

    def read(self, name: str, limit: int) -> bytes | None:
        return None if name in self.hidden else self.inner.read(name, limit)


def test_an_item_not_yet_visible_leaves_the_manifest_pending(
    database: Database, customer: Customer, trust: ActivationTrust, tmp_path: Path
) -> None:
    folder, cursor = tmp_path / "out", tmp_path / "cursor.json"
    v1, h1 = _version()
    publish(folder, customer, 1, {"a.json": customer.signed(TENANT, AGENT, v1, h1)}, None)
    store = _EventuallyConsistent(folder, {"a.json"})
    report = run(_deliver(database, store, cursor, trust))  # type: ignore[arg-type]
    assert report.applied == () and report.stopped == "item_not_yet_available"
    assert not cursor.exists() and run(_records(database, v1)) == []
    assert run(_delivery_audit(database))[-1]["type"] == "activation.delivery.pending"
    store.hidden.clear()  # the upload completes
    assert run(_deliver(database, store, cursor, trust)).applied == (1,)  # type: ignore[arg-type]


def test_a_crash_before_the_cursor_is_saved_recovers_idempotently(
    database: Database,
    customer: Customer,
    trust: ActivationTrust,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    folder, cursor = tmp_path / "out", tmp_path / "cursor.json"
    v1, h1 = _version()
    publish(folder, customer, 1, {"a.json": customer.signed(TENANT, AGENT, v1, h1)}, None)

    def crash(self: Cursor, path: Path) -> None:
        raise OSError("host lost power")

    with monkeypatch.context() as patch:
        patch.setattr(Cursor, "save", crash)
        with pytest.raises(OSError):
            run(_deliver(database, folder, cursor, trust))
    assert not cursor.exists()  # the items were inserted, the cursor never moved
    assert len(run(_records(database, v1))) == 1
    report = run(_deliver(database, folder, cursor, trust))
    assert report.applied == (1,) and {o.result for o in report.outcomes} == {"duplicate"}
    assert Cursor.load(cursor, CHANNEL).sequence == 1


def test_the_directory_store_refuses_unsafe_names_and_oversized_objects(tmp_path: Path) -> None:
    from panasa_decision_authority.delivery import DirectoryStore, ItemTooLargeError

    folder = tmp_path / "store"
    folder.mkdir()
    (folder / "big.json").write_bytes(b"x" * 100)
    (tmp_path / "outside.json").write_text("{}", encoding="utf-8")
    store = DirectoryStore(folder)
    assert store.read("../outside.json", 1000) is None
    assert store.read(".hidden.json", 1000) is None
    assert store.read("missing.json", 1000) is None
    with pytest.raises(ItemTooLargeError):
        store.read("big.json", 10)
    assert store.read("big.json", 100) == b"x" * 100


def test_the_cursor_is_written_durably_and_atomically(tmp_path: Path) -> None:
    path = tmp_path / "cursor.json"
    Cursor(CHANNEL, 3, "a" * 64).save(path)
    Cursor(CHANNEL, 4, "b" * 64).save(path)
    assert Cursor.load(path, CHANNEL) == Cursor(CHANNEL, 4, "b" * 64)
    assert not path.with_suffix(".tmp").exists()
    with pytest.raises(ValueError, match="cursor_for_another_channel"):
        Cursor.load(path, "another-channel")


# --- C-1 (2026-11-11): cursor bound to tenant and environment; checkpoint cadence -------


def test_the_cursor_is_bound_to_tenant_and_environment(tmp_path: Path) -> None:
    path = tmp_path / "cursor.json"
    Cursor(CHANNEL, 5, "a" * 64, TENANT, "development").save(path)
    loaded = Cursor.load(path, CHANNEL, tenant=TENANT, environment="development")
    assert loaded == Cursor(CHANNEL, 5, "a" * 64, TENANT, "development")
    with pytest.raises(ValueError, match="cursor_for_another_tenant"):
        Cursor.load(path, CHANNEL, tenant="tenant-other", environment="development")
    with pytest.raises(ValueError, match="cursor_for_another_environment"):
        Cursor.load(path, CHANNEL, tenant=TENANT, environment="production")
    legacy = tmp_path / "legacy.json"
    Cursor(CHANNEL, 5, "a" * 64).save(legacy)  # written before the binding existed
    with pytest.raises(ValueError, match="cursor_not_bound"):
        Cursor.load(legacy, CHANNEL, tenant=TENANT, environment="development")


def test_another_tenants_cursor_stops_delivery_before_anything_is_read(
    tmp_path: Path, trust: ActivationTrust
) -> None:
    """Without the binding, tenant B's manifests 1..5 would be skipped as replays."""
    folder, cursor = tmp_path / "out", tmp_path / "cursor.json"
    folder.mkdir()
    Cursor(CHANNEL, 5, "a" * 64, "tenant-other", "development").save(cursor)

    class NoStore:
        def manifests(self) -> list[str]:
            raise AssertionError("nothing may be read with another tenant's cursor")

        def read(self, name: str, limit: int) -> bytes | None:
            raise AssertionError("nothing may be read with another tenant's cursor")

    with pytest.raises(ValueError, match="cursor_for_another_tenant"):
        run(deliver(None, TENANT, NoStore(), cursor, channel=CHANNEL, trust=trust, environment=DEV))


def test_a_delivered_cursor_records_its_tenant_and_environment(
    database: Database, customer: Customer, trust: ActivationTrust, tmp_path: Path
) -> None:
    folder, cursor = tmp_path / "out", tmp_path / "cursor.json"
    version, definition_hash = _version()
    publish(
        folder,
        customer,
        1,
        {"a.json": customer.signed(TENANT, AGENT, version, definition_hash)},
        None,
    )
    assert run(_deliver(database, folder, cursor, trust)).applied == (1,)
    stored = json.loads(cursor.read_text(encoding="utf-8"))
    assert (stored["tenant"], stored["environment"], stored["sequence"]) == (
        TENANT,
        "development",
        1,
    )


def test_checkpoint_cadence_rules() -> None:
    from datetime import timedelta

    from panasa_decision_authority.delivery import checkpoint_cadence_defects

    minutes = lambda n: timedelta(minutes=n)  # noqa: E731
    sound = {
        "publish_interval": minutes(15),
        "validity": minutes(60),
        "max_age": minutes(60),
        "delivery_latency": minutes(5),
    }
    assert checkpoint_cadence_defects(**sound) == []
    assert checkpoint_cadence_defects(**{**sound, "validity": minutes(90)}) == [
        "validity_exceeds_decision_authority_max_age"
    ]
    assert checkpoint_cadence_defects(**{**sound, "publish_interval": minutes(30)}) == [
        "no_headroom_for_one_missed_publication"
    ]
    assert checkpoint_cadence_defects(**{**sound, "delivery_latency": minutes(25)}) == [
        "no_headroom_for_one_missed_publication"
    ]
    assert checkpoint_cadence_defects(**{**sound, "max_age": timedelta(hours=25)}) == [
        "max_age_above_24h"
    ]
    assert checkpoint_cadence_defects(**{**sound, "publish_interval": timedelta(0)}) == [
        "non_positive_interval"
    ]
