"""D16F F7.1 (F71-D1, F71-D3, F71-D4; AR-1124-9): the customer revocation tool
(``deploy/local/trust/revoke_by_key.py`` + ``ledger_publish.py``) on the emulated account (moto,
or the AWS Emulator with ``AWS_TEST_BACKEND=emulator``).

Proven: cumulative, chained, signed ledger entries (customer KMS ECC key, no private key held);
heartbeat and checkpoint; idempotent re-runs; concurrent publishers never lose a revocation;
structural chain failures refused; LEDGER-FIRST revocation (a table failure leaves the ledger
evidence and a re-run repairs; a publisher failure leaves nothing reported complete); restore
reconciliation from the ledger alone, including a revocation landing during reconciliation;
refusal on missing evidence; two separate customer identities and no ambient credentials."""

import asyncio
import base64
import hashlib
import importlib.util
import json
import sys
from collections.abc import AsyncIterator, Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from panasa_providers_aws import _sdk
from panasa_providers_aws.activation_store import DynamoDbActivationWriter
from panasa_providers_aws.revocation_ledger import (
    LedgerConflictError,
    LedgerListing,
    LedgerObject,
    LedgerUnavailableError,
    object_key,
)
from tests.conftest import (
    KEY_1,
    KEY_2,
    TABLE,
    ActivationWorld,
    create_activation_table,
    make_artifact,
    record_for,
)
from tests.ledger_world import BUCKET, OWNER, REVOCATION_KEY, TENANT, LedgerWorld, make_ledger_world

pytestmark = pytest.mark.emulation

PUBLISHER_ROLE = "arn:aws:iam::111111111111:role/customer-trust-publisher"
PUBLISHER_SESSION = "arn:aws:sts::111111111111:assumed-role/customer-trust-publisher/pub-1"
WRITER_ROLE = "arn:aws:iam::111111111111:role/customer-approval-writer"
WRITER_SESSION = "arn:aws:sts::111111111111:assumed-role/customer-approval-writer/revoke-1"
REAL_TENANT = make_artifact().tenant_id


def _tool() -> Any:
    path = Path(__file__).resolve().parents[3] / "deploy/local/trust/revoke_by_key.py"
    spec = importlib.util.spec_from_file_location("panasa_revoke_by_key", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


TOOL = _tool()
LEDGER = TOOL.LEDGER


@pytest.fixture
async def lw(world: ActivationWorld) -> AsyncIterator[LedgerWorld]:
    yield await make_ledger_world(world)


def ledger_ctx(lw: LedgerWorld, *, publisher: Any = None, **kwargs: Any) -> Any:
    keys = LEDGER.RevocationKeys.from_anchor_document(lw.anchors_bytes())
    signing = LEDGER.SigningKey(lw.world.kms, lw.revocation_key_arn, REVOCATION_KEY)
    return TOOL.Ledger(
        reader=lw.reader(),
        keys=keys,
        publisher=publisher or lw.publisher(),
        signing=signing,
        **kwargs,
    )


async def _payloads(lw: LedgerWorld, tenant: str = REAL_TENANT) -> list[dict[str, Any]]:
    listing = await lw.reader().read(tenant)
    out = []
    for obj in listing.objects:
        assert obj.body is not None
        out.append(json.loads(base64.b64decode(json.loads(obj.body)["payload_b64"])))
    return out


async def _three_activations(world: ActivationWorld, table: str = TABLE) -> list[str]:
    """agent-a and agent-b signed with KEY_1, agent-c with KEY_2."""
    ids = []
    for agent, key in (("agent-a", KEY_1), ("agent-b", KEY_1), ("agent-c", KEY_2)):
        _, written = await world.activate(record_for(make_artifact(agent_id=agent), key_id=key))
        ids.append(written.activation_id)
    return ids


async def _states(world: ActivationWorld, table: str = TABLE) -> dict[str, str]:
    return {
        f.agent_id: state
        for f, state in await TOOL.table_records(world.dynamodb, table, REAL_TENANT)
    }


# --- ledger publishing ---------------------------------------------------------------------


async def test_publish_heartbeat_and_checkpoint_build_a_cumulative_signed_chain(
    lw: LedgerWorld,
) -> None:
    ledger = ledger_ctx(lw)
    first = await TOOL.publish_command(
        ledger, REAL_TENANT, "publish-keys", key_ids=[KEY_1], execute=True
    )
    assert first.status == "published" and first.sequences_written == [1]
    beat = await TOOL.publish_command(ledger, REAL_TENANT, "heartbeat", execute=True)
    mark = await TOOL.publish_command(ledger, REAL_TENANT, "checkpoint", execute=True)
    assert (beat.sequences_written, mark.sequences_written) == ([2], [3])
    p1, p2, p3 = await _payloads(lw)
    assert p1["format"] == "panasa.trust-revocations/v2" and p1["previous_sha256"] is None
    assert [p["checkpoint"] for p in (p1, p2, p3)] == [True, False, True]
    assert p1["revoked_key_ids"] == p2["revoked_key_ids"] == p3["revoked_key_ids"] == [KEY_1]
    assert p2["revoked_activation_ids"] == []
    payload1 = base64.b64decode(json.loads((await lw.reader().read(REAL_TENANT)).objects[0].body)[
        "payload_b64"])  # fmt: skip
    assert p2["previous_sha256"] == hashlib.sha256(payload1).hexdigest()
    issued = datetime.strptime(p2["issued_at"], "%Y-%m-%dT%H:%M:%SZ")
    expires = datetime.strptime(p2["expires_at"], "%Y-%m-%dT%H:%M:%SZ")
    assert expires - issued == timedelta(hours=24)
    assert set(json.loads((await lw.reader().read(REAL_TENANT)).objects[0].body)) == {
        "payload_b64", "key_id", "algorithm", "signature_b64"
    }  # fmt: skip
    state = await ledger.state(REAL_TENANT)
    assert (state.high_water, state.last_checkpoint) == (3, 3)


async def test_checkpoints_are_published_at_least_every_interval(lw: LedgerWorld) -> None:
    ledger = ledger_ctx(lw, checkpoint_interval=3)
    await TOOL.publish_command(ledger, REAL_TENANT, "publish-keys", key_ids=[KEY_1], execute=True)
    for _ in range(6):
        await TOOL.publish_command(ledger, REAL_TENANT, "heartbeat", execute=True)
    flags = [p["checkpoint"] for p in await _payloads(lw)]
    assert [i + 1 for i, flag in enumerate(flags) if flag] == [1, 4, 7]


async def test_re_running_publishes_nothing_new_and_a_dry_run_writes_nothing(
    lw: LedgerWorld,
) -> None:
    ledger = ledger_ctx(lw)
    dry = await TOOL.publish_command(
        ledger, REAL_TENANT, "publish-keys", key_ids=[KEY_1], execute=False
    )
    assert dry.status == "listed" and (await lw.reader().list(REAL_TENANT)).objects == ()
    await TOOL.publish_command(ledger, REAL_TENANT, "publish-keys", key_ids=[KEY_1], execute=True)
    again = await TOOL.publish_command(
        ledger, REAL_TENANT, "publish-keys", key_ids=[KEY_1], execute=True
    )
    assert again.sequences_written == [] and len(await _payloads(lw)) == 1


async def test_a_heartbeat_on_an_empty_ledger_is_refused(lw: LedgerWorld) -> None:
    with pytest.raises(LEDGER.LedgerEvidenceError, match="ledger_empty"):
        await TOOL.publish_command(ledger_ctx(lw), REAL_TENANT, "heartbeat", execute=True)


class _RacingPublisher:
    """Before its first write, another publisher (the competitor) wins the next sequence."""

    def __init__(self, inner: Any, competitor: Callable[[], Any]) -> None:
        self.inner, self.competitor, self.raced = inner, competitor, False

    async def publish(self, tenant: str, sequence: int, body: bytes) -> None:
        if not self.raced:
            self.raced = True
            await self.competitor()
        await self.inner.publish(tenant, sequence, body)


async def test_concurrent_publishers_never_lose_a_revocation(lw: LedgerWorld) -> None:
    competitor = ledger_ctx(lw)

    async def other() -> None:
        await competitor.publish(REAL_TENANT, add_key_ids=[KEY_2])

    ledger = ledger_ctx(lw, publisher=_RacingPublisher(lw.publisher(), other))
    outcome = await ledger.publish(REAL_TENANT, add_key_ids=[KEY_1])
    assert outcome.conflicts == 1 and outcome.written_sequence == 2
    state = await ledger.state(REAL_TENANT)
    assert state.revoked_key_ids == {KEY_1, KEY_2} and state.high_water == 2


async def test_two_publishers_racing_in_parallel_keep_both_revocations(lw: LedgerWorld) -> None:
    a, b = ledger_ctx(lw), ledger_ctx(lw)
    await asyncio.gather(
        a.publish(REAL_TENANT, add_key_ids=[KEY_1]), b.publish(REAL_TENANT, add_key_ids=[KEY_2])
    )
    state = await a.state(REAL_TENANT)
    assert {KEY_1, KEY_2} <= state.revoked_key_ids
    assert all(o.version_count == 1 for o in (await lw.reader().list(REAL_TENANT)).objects)


class _AlwaysConflicts:
    async def publish(self, tenant: str, sequence: int, body: bytes) -> None:
        raise LedgerConflictError()


async def test_unbounded_contention_is_refused(lw: LedgerWorld) -> None:
    with pytest.raises(LEDGER.LedgerEvidenceError, match="ledger_publish_contended"):
        await ledger_ctx(lw, publisher=_AlwaysConflicts()).publish(REAL_TENANT, add_key_ids=[KEY_1])


async def test_a_signing_key_that_is_not_a_revocation_anchor_is_refused(lw: LedgerWorld) -> None:
    ledger = ledger_ctx(lw)
    ledger.signing = LEDGER.SigningKey(lw.world.kms, lw.revocation_key_arn, "not-an-anchor")
    with pytest.raises(LEDGER.LedgerEvidenceError, match="signing_key_not_a_revocation_anchor"):
        await ledger.publish(REAL_TENANT, add_key_ids=[KEY_1])


# --- chain verification (fail closed) ------------------------------------------------------


async def _signed(lw: LedgerWorld, payload: dict[str, Any]) -> bytes:
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    signing = LEDGER.SigningKey(lw.world.kms, lw.revocation_key_arn, REVOCATION_KEY)
    body: bytes = await LEDGER.sign_envelope(signing, raw)
    return body


def _payload(sequence: int, previous: bytes | None, **overrides: Any) -> dict[str, Any]:
    now = datetime.now(UTC)
    data: dict[str, Any] = {
        "format": "panasa.trust-revocations/v2",
        "tenant_id": TENANT,
        "sequence": sequence,
        "previous_sha256": None if previous is None else _payload_sha(previous),
        "checkpoint": sequence == 1,
        "issued_at": LEDGER.utc_text(now),
        "expires_at": LEDGER.utc_text(now + timedelta(hours=1)),
        "revoked_key_ids": [KEY_1],
        "revoked_activation_ids": [],
    }
    data.update(overrides)
    return data


def _payload_sha(body: bytes) -> str:
    return hashlib.sha256(base64.b64decode(json.loads(body)["payload_b64"])).hexdigest()


def _listing(bodies: dict[int, bytes], **extra: Any) -> LedgerListing:
    objects = [
        LedgerObject(object_key(TENANT, s), s, 1, False, "v", body) for s, body in bodies.items()
    ]
    objects += extra.get("objects", [])
    return LedgerListing(tuple(objects), extra.get("complete", True))


async def test_chain_failures_are_refused(lw: LedgerWorld) -> None:
    keys = LEDGER.RevocationKeys.from_anchor_document(lw.anchors_bytes())
    one = await _signed(lw, _payload(1, None))
    two = await _signed(lw, _payload(2, one))
    assert LEDGER.verify_chain(TENANT, _listing({1: one, 2: two}), keys).high_water == 2
    three = await _signed(lw, _payload(3, two))
    cases: list[tuple[LedgerListing, str]] = [
        (_listing({1: one, 3: three}), "ledger_entry_missing"),
        (_listing({1: one, 2: two}, complete=False), "ledger_listing_incomplete"),
        (
            _listing({1: one}, objects=[LedgerObject("revocations/tenant-a/x", None, 1, False)]),
            "ledger_unexpected_key",
        ),
        (
            _listing({1: one}, objects=[LedgerObject(object_key(TENANT, 2), 2, 2, False)]),
            "ledger_entry_replaced",
        ),
        (
            _listing({1: one}, objects=[LedgerObject(object_key(TENANT, 2), 2, 1, True)]),
            "ledger_delete_marker",
        ),
        (
            _listing({1: one, 2: await _signed(lw, _payload(2, one, revoked_key_ids=[]))}),
            "ledger_not_cumulative",
        ),
        (
            _listing({1: one, 2: await _signed(lw, _payload(2, two))}),
            "ledger_chain_broken",
        ),
        (
            _listing({1: one, 2: await _signed(lw, _payload(2, one, tenant_id="tenant-b"))}),
            "entry_tenant_or_format_mismatch",
        ),
        (
            _listing({1: await _signed(lw, _payload(1, None, checkpoint=False))}),
            "ledger_no_checkpoint",
        ),
        (_listing({1: one.replace(b'"key_id"', b'"key_id_"')}), "entry_malformed"),
    ]
    forged = json.loads(one)
    forged["payload_b64"] = base64.b64encode(
        json.dumps(_payload(1, None, revoked_key_ids=[])).encode()
    ).decode()
    cases.append((_listing({1: json.dumps(forged).encode()}), "entry_signature_invalid"))
    for listing, reason in cases:
        with pytest.raises(LEDGER.LedgerEvidenceError) as refused:
            LEDGER.verify_chain(TENANT, listing, keys)
        assert refused.value.reason == reason


async def test_a_replaced_entry_in_the_bucket_refuses_publication(lw: LedgerWorld) -> None:
    ledger = ledger_ctx(lw)
    await ledger.publish(REAL_TENANT, add_key_ids=[KEY_1])
    lw.s3.put_object(Bucket=BUCKET, Key=object_key(REAL_TENANT, 1), Body=b"{}")  # replacement
    with pytest.raises(LEDGER.LedgerEvidenceError, match="ledger_entry_replaced"):
        await ledger.publish(REAL_TENANT, add_key_ids=[KEY_2])


# --- ledger-first revocation ---------------------------------------------------------------


class _FailingWriter:
    async def revoke(self, *args: Any, **kwargs: Any) -> Any:
        raise ConnectionError("table down")


async def test_by_key_is_ledger_first_and_a_re_run_repairs_the_table(lw: LedgerWorld) -> None:
    world = lw.world
    await _three_activations(world)
    ledger = ledger_ctx(lw)
    broken = await TOOL.revoke_command(
        ledger, _FailingWriter(), world.dynamodb, TABLE, REAL_TENANT,
        key_ids=[KEY_1], reason_code="key_compromised", execute=True,
    )  # fmt: skip
    assert broken.status == "table_incomplete" and broken.sequences_written == [1]
    assert (await ledger.state(REAL_TENANT)).revoked_key_ids == {KEY_1}  # evidence exists
    assert (await _states(world))["agent-a"] == "ACTIVE"  # the table step did not happen

    audit = TOOL.EvidenceAudit()
    writer = DynamoDbActivationWriter(world.dynamodb, TABLE, world.verifier(), audit,
                                      principal_id="customer-revocation-tool")  # fmt: skip
    repaired = await TOOL.revoke_command(
        ledger, writer, world.dynamodb, TABLE, REAL_TENANT,
        key_ids=[KEY_1], reason_code="key_compromised", execute=True,
    )  # fmt: skip
    assert repaired.status == "complete" and repaired.sequences_written == []  # no new entry
    assert await _states(world) == {"agent-a": "REVOKED", "agent-b": "REVOKED",
                                    "agent-c": "ACTIVE"}  # fmt: skip
    assert len(audit.events) == 2
    third = await TOOL.revoke_command(
        ledger, writer, world.dynamodb, TABLE, REAL_TENANT,
        key_ids=[KEY_1], reason_code="key_compromised", execute=True,
    )  # fmt: skip
    assert third.status == "complete"
    assert {r["result"] for r in third.records} == {"already_revoked"}


async def test_a_table_read_failure_after_the_ledger_is_reported_incomplete(
    lw: LedgerWorld,
) -> None:
    class _Down:
        def scan(self, **kwargs: Any) -> Any:
            raise ConnectionError("down")

    report = await TOOL.revoke_command(
        ledger_ctx(lw), _FailingWriter(), _Down(), TABLE, REAL_TENANT,
        key_ids=[KEY_1], reason_code="key_compromised", execute=True,
    )  # fmt: skip
    assert report.status == "table_incomplete" and report.exit_code == 1
    assert report.table_error == "ConnectionError" and report.sequences_written == [1]


class _DeniedPublisher:
    async def publish(self, tenant: str, sequence: int, body: bytes) -> None:
        raise LedgerUnavailableError("denied")


async def test_a_publisher_failure_leaves_the_table_untouched_and_nothing_complete(
    lw: LedgerWorld,
) -> None:
    world = lw.world
    await _three_activations(world)
    with pytest.raises(LEDGER.LedgerEvidenceError, match="ledger_unavailable:denied"):
        await TOOL.revoke_command(
            ledger_ctx(lw, publisher=_DeniedPublisher()), world.writer(), world.dynamodb,
            TABLE, REAL_TENANT, key_ids=[KEY_1], reason_code="key_compromised", execute=True,
        )  # fmt: skip
    assert set((await _states(world)).values()) == {"ACTIVE"}


async def test_revoke_activation_publishes_the_id_then_revokes_the_record(
    lw: LedgerWorld,
) -> None:
    world = lw.world
    ids = await _three_activations(world)
    ledger = ledger_ctx(lw)
    dry = await TOOL.revoke_command(
        ledger, world.writer(), world.dynamodb, TABLE, REAL_TENANT,
        activation_ids=[ids[2]], reason_code="record_revoked", execute=False,
    )  # fmt: skip
    assert [r["action"] for r in dry.records] == ["would_revoke"]
    assert (await lw.reader().list(REAL_TENANT)).objects == ()
    done = await TOOL.revoke_command(
        ledger, world.writer(), world.dynamodb, TABLE, REAL_TENANT,
        activation_ids=[ids[2]], reason_code="record_revoked", execute=True,
    )  # fmt: skip
    assert done.status == "complete" and [r["result"] for r in done.records] == ["revoked"]
    assert (await ledger.state(REAL_TENANT)).revoked_activation_ids == {ids[2]}
    assert (await _states(world))["agent-c"] == "REVOKED"
    with pytest.raises(LEDGER.LedgerEvidenceError, match="activation_id_invalid"):
        await TOOL.revoke_command(
            ledger, world.writer(), world.dynamodb, TABLE, REAL_TENANT,
            activation_ids=["not-a-digest"], reason_code="record_revoked", execute=True,
        )  # fmt: skip


# --- restore reconciliation from the ledger alone ------------------------------------------


async def _restored_backup(world: ActivationWorld) -> str:
    """A point-in-time restore taken BEFORE any revocation: every record ACTIVE."""
    restored = "customer-activations-restored"
    create_activation_table(
        world.dynamodb, restored, fresh_client=lambda: _sdk.client("dynamodb", world.settings)
    )
    for item in world.dynamodb.scan(TableName=TABLE, ConsistentRead=True)["Items"]:
        world.dynamodb.put_item(TableName=restored, Item=item)
    return restored


def _restored_writer(world: ActivationWorld, table: str) -> Any:
    return DynamoDbActivationWriter(world.dynamodb, table, world.verifier(), TOOL.EvidenceAudit(),
                                    principal_id="customer-revocation-tool")  # fmt: skip


async def test_restore_reconciliation_needs_only_the_ledger(lw: LedgerWorld) -> None:
    world = lw.world
    ids = await _three_activations(world)
    restored = await _restored_backup(world)
    ledger = ledger_ctx(lw)
    await TOOL.revoke_command(
        ledger, world.writer(), world.dynamodb, TABLE, REAL_TENANT,
        key_ids=[KEY_1], reason_code="key_compromised", execute=True,
    )  # fmt: skip
    world.dynamodb.delete_table(TableName=TABLE)  # the original table is permanently gone
    dry = await TOOL.reconcile_restore(
        ledger, _restored_writer(world, restored), world.dynamodb, restored, REAL_TENANT,
        reason_code="restore_reconciled", execute=False,
    )  # fmt: skip
    assert dry.status == "listed" and {r["activation_id"] for r in dry.records} == set(ids[:2])
    report = await TOOL.reconcile_restore(
        ledger, _restored_writer(world, restored), world.dynamodb, restored, REAL_TENANT,
        reason_code="restore_reconciled", execute=True,
    )  # fmt: skip
    assert report.status == "ready_to_redirect" and report.exit_code == 0
    assert await _states(world, restored) == {"agent-a": "REVOKED", "agent-b": "REVOKED",
                                              "agent-c": "ACTIVE"}  # fmt: skip


async def test_a_revocation_landing_during_reconciliation_is_picked_up(lw: LedgerWorld) -> None:
    world = lw.world
    ids = await _three_activations(world)
    restored = await _restored_backup(world)
    ledger = ledger_ctx(lw)
    await ledger.publish(REAL_TENANT, add_key_ids=[KEY_1])
    inner = _restored_writer(world, restored)
    landed: list[int] = []

    class _Interleaved:
        async def revoke(self, *args: Any, **kwargs: Any) -> Any:
            if not landed:  # another operator revokes agent-c's record mid-reconciliation
                landed.append(1)
                await ledger_ctx(lw).publish(REAL_TENANT, add_activation_ids=[ids[2]])
            return await inner.revoke(*args, **kwargs)

    report = await TOOL.reconcile_restore(
        ledger, _Interleaved(), world.dynamodb, restored, REAL_TENANT,
        reason_code="restore_reconciled", execute=True,
    )  # fmt: skip
    assert report.status == "ready_to_redirect" and report.rounds >= 2
    assert set((await _states(world, restored)).values()) == {"REVOKED"}
    assert report.sequences_observed[0] == 1 and report.sequences_observed[-1] == 2


async def test_restore_refuses_without_verifiable_ledger_evidence(lw: LedgerWorld) -> None:
    world = lw.world
    await _three_activations(world)
    restored = await _restored_backup(world)
    writer = _restored_writer(world, restored)
    with pytest.raises(LEDGER.LedgerEvidenceError, match="ledger_empty"):
        await TOOL.reconcile_restore(ledger_ctx(lw), writer, world.dynamodb, restored,
                                     REAL_TENANT, reason_code="restore_reconciled",
                                     execute=True)  # fmt: skip
    await ledger_ctx(lw).publish(REAL_TENANT, add_key_ids=[KEY_1])
    lw.s3.delete_object(Bucket=BUCKET, Key=object_key(REAL_TENANT, 1))  # a delete marker
    with pytest.raises(LEDGER.LedgerEvidenceError, match="ledger_delete_marker"):
        await TOOL.reconcile_restore(ledger_ctx(lw), writer, world.dynamodb, restored,
                                     REAL_TENANT, reason_code="restore_reconciled",
                                     execute=True)  # fmt: skip
    assert set((await _states(world, restored)).values()) == {"ACTIVE"}  # nothing done


# --- identities and the CLI ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("caller", "ok"),
    [
        (WRITER_SESSION, True),
        ("arn:aws:sts::111111111111:assumed-role/panasa-factory/x", False),
        ("arn:aws:sts::222222222222:assumed-role/customer-approval-writer/x", False),
        ("arn:aws:iam::111111111111:user/customer-approval-writer", False),
        ("arn:aws:sts::111111111111:assumed-role/customer-approval-writer-2/x", False),
    ],
)
def test_only_the_approval_writer_identity_may_write_the_table(caller: str, ok: bool) -> None:
    if ok:
        TOOL.check_identity(caller, WRITER_ROLE)
        return
    with pytest.raises(TOOL.ToolRefusedError, match="caller_not_the_approval_writer"):
        TOOL.check_identity(caller, WRITER_ROLE)


@pytest.mark.parametrize(
    "caller",
    [
        WRITER_SESSION,
        "arn:aws:sts::111111111111:assumed-role/panasa-runtime-tenant-a/task",
        "arn:aws:sts::111111111111:assumed-role/panasa-factory/x",
    ],
)
def test_only_the_trust_publisher_may_publish(caller: str) -> None:
    TOOL.check_identity(PUBLISHER_SESSION, PUBLISHER_ROLE, role="trust_publisher")
    with pytest.raises(TOOL.ToolRefusedError, match="caller_not_the_trust_publisher"):
        TOOL.check_identity(caller, PUBLISHER_ROLE, role="trust_publisher")


def test_the_two_roles_must_differ() -> None:
    with pytest.raises(TOOL.ToolRefusedError, match="publisher_and_writer_must_differ"):
        TOOL.check_separate_roles(WRITER_ROLE, WRITER_ROLE)


@pytest.mark.parametrize(
    "name", ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_PROFILE"]
)
def test_ambient_credentials_are_refused(name: str) -> None:
    with pytest.raises(TOOL.ToolRefusedError, match="ambient_credentials_present"):
        TOOL.check_environment({name: "x"})


def _separated_anchors(lw: LedgerWorld, directory: Path) -> str:
    """F71-D2: the anchor file with separate activation and revocation usage."""
    path = directory / "anchors-separated.json"
    if not path.exists():
        path.write_bytes(lw.anchors_bytes())
    return str(path)


def test_combined_usage_anchors_are_refused_by_the_tool() -> None:
    import json as _json

    document = {
        "anchors": [{"key_id": "k", "algorithm": "ECDSA_P256_SHA256", "public_key_pem": "x"}]
    }
    with pytest.raises(LEDGER.LedgerEvidenceError, match="anchors_usage_not_separated"):
        LEDGER.RevocationKeys.from_anchor_document(_json.dumps(document).encode())


def _argv(lw: LedgerWorld, command: str, evidence: Path, anchors: str, *extra: str) -> list[str]:
    argv = [
        command, "--region", "eu-west-2", "--tenant", REAL_TENANT, "--anchors-file", anchors,
        "--evidence-dir", str(evidence), "--ledger-bucket", BUCKET,
        "--ledger-bucket-owner", OWNER, "--ledger-kms-key-arn", str(lw.location.kms_key_arn),
        "--publisher-profile", "trust-publisher", "--expected-publisher-role", PUBLISHER_ROLE,
    ]  # fmt: skip
    if command != "reconcile-restore":
        argv += ["--revocation-kms-key-arn", lw.revocation_key_arn,
                 "--revocation-key-id", REVOCATION_KEY]  # fmt: skip
    if command in TOOL.TABLE_COMMANDS:
        argv += ["--writer-profile", "approval-writer", "--expected-writer-role", WRITER_ROLE]
    return argv + list(extra)


def _evidence_text(directory: Path, command: str) -> str:
    (path,) = directory.glob(f"revocation-{command}-*.json")
    return path.read_text("utf-8")


class _Sts:
    def __init__(self, arn: str) -> None:
        self.arn = arn

    def get_caller_identity(self) -> dict[str, str]:
        return {"Arn": self.arn}


def _profiles(
    monkeypatch: pytest.MonkeyPatch, lw: LedgerWorld, sessions: dict[str, str]
) -> list[tuple[str, str]]:
    calls: list[tuple[str, str]] = []
    clients = {"s3": lw.s3, "kms": lw.world.kms, "dynamodb": lw.world.dynamodb}

    def client_for(service: str, profile: str, region: str) -> Any:
        calls.append((service, profile))
        return _Sts(sessions[profile]) if service == "sts" else clients[service]

    monkeypatch.setattr(_sdk, "f6_acceptance_client_for_profile", client_for)
    return calls


async def test_the_cli_runs_by_key_end_to_end_and_writes_evidence(
    lw: LedgerWorld, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    world = lw.world
    await _three_activations(world)
    anchors = _separated_anchors(lw, tmp_path)
    calls = _profiles(
        monkeypatch, lw, {"trust-publisher": PUBLISHER_SESSION, "approval-writer": WRITER_SESSION}
    )
    argv = _argv(lw, "by-key", tmp_path, anchors, "--table", TABLE, "--key-id", KEY_1, "--execute")
    code = await asyncio.to_thread(TOOL.main, argv, {})
    assert code == 0
    text = await asyncio.to_thread(_evidence_text, tmp_path, "by-key")
    evidence = json.loads(text)
    assert evidence["status"] == "complete" and evidence["ledger_sequences_written"] == [1]
    assert evidence["publisher_caller_arn"] == PUBLISHER_SESSION
    assert evidence["writer_caller_arn"] == WRITER_SESSION
    assert len(evidence["audit_events"]) == 2 and len(evidence["records"]) == 2
    assert ("dynamodb", "approval-writer") in calls and ("s3", "trust-publisher") in calls
    assert ("kms", "trust-publisher") in calls and ("dynamodb", "trust-publisher") not in calls
    assert "signature_b64" not in text  # no signature material printed


async def test_the_cli_refuses_a_wrong_identity_and_records_it(
    lw: LedgerWorld, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _profiles(
        monkeypatch,
        lw,
        {
            "trust-publisher": "arn:aws:sts::111111111111:assumed-role/panasa-factory/x",
            "approval-writer": WRITER_SESSION,
        },
    )
    argv = _argv(lw, "publish-keys", tmp_path, _separated_anchors(lw, tmp_path), "--key-id", KEY_1,
                 "--execute")  # fmt: skip
    assert await asyncio.to_thread(TOOL.main, argv, {}) == 2
    text = await asyncio.to_thread(_evidence_text, tmp_path, "publish-keys")
    assert json.loads(text)["refused"] == "caller_not_the_trust_publisher"
    assert (await lw.reader().list(REAL_TENANT)).objects == ()


async def test_the_cli_refuses_reconciliation_without_ledger_evidence(
    lw: LedgerWorld, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    world = lw.world
    await _three_activations(world)
    restored = await _restored_backup(world)
    _profiles(
        monkeypatch, lw, {"trust-publisher": PUBLISHER_SESSION, "approval-writer": WRITER_SESSION}
    )
    argv = _argv(lw, "reconcile-restore", tmp_path, _separated_anchors(lw, tmp_path),
                 "--restored-table", restored, "--execute")  # fmt: skip
    assert await asyncio.to_thread(TOOL.main, argv, {}) == 2
    evidence = json.loads(await asyncio.to_thread(_evidence_text, tmp_path, "reconcile-restore"))
    assert evidence["refused"] == "ledger_empty" and evidence["status"] == "refused"


def test_the_cli_refuses_before_any_aws_call_with_ambient_credentials(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    called: list[str] = []
    monkeypatch.setattr(_sdk, "f6_acceptance_client_for_profile", lambda *a: called.append("x"))
    code = TOOL.main(
        [
            "by-key", "--region", "eu-west-2", "--tenant", "t", "--anchors-file", "a.json",
            "--evidence-dir", str(tmp_path), "--ledger-bucket", BUCKET,
            "--ledger-bucket-owner", OWNER, "--ledger-kms-key-arn", "k",
            "--publisher-profile", "p", "--expected-publisher-role", PUBLISHER_ROLE,
            "--revocation-kms-key-arn", "r", "--revocation-key-id", "rk",
            "--writer-profile", "w", "--expected-writer-role", WRITER_ROLE,
            "--table", "x", "--key-id", "k",
        ],
        {"AWS_ACCESS_KEY_ID": "x"},
    )  # fmt: skip
    assert code == 2 and called == []
    assert "ambient_credentials_present" in capsys.readouterr().err
    assert list(tmp_path.glob("revocation-by-key-*.json"))  # evidence even for a refusal


def test_the_evidence_file_records_the_run(tmp_path: Path) -> None:
    path = TOOL.write_evidence(
        tmp_path,
        {"command": "by-key", "records": [{"result": "revoked"}], "caller_arn": WRITER_SESSION},
    )
    data = json.loads(path.read_text("utf-8"))
    assert data["caller_arn"] == WRITER_SESSION and data["records"][0]["result"] == "revoked"
