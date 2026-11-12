"""C-1 operational failure tests (D16-C, 2026-11-12): what the delivery adapter and readiness
do when the customer's mirror, the relay host or the clocks misbehave. Planning is pure
(``delivery.plan`` over a directory, the read-only mirror of C1-D1); readiness is the Decision
Authority's own ``assess``. No database, no customer system, no persistent environment."""

import json
from datetime import timedelta
from pathlib import Path

import pytest

from panasa_decision_authority.activation_trust import ActivationTrust
from panasa_decision_authority.delivery import (
    Cursor,
    DirectoryStore,
    ItemTooLargeError,
    deliver,
    plan,
)
from panasa_decision_authority.relay import MAX_CHECKPOINT_LENGTH
from panasa_decision_authority.revocation_readiness import ReadinessState, assess
from tests.test_c1_checkpoint_delivery import PROD, T0, Approval
from tests.test_c1_checkpoint_delivery import TENANT as C1_TENANT
from tests.test_delivery import CHANNEL, DEV, TENANT, publish
from tests.world import Customer

MINUTE = timedelta(minutes=1)


@pytest.fixture
def customer() -> Customer:
    return Customer()


@pytest.fixture
def trust(customer: Customer, tmp_path: Path) -> ActivationTrust:
    path = tmp_path / "trust.json"
    path.write_text(json.dumps(customer.trust_document()), encoding="utf-8")
    return ActivationTrust.from_file(path)


def verdicts(folder: Path, cursor: Cursor, trust: ActivationTrust) -> list[tuple[int, str]]:
    return [
        (b.manifest.sequence if b.manifest else 0, b.verdict)
        for b in plan(folder, cursor, trust=trust, tenant=TENANT, environment=DEV)
    ]


def start() -> Cursor:
    return Cursor(CHANNEL, 0, None, TENANT, "development")


# --- the customer mirror -------------------------------------------------------------------


def test_a_stalled_mirror_sync_makes_the_batch_pending_and_it_completes_later(
    customer: Customer, trust: ActivationTrust, tmp_path: Path
) -> None:
    folder = tmp_path / "mirror"
    publish(folder, customer, 1, {"a.json": "item-a", "b.json": "item-b"}, None)
    (folder / "b.json").unlink()  # the sync copied the manifest, not yet every item
    assert verdicts(folder, start(), trust) == [(1, "pending")]
    (folder / "b.json").write_text("item-b", encoding="utf-8")  # the next sync completes
    assert verdicts(folder, start(), trust) == [(1, "apply")]


def test_a_partially_uploaded_item_rejects_the_whole_batch(
    customer: Customer, trust: ActivationTrust, tmp_path: Path
) -> None:
    folder = tmp_path / "mirror"
    publish(folder, customer, 1, {"a.json": "item-a-complete"}, None)
    (folder / "a.json").write_text("item-a-comp", encoding="utf-8")  # truncated copy
    [batch] = plan(folder, start(), trust=trust, tenant=TENANT, environment=DEV)
    assert (batch.verdict, batch.reasons) == ("rejected", ("item_digest_mismatch",))
    assert batch.contents == ()  # nothing from it is applied


def test_an_oversized_item_is_never_read_into_memory(tmp_path: Path) -> None:
    folder = tmp_path / "mirror"
    folder.mkdir()
    (folder / "huge.json").write_bytes(b"x" * (MAX_CHECKPOINT_LENGTH + 1))
    with pytest.raises(ItemTooLargeError):
        DirectoryStore(folder).read("huge.json", MAX_CHECKPOINT_LENGTH)


def test_a_relay_outage_backlog_is_applied_in_order_in_one_run(
    customer: Customer, trust: ActivationTrust, tmp_path: Path
) -> None:
    folder, previous = tmp_path / "mirror", None
    for sequence in range(1, 9):  # 8 publications accumulated while the relay was down
        previous = publish(
            folder, customer, sequence, {f"i{sequence}.json": f"x{sequence}"}, previous
        )
    assert verdicts(folder, start(), trust) == [(s, "apply") for s in range(1, 9)]


def test_a_missing_batch_in_the_backlog_stops_at_the_gap(
    customer: Customer, trust: ActivationTrust, tmp_path: Path
) -> None:
    folder, previous = tmp_path / "mirror", None
    for sequence in range(1, 6):
        previous = publish(
            folder, customer, sequence, {f"i{sequence}.json": f"x{sequence}"}, previous
        )
    (folder / "manifest-000003.json").unlink()  # lost by the transport
    assert verdicts(folder, start(), trust) == [(1, "apply"), (2, "apply"), (4, "gap")]


def test_a_duplicated_manifest_copy_is_not_a_conflict(
    customer: Customer, trust: ActivationTrust, tmp_path: Path
) -> None:
    folder = tmp_path / "mirror"
    publish(folder, customer, 1, {"a.json": "item-a"}, None)
    (folder / "manifest-000001-copy.json").write_bytes(
        (folder / "manifest-000001.json").read_bytes()
    )
    result = verdicts(folder, start(), trust)
    assert (1, "apply") in result and all(v != "replay_conflict" for _, v in result)


def test_a_batch_signed_with_a_revoked_key_is_rejected(
    customer: Customer, trust: ActivationTrust, tmp_path: Path
) -> None:
    folder = tmp_path / "mirror"

    class Revoked:
        kid, key = customer.revoked_kid, customer.revoked_key

    publish(folder, customer, 1, {"a.json": "item-a"}, None, signer=Revoked())  # type: ignore[arg-type]
    [batch] = plan(folder, start(), trust=trust, tenant=TENANT, environment=DEV)
    assert (batch.verdict, batch.reasons) == ("rejected", ("signature_untrusted_or_invalid",))


# --- the relay host --------------------------------------------------------------------------


def test_a_corrupted_cursor_stops_delivery_before_anything_is_read(
    trust: ActivationTrust, tmp_path: Path
) -> None:
    """A torn or corrupted cursor (disk fault) fails closed. Recovery: delete it; every batch
    is then re-applied idempotently with the chain re-verified."""
    cursor = tmp_path / "cursor.json"
    cursor.write_text('{"channel": "approvals-primary", "sequ', encoding="utf-8")

    class NoStore:
        def manifests(self) -> list[str]:
            raise AssertionError("nothing may be read with a corrupted cursor")

        def read(self, name: str, limit: int) -> bytes | None:
            raise AssertionError("nothing may be read with a corrupted cursor")

    import asyncio

    with pytest.raises(ValueError):
        asyncio.run(
            deliver(None, TENANT, NoStore(), cursor, channel=CHANNEL, trust=trust, environment=DEV)
        )


def test_after_a_lost_cursor_every_batch_is_planned_again_from_the_start(
    customer: Customer, trust: ActivationTrust, tmp_path: Path
) -> None:
    folder, previous = tmp_path / "mirror", None
    for sequence in range(1, 4):
        previous = publish(
            folder, customer, sequence, {f"i{sequence}.json": f"x{sequence}"}, previous
        )
    applied = Cursor(CHANNEL, 3, previous, TENANT, "development")
    assert verdicts(folder, applied, trust) == [(1, "replay"), (2, "replay"), (3, "replay")]
    assert verdicts(folder, start(), trust) == [(1, "apply"), (2, "apply"), (3, "apply")]


# --- clocks and keys ------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("ahead", "state"),
    [
        (timedelta(minutes=4), ReadinessState.READY),  # within the 5-minute skew
        (timedelta(minutes=6), ReadinessState.STALE),  # beyond it: never trusted early
    ],
)
def test_a_customer_clock_running_ahead(
    tmp_path: Path, ahead: timedelta, state: ReadinessState
) -> None:
    approval = Approval()
    trust = approval.trust(tmp_path)
    checkpoint = approval.checkpoint(1, T0 + ahead, [])
    assert (
        assess(trust, [checkpoint], [], tenant=C1_TENANT, environment=PROD, now=T0).state is state
    )


def _anchor_file(path: Path, *keys: Approval) -> ActivationTrust:
    entries = []
    for key in keys:
        folder = path.parent / f"k-{key.kid}"
        folder.mkdir(exist_ok=True)
        key.trust(folder)
        entries += json.loads((folder / "activation-trust.json").read_text())["anchors"]
    path.write_text(json.dumps({"anchors": entries}), encoding="utf-8")
    return ActivationTrust.from_file(path)


def test_an_approval_key_rotation_mid_cadence_never_lapses(tmp_path: Path) -> None:
    old, new = Approval(), Approval()
    new.kid = "approval-p256-next"
    overlap = _anchor_file(tmp_path / "overlap.json", old, new)
    published = [
        (i, (old if i < 3 else new).checkpoint(i + 1, T0 + i * 15 * MINUTE, []))
        for i in range(6)  # publications 0-2 signed by key A, 3-5 by key B
    ]
    for minute in range(5, 120):
        now = T0 + minute * MINUTE
        visible = [c for i, c in published if T0 + i * 15 * MINUTE + 5 * MINUTE <= now]
        state = assess(overlap, visible, [], tenant=C1_TENANT, environment=PROD, now=now).state
        assert state is ReadinessState.READY, minute
    # after the overlap key A is dropped: the newest checkpoint (key B) still counts
    only_new = _anchor_file(tmp_path / "new.json", new)
    stored = [c for _, c in published]
    result = assess(only_new, stored, [], tenant=C1_TENANT, environment=PROD, now=T0 + 90 * MINUTE)
    assert result.state is ReadinessState.READY and result.ignored_checkpoints == 3
