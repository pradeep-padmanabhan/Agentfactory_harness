"""G-O1: the run-tree spend ledger and its use by the gateway (LOCAL_MOCK, no network)."""

import asyncio
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest
from agent_harness.loop import ModelBillingUncertainError, TreeCappingGateway
from panasa_runtime_core.errors import BudgetExceededError, ConfigurationError

from panasa_model_gateway.errors import GatewayError, GatewayReason, ProviderError
from panasa_model_gateway.mock import MockAdapter
from panasa_model_gateway.service import ModelGatewayService
from panasa_model_gateway.tree_ledger import TreeSpendLedger
from tests.helpers import RUN_1, RUN_2, catalog, ledger, request, result

TREE = RUN_1  # the root's own run reference names the tree
SPECIALIST = RUN_2


def tree_book(tmp_path: Path) -> TreeSpendLedger:
    return TreeSpendLedger(tmp_path / "tree.sqlite")


def tree_gateway(
    tmp_path: Path, script: list[object] | None = None, **kwargs: object
) -> tuple[ModelGatewayService, MockAdapter, TreeSpendLedger]:
    mock = MockAdapter(list(script or []))  # type: ignore[arg-type]
    book = tree_book(tmp_path)

    async def no_sleep(_: float) -> None:
        return None

    service = ModelGatewayService(
        catalog(),
        {"mock": mock},
        tree_ledger=book,
        sleep=no_sleep,
        **kwargs,  # type: ignore[arg-type]
    )
    return service, mock, book


# --- the ledger ---------------------------------------------------------------------------


async def test_opening_is_idempotent_and_a_different_cap_is_refused(tmp_path: Path) -> None:
    book = tree_book(tmp_path)
    await book.open_tree(TREE, 1.0)
    await book.open_tree(TREE, 1.0)
    for other in (2.0, None):
        with pytest.raises(GatewayError) as info:
            await book.open_tree(TREE, other)
        assert info.value.reason is GatewayReason.TREE_CAP_CONFLICT
    await book.open_tree(RUN_2, None)
    with pytest.raises(GatewayError):
        await book.open_tree(RUN_2, 1.0)
    for bad in (0.0, -1.0, float("nan"), float("inf")):
        with pytest.raises(GatewayError):
            await book.open_tree("lr1-v1-" + "9" * 64, bad)


async def test_an_unknown_tree_is_refused(tmp_path: Path) -> None:
    with pytest.raises(GatewayError) as info:
        await tree_book(tmp_path).hold("a1", TREE, SPECIALIST, "m", 0.1)
    assert info.value.reason is GatewayReason.TREE_UNKNOWN


async def test_the_cap_counts_settled_held_and_uncertain(tmp_path: Path) -> None:
    book = tree_book(tmp_path)
    await book.open_tree(TREE, 1.0)
    await book.hold("a1", TREE, TREE, "m", 0.4)  # parent routing call
    await book.hold("a2", TREE, SPECIALIST, "m", 0.4)  # specialist call
    with pytest.raises(BudgetExceededError):
        await book.hold("a3", TREE, SPECIALIST, "m", 0.3)
    assert await book.settle("a1", 0.1)  # frees the unused part
    await book.hold("a3", TREE, SPECIALIST, "m", 0.3)
    assert await book.mark_uncertain("a2")
    assert not await book.release("a2")  # an uncertain hold is never auto-released
    with pytest.raises(BudgetExceededError):
        await book.hold("a4", TREE, TREE, "m", 0.3)
    summary = await book.summary(TREE)
    assert summary is not None
    assert summary.settled_usd == pytest.approx(0.1)
    assert summary.held_usd == pytest.approx(0.3)
    assert summary.uncertain_usd == pytest.approx(0.4)
    assert summary.remaining_usd == pytest.approx(0.2)
    assert summary.by_run == {TREE: pytest.approx(0.1), SPECIALIST: pytest.approx(0.7)}
    assert await book.resolve_uncertain("a2", 0.05)
    assert await book.release("a3")
    await book.hold("a4", TREE, TREE, "m", 0.8)


async def test_attempts_are_idempotent_and_survive_a_crash(tmp_path: Path) -> None:
    book = tree_book(tmp_path)
    await book.open_tree(TREE, 1.0)
    await book.hold("a1", TREE, SPECIALIST, "m", 0.6)
    await book.hold("a1", TREE, SPECIALIST, "m", 0.6)  # the same attempt id: no double hold
    del book  # the process holding the attempt dies before reconciling it
    reopened = tree_book(tmp_path)
    summary = await reopened.summary(TREE)
    assert summary is not None and summary.attempts == 1
    assert summary.held_usd == pytest.approx(0.6)  # still counted at its worst case
    with pytest.raises(BudgetExceededError):
        await reopened.hold("a2", TREE, TREE, "m", 0.5)


async def test_concurrent_holds_never_exceed_the_cap(tmp_path: Path) -> None:
    book = tree_book(tmp_path)
    await book.open_tree(TREE, 1.0)

    async def one(i: int) -> bool:
        try:
            await book.hold(f"a{i}", TREE, SPECIALIST, "m", 0.3)
            return True
        except BudgetExceededError:
            return False

    granted = await asyncio.gather(*(one(i) for i in range(10)))
    assert sum(granted) == 3


def test_concurrent_processes_never_exceed_the_cap(tmp_path: Path) -> None:
    """A parent and specialists are separate processes sharing one ledger file."""
    path = tmp_path / "tree.sqlite"
    asyncio.run(TreeSpendLedger(path).open_tree(TREE, 1.0))
    script = textwrap.dedent(
        """
        import sys
        from panasa_model_gateway.tree_ledger import TreeSpendLedger
        from panasa_runtime_core.errors import BudgetExceededError
        book, worker = TreeSpendLedger(sys.argv[1]), sys.argv[2]
        granted = 0
        for i in range(10):
            try:
                book._hold(f"{worker}-{i}", sys.argv[3], worker, "m", 0.07)
                granted += 1
            except BudgetExceededError:
                pass
        print(granted)
        """
    )
    workers = [
        subprocess.Popen(
            [sys.executable, "-c", script, str(path), f"w{n}", TREE],
            stdout=subprocess.PIPE,
            text=True,
        )
        for n in range(4)
    ]
    granted = sum(int(w.communicate(timeout=120)[0].strip()) for w in workers)
    summary = asyncio.run(TreeSpendLedger(path).summary(TREE))
    assert summary is not None
    assert granted == 14 == summary.attempts  # floor(1.0 / 0.07)
    assert summary.committed_usd <= 1.0


# --- the gateway --------------------------------------------------------------------------


async def test_the_service_is_a_tree_capping_gateway(tmp_path: Path) -> None:
    service, _, _ = tree_gateway(tmp_path)
    assert isinstance(service, TreeCappingGateway)


async def test_a_tree_call_is_never_run_without_a_tree_ledger() -> None:
    mock = MockAdapter([result()])
    service = ModelGatewayService(catalog(), {"mock": mock})
    with pytest.raises(GatewayError) as info:
        await service.complete(request(tree_ref=TREE))
    assert info.value.reason is GatewayReason.TREE_LEDGER_UNAVAILABLE
    with pytest.raises(GatewayError):
        await service.open_tree(TREE, 1.0)
    assert mock.calls == []


@pytest.mark.parametrize("bad", ["run-1", "lr1-v1-short", 7])
async def test_a_malformed_tree_ref_is_refused(tmp_path: Path, bad: object) -> None:
    service, mock, _ = tree_gateway(tmp_path, [result()])
    with pytest.raises(GatewayError) as info:
        await service.complete(request(tree_ref=bad))
    assert info.value.reason is GatewayReason.REQUEST_INVALID
    with pytest.raises(GatewayError):
        await service.open_tree(bad, 1.0)  # type: ignore[arg-type]
    assert mock.calls == []


async def test_an_unopened_tree_is_refused_before_the_call(tmp_path: Path) -> None:
    service, mock, _ = tree_gateway(tmp_path, [result()])
    with pytest.raises(GatewayError) as info:
        await service.complete(request(run_ref=SPECIALIST, tree_ref=TREE))
    assert info.value.reason is GatewayReason.TREE_UNKNOWN
    assert mock.calls == []


async def test_parent_and_specialist_gateways_share_one_cap(tmp_path: Path) -> None:
    """Two runtime processes (two gateway instances) and one shared tree file."""
    parent, parent_mock, book = tree_gateway(tmp_path, [result()] * 50)
    specialist, specialist_mock, _ = tree_gateway(tmp_path, [result()] * 50)
    worst = await parent.estimate_max_cost(request(max_tokens=200))
    assert worst is not None
    await parent.open_tree(TREE, worst * 5.5)  # room for exactly five worst cases
    replies = []
    with pytest.raises(BudgetExceededError):
        for i in range(50):
            gateway = parent if i % 2 == 0 else specialist
            run_ref = TREE if i % 2 == 0 else SPECIALIST
            replies.append(
                await gateway.complete(request(run_ref=run_ref, tree_ref=TREE, max_tokens=200))
            )
    summary = await book.summary(TREE)
    assert summary is not None
    assert summary.committed_usd <= worst * 5.5
    assert summary.settled_usd == pytest.approx(sum(r.cost_usd or 0 for r in replies))
    assert set(summary.by_run) == {TREE, SPECIALIST}
    assert len(parent_mock.calls) + len(specialist_mock.calls) == len(replies)


async def test_every_retry_is_its_own_attempt(tmp_path: Path) -> None:
    script = [ProviderError(GatewayReason.RATE_LIMITED), result()]
    service, mock, book = tree_gateway(tmp_path, script)
    await service.open_tree(TREE, 1.0)
    reply = await service.complete(request(tree_ref=TREE))
    assert len(mock.calls) == 2
    summary = await book.summary(TREE)
    assert summary is not None and summary.attempts == 2  # unbilled one released
    assert summary.held_usd == 0 and summary.settled_usd == pytest.approx(reply.cost_usd)


async def test_uncertain_billing_keeps_the_tree_hold(tmp_path: Path) -> None:
    script = [ProviderError(GatewayReason.TIMEOUT, billing_uncertain=True)]
    service, _, book = tree_gateway(tmp_path, script)
    await service.open_tree(TREE, 1.0)
    worst = await service.estimate_max_cost(request(tree_ref=TREE))
    with pytest.raises(ModelBillingUncertainError):
        await service.complete(request(tree_ref=TREE))
    summary = await book.summary(TREE)
    assert summary is not None and summary.uncertain_usd == pytest.approx(worst)


async def test_a_run_cap_refusal_releases_the_tree_hold(tmp_path: Path) -> None:
    mock = MockAdapter([result()])
    book = tree_book(tmp_path)
    service = ModelGatewayService(
        catalog(),
        {"mock": mock},
        ledger=ledger(tmp_path, run_cap=1e-9),
        tree_ledger=book,
    )
    await service.open_tree(TREE, 1.0)
    with pytest.raises(BudgetExceededError):
        await service.complete(request(tree_ref=TREE))
    summary = await book.summary(TREE)
    assert summary is not None and summary.committed_usd == 0 and mock.calls == []


async def test_one_attempt_one_record_no_double_charge(tmp_path: Path) -> None:
    spend = ledger(tmp_path)
    book = tree_book(tmp_path)
    service = ModelGatewayService(
        catalog(), {"mock": MockAdapter([result()])}, ledger=spend, tree_ledger=book
    )
    await service.open_tree(TREE, 1.0)
    reply = await service.complete(request(tree_ref=TREE))
    tree = await book.summary(TREE)
    run = await spend.summary()
    assert tree is not None and tree.attempts == 1
    assert tree.settled_usd == pytest.approx(reply.cost_usd)
    assert run.settled_usd == pytest.approx(reply.cost_usd)  # the same attempt, a limit each


def test_the_tree_ledger_is_never_production_grade(tmp_path: Path) -> None:
    with pytest.raises(ConfigurationError):
        ModelGatewayService(
            catalog(),
            {"mock": MockAdapter()},
            tree_ledger=tree_book(tmp_path),
            local_test_only=False,
        )


def test_only_a_production_ready_tree_ledger_is_accepted_in_production(tmp_path: Path) -> None:
    """With a production-only catalog (no mock route) the SQLite ledger is still refused,
    and a ledger that declares itself production-ready (the PostgreSQL one) is accepted."""
    from tests.helpers import FakeBedrock, paid_route

    paid = catalog(paid_route())
    with pytest.raises(ConfigurationError):
        ModelGatewayService(
            paid, {"bedrock": FakeBedrock()}, tree_ledger=tree_book(tmp_path), local_test_only=False
        )

    class ProductionLedger:
        production_ready = True

    service = ModelGatewayService(
        paid,
        {"bedrock": FakeBedrock()},
        tree_ledger=ProductionLedger(),  # type: ignore[arg-type]
        local_test_only=False,
    )
    assert not service.local_test_only
