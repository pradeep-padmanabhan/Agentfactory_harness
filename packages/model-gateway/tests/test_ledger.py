import asyncio
from pathlib import Path

import pytest
from panasa_runtime_core.errors import BudgetExceededError, ConfigurationError

from panasa_model_gateway.ledger import SpendLedger
from tests.helpers import ledger


async def test_holds_count_against_allocation_and_run_cap(tmp_path: Path) -> None:
    book = ledger(tmp_path, allocation=1.0, run_cap=0.5)
    await book.hold("a1", "run-1", "m", 0.4)
    with pytest.raises(BudgetExceededError):
        await book.hold("a2", "run-1", "m", 0.2)  # run cap
    await book.hold("a3", "run-2", "m", 0.5)
    with pytest.raises(BudgetExceededError):
        await book.hold("a4", "run-3", "m", 0.2)  # allocation (0.9 committed)


async def test_settle_frees_the_unused_part_of_the_hold(tmp_path: Path) -> None:
    book = ledger(tmp_path, allocation=1.0, run_cap=0.5)
    await book.hold("a1", "run-1", "m", 0.5)
    assert await book.settle("a1", 0.1)
    await book.hold("a2", "run-1", "m", 0.4)
    summary = await book.summary()
    assert summary.settled_usd == pytest.approx(0.1)
    assert summary.held_usd == pytest.approx(0.4)
    assert summary.by_run == {"run-1": pytest.approx(0.5)}


async def test_uncertain_attempts_keep_their_worst_case_until_an_operator_settles(
    tmp_path: Path,
) -> None:
    book = ledger(tmp_path, allocation=1.0, run_cap=0.5)
    await book.hold("a1", "run-1", "m", 0.5)
    assert await book.mark_uncertain("a1")
    assert not await book.release("a1")  # an uncertain hold is never auto-released
    assert not await book.settle("a1", 0.0)
    with pytest.raises(BudgetExceededError):
        await book.hold("a2", "run-1", "m", 0.01)
    summary = await book.summary()
    assert summary.uncertain_usd == pytest.approx(0.5)
    assert summary.uncertain_attempts == ("a1",)
    assert await book.resolve_uncertain("a1", 0.02)
    await book.hold("a2", "run-1", "m", 0.4)


async def test_operations_are_idempotent_and_persist(tmp_path: Path) -> None:
    book = ledger(tmp_path)
    await book.hold("a1", "run-1", "m", 0.1)
    await book.hold("a1", "run-1", "m", 0.1)
    assert await book.settle("a1", 0.05)
    assert not await book.settle("a1", 0.05)
    reopened = ledger(tmp_path)
    assert (await reopened.summary()).settled_usd == pytest.approx(0.05)


async def test_concurrent_holds_never_overspend(tmp_path: Path) -> None:
    book = ledger(tmp_path, allocation=1.0, run_cap=1.0)

    async def one(i: int) -> bool:
        try:
            await book.hold(f"a{i}", "run-1", "m", 0.3)
            return True
        except BudgetExceededError:
            return False

    granted = await asyncio.gather(*(one(i) for i in range(10)))
    assert sum(granted) == 3


@pytest.mark.parametrize(
    ("allocation", "run_cap"), [(0.0, 0.1), (1.0, 0.0), (1.0, 2.0), (float("nan"), 0.1)]
)
def test_invalid_limits_are_refused(tmp_path: Path, allocation: float, run_cap: float) -> None:
    with pytest.raises(ConfigurationError):
        SpendLedger(tmp_path / "x.sqlite", allocation_usd=allocation, run_cap_usd=run_cap)


async def test_invalid_worst_case_is_refused(tmp_path: Path) -> None:
    book = ledger(tmp_path)
    for value in (-1.0, float("inf"), float("nan")):
        with pytest.raises(BudgetExceededError):
            await book.hold("a1", "run-1", "m", value)
