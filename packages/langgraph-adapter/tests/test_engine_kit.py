"""The LangGraph engine passes EVERY Core engine contract check (the same kit the
reference engine is proven against), including draft.11 checkpoint-lineage binding."""

from typing import Any

import pytest
from panasa_runtime_core.testing import engine_kit

from panasa_langgraph_adapter import LangGraphEngine, LangGraphEngineFactory


@pytest.mark.parametrize("check", engine_kit.ALL_CHECKS, ids=lambda c: c.__name__)
async def test_langgraph_engine_passes_the_engine_kit(check: Any) -> None:
    await check(LangGraphEngine)


def test_kit_covers_lineage_binding() -> None:
    assert engine_kit.check_engine_checkpoint_lineage_bound in engine_kit.ALL_CHECKS


def test_factory_is_not_production_grade_until_l5() -> None:
    assert LangGraphEngineFactory.production_grade is False
