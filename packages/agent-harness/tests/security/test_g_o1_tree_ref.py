"""G-O1, Harness side: one run-tree reference reaches every model call of a tree.

The root orchestrator opens its tree in a tree-capping gateway BEFORE any delegation, with
its own ledger reference and the definition's ``tree_cost_budget_usd``. Parent routing and
summarisation calls and every specialist call then carry that same ``tree_ref``; a
specialist takes it from the verified assertion (``root_run_ref``), never from input.
"""

import json
from typing import Any

import pytest
from agent_harness.delegated_run import (
    DELEGATION_DATA_KEY,
    TREE_REF_DATA_KEY,
    tree_ref_from_data,
)
from agent_harness.loop import LoopStatus, ModelReply, TreeCappingGateway
from agent_harness.run_identity import RUN_REF_PATTERN
from panasa_runtime_core.contracts import ToolCall

from tests.loop_fixtures import ScriptedModel
from tests.orchestration_fixtures import Orchestra

REF_A = "lr1-v1-" + "a" * 64
REF_B = "lr1-v1-" + "b" * 64


class TreeModel(ScriptedModel):
    """A scripted gateway that also implements ``TreeCappingGateway``."""

    def __init__(self, *replies: Any) -> None:
        super().__init__(*replies)
        self.opened: list[tuple[str, float | None]] = []

    async def open_tree(self, tree_ref: str, cap_usd: float | None) -> None:
        self.opened.append((tree_ref, cap_usd))


def _options(model: ScriptedModel) -> list[dict[str, Any]]:
    return [json.loads(raw)["options"] for raw in model.requests]


async def _pair(model: ScriptedModel) -> Orchestra:
    o = Orchestra()
    o.model = model
    await o.add_specialist("alpha", "alpha output")
    await o.add_specialist("beta", "beta output")
    return o


def _choose(name: str) -> ModelReply:
    return ModelReply(tool_calls=(ToolCall(call_id="c0", tool_name=name, arguments={}),))


async def test_root_opens_its_tree_before_delegating_and_every_call_carries_it() -> None:
    model = TreeModel(_choose("delegate_1"))
    assert isinstance(model, TreeCappingGateway)
    o = await _pair(model)
    await o.start(strategy="llm", limits={"tree_cost_budget_usd": 2.5})
    result = await o.loop.start(o.request(), o.ctx())  # type: ignore[union-attr]
    assert result.status is LoopStatus.COMPLETED
    [(tree_ref, cap)] = model.opened
    assert cap == 2.5 and RUN_REF_PATTERN.fullmatch(tree_ref)
    parent_options = _options(model)
    assert parent_options  # the LLM routing call
    assert {opt["tree_ref"] for opt in parent_options} == {tree_ref}
    assert {opt["run_ref"] for opt in parent_options} == {tree_ref}  # the root's own ref
    specialist_options = _options(o.specialists["beta"].model)
    assert specialist_options
    assert {opt["tree_ref"] for opt in specialist_options} == {tree_ref}
    assert all(opt["run_ref"] != tree_ref for opt in specialist_options)  # own run ref
    assert o.calls("alpha") == 0


async def test_summarisation_call_is_inside_the_tree() -> None:
    model = TreeModel(ModelReply(text="combined summary"))
    o = await _pair(model)
    await o.start(strategy="parallel", aggregation={"mode": "summarize"})
    result = await o.loop.start(o.request(), o.ctx())  # type: ignore[union-attr]
    assert result.status is LoopStatus.COMPLETED
    [(tree_ref, cap)] = model.opened
    assert cap is None  # no tree_cost_budget_usd: accounting without a USD cap
    assert [opt["tree_ref"] for opt in _options(model)] == [tree_ref]
    for name in ("alpha", "beta"):
        assert {opt["tree_ref"] for opt in _options(o.specialists[name].model)} == {tree_ref}


async def test_a_gateway_without_tree_support_is_never_sent_a_root_tree_ref() -> None:
    model = ScriptedModel(_choose("delegate_0"))
    o = await _pair(model)
    await o.start(strategy="llm")
    await o.loop.start(o.request(), o.ctx())  # type: ignore[union-attr]
    assert all("tree_ref" not in opt for opt in _options(model))
    # The specialist still names the root's tree: a real (tree-capping) specialist
    # gateway then refuses the unknown tree instead of running uncapped.
    assert all("tree_ref" in opt for opt in _options(o.specialists["alpha"].model))


def test_tree_ref_resolution_and_fail_closed_parsing() -> None:
    assert tree_ref_from_data({}) is None  # a standalone run
    assert tree_ref_from_data({TREE_REF_DATA_KEY: REF_A}) == REF_A
    assert tree_ref_from_data({DELEGATION_DATA_KEY: {"root_run_ref": REF_B}}) == REF_B
    assert tree_ref_from_data({DELEGATION_DATA_KEY: {}}) is None  # checkpoint before G-O1
    for bad in (
        {TREE_REF_DATA_KEY: "run-123"},
        {TREE_REF_DATA_KEY: 7},
        {DELEGATION_DATA_KEY: {"root_run_ref": "lr1-v1-short"}},
        {DELEGATION_DATA_KEY: "malformed"},
    ):
        with pytest.raises(ValueError):
            tree_ref_from_data(bad)
