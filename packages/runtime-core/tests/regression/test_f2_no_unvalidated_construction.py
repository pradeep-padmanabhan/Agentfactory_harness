"""F-2 regression: no contract can be built without validation (``model_construct``)."""

import importlib
import inspect
import pkgutil

import pytest

import panasa_runtime_core.contracts as contracts_pkg
from panasa_runtime_core.contracts import (
    CoreModel,
    MemoryScope,
    ReviewDecision,
    ReviewKind,
    ReviewStatus,
    SecurityContext,
)


def _all_models() -> list[type[CoreModel]]:
    found: dict[str, type[CoreModel]] = {}
    for info in pkgutil.walk_packages(contracts_pkg.__path__, f"{contracts_pkg.__name__}."):
        for _, obj in inspect.getmembers(importlib.import_module(info.name), inspect.isclass):
            if issubclass(obj, CoreModel) and obj is not CoreModel:
                found[obj.__qualname__] = obj
    return list(found.values())


def test_memory_scope_model_construct_blocked() -> None:
    with pytest.raises(TypeError, match="model_construct is disabled"):
        MemoryScope.model_construct(tenant_id="t", agent_id="a", subject_id="victim")


def test_security_context_model_construct_blocked() -> None:
    with pytest.raises(TypeError):
        SecurityContext.model_construct(tenant_id="victim", agent_id="a")


def test_approved_decision_cannot_be_constructed_unvalidated() -> None:
    with pytest.raises(TypeError):
        ReviewDecision.model_construct(
            kind=ReviewKind.TOOL_APPROVAL, review_id="r", status=ReviewStatus.APPROVED
        )


@pytest.mark.parametrize("model", _all_models(), ids=lambda m: m.__name__)
def test_every_contract_blocks_model_construct(model: type[CoreModel]) -> None:
    with pytest.raises(TypeError):
        model.model_construct()
