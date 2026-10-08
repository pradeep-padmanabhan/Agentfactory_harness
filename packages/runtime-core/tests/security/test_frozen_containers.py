"""C-2: every dict/list (or JSON) field on every CoreModel in the package is deep-frozen.

Walks contracts AND registry (and any future subpackage), so a new model cannot
reintroduce post-validation mutation (Phase 1.1 F-3).
"""

import importlib
import inspect
import pkgutil
import types
import typing
from typing import Any

import pytest
from pydantic import AfterValidator, JsonValue

import panasa_runtime_core
from panasa_runtime_core.contracts import CoreModel
from panasa_runtime_core.contracts.common import deep_freeze


def _all_models() -> list[type[CoreModel]]:
    found: dict[str, type[CoreModel]] = {}
    for info in pkgutil.walk_packages(panasa_runtime_core.__path__, "panasa_runtime_core."):
        module = importlib.import_module(info.name)
        for _, obj in inspect.getmembers(module, inspect.isclass):
            if issubclass(obj, CoreModel) and obj is not CoreModel:
                found[f"{obj.__module__}.{obj.__qualname__}"] = obj
    return list(found.values())


def _mutable_container(tp: Any) -> bool:
    if tp is JsonValue:
        return True
    origin = typing.get_origin(tp)
    if origin in (dict, list):
        return True
    if origin is typing.Annotated:
        return _mutable_container(typing.get_args(tp)[0])
    if origin in (typing.Union, types.UnionType):
        return any(_mutable_container(arg) for arg in typing.get_args(tp))
    return False


MODELS = _all_models()
CONTAINER_FIELDS = [
    (model, name)
    for model in MODELS
    for name, info in model.model_fields.items()
    if _mutable_container(info.annotation)
]


def test_models_from_contracts_and_registry_are_covered() -> None:
    modules = {m.__module__ for m in MODELS}
    assert any(m.startswith("panasa_runtime_core.contracts") for m in modules)
    assert any(m.startswith("panasa_runtime_core.registry") for m in modules)
    assert len(CONTAINER_FIELDS) >= 9


def _has_freeze(metadata: Any) -> bool:
    return any(isinstance(m, AfterValidator) and m.func is deep_freeze for m in metadata)


def _annotation_frozen(tp: Any) -> bool:
    """True if every mutable-container branch of ``tp`` carries the Frozen validator,
    e.g. ``FrozenJsonObject | None`` (Annotated inside a union)."""
    origin = typing.get_origin(tp)
    if origin is typing.Annotated:
        return _has_freeze(tp.__metadata__) or _annotation_frozen(typing.get_args(tp)[0])
    if origin in (typing.Union, types.UnionType):
        return all(
            _annotation_frozen(arg) for arg in typing.get_args(tp) if _mutable_container(arg)
        )
    return False


@pytest.mark.parametrize(
    ("model", "field"), CONTAINER_FIELDS, ids=[f"{m.__name__}.{f}" for m, f in CONTAINER_FIELDS]
)
def test_container_field_is_frozen(model: type[CoreModel], field: str) -> None:
    info = model.model_fields[field]
    assert _has_freeze(info.metadata) or _annotation_frozen(info.annotation), (
        f"{model.__name__}.{field} must be annotated with Frozen"
    )
