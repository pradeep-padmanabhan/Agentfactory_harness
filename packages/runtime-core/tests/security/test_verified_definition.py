"""draft.4 §3 (P3-F4): ``VerifiedDefinition`` is the only accepted form of a definition.

It is created solely by the pinned loaders, is immutable, and cannot be pickled or copied.
DT-22 (part): no runtime-core module other than the loaders calls ``source.load()``.
"""

import ast
import copy
import pickle
from pathlib import Path

import pytest

from panasa_runtime_core.config import (
    DefinitionIntegrityError,
    DefinitionNotFoundError,
    DefinitionPin,
    InMemoryDefinitionSource,
    VerifiedDefinition,
    load_pinned_definition,
)
from panasa_runtime_core.testing.builders import make_artifact, make_definition

SRC = Path(__file__).resolve().parents[2] / "src" / "panasa_runtime_core"


def _pin(artifact_version: int = 1) -> tuple[InMemoryDefinitionSource, DefinitionPin]:
    artifact = make_artifact(version=artifact_version)
    source = InMemoryDefinitionSource()
    source.put(artifact)
    pin = DefinitionPin(
        tenant_id=artifact.tenant_id,
        agent_id=artifact.agent_id,
        version=artifact.version,
        definition_hash=artifact.definition_hash,
    )
    return source, pin


async def test_loader_returns_verified_definition_with_pin_and_hash() -> None:
    source, pin = _pin()
    verified = await load_pinned_definition(source, pin)
    assert isinstance(verified, VerifiedDefinition)
    assert verified.pin == pin
    assert verified.definition_hash == pin.definition_hash
    assert verified.definition.version == pin.version
    assert verified.activation is None


@pytest.mark.parametrize("token", [None, object(), "token"])
def test_cannot_be_constructed_outside_the_loaders(token: object) -> None:
    _, pin = _pin()
    with pytest.raises(TypeError, match="pinned definition loaders"):
        VerifiedDefinition(token, make_definition(), pin, pin.definition_hash)


async def test_immutable_and_not_picklable_or_copyable() -> None:
    source, pin = _pin()
    verified = await load_pinned_definition(source, pin)
    with pytest.raises(AttributeError):
        verified._definition = make_definition(version=2)  # type: ignore[misc]
    with pytest.raises(AttributeError):
        del verified._pin
    with pytest.raises(TypeError):
        pickle.dumps(verified)
    with pytest.raises(TypeError):
        copy.copy(verified)
    with pytest.raises(TypeError):
        copy.deepcopy(verified)


async def test_still_no_fallback_and_still_integrity_checked() -> None:
    source, pin = _pin()
    with pytest.raises(DefinitionNotFoundError):
        await load_pinned_definition(source, pin.model_copy(update={"version": 2}))
    with pytest.raises(DefinitionIntegrityError):
        await load_pinned_definition(
            source, pin.model_copy(update={"definition_hash": "sha256:" + "0" * 64})
        )


def test_dt22_only_the_loaders_call_source_load() -> None:
    """Architecture check (DT-22, runtime-core part): ``.load(`` on a definition source is
    called only in ``config/sources.py``. The Harness part of DT-22 stays open."""
    offenders: list[str] = []
    for path in SRC.rglob("*.py"):
        if path.name == "sources.py" and path.parent.name == "config":
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "load"
                and isinstance(node.func.value, ast.Name)
                and "source" in node.func.value.id
                and "activation"
                not in node.func.value.id  # activation-record source, not a definition source
            ):
                offenders.append(f"{path.relative_to(SRC)}:{node.lineno}")
    assert offenders == []
