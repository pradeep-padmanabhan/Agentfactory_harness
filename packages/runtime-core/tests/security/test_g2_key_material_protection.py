"""G2 (0.4.2): key bytes cannot leave the process through pickling, copying or repr."""

import copy
import pickle
from typing import Any

import pytest

from panasa_runtime_core.contracts.subject import (
    HmacSubjectBinder,
    ProtectedKeyMaterial,
)
from panasa_runtime_core.framework import StepContext
from panasa_runtime_core.testing import key_ring_kit
from panasa_runtime_core.testing.engine_kit import Harness
from panasa_runtime_core.testing.kits import ContractViolationError
from panasa_runtime_core.testing.reference_engine import ReferenceEngine
from panasa_runtime_core.testing.subject import TestSubjectKeyRing

SECRET = bytes(range(200, 232))
OPERATIONS = [pickle.dumps, copy.copy, copy.deepcopy]


def _ring() -> TestSubjectKeyRing:
    ring = TestSubjectKeyRing()
    ring.put(1, SECRET)
    return ring


@pytest.mark.parametrize("operation", OPERATIONS)
def test_binder_cannot_be_serialised_or_copied(operation: Any) -> None:
    with pytest.raises(TypeError):
        operation(HmacSubjectBinder(_ring()))


@pytest.mark.parametrize("operation", OPERATIONS)
def test_ring_cannot_be_serialised_or_copied(operation: Any) -> None:
    with pytest.raises(TypeError):
        operation(_ring())


@pytest.mark.parametrize("protocol", range(pickle.HIGHEST_PROTOCOL + 1))
def test_no_pickle_protocol_exposes_key_bytes(protocol: int) -> None:
    for target in (_ring(), HmacSubjectBinder(_ring())):
        with pytest.raises(TypeError):
            pickle.dumps(target, protocol=protocol)


async def test_step_context_still_refuses_and_exposes_no_key() -> None:
    harness = Harness(lambda s, p: ReferenceEngine(s, p))
    ctx = await harness.ctx()
    for operation in OPERATIONS:
        with pytest.raises(TypeError):
            operation(ctx)
    for text in (repr(ctx), repr(ctx.subject_binder), str(ctx.subject_binder)):
        assert ("\\x" not in text and "redacted" in text) or text == "StepContext(<runtime-only>)"


def test_binder_is_immutable() -> None:
    binder = HmacSubjectBinder(_ring())
    with pytest.raises(AttributeError):
        binder._keys = TestSubjectKeyRing()  # type: ignore[misc]


class _PlainRing:
    """Unprotected ring: pickles its keys. Must be refused by the binder and the kit."""

    def __init__(self) -> None:
        self.keys = {1: SECRET}

    def current_version(self) -> int:
        return 1

    def key(self, version: int) -> bytes | None:
        return self.keys.get(version)


def test_unprotected_ring_is_refused_by_the_binder() -> None:
    assert SECRET in pickle.dumps(_PlainRing())  # demonstrates what is being prevented
    with pytest.raises(TypeError, match="ProtectedKeyMaterial"):
        HmacSubjectBinder(_PlainRing())


def test_key_ring_kit_accepts_protected_ring() -> None:
    for check in key_ring_kit.ALL_KEY_RING_CHECKS:
        check(_ring())


class _LeakyRepr(ProtectedKeyMaterial):
    __slots__ = ()

    def current_version(self) -> int:
        return 1

    def key(self, version: int) -> bytes | None:
        return SECRET

    def __repr__(self) -> str:
        return f"ring({SECRET!r})"


@pytest.mark.parametrize(
    ("ring", "check", "match"),
    [
        (_PlainRing(), key_ring_kit.check_key_ring_protects_key_material, "pickled"),
        (_LeakyRepr(), key_ring_kit.check_key_ring_protects_key_material, "repr"),
    ],
    ids=["plain-ring", "leaky-repr"],
)
def test_key_ring_kit_catches_broken_rings(ring: Any, check: Any, match: str) -> None:
    with pytest.raises(ContractViolationError, match=match):
        check(ring)


def test_step_context_requires_a_binder_not_key_bytes() -> None:
    with pytest.raises(TypeError):
        StepContext(None, None, None, SECRET)  # type: ignore[arg-type]
