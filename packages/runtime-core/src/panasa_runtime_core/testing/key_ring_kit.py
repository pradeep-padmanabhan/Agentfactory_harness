"""Contract kit for production ``SubjectKeyRing`` implementations (G2, 0.4.2).

A customer key-ring adapter (secret-store backed) must pass these checks before the Harness
may build an ``HmacSubjectBinder`` over it. Each check raises ``ContractViolationError``.
"""

import copy
import pickle

from panasa_runtime_core.contracts.subject import (
    MIN_KEY_BYTES,
    HmacSubjectBinder,
    KeyRetentionPolicy,
    SubjectKeyRing,
)
from panasa_runtime_core.testing.builders import make_ctx
from panasa_runtime_core.testing.kits import ContractViolationError


def _expect(condition: bool, message: str) -> None:
    if not condition:
        raise ContractViolationError(message)


def _refuses(operation: object, target: object) -> bool:
    try:
        operation(target)  # type: ignore[operator]
    except TypeError:
        return True
    except Exception:
        return False
    return False


def check_key_ring_shape(ring: SubjectKeyRing) -> None:
    _expect(isinstance(ring, SubjectKeyRing), "must implement SubjectKeyRing")
    key = ring.key(ring.current_version())
    _expect(key is not None, "the current key version must be available")
    _expect(key is not None and len(key) >= MIN_KEY_BYTES, "keys must be at least 32 bytes")


def check_key_ring_protects_key_material(ring: SubjectKeyRing) -> None:
    """No pickling, copying or deep-copying, and no key bytes in ``repr``/``str``."""
    for name, operation in (
        ("pickled", pickle.dumps),
        ("copied", copy.copy),
        ("deep-copied", copy.deepcopy),
    ):
        _expect(_refuses(operation, ring), f"the key ring must not be {name}")
    key = ring.key(ring.current_version()) or b""
    for text in (repr(ring), str(ring)):
        _expect(
            key.hex() not in text and repr(key) not in text and "\\x" not in text,
            "repr/str must not reveal key material",
        )


def check_key_ring_retention(ring: SubjectKeyRing, policy: KeyRetentionPolicy) -> None:
    """G4: a superseded version must stay usable for at least the policy minimum."""
    _expect(
        ring.retention_period() >= policy.minimum_retention,
        "retention_period() is shorter than KeyRetentionPolicy.minimum_retention",
    )


def check_binder_accepts_ring(ring: SubjectKeyRing, policy: KeyRetentionPolicy) -> None:
    binder = HmacSubjectBinder(ring, retention=policy)
    binding = binder.bind(make_ctx(), "kit-run")
    _expect(binding is not None, "a subject must produce a binding")
    _expect(binder.matches(make_ctx(), "kit-run", binding), "a fresh binding must match")
    for name, operation in (
        ("pickled", pickle.dumps),
        ("copied", copy.copy),
        ("deep-copied", copy.deepcopy),
    ):
        _expect(_refuses(operation, binder), f"the binder must not be {name}")


def run_key_ring_kit(ring: SubjectKeyRing, policy: KeyRetentionPolicy) -> None:
    """Every check, in order. Production rings must pass before the Harness uses them."""
    check_key_ring_shape(ring)
    check_key_ring_protects_key_material(ring)
    check_key_ring_retention(ring, policy)
    check_binder_accepts_ring(ring, policy)
