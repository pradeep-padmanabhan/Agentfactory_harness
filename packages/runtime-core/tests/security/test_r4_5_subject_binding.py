"""R4-5: per-run subject binding and safe HMAC key handling.

Regression for the draft.4 review finding that a per-subject (not per-run) binding let
checkpoints correlate one user's runs.
"""

import pytest

from panasa_runtime_core.contracts import AuditEvent
from panasa_runtime_core.contracts.subject import (
    MIN_KEY_BYTES,
    HmacSubjectBinder,
    SubjectBinder,
    SubjectKeyRing,
)
from panasa_runtime_core.telemetry.redaction import ALLOWED_ATTRIBUTE_KEYS, redact_attributes
from panasa_runtime_core.testing.builders import NOW, make_ctx
from panasa_runtime_core.testing.subject import (
    TEST_RETENTION_POLICY,
    TestSubjectKeyRing,
    make_binder,
)

SECRET = bytes(range(100, 132))


def test_protocols_are_satisfied() -> None:
    binder, keys = make_binder()
    assert isinstance(binder, SubjectBinder)
    assert isinstance(keys, SubjectKeyRing)


def test_binding_is_per_run_and_unlinkable() -> None:
    binder, _ = make_binder()
    sc = make_ctx()
    one, two = binder.bind(sc, "run-1"), binder.bind(sc, "run-2")
    assert one is not None and two is not None
    assert one != two
    assert one[-64:] != two[-64:]
    assert binder.matches(sc, "run-1", one)
    assert not binder.matches(sc, "run-2", one)
    assert binder.bind(sc, "run-1") == one  # deterministic for the same run


@pytest.mark.parametrize(
    "other",
    [
        {"subject_id": "user-2"},
        {"tenant_id": "tenant-b"},
        {"agent_id": "agent-b"},
        {"subject_id": None},
    ],
)
def test_other_identity_never_matches(other: dict[str, str | None]) -> None:
    binder, _ = make_binder()
    stored = binder.bind(make_ctx(), "run-1")
    assert not binder.matches(make_ctx(**other), "run-1", stored)  # type: ignore[arg-type]


def test_absent_subject() -> None:
    binder, _ = make_binder()
    anonymous = make_ctx(subject_id=None)
    assert binder.bind(anonymous, "run-1") is None
    assert binder.matches(anonymous, "run-1", None)
    assert not binder.matches(make_ctx(), "run-1", None)


def test_fields_are_length_prefixed() -> None:
    """Moving characters between adjacent fields must change the binding."""
    binder, _ = make_binder()
    a = binder.bind(make_ctx(subject_id="user-1x"), "run-1")
    b = binder.bind(make_ctx(subject_id="x"), "run-1user-1")
    c = binder.bind(make_ctx(subject_id="user-1"), "run-1")
    assert len({a, b, c}) == 3


def test_rotation_and_retirement() -> None:
    binder, keys = make_binder()
    sc = make_ctx()
    old = binder.bind(sc, "run-1")
    assert old is not None and old.startswith("hmac-sha256:v1:")
    keys.rotate()
    new = binder.bind(sc, "run-1")
    assert new is not None and new.startswith("hmac-sha256:v2:")
    assert binder.matches(sc, "run-1", old)  # retained version still verifies
    keys.retire(1)
    assert not binder.matches(sc, "run-1", old)  # retired: fail closed
    assert binder.matches(sc, "run-1", new)


@pytest.mark.parametrize(
    "stored",
    [
        "hmac-sha256:v1:" + "0" * 63,
        "hmac-sha256:v1:" + "G" * 64,
        "hmac-sha256:1:" + "0" * 64,
        "sha256:v1:" + "0" * 64,
        "user-1",
        "",
    ],
)
def test_malformed_binding_never_matches(stored: str) -> None:
    binder, _ = make_binder()
    assert not binder.matches(make_ctx(), "run-1", stored)


def test_short_or_missing_key_fails_closed() -> None:
    keys = TestSubjectKeyRing()
    keys.put(1, b"x" * (MIN_KEY_BYTES - 1))
    binder = HmacSubjectBinder(keys, retention=TEST_RETENTION_POLICY)
    with pytest.raises(ValueError, match="unavailable or too short") as info:
        binder.bind(make_ctx(), "run-1")
    assert "x" * 8 not in str(info.value)
    keys.retire(1)
    with pytest.raises(ValueError):
        binder.bind(make_ctx(), "run-1")
    assert not binder.matches(make_ctx(), "run-1", "hmac-sha256:v1:" + "0" * 64)


def test_key_material_never_exposed() -> None:
    keys = TestSubjectKeyRing()
    keys.put(1, SECRET)
    binder = HmacSubjectBinder(keys, retention=TEST_RETENTION_POLICY)
    binding = binder.bind(make_ctx(), "run-1")
    assert binding is not None
    texts = [repr(binder), str(binder), binding]
    for text in texts:
        assert SECRET.hex() not in text
        assert repr(SECRET) not in text
    assert not hasattr(binder, "__dict__")  # only the ring reference, in a slot
    assert "user-1" not in binding


def test_binding_is_never_an_audit_or_telemetry_attribute() -> None:
    binder, _ = make_binder()
    binding = binder.bind(make_ctx(), "run-1")
    with pytest.raises(ValueError, match="subject_binding"):
        AuditEvent(
            event_id="evt-1",
            timestamp=NOW,
            tenant_id="tenant-a",
            agent_id="agent-a",
            event_type="run.started",
            attributes={"subject_binding": binding},
        )
    assert "subject_binding" not in ALLOWED_ATTRIBUTE_KEYS
    kept, dropped = redact_attributes({"subject_binding": binding, "run_id": "run-1"})
    assert "subject_binding" not in kept and dropped == 1
