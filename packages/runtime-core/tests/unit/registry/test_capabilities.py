import pytest

import panasa_runtime_core.contracts as contracts
from panasa_runtime_core.registry import (
    ALWAYS_BOUND,
    CAPABILITY_PROTOCOLS,
    SECURITY_CRITICAL,
    CapabilityName,
    start_order,
)


def test_fifteen_capabilities_map_one_to_one_to_protocols() -> None:
    assert len(CapabilityName) == 15  # draft.11 adds DELEGATION
    assert set(CAPABILITY_PROTOCOLS) == set(CapabilityName)
    protocols = list(CAPABILITY_PROTOCOLS.values())
    assert len(set(protocols)) == 15
    contract_protocols = {
        obj
        for name in contracts.__all__
        if isinstance(obj := getattr(contracts, name), type) and getattr(obj, "_is_protocol", False)
    }
    assert set(protocols) == contract_protocols


def test_security_critical_set_is_approved_q1() -> None:
    assert {c.value for c in SECURITY_CRITICAL} == {
        "authentication",
        "guardrails",
        "quota",
        "audit",
        "hitl",
    }


def test_telemetry_is_always_bound() -> None:
    assert {CapabilityName.TELEMETRY} == ALWAYS_BOUND


def test_tables_are_read_only() -> None:
    with pytest.raises(TypeError):
        CAPABILITY_PROTOCOLS[CapabilityName.TOOLS] = object  # type: ignore[index]
    assert isinstance(SECURITY_CRITICAL, frozenset)


def test_start_order_telemetry_then_security_critical_then_rest() -> None:
    order = start_order()
    assert order[0] is CapabilityName.TELEMETRY
    assert len(order) == len(set(order)) == 15
    critical = order[1 : 1 + len(SECURITY_CRITICAL)]
    assert set(critical) == SECURITY_CRITICAL
    assert all(c not in SECURITY_CRITICAL for c in order[1 + len(SECURITY_CRITICAL) :])
