"""D16-C D-1: the pure ``pa1`` checks (signature check injected; real Ed25519 is tested in
``providers-local`` and ``control-plane``)."""

import base64
import json
from typing import Any

import pytest

from panasa_runtime_core.contracts.operator_assertion import (
    CLOCK_SKEW_SECONDS,
    MAX_LIFETIME_SECONDS,
    AssertionRefusal,
    OperatorAction,
    OperatorAssertionClaims,
    OperatorAssertionError,
    assemble,
    audience,
    check_binding,
    encode_payload,
    signing_input,
    verified_operator,
    verify_assertion,
    verify_recorded_assertion,
)

NOW = 1_800_000_000
ISSUER = "panasa-factory:unit"
AUD = audience("tenant-a", "agent-a")


def _check(kid: str, message: bytes, signature: bytes) -> bool:
    """Stand-in signature: ``kid`` + the signing input, reversed."""
    return kid == "k1" and signature == (kid.encode() + message)[::-1]


def _claims(**overrides: Any) -> dict[str, Any]:
    claims: dict[str, Any] = {
        "kid": "k1",
        "iss": ISSUER,
        "aud": AUD,
        "t": "tenant-a",
        "a": "agent-a",
        "v": 3,
        "sub": "usr-reviewer",
        "act": "hitl.decide",
        "res": "TAPR-1",
        "dec": "approved",
        "run": "run-1",
        "tool": "pay",
        "iat": NOW,
        "exp": NOW + 60,
        "n": "n" * 24,
    }
    claims.update(overrides)
    return {k: v for k, v in claims.items() if v is not None}


def _token(claims: dict[str, Any], payload: str | None = None) -> str:
    payload = payload or encode_payload(OperatorAssertionClaims.model_validate(claims))
    return assemble(payload, (claims["kid"].encode() + signing_input(payload))[::-1])


def _verify(token: str | None, now: int = NOW) -> OperatorAssertionClaims:
    return verify_assertion(
        token, check_signature=_check, issuer=ISSUER, expected_audience=AUD, now=now
    )


def _refusal(token: str | None, now: int = NOW) -> AssertionRefusal:
    with pytest.raises(OperatorAssertionError) as raised:
        _verify(token, now)
    return raised.value.refusal


def test_a_valid_assertion_verifies_and_maps_to_the_verified_operator() -> None:
    claims = _verify(_token(_claims()))
    operator = verified_operator(claims, "0" * 32)
    assert (operator.subject, operator.nonce, operator.action) == (
        "usr-reviewer",
        "n" * 24,
        OperatorAction.HITL_DECIDE,
    )
    assert operator.expires_at.timestamp() == NOW + 60
    assert operator.assertion is None  # the token is attached only when given
    token = _token(_claims())
    assert verified_operator(_verify(token), "0" * 32, token).assertion == token


@pytest.mark.parametrize("token", [None, ""])
def test_a_missing_assertion_is_required(token: str | None) -> None:
    assert _refusal(token) is AssertionRefusal.REQUIRED


def _raw(claims: dict[str, Any]) -> str:
    return base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")


@pytest.mark.parametrize(
    "token",
    [
        "pa2." + _token(_claims())[4:],  # another format
        _token(_claims()) + ".extra",  # three parts
        "pa1.!!!.AAAA",  # not base64url
        "pa1." + "A" * 5000,  # too long
        _token(_claims(), payload=_raw({**_claims(), "extra": 1})),  # unknown claim
        _token(_claims(), payload=_raw({**_claims(), "v": "3"})),  # not canonical (type)
        _token(_claims(), payload=_raw(_claims())),  # not canonical (key order/spacing)
        _token(_claims(kid="k2")),  # unknown key id
    ],
)
def test_malformed_or_non_canonical_assertions_are_invalid(token: str) -> None:
    assert _refusal(token) is AssertionRefusal.INVALID


def test_a_tampered_payload_fails_the_signature() -> None:
    good = _token(_claims())
    forged = encode_payload(OperatorAssertionClaims.model_validate(_claims(sub="usr-mallory")))
    assert _refusal(f"pa1.{forged}.{good.split('.')[2]}") is AssertionRefusal.INVALID


@pytest.mark.parametrize(
    ("overrides", "now", "valid"),
    [
        ({"exp": NOW + MAX_LIFETIME_SECONDS}, NOW, True),
        ({"exp": NOW + MAX_LIFETIME_SECONDS + 1}, NOW, False),  # too long
        ({}, NOW + 60, False),  # exp == now: expired
        ({}, NOW + 59, True),
        ({"iat": NOW + CLOCK_SKEW_SECONDS, "exp": NOW + 60}, NOW, True),
        ({"iat": NOW + CLOCK_SKEW_SECONDS + 1, "exp": NOW + 61}, NOW, False),  # future
        ({"exp": NOW}, NOW - 10, False),  # exp == iat
        ({"iss": "panasa-factory:other"}, NOW, False),
        ({"aud": audience("tenant-b", "agent-a")}, NOW, False),
        ({"aud": audience("tenant-a", "agent-b")}, NOW, False),
    ],
)
def test_lifetime_issuer_and_audience_boundaries(
    overrides: dict[str, Any], now: int, valid: bool
) -> None:
    token = _token(_claims(**overrides))
    if valid:
        assert _verify(token, now).sub == "usr-reviewer"
    else:
        assert _refusal(token, now) is AssertionRefusal.INVALID


BINDING = {
    "tenant_id": "tenant-a",
    "agent_id": "agent-a",
    "version": 3,
    "action": OperatorAction.HITL_DECIDE,
    "resource": "TAPR-1",
    "decision": "approved",
    "run_id": "run-1",
    "tool_name": "pay",
}


def test_an_exact_binding_passes() -> None:
    check_binding(_verify(_token(_claims())), **BINDING)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("tenant_id", "tenant-b"),
        ("agent_id", "agent-b"),
        ("version", 4),
        ("action", OperatorAction.RECONCILIATION_RESOLVE),
        ("resource", "TAPR-2"),
        ("decision", "rejected"),
        ("run_id", "run-2"),
        ("tool_name", None),
    ],
)
def test_any_other_binding_is_refused(field: str, value: Any) -> None:
    claims = _verify(_token(_claims()))
    with pytest.raises(OperatorAssertionError) as raised:
        check_binding(claims, **{**BINDING, field: value})  # type: ignore[arg-type]
    assert raised.value.refusal is AssertionRefusal.BINDING_MISMATCH


def _recorded(token: str, recorded_at: float) -> OperatorAssertionClaims:
    return verify_recorded_assertion(
        token, check_signature=_check, issuer=ISSUER, expected_audience=AUD, recorded_at=recorded_at
    )


@pytest.mark.parametrize(
    "recorded_at",
    [NOW - CLOCK_SKEW_SECONDS, NOW, NOW + 60, NOW + 60 + CLOCK_SKEW_SECONDS],
)
def test_a_recorded_assertion_verifies_at_its_recording_time_long_after_expiry(
    recorded_at: int,
) -> None:
    """The detective control re-verifies evidence long after the assertion expired: the
    lifetime is checked against the time the decision was recorded, not now."""
    assert _recorded(_token(_claims()), recorded_at).n == "n" * 24


@pytest.mark.parametrize(
    "token, recorded_at",
    [
        (_token(_claims()), NOW - CLOCK_SKEW_SECONDS - 1),  # recorded before it was issued
        (_token(_claims()), NOW + 60 + CLOCK_SKEW_SECONDS + 1),  # recorded after it expired
        (_token(_claims(iss="panasa-factory:other")), NOW),
        (_token(_claims(aud=audience("tenant-a", "agent-b"))), NOW),
        (_token(_claims(exp=NOW + MAX_LIFETIME_SECONDS + 1)), NOW),
        (_token(_claims(kid="k2")), NOW),  # unknown key
        (_token(_claims())[:-2] + "AA", NOW),  # forged signature
    ],
)
def test_a_recorded_assertion_that_was_not_live_or_is_not_genuine_is_invalid(
    token: str, recorded_at: int
) -> None:
    with pytest.raises(OperatorAssertionError) as raised:
        _recorded(token, recorded_at)
    assert raised.value.refusal is AssertionRefusal.INVALID
