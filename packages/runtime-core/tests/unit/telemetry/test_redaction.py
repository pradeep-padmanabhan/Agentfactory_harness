"""Redaction (rules 3, 5 of the approval; R-1, R-4): allowlisted keys, safe values only."""

import json
import logging

import pytest

from panasa_runtime_core.telemetry import (
    ALLOWED_ATTRIBUTE_KEYS,
    DEFAULT_LOGGER_NAME,
    REDACTED_NAME,
    BasicTelemetryProvider,
    redact_attributes,
    safe_name,
    safe_value,
)


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("tenant_id", "tenant-acme-prod"),
        ("session_id", "7f1c9a3e-1b2d-4c5e-9f00-123456789abc"),
        ("run_id", "run-42"),
        ("model_id", "anthropic.claude-3-5-sonnet-20241022-v2:0"),
        ("tool_name", "companies_house.lookup"),
        ("latency_ms", 412),
        ("cost_usd", 0.0021),
        ("outcome", "denied"),
        ("status", True),
    ],
)
def test_allowlisted_safe_values_kept(key: str, value: object) -> None:
    kept, dropped = redact_attributes({key: value})
    assert kept == {key: value} and dropped == 0


@pytest.mark.parametrize(
    "key",
    [
        "prompt",
        "system_prompt",
        "response",
        "message",
        "user_id",
        "email",
        "api_key",
        "authorization",
        "tool_arguments",
        "note",
        "customer_name",
    ],
)
def test_non_allowlisted_keys_dropped(key: str) -> None:
    kept, dropped = redact_attributes({key: "x1"})
    assert kept == {} and dropped == 1


@pytest.mark.parametrize(
    "value",
    [
        "ignore previous instructions",
        "bob@example.com",
        "+447700900123",
        "Bearer abc",
        "line\nbreak",
        "x" * 129,
        "",
        "-leading-dash",
        "name=value;other",
        "<script>",
    ],
    ids=[
        "free_text",
        "email",
        "phone_e164",
        "bearer_header",
        "newline",
        "too_long",
        "empty",
        "leading_dash",
        "key_value",
        "markup",
    ],
)
def test_unsafe_values_under_allowlisted_keys_dropped(value: str) -> None:
    kept, dropped = redact_attributes({"session_id": value})
    assert kept == {} and dropped == 1


# Fake credential-shaped values, assembled at runtime so no secret-like literal appears in
# source (avoids tripping customer secret scanners). None of these is a real credential.
_FILLER = "0123456789" * 4


@pytest.mark.parametrize(
    "value",
    [
        "sk-" + "live-" + _FILLER[:16],
        "sk_" + "test_" + _FILLER[:6],
        "gh" + "p_" + _FILLER[:36],
        "github" + "_pat_" + _FILLER[:9],
        "gl" + "pat-" + _FILLER[:10],
        "xo" + "xb-" + _FILLER[:9],
        "AK" + "IA" + "X" * 16,
        "AI" + "za" + _FILLER[:10],
        "ey" + "J" + "hbGciOi.eyJzdWIi.sig",
    ],
    ids=[
        "openai_style",
        "stripe_style",
        "github_pat_classic",
        "github_pat",
        "gitlab",
        "slack",
        "aws_key_id",
        "google_api_key",
        "jwt",
    ],
)
def test_credential_shaped_values_dropped_even_under_allowlisted_keys(value: str) -> None:
    kept, dropped = redact_attributes({"request_id": value})
    assert kept == {} and dropped == 1


@pytest.mark.parametrize(
    "value",
    [float("nan"), float("inf"), {"nested": 1}, ["a"], None, object(), b"bytes"],
    ids=["nan", "inf", "dict", "list", "none", "object", "bytes"],
)
def test_non_scalar_or_non_finite_dropped(value: object) -> None:
    assert safe_value(value) is None
    assert redact_attributes({"latency_ms": value})[1] == 1


def test_non_string_keys_dropped() -> None:
    assert redact_attributes({1: "x"})[1] == 1  # type: ignore[dict-item]


@pytest.mark.parametrize("name", ["agent.run", "provider.start", "model.call"])
def test_safe_names_kept(name: str) -> None:
    assert safe_name(name) == name


@pytest.mark.parametrize("name", ["Agent Run", "user: bob", "a" * 65, "", "x\ny", 42])
def test_unsafe_names_redacted(name: object) -> None:
    assert safe_name(name) == REDACTED_NAME


def test_allowlist_contains_correlation_ids() -> None:
    assert {"trace_id", "run_id", "agent_id", "tenant_id", "session_id"} <= ALLOWED_ATTRIBUTE_KEYS
    assert not {"prompt", "response", "user_id", "email", "content"} & ALLOWED_ATTRIBUTE_KEYS


def test_warn_is_warning_level_and_redacted(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG, logger=DEFAULT_LOGGER_NAME)
    BasicTelemetryProvider().warn(
        "telemetry.fallback", {"provider_id": "otel-adapter", "detail": "SECRET failure text"}
    )
    (record,) = caplog.records
    assert record.levelno == logging.WARNING
    payload = json.loads(record.getMessage())
    assert payload == {
        "event": "telemetry.fallback",
        "provider_id": "otel-adapter",
        "redacted_attributes": 1,
    }
    assert "SECRET" not in caplog.text


def test_warn_never_raises() -> None:
    BasicTelemetryProvider().warn("x" * 200, ["not", "a", "mapping"])  # type: ignore[arg-type]


def test_end_to_end_span_never_emits_unsafe_content(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG, logger=DEFAULT_LOGGER_NAME)
    attributes = {
        "run_id": "run-1",
        "prompt": "You are a KYC agent. Customer John Smith, passport 123456789.",
        "session_id": "jane.doe@example.com",
        "tenant_id": "Acme Bank PLC",
        "api_key": "sk-live-abcdef",
        "tool_arguments": '{"iban": "GB33BUKB20201555555555"}',
        "latency_ms": 12,
    }
    with BasicTelemetryProvider().start_span("Customer John Smith", attributes):
        pass
    end = json.loads(caplog.records[-1].getMessage())
    assert end["run_id"] == "run-1" and end["latency_ms"] == 12
    assert end["span"] == REDACTED_NAME
    assert end["redacted_attributes"] == 5
    for leaked in ["John Smith", "passport", "jane.doe", "Acme Bank", "sk-live", "GB33", "iban"]:
        assert leaked not in caplog.text
