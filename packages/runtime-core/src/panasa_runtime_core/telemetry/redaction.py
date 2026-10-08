"""Telemetry redaction: an allowlist of keys plus safe value shapes (R-1).

A denylist cannot catch content placed under an innocent-looking key, so basic
telemetry logs ONLY allowlisted operational keys whose values are numbers,
booleans or short opaque tokens. Everything else is dropped and counted; a
dropped value is never echoed, even partially.

Opaque correlation ids such as ``tenant_id`` and ``session_id`` are allowed
(R-4), but the token shape excludes spaces, ``@`` and ``+`` so free text, email
addresses and E.164 phone numbers cannot pass.
"""

import math
import re
from collections.abc import Mapping
from typing import Final

ALLOWED_ATTRIBUTE_KEYS: Final = frozenset(
    {
        # correlation (00 §16)
        "trace_id",
        "run_id",
        "agent_id",
        "agent_version",
        "tenant_id",
        "session_id",
        "runtime_version",
        "request_id",
        "span_id",
        # operational metadata
        "capability",
        "provider_id",
        "provider_version",
        "tool_name",
        "model_id",
        "model_provider",
        "iteration",
        "attempt",
        "outcome",
        "status",
        "reason_code",
        "error_code",
        "latency_ms",
        "input_tokens",
        "output_tokens",
        "total_tokens",
        "cost_usd",
    }
)
"""Extending this set is a reviewed code change."""

SAFE_TOKEN: Final = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$")
SECRET_LIKE: Final = re.compile(
    r"^(?:sk[-_]|pk[-_]|rk[-_]|ghp_|gho_|ghu_|ghs_|ghr_|github_pat_|glpat-|xox[abprs]-"
    r"|AKIA|ASIA|AIza|eyJ)"
)
"""Defense in depth: token-shaped values with well-known credential prefixes (API keys,
GitHub/GitLab/Slack tokens, AWS access key ids, Google API keys, JWTs) are dropped even
under an allowlisted key."""
SAFE_NAME: Final = re.compile(r"^[a-z][a-z0-9_.]{0,63}$")
REDACTED_NAME: Final = "redacted"

TelemetryScalar = str | int | float | bool


def safe_name(name: object) -> str:
    """Span/metric name if it is a simple dotted identifier, else ``"redacted"``."""
    return name if isinstance(name, str) and SAFE_NAME.fullmatch(name) else REDACTED_NAME


def safe_value(value: object) -> TelemetryScalar | None:
    """Return ``value`` if it is safe to log, else ``None``."""
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, str) and SAFE_TOKEN.fullmatch(value) and not SECRET_LIKE.match(value):
        return value
    return None


def redact_attributes(attributes: Mapping[str, object]) -> tuple[dict[str, TelemetryScalar], int]:
    """Keep only allowlisted keys with safe values. Returns (kept, dropped_count)."""
    kept: dict[str, TelemetryScalar] = {}
    dropped = 0
    try:
        items = list(attributes.items())
    except Exception:  # not a mapping: drop everything, never raise
        return {}, 1
    for key, value in items:
        if not isinstance(key, str) or key not in ALLOWED_ATTRIBUTE_KEYS:
            dropped += 1
            continue
        safe = safe_value(value)
        if safe is None:
            dropped += 1
            continue
        kept[key] = safe
    return kept, dropped
