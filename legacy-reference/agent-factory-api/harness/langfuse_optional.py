"""Optional Langfuse export (R-HARNESS-02/03/04/05's "log to Langfuse").

R46/CLAUDE.md Section 41.4: Langfuse must stay an optional, customer-
controlled integration — never a mandatory dependency, never named in
customer-facing UI. `langfuse` is therefore deliberately NOT added to
pyproject.toml/uv.lock; this module only imports it lazily, inside
`log_trace`, and only when a developer has both set LANGFUSE_ENABLED=true
AND already `pip install langfuse`d it themselves. Any failure here
(disabled, not installed, misconfigured, network error) is swallowed and
reported as a harness note — it must never fail a test run.
"""

from __future__ import annotations

from typing import Any

from harness.config import HarnessConfig


def log_trace(
    config: HarnessConfig,
    name: str,
    score: float | None,
    metadata: dict[str, Any],
) -> str | None:
    """Returns a note to append to the run's notes list, or None if
    Langfuse export wasn't attempted (disabled)."""
    if not config.langfuse_enabled:
        return None
    if not (config.langfuse_host and config.langfuse_public_key and config.langfuse_secret_key):
        return f"Langfuse enabled but not fully configured — skipped trace {name!r}."

    try:
        from langfuse import Langfuse
    except ImportError:
        return (
            f"LANGFUSE_ENABLED=true but the `langfuse` package isn't installed — "
            f"skipped trace {name!r}. Run: pip install langfuse"
        )

    try:
        client = Langfuse(
            host=config.langfuse_host,
            public_key=config.langfuse_public_key,
            secret_key=config.langfuse_secret_key,
        )
        trace = client.trace(name=name, tags=["harness"], metadata=metadata)
        if score is not None:
            trace.score(name=f"{name}_score", value=score)
        client.flush()
    except Exception as exc:  # noqa: BLE001 — never let optional export break a run
        return f"Langfuse export failed for trace {name!r}: {exc}"
    return None
