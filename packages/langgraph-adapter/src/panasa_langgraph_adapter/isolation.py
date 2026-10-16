"""Outbound-tracing isolation for LangGraph execution (P4-D9, Phase 4.0 evidence).

LangSmith tracing can be switched on by environment variables alone (measured: 7 outbound
attempts per tiny run). Every graph execution therefore runs inside
``tracing_context(enabled=False)``, and PRODUCTION refuses to execute at all while a tracing
variable is set to ``true``. This module is the ONLY place that touches ``langsmith``; no
LangSmith client is ever constructed.
"""

import contextlib
import os
from collections.abc import Iterator, Mapping
from typing import Final

from langsmith.run_helpers import tracing_context

TRACING_VARIABLES: Final = (
    "LANGSMITH_TRACING",
    "LANGSMITH_TRACING_V2",
    "LANGCHAIN_TRACING",
    "LANGCHAIN_TRACING_V2",
)


def tracing_requested(env: Mapping[str, str] | None = None) -> bool:
    """True if any LangSmith/LangChain tracing variable asks for tracing."""
    source = os.environ if env is None else env
    return any(source.get(name, "").strip().lower() == "true" for name in TRACING_VARIABLES)


@contextlib.contextmanager
def tracing_disabled() -> Iterator[None]:
    """Suppress LangSmith tracing regardless of the environment."""
    with tracing_context(enabled=False):
        yield


__all__ = ["TRACING_VARIABLES", "tracing_disabled", "tracing_requested"]
