"""Engines for local modes.

- The local test engine (Phase 5 §3.7): Core's ``ReferenceEngine`` behind a factory that is
  explicitly NOT production-grade, so the Harness refuses it in PRODUCTION (H-3). It stays
  the default and needs nothing beyond this package (offline tests).
- ``PANASA_ENGINE=langgraph`` selects the LangGraph adapter (``panasa-langgraph-adapter``,
  Phase 6) when it is installed; it is never a dependency of this package."""

from collections.abc import Mapping
from typing import Any, Final

from agent_harness.composition import ProviderConfigurationError
from panasa_runtime_core.contracts import StateProvider
from panasa_runtime_core.framework import CheckpointPayloadStore, ExecutionEngine
from panasa_runtime_core.testing.reference_engine import ReferenceEngine


class LocalTestEngineFactory:
    production_grade: Final = False

    def __call__(self, state: StateProvider, payloads: CheckpointPayloadStore) -> ExecutionEngine:
        return ReferenceEngine(state, payloads)


ENV_ENGINE: Final = "PANASA_ENGINE"


def local_engine_factory(env: Mapping[str, str]) -> Any:
    """``PANASA_ENGINE``: ``local`` (default, offline test engine) or ``langgraph`` (the
    LangGraph adapter, imported only when selected and installed). Anything else is
    refused. Neither engine is production-grade in local modes."""
    selected = env.get(ENV_ENGINE, "local")
    if selected == "local":
        return LocalTestEngineFactory()
    if selected == "langgraph":
        try:
            from panasa_langgraph_adapter import LangGraphEngineFactory
        except ImportError:
            raise ProviderConfigurationError(["missing:panasa-langgraph-adapter"]) from None
        return LangGraphEngineFactory()
    raise ProviderConfigurationError([f"invalid:{ENV_ENGINE}"])
