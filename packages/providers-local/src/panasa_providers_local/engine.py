"""Local test engine (Phase 5 §3.7): Core's ``ReferenceEngine`` behind a factory that is
explicitly NOT production-grade, so the Harness refuses it in PRODUCTION (H-3). It is not
the LangGraph adapter (P4-D2 pending); it is validated against the Core engine kit only."""

from typing import Final

from panasa_runtime_core.contracts import StateProvider
from panasa_runtime_core.framework import CheckpointPayloadStore, ExecutionEngine
from panasa_runtime_core.testing.reference_engine import ReferenceEngine


class LocalTestEngineFactory:
    production_grade: Final = False

    def __call__(self, state: StateProvider, payloads: CheckpointPayloadStore) -> ExecutionEngine:
        return ReferenceEngine(state, payloads)
