"""Evaluation contract (contract only in P0). Evaluation is cross-cutting, not an
unconditional runtime LLM step (CLAUDE_COMMON §12.8)."""

from typing import Annotated, Protocol, runtime_checkable

from pydantic import Field, StringConstraints

from panasa_runtime_core.contracts.common import CoreModel, Frozen, RunId
from panasa_runtime_core.contracts.security import SecurityContext

MetricName = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_]{0,63}$")]


class EvaluationRequest(CoreModel):
    security_context: SecurityContext
    run_id: RunId
    metrics: tuple[MetricName, ...] = Field(min_length=1)


class EvaluationResult(CoreModel):
    scores: Annotated[dict[MetricName, float], Frozen] = Field(default_factory=dict)
    passed: bool
    failed_metrics: tuple[MetricName, ...] = ()


@runtime_checkable
class EvaluationProvider(Protocol):
    async def evaluate(self, request: EvaluationRequest) -> EvaluationResult: ...
