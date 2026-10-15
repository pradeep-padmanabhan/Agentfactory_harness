"""Framework-neutral execution settings and state (no LangGraph types)."""

from enum import StrEnum
from typing import Self

from pydantic import AwareDatetime, Field, NonNegativeInt, model_validator

from panasa_runtime_core.contracts.common import (
    AgentId,
    CoreModel,
    DefinitionHash,
    RunId,
    SessionId,
    TenantId,
    VersionLabel,
)
from panasa_runtime_core.contracts.lineage import RunLineage


class ExecutionSettings(CoreModel):
    max_iterations: int = Field(default=10, ge=1, le=50)
    timeout_seconds: float = Field(default=30.0, gt=0, le=3600)
    streaming: bool = False


class ExecutionStatus(StrEnum):
    RUNNING = "running"
    PAUSED = "paused"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class ExecutionState(CoreModel):
    run_id: RunId
    tenant_id: TenantId
    agent_id: AgentId
    agent_version: VersionLabel
    definition_hash: DefinitionHash
    """G3 (draft.6): the exact pinned definition this run executes. ``resume`` requires the
    same version AND hash, so a different artifact under a reused version label never
    continues a paused run."""
    session_id: SessionId
    settings: ExecutionSettings = Field(default_factory=ExecutionSettings)
    iteration: NonNegativeInt = 0
    status: ExecutionStatus = ExecutionStatus.RUNNING
    started_at: AwareDatetime
    updated_at: AwareDatetime
    lineage: RunLineage | None = Field(default=None, exclude_if=lambda v: v is None)
    """draft.11 (X11-3): set only by the Harness from a verified delegation. ``None`` is a root
    run; omitted from serialisation then, so root-run state is byte-identical to draft.10."""

    @model_validator(mode="after")
    def _check_bounds(self) -> Self:
        if self.iteration > self.settings.max_iterations:
            raise ValueError("iteration exceeds settings.max_iterations")
        if self.updated_at < self.started_at:
            raise ValueError("updated_at must not be before started_at")
        return self
