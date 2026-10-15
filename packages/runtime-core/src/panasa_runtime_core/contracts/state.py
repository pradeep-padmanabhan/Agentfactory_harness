"""Checkpoint contract (00 §15). Payload by reference only: the full state lives in
customer-controlled storage behind the provider, never inline in the contract (L9)."""

from typing import Annotated, Protocol, runtime_checkable

from pydantic import AwareDatetime, Field, NonNegativeInt, PositiveInt, StringConstraints

from panasa_runtime_core.contracts.common import (
    AgentId,
    CoreModel,
    DefinitionHash,
    RunId,
    TenantId,
    VersionLabel,
)
from panasa_runtime_core.contracts.lineage import RunLineage
from panasa_runtime_core.contracts.security import SecurityContext
from panasa_runtime_core.errors import CheckpointError


class Checkpoint(CoreModel):
    run_id: RunId
    tenant_id: TenantId
    agent_id: AgentId
    agent_version: VersionLabel
    definition_hash: DefinitionHash
    """draft.7 (C4A-2): the exact pinned definition of the run, so a resume can select
    the original definition from checkpoint METADATA, before reading the payload."""
    schema_version: PositiveInt
    created_at: AwareDatetime
    payload_ref: Annotated[str, StringConstraints(min_length=1, max_length=1024)]
    sequence: NonNegativeInt
    """draft.4 (D4-Q2): +1 on every save of a run; the compare-and-set key."""
    lineage: RunLineage | None = Field(default=None, exclude_if=lambda v: v is None)
    """draft.11 (X11-3): the run's lineage as METADATA, written by the engine from
    ``ExecutionState.lineage``. A resume refuses a checkpoint whose metadata lineage
    differs from the payload's (the engine and the Harness both check). Omitted for a
    root run, so root checkpoints are byte-identical to draft.10."""


class CheckpointConflictError(CheckpointError):
    """Compare-and-set failed: another writer saved this run first (draft.4 D4-Q2).
    Carries no checkpoint content."""


@runtime_checkable
class StateProvider(Protocol):
    async def save(self, checkpoint: Checkpoint, expected_sequence: int | None) -> None:
        """Compare-and-set save (draft.4 D4-Q2).

        ``expected_sequence=None``: create; the run must not exist yet and
        ``checkpoint.sequence`` must be 0. Otherwise the stored sequence must equal
        ``expected_sequence`` and ``checkpoint.sequence`` must be ``expected_sequence + 1``.
        Any mismatch raises ``CheckpointConflictError`` and stores nothing. Concurrent
        saves with the same expectation: exactly one succeeds.
        """
        ...

    async def load(self, run_id: RunId, security_context: SecurityContext) -> Checkpoint:
        """Must refuse checkpoints belonging to another tenant or agent."""
        ...
