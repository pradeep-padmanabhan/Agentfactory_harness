"""Checkpoint contract (00 §15). Payload by reference only: the full state lives in
customer-controlled storage behind the provider, never inline in the contract (L9)."""

from collections.abc import Sequence
from typing import TYPE_CHECKING, Annotated, Protocol, runtime_checkable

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

if TYPE_CHECKING:
    from panasa_runtime_core.contracts.audit import AuditEvent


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
    payload_digest: Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")] | None = Field(
        default=None, exclude_if=lambda v: v is None
    )
    """P2-R1 D-F03-1: sha256 (hex) of the payload at ``payload_ref``. Written by the
    runtime's sealer (``contracts.checkpoint_integrity``), never by a provider."""
    payload_mac: Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")] | None = Field(
        default=None, exclude_if=lambda v: v is None
    )
    """P2-R1 D-F03-1: keyed MAC binding tenant, agent, run, sequence, reference and digest.
    The three integrity fields are omitted when absent, so checkpoints written before
    P2-R1 keep their exact bytes (and are refused on load as unverified legacy)."""
    payload_key_version: NonNegativeInt | None = Field(default=None, exclude_if=lambda v: v is None)
    """P2-R1 D-F03-1: the key-ring version the MAC key was derived from."""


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


# --- D16F F7.2 (additive): atomic final execution state + mandatory audit -----------------


@runtime_checkable
class RunFinalizer(Protocol):
    """Optional capability of a ``StateProvider`` (D16F F7.2, additive). ``finalize`` is the
    same compare-and-set as ``save`` (``expected_sequence`` is required) and commits the given
    audit events in the SAME transaction: either the final checkpoint and every event are
    committed, or neither is. An ambiguous commit is reconciled (this call's own committed
    write is recognised) before anything is repeated. ``CheckpointConflictError`` when another
    writer saved first; any store failure propagates (nothing claimed)."""

    async def finalize(
        self,
        checkpoint: Checkpoint,
        expected_sequence: int,
        events: Sequence["AuditEvent"],
        payload: bytes | None = None,
    ) -> None:
        """``payload``: when given, the checkpoint payload is stored at
        ``checkpoint.payload_ref`` in the same transaction (the final state never depends on a
        separate payload write)."""
        ...
