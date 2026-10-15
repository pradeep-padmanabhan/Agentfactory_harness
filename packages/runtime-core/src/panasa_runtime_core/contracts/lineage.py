"""draft.11 run lineage (X11-3): parent-child relationship and correlation of a run tree.

Kept free of configuration imports so ``ExecutionState`` can carry it. Set only by the
Harness from a VERIFIED delegation assertion (or as a root run), never from request input.
"""

from typing import Final, Self

from pydantic import Field, NonNegativeInt, PositiveInt, model_validator

from panasa_runtime_core.contracts.common import (
    AgentId,
    CoreModel,
    DefinitionHash,
    Identifier,
    RunId,
)

MAX_DELEGATION_DEPTH: Final = 5


class SpecialistPin(CoreModel):
    agent_id: AgentId
    version: PositiveInt
    definition_hash: DefinitionHash


class RunLineage(CoreModel):
    root_run_id: RunId
    correlation_id: Identifier
    parent_run_id: RunId | None = None
    parent: SpecialistPin | None = None
    depth: NonNegativeInt = Field(default=0, le=MAX_DELEGATION_DEPTH)
    ancestry: tuple[SpecialistPin, ...] = Field(default=(), max_length=MAX_DELEGATION_DEPTH)

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if self.correlation_id != self.root_run_id:
            raise ValueError("correlation_id is the root run id")
        if self.depth != len(self.ancestry):
            raise ValueError("depth must equal the ancestry length")
        if (self.parent is None) != (self.parent_run_id is None):
            raise ValueError("parent and parent_run_id are set together")
        if (self.depth == 0) != (self.parent is None):
            raise ValueError("a root run has no parent; a child has both parent fields")
        if self.parent is not None and self.ancestry[-1] != self.parent:
            raise ValueError("the parent must be the last ancestor")
        return self

    @classmethod
    def root(cls, run_id: str) -> "RunLineage":
        return cls(root_run_id=run_id, correlation_id=run_id)

    def child(self, parent: SpecialistPin, parent_run_id: str) -> "RunLineage":
        return RunLineage(
            root_run_id=self.root_run_id,
            correlation_id=self.correlation_id,
            parent_run_id=parent_run_id,
            parent=parent,
            depth=self.depth + 1,
            ancestry=(*self.ancestry, parent),
        )
