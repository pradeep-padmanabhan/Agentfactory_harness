"""draft.11 run-tree budgets (X11-11, D11-4).

The ROOT orchestrator run opens a ``TreeBudget``. Before a batch of delegations the parent
reserves DISJOINT ``EnvelopeSlice``s atomically (all or nothing) and checkpoints them
before any specialist is called (write-ahead). Each specialist enforces its slice; nested
orchestrators carve their own slices from it. Reconciliation charges actual usage (in full,
even above the slice — reported, never hidden) and returns the unused remainder; it is
idempotent per delegation key and durable.

Money is still charged once, by each agent's own ``QuotaProvider``; the tree budget is a
LIMIT, not a charge.
"""

import math
from collections.abc import Sequence
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Protocol, Self, runtime_checkable

from pydantic import (
    AwareDatetime,
    Field,
    NonNegativeFloat,
    NonNegativeInt,
    PositiveInt,
    model_validator,
)

from panasa_runtime_core.config.agent_definition import OrchestrationLimits, SpecialistBudget
from panasa_runtime_core.contracts.common import AgentId, CoreModel
from panasa_runtime_core.contracts.delegation import (
    MAX_DELEGATION_DEPTH,
    DelegationKey,
    DelegationReason,
    DelegationUsage,
    EnvelopeSlice,
    effective_deadline,
)


class TreeBudget(CoreModel):
    """Remaining budget of one run tree (or of a received slice, for nested trees)."""

    steps: NonNegativeInt
    tokens: NonNegativeInt | None = None
    cost_usd: NonNegativeFloat | None = None
    deadline: AwareDatetime
    max_parallel: PositiveInt = Field(le=8)
    max_depth: NonNegativeInt = Field(le=MAX_DELEGATION_DEPTH)
    hard_deadline: AwareDatetime | None = Field(default=None, exclude_if=lambda v: v is None)
    """draft.13 (D12-4): absolute bound; ``deadline`` is the active-time deadline."""
    paused_at: AwareDatetime | None = Field(default=None, exclude_if=lambda v: v is None)
    """draft.13 (D12-4): set while the tree clock is suspended (the root waits on
    specialists). Durable; ``apply_resume_clock`` adds the paused time to ``deadline``."""

    @model_validator(mode="after")
    def _hard_after_deadline(self) -> Self:
        if self.hard_deadline is not None and self.hard_deadline < self.deadline:
            raise ValueError("hard_deadline must not be before deadline")
        return self

    @classmethod
    def from_limits(cls, limits: OrchestrationLimits, opened_at: datetime) -> "TreeBudget":
        deadline = opened_at + timedelta(seconds=limits.tree_timeout_seconds)
        return cls(
            steps=limits.max_total_steps,
            tokens=limits.tree_max_tokens,
            cost_usd=limits.tree_cost_budget_usd,
            deadline=deadline,
            max_parallel=limits.max_parallel,
            max_depth=limits.max_delegation_depth,
            hard_deadline=deadline + timedelta(seconds=limits.max_specialist_wait_seconds),
        )

    @classmethod
    def from_slice(cls, received: EnvelopeSlice) -> "TreeBudget":
        """A nested orchestrator's tree is exactly the slice it received."""
        return cls(
            steps=received.steps,
            tokens=received.tokens,
            cost_usd=received.cost_usd,
            deadline=received.deadline,
            max_parallel=received.max_parallel,
            max_depth=received.max_depth,
            hard_deadline=received.hard_deadline,
        )


class SliceRequest(CoreModel):
    delegation_key: DelegationKey
    agent_id: AgentId
    cap: SpecialistBudget | None = None


class ReservationRefused(CoreModel):
    reason: DelegationReason


class SliceOutcome(CoreModel):
    slices: tuple[EnvelopeSlice, ...] = ()
    refused: ReservationRefused | None = None

    @model_validator(mode="after")
    def _either(self) -> Self:
        if (self.refused is None) == (not self.slices):
            raise ValueError("either slices or a refusal")
        return self


def plan_slices(
    remaining: TreeBudget, requests: Sequence[SliceRequest], now: datetime
) -> SliceOutcome:
    """Pure default policy (D11-4): equal split of the remaining budget, each slice further
    capped by its specialist budget; at least one step per slice. Refuses (typed) rather
    than over-committing."""
    count = len(requests)
    if count == 0:
        raise ValueError("no delegations to reserve")
    if remaining.paused_at is not None:
        raise ValueError("the run-tree clock is suspended; resume it before reserving")
    if count > remaining.max_parallel:
        return SliceOutcome(
            refused=ReservationRefused(reason=DelegationReason.PARALLELISM_EXCEEDED)
        )
    if remaining.max_depth < 1:
        return SliceOutcome(refused=ReservationRefused(reason=DelegationReason.DEPTH_EXCEEDED))
    if now >= remaining.deadline:
        return SliceOutcome(refused=ReservationRefused(reason=DelegationReason.DEADLINE_PASSED))
    steps = remaining.steps // count
    if steps < 1:
        return SliceOutcome(refused=ReservationRefused(reason=DelegationReason.STEPS_EXHAUSTED))
    tokens = None if remaining.tokens is None else remaining.tokens // count
    if tokens is not None and tokens < 1:
        return SliceOutcome(refused=ReservationRefused(reason=DelegationReason.TOKENS_EXHAUSTED))
    cost = (
        None if remaining.cost_usd is None else math.floor(remaining.cost_usd / count * 1e6) / 1e6
    )
    if cost is not None and cost <= 0:
        return SliceOutcome(refused=ReservationRefused(reason=DelegationReason.COST_EXHAUSTED))
    slices = []
    for request in requests:
        cap = request.cap
        slice_steps = min(steps, cap.max_steps) if cap and cap.max_steps else steps
        slice_tokens = tokens
        if cap and cap.max_tokens:
            slice_tokens = (
                cap.max_tokens if slice_tokens is None else min(slice_tokens, cap.max_tokens)
            )
        slice_cost = cost
        if cap and cap.max_cost_usd:
            slice_cost = (
                cap.max_cost_usd if slice_cost is None else min(slice_cost, cap.max_cost_usd)
            )
        slices.append(
            EnvelopeSlice(
                steps=slice_steps,
                tokens=slice_tokens,
                cost_usd=slice_cost,
                deadline=remaining.deadline,
                max_parallel=remaining.max_parallel,
                max_depth=remaining.max_depth - 1,
                hard_deadline=remaining.hard_deadline,
            )
        )
    return SliceOutcome(slices=tuple(slices))


def apply_reservation(remaining: TreeBudget, slices: Sequence[EnvelopeSlice]) -> TreeBudget:
    """draft.12: the tree budget after committing ``slices`` (pure; every ledger shares it)."""
    for piece in slices:
        remaining = remaining.model_copy(
            update={
                "steps": max(0, remaining.steps - piece.steps),
                "tokens": None
                if remaining.tokens is None
                else max(0, remaining.tokens - (piece.tokens or 0)),
                "cost_usd": None
                if remaining.cost_usd is None
                else max(0.0, round(remaining.cost_usd - (piece.cost_usd or 0.0), 6)),
            }
        )
    return remaining


def apply_reconciliation(
    remaining: TreeBudget, piece: EnvelopeSlice, usage: DelegationUsage
) -> tuple[TreeBudget, bool]:
    """draft.12: charge actual ``usage`` against a reserved ``piece`` and return the unused
    remainder to the tree. Usage above the slice is counted in full (clamped at zero) and
    reported (``over_slice``), never hidden. Pure; every ledger shares it."""
    tokens_used = usage.input_tokens + usage.output_tokens
    over = (
        usage.steps > piece.steps
        or (piece.tokens is not None and tokens_used > piece.tokens)
        or (
            piece.cost_usd is not None
            and usage.cost_usd is not None
            and usage.cost_usd > piece.cost_usd
        )
    )
    steps = max(0, remaining.steps + piece.steps - usage.steps)
    tokens = remaining.tokens
    if tokens is not None:
        tokens = max(0, tokens + (piece.tokens or 0) - tokens_used)
    cost = remaining.cost_usd
    if cost is not None:
        cost = max(0.0, round(cost + (piece.cost_usd or 0.0) - (usage.cost_usd or 0.0), 6))
        cost = math.floor(cost * 1e6) / 1e6
    updated = remaining.model_copy(update={"steps": steps, "tokens": tokens, "cost_usd": cost})
    return updated, over


def apply_suspend_clock(remaining: TreeBudget, now: datetime) -> TreeBudget:
    """draft.13 (D12-4): suspend the tree clock (idempotent: an already suspended tree is
    unchanged, so a repeated or recovered suspend never moves ``paused_at``)."""
    if remaining.paused_at is not None:
        return remaining
    return remaining.model_copy(update={"paused_at": now})


def apply_resume_clock(remaining: TreeBudget, now: datetime) -> TreeBudget:
    """draft.13 (D12-4): resume the clock; the paused time extends ``deadline``, never past
    ``hard_deadline``. Idempotent: a running tree is unchanged."""
    if remaining.paused_at is None:
        return remaining
    paused = max(0.0, (now - remaining.paused_at).total_seconds())
    deadline = effective_deadline(remaining.deadline, remaining.hard_deadline, paused)
    return remaining.model_copy(update={"deadline": deadline, "paused_at": None})


class ReconcileState(StrEnum):
    APPLIED = "applied"
    ALREADY_APPLIED = "already_applied"


class SliceReconciliation(CoreModel):
    state: ReconcileState
    charged: DelegationUsage
    over_slice: bool = False
    """Actual usage exceeded the reserved slice (counted in full; reported)."""


class SliceRecord(CoreModel):
    """draft.13 (D12-6): what the ledger holds for one key (write-ahead evidence)."""

    slice: EnvelopeSlice
    reconciliation: SliceReconciliation | None = None


@runtime_checkable
class TreeBudgetLedger(Protocol):
    """Durable run-tree budget store. Single writer per run (claim-once + checkpoint CAS),
    but implementations MUST still be atomic: concurrent ``reserve`` calls can never commit
    slices whose sum exceeds the remaining budget."""

    async def open_tree(self, tenant_id: str, root_run_id: str, budget: TreeBudget) -> None:
        """Idempotent for the same budget; refuses a different budget for an open tree."""
        ...

    async def reserve(
        self, tenant_id: str, root_run_id: str, requests: Sequence[SliceRequest], now: datetime
    ) -> SliceOutcome:
        """ATOMIC, all or nothing. Idempotent per delegation key: re-reserving the same keys
        returns the original slices (crash-safe write-ahead)."""
        ...

    async def reconcile(
        self, tenant_id: str, root_run_id: str, delegation_key: str, usage: DelegationUsage
    ) -> SliceReconciliation:
        """Charge actual usage once (durable, idempotent) and release the unused slice."""
        ...

    async def remaining(self, tenant_id: str, root_run_id: str) -> TreeBudget: ...

    async def lookup_slice(
        self, tenant_id: str, root_run_id: str, delegation_key: str
    ) -> SliceRecord | None:
        """draft.13 (D12-6): the reserved slice and its reconciliation, if any. A reserved
        but unreconciled key after a crash means the attempt's spend is UNKNOWN."""
        ...

    async def suspend_clock(self, tenant_id: str, root_run_id: str, now: datetime) -> TreeBudget:
        """draft.13 (D12-4): durable, idempotent (``apply_suspend_clock``)."""
        ...

    async def resume_clock(self, tenant_id: str, root_run_id: str, now: datetime) -> TreeBudget:
        """draft.13 (D12-4): durable, idempotent (``apply_resume_clock``)."""
        ...
