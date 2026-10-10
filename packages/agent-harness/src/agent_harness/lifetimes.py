"""Approval and checkpoint lifetimes bounded by the key-retention policy (I-6, DT-32).

A paused run can only be resumed while the subject key that bound it is guaranteed to be
retained. The Harness therefore refuses (never silently shortens) any approval lifetime the
deployment's ``KeyRetentionPolicy`` does not cover, and treats a checkpoint older than
``max_checkpoint_lifetime`` as expired.
"""

from datetime import datetime

from panasa_runtime_core.config import VerifiedDefinition
from panasa_runtime_core.contracts import ExecutionState
from panasa_runtime_core.contracts.subject import KeyRetentionPolicy
from panasa_runtime_core.errors import CheckpointError, PolicyBlockedError

from agent_harness.errors import HarnessStartupError


class LifetimeGuard:
    __slots__ = ("_policy",)

    def __init__(self, policy: KeyRetentionPolicy) -> None:
        if not isinstance(policy, KeyRetentionPolicy):
            raise TypeError("LifetimeGuard requires a KeyRetentionPolicy")
        self._policy = policy

    @property
    def policy(self) -> KeyRetentionPolicy:
        return self._policy

    def check_definition(self, definition: VerifiedDefinition) -> None:
        """Start-up/resume check: the definition's HITL lifetime must be covered."""
        hitl = definition.definition.capabilities.hitl
        if hitl is not None and not self._policy.covers_approval_timeout(hitl.timeout_hours):
            raise HarnessStartupError(["approval_lifetime_exceeds_key_retention"])

    def approval_timeout_hours(self, requested: int) -> int:
        """The lifetime to put on a HITL request. Refuses anything not covered."""
        if requested < 1 or not self._policy.covers_approval_timeout(requested):
            raise PolicyBlockedError()
        return requested

    def checkpoint_expires_at(self, paused_at: datetime) -> datetime:
        return paused_at + self._policy.max_checkpoint_lifetime

    def require_resumable(self, execution: ExecutionState, now: datetime) -> None:
        """A checkpoint past its lifetime never resumes (fail closed, no step runs)."""
        if now >= self.checkpoint_expires_at(execution.updated_at):
            raise CheckpointError()
