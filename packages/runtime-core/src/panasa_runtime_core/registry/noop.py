"""Built-in NoOp / development providers (00 §18, Phase 2 plan §2.7).

All are ``production_ready=False`` and fail safe: they deny, never approve and
never report a passing evaluation. There are deliberately NO NoOps for
authentication, guardrails, quota or audit. NoOp HITL and InMemoryState exist for
explicit DEVELOPMENT/TEST registration only; they are never bound automatically.
"""

from collections.abc import Callable, Mapping
from types import MappingProxyType
from typing import Any, Final

from panasa_runtime_core import CONTRACT_VERSION, __version__
from panasa_runtime_core.contracts import (
    Checkpoint,
    CheckpointConflictError,
    EvaluationRequest,
    EvaluationResult,
    ExecutionPlan,
    ExecutionState,
    FailureContext,
    HITLRequest,
    MemoryQuery,
    MemoryResult,
    MemoryWrite,
    PendingReview,
    PlanningRequest,
    RAGQuery,
    RecoveryAction,
    RecoveryDecision,
    RetrievalResult,
    ReviewDecision,
    SecurityContext,
    ToolCall,
    ToolDefinition,
    ToolOutcome,
    ToolResult,
)
from panasa_runtime_core.errors import ConfigurationError
from panasa_runtime_core.registry.capabilities import CapabilityName
from panasa_runtime_core.registry.descriptors import ProviderDescriptor, ProviderOrigin


class NoOpMemoryProvider:
    async def search(self, query: MemoryQuery) -> MemoryResult:
        return MemoryResult()

    async def save(self, item: MemoryWrite) -> None:
        return None


class NoOpPlanningProvider:
    async def plan(self, request: PlanningRequest) -> ExecutionPlan:
        return ExecutionPlan()


class NoOpRAGProvider:
    async def retrieve(self, query: RAGQuery, security_context: SecurityContext) -> RetrievalResult:
        return RetrievalResult()


class NoOpToolProvider:
    async def list_tools(self, security_context: SecurityContext) -> list[ToolDefinition]:
        return []

    async def execute(self, call: ToolCall, security_context: SecurityContext) -> ToolResult:
        return ToolResult(
            call_id=call.call_id, outcome=ToolOutcome.DENIED, reason_code="no_tool_provider"
        )


class NoOpHITLProvider:
    """Never creates or approves a review: an action that needs approval cannot proceed."""

    async def request_review(self, request: HITLRequest) -> PendingReview:
        raise ConfigurationError("No HITL provider is configured")

    async def get_decision(
        self, review_id: str, security_context: SecurityContext
    ) -> ReviewDecision:
        raise ConfigurationError("No HITL provider is configured")

    async def claim_resume(self, review_id: str, security_context: SecurityContext) -> bool:
        return False


class NoOpEvaluationProvider:
    async def evaluate(self, request: EvaluationRequest) -> EvaluationResult:
        return EvaluationResult(passed=False, failed_metrics=("not_evaluated",))


class NoOpDelegationProvider:
    """Default for OPTIONAL resolution: delegation is never available. Orchestrators REQUIRE
    a real provider (``to_requirements``), so this never serves one."""

    async def delegate(self, assertion: Any, request: Any, security_context: Any) -> Any:
        return _unavailable(assertion)

    async def status(self, assertion: Any, security_context: Any) -> Any:
        return _unavailable(assertion)

    async def cancel(self, assertion: Any, security_context: Any) -> Any:
        return _unavailable(assertion)


def _unavailable(assertion: Any) -> Any:
    from panasa_runtime_core.contracts.delegation import (
        DelegationReason,
        DelegationResult,
        DelegationStatus,
    )

    return DelegationResult(
        delegation_key=assertion.claims.delegation_key,
        status=DelegationStatus.FAILED,
        reason=DelegationReason.SPECIALIST_UNAVAILABLE,
    )


class NoOpRecoveryProvider:
    async def handle(self, failure: FailureContext, state: ExecutionState) -> RecoveryDecision:
        return RecoveryDecision(action=RecoveryAction.ABORT)


class InMemoryStateProvider:
    """DEVELOPMENT/TEST only. Checkpoints are owned by (tenant, agent); others are refused."""

    def __init__(self) -> None:
        self._checkpoints: dict[str, Checkpoint] = {}

    async def save(self, checkpoint: Checkpoint, expected_sequence: int | None) -> None:
        """Compare-and-set (draft.4 D4-Q2). No await between check and write, so the
        check-and-set is atomic on the event loop."""
        current = self._checkpoints.get(checkpoint.run_id)
        if expected_sequence is None:
            if current is not None or checkpoint.sequence != 0:
                raise CheckpointConflictError()
        elif (
            current is None
            or current.sequence != expected_sequence
            or checkpoint.sequence != expected_sequence + 1
            or (current.tenant_id, current.agent_id) != (checkpoint.tenant_id, checkpoint.agent_id)
        ):
            raise CheckpointConflictError()
        self._checkpoints[checkpoint.run_id] = checkpoint

    async def load(self, run_id: str, security_context: SecurityContext) -> Checkpoint:
        checkpoint = self._checkpoints.get(run_id)
        owner = (security_context.tenant_id, security_context.agent_id)
        if checkpoint is None or (checkpoint.tenant_id, checkpoint.agent_id) != owner:
            raise LookupError("unknown checkpoint")
        return checkpoint


def builtin_descriptor(
    capability: CapabilityName, provider_id: str, *, production_ready: bool
) -> ProviderDescriptor:
    return ProviderDescriptor(
        capability=capability,
        provider_id=provider_id,
        provider_version=__version__,
        contract_version=CONTRACT_VERSION,
        production_ready=production_ready,
        origin=ProviderOrigin.BUILTIN,
    )


def dev_descriptor(capability: CapabilityName, provider_id: str) -> ProviderDescriptor:
    """Descriptor for explicitly registering a NoOp/dev provider in DEVELOPMENT/TEST."""
    return ProviderDescriptor(
        capability=capability,
        provider_id=provider_id,
        provider_version=__version__,
        contract_version=CONTRACT_VERSION,
        production_ready=False,
    )


DEFAULT_NOOPS: Final[Mapping[CapabilityName, Callable[[], object]]] = MappingProxyType(
    {
        CapabilityName.MEMORY: NoOpMemoryProvider,
        CapabilityName.PLANNING: NoOpPlanningProvider,
        CapabilityName.RAG: NoOpRAGProvider,
        CapabilityName.TOOLS: NoOpToolProvider,
        CapabilityName.EVALUATION: NoOpEvaluationProvider,
        CapabilityName.RECOVERY: NoOpRecoveryProvider,
        CapabilityName.DELEGATION: NoOpDelegationProvider,
    }
)
"""NoOps bound automatically for OPTIONAL, non-security-critical capabilities with no
registered provider. ``context`` and ``state`` have no default (resolution fails)."""
