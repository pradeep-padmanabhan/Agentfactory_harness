"""Built-in NoOp/dev providers and BasicTelemetry conform to the contracts and fail safe."""

import pytest

from panasa_runtime_core.contracts import (
    AgentRequest,
    EvaluationRequest,
    ExecutionState,
    FailureContext,
    HITLRequest,
    MemoryKind,
    MemoryQuery,
    MemoryScope,
    MemoryWrite,
    PlanningRequest,
    RAGQuery,
    RecoveryAction,
    ReviewKind,
    SecurityContext,
    ToolOutcome,
)
from panasa_runtime_core.errors import ConfigurationError, ErrorCode
from panasa_runtime_core.registry import (
    CAPABILITY_PROTOCOLS,
    DEFAULT_NOOPS,
    SECURITY_CRITICAL,
    CapabilityName,
    InMemoryStateProvider,
    NoOpEvaluationProvider,
    NoOpHITLProvider,
    NoOpMemoryProvider,
    NoOpPlanningProvider,
    NoOpRAGProvider,
    NoOpRecoveryProvider,
    NoOpToolProvider,
    conformance_problems,
)
from panasa_runtime_core.telemetry import BasicTelemetryProvider
from panasa_runtime_core.testing import kits
from panasa_runtime_core.testing.builders import KB_REF, NOW, make_call, make_ctx

PROVIDERS: list[tuple[object, CapabilityName]] = [
    (NoOpMemoryProvider(), CapabilityName.MEMORY),
    (NoOpPlanningProvider(), CapabilityName.PLANNING),
    (NoOpRAGProvider(), CapabilityName.RAG),
    (NoOpToolProvider(), CapabilityName.TOOLS),
    (NoOpHITLProvider(), CapabilityName.HITL),
    (NoOpEvaluationProvider(), CapabilityName.EVALUATION),
    (NoOpRecoveryProvider(), CapabilityName.RECOVERY),
    (InMemoryStateProvider(), CapabilityName.STATE),
    (BasicTelemetryProvider(), CapabilityName.TELEMETRY),
]


@pytest.mark.parametrize(
    ("provider", "capability"), PROVIDERS, ids=[type(p).__name__ for p, _ in PROVIDERS]
)
def test_builtin_provider_conforms(provider: object, capability: CapabilityName) -> None:
    assert conformance_problems(provider, CAPABILITY_PROTOCOLS[capability]) == []


def test_default_noops_exclude_security_critical_context_and_state() -> None:
    excluded = SECURITY_CRITICAL | {CapabilityName.CONTEXT, CapabilityName.STATE}
    assert not set(DEFAULT_NOOPS) & excluded


async def test_noop_tools_deny_and_echo_call_id(ctx: SecurityContext) -> None:
    provider = NoOpToolProvider()
    assert await provider.list_tools(ctx) == []
    await kits.check_unknown_tool_is_an_outcome(provider, ctx)
    result = await provider.execute(make_call("c-9"), ctx)
    assert (result.call_id, result.outcome) == ("c-9", ToolOutcome.DENIED)


async def test_noop_hitl_never_approves(ctx: SecurityContext) -> None:
    provider = NoOpHITLProvider()
    await kits.check_hitl_unknown_review_never_approved(provider, ctx)
    request = HITLRequest(
        security_context=ctx,
        run_id="run",
        kind=ReviewKind.TOOL_APPROVAL,
        trigger_code="tool_risk",
        tool_call=make_call(),
    )
    with pytest.raises(ConfigurationError) as info:
        await provider.request_review(request)
    assert info.value.code is ErrorCode.CONFIGURATION_ERROR


async def test_noop_hitl_refuses_every_tenant() -> None:
    # check_hitl_cross_tenant_refused needs a created review; NoOp HITL never creates one,
    # so the equivalent property is asserted directly: nobody can read or claim anything.
    provider = NoOpHITLProvider()
    for ctx in (make_ctx(tenant_id="tenant-a"), make_ctx(tenant_id="tenant-b")):
        with pytest.raises(ConfigurationError):
            await provider.get_decision("TAPR-1", ctx)
        assert await provider.claim_resume("TAPR-1", ctx) is False


async def test_noop_evaluation_never_passes(ctx: SecurityContext) -> None:
    result = await NoOpEvaluationProvider().evaluate(
        EvaluationRequest(security_context=ctx, run_id="r", metrics=("faithfulness",))
    )
    assert result.passed is False
    assert result.failed_metrics == ("not_evaluated",)


async def test_noop_recovery_aborts() -> None:
    state = ExecutionState(
        run_id="r",
        tenant_id="t",
        agent_id="a",
        agent_version="1",
        definition_hash="sha256:" + "0" * 64,
        session_id="s",
        started_at=NOW,
        updated_at=NOW,
    )
    decision = await NoOpRecoveryProvider().handle(
        FailureContext(error_code=ErrorCode.TIMEOUT, stage="model.call"), state
    )
    assert decision.action is RecoveryAction.ABORT


async def test_noop_memory_planning_rag_are_empty(ctx: SecurityContext) -> None:
    scope = MemoryScope.from_security_context(ctx)
    memory = NoOpMemoryProvider()
    await memory.save(
        MemoryWrite(scope=scope, session_id="s", kind=MemoryKind.PERSISTENT, content="x")
    )
    assert (
        await memory.search(MemoryQuery(scope=scope, session_id="s", kind=MemoryKind.PERSISTENT))
    ).items == ()
    plan = await NoOpPlanningProvider().plan(
        PlanningRequest(
            security_context=ctx,
            request=AgentRequest(request_id="r", session_id="s", message="hi"),
        )
    )
    assert plan.steps == ()
    assert (
        await NoOpRAGProvider().retrieve(RAGQuery(knowledge_base=KB_REF, query="q"), ctx)
    ).chunks == ()


async def test_in_memory_state_refuses_other_tenants_and_agents() -> None:
    owner = make_ctx(tenant_id="tenant-a", agent_id="agent-a")
    others = [
        make_ctx(tenant_id="tenant-b", agent_id="agent-a"),
        make_ctx(tenant_id="tenant-a", agent_id="agent-b"),
    ]
    await kits.check_state_cross_tenant_refused(InMemoryStateProvider(), owner, others)
