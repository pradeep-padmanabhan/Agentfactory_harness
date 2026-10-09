"""Run the contract kits against reference providers, and prove they catch violations."""

import pytest

from panasa_runtime_core.config import KnowledgeBaseRef
from panasa_runtime_core.contracts import (
    AuditSink,
    Authenticator,
    Checkpoint,
    ContextProvider,
    EvaluationProvider,
    GuardrailProvider,
    HITLProvider,
    HITLRequest,
    MemoryProvider,
    MemoryQuery,
    MemoryResult,
    MemoryWrite,
    PlanningProvider,
    QuotaDecision,
    QuotaLimits,
    QuotaOutcome,
    QuotaProvider,
    RAGProvider,
    RecoveryProvider,
    ReviewKind,
    SecurityContext,
    StateProvider,
    TelemetryProvider,
    ToolCall,
    ToolDefinition,
    ToolOutcome,
    ToolProvider,
    ToolResult,
)
from panasa_runtime_core.testing import kits
from panasa_runtime_core.testing.builders import make_call, make_ctx
from panasa_runtime_core.testing.reference_fakes import (
    DictToolProvider,
    InMemoryHITLProvider,
    InMemoryMemoryProvider,
    InMemoryQuotaProvider,
    InMemoryStateProvider,
    StubAuditSink,
    StubAuthenticator,
    StubContextProvider,
    StubEvaluationProvider,
    StubGuardrailProvider,
    StubPlanningProvider,
    StubRAGProvider,
    StubRecoveryProvider,
    StubStateProvider,
    StubTelemetryProvider,
)
from tests.legacy_parity.fake_catalog import FIXTURE_TENANT, FakeCatalog

SHAPE_CASES = [
    (StubAuthenticator(), Authenticator),
    (StubContextProvider(), ContextProvider),
    (InMemoryMemoryProvider(), MemoryProvider),
    (StubPlanningProvider(), PlanningProvider),
    (DictToolProvider({}), ToolProvider),
    (StubRAGProvider(), RAGProvider),
    (StubGuardrailProvider(), GuardrailProvider),
    (StubRecoveryProvider(), RecoveryProvider),
    (StubStateProvider(), StateProvider),
    (InMemoryStateProvider(), StateProvider),
    (InMemoryHITLProvider(), HITLProvider),
    (StubEvaluationProvider(), EvaluationProvider),
    (StubTelemetryProvider(), TelemetryProvider),
    (InMemoryQuotaProvider(), QuotaProvider),
    (StubAuditSink(), AuditSink),
]


@pytest.mark.parametrize(
    ("implementation", "protocol"), SHAPE_CASES, ids=[p.__name__ for _, p in SHAPE_CASES]
)
def test_reference_providers_match_protocol_shape(implementation: object, protocol: type) -> None:
    kits.assert_protocol_shape(implementation, protocol)


def test_shape_kit_rejects_sync_method_for_async_contract() -> None:
    class SyncTools:
        def list_tools(self, security_context: SecurityContext) -> list[ToolDefinition]:
            return []

        async def execute(self, call: ToolCall, security_context: SecurityContext) -> ToolResult:
            raise NotImplementedError

    with pytest.raises(kits.ContractViolationError, match="must be async"):
        kits.assert_protocol_shape(SyncTools(), ToolProvider)


def test_shape_kit_rejects_wrong_parameters() -> None:
    class BadQuota:
        async def check(self, ctx: SecurityContext, limits: QuotaLimits) -> QuotaDecision:
            raise NotImplementedError

        async def record_cost(
            self, security_context: SecurityContext, cost_usd: float | None
        ) -> None:
            return None

    with pytest.raises(kits.ContractViolationError, match="parameters"):
        kits.assert_protocol_shape(BadQuota(), QuotaProvider)


def _tool_approval_request(ctx: SecurityContext) -> HITLRequest:
    return HITLRequest(
        security_context=ctx,
        run_id="run-1",
        kind=ReviewKind.TOOL_APPROVAL,
        trigger_code="tool_risk",
        tool_call=make_call(),
    )


async def test_hitl_reference_passes_kits(ctx: SecurityContext) -> None:
    provider = InMemoryHITLProvider()
    request = _tool_approval_request(ctx)
    await kits.check_hitl_claim_single_use(provider, ctx, request, provider.decide)
    await kits.check_hitl_concurrent_claims_single_winner(provider, ctx, request, provider.decide)
    await kits.check_hitl_unknown_review_never_approved(provider, ctx)


async def test_hitl_kit_catches_reusable_claim(ctx: SecurityContext) -> None:
    class AlwaysClaims(InMemoryHITLProvider):
        async def claim_resume(self, review_id: str, security_context: SecurityContext) -> bool:
            return True

    provider = AlwaysClaims()
    with pytest.raises(kits.ContractViolationError):
        await kits.check_hitl_claim_single_use(
            provider, ctx, _tool_approval_request(ctx), provider.decide
        )


async def test_memory_reference_passes_isolation_kit() -> None:
    await kits.check_memory_isolation(InMemoryMemoryProvider(), make_ctx)


async def test_memory_kit_catches_scope_leak() -> None:
    class IgnoresScope:
        def __init__(self) -> None:
            self.items: list[MemoryWrite] = []

        async def search(self, query: MemoryQuery) -> MemoryResult:
            from panasa_runtime_core.contracts import MemoryItem
            from panasa_runtime_core.testing.builders import NOW

            return MemoryResult(
                items=tuple(
                    MemoryItem(
                        memory_id=f"m{i}",
                        kind=w.kind,
                        session_id=w.session_id,
                        content=w.content,
                        created_at=NOW,
                    )
                    for i, w in enumerate(self.items)
                )
            )

        async def save(self, item: MemoryWrite) -> None:
            self.items.append(item)

    with pytest.raises(kits.ContractViolationError, match="leaked"):
        await kits.check_memory_isolation(IgnoresScope(), make_ctx)


async def test_tool_reference_passes_kits(ctx: SecurityContext) -> None:
    provider = DictToolProvider({"lookup": ToolDefinition(name="lookup")})
    await kits.check_tool_result_echoes_call_id(provider, ctx, make_call("call-77", "lookup"))
    await kits.check_unknown_tool_is_an_outcome(provider, ctx)


async def test_tool_kit_catches_wrong_call_id(ctx: SecurityContext) -> None:
    class WrongId(DictToolProvider):
        async def execute(self, call: ToolCall, security_context: SecurityContext) -> ToolResult:
            return ToolResult(call_id="other", outcome=ToolOutcome.SUCCESS)

    with pytest.raises(kits.ContractViolationError):
        await kits.check_tool_result_echoes_call_id(WrongId({}), ctx, make_call())


async def test_quota_reference_passes_budget_kit(ctx: SecurityContext) -> None:
    provider = InMemoryQuotaProvider(spent_usd=100.0)
    await kits.check_budget_never_fails_open(provider, ctx, QuotaLimits(monthly_budget_usd=50.0))


async def test_quota_kit_catches_budget_fail_open(ctx: SecurityContext) -> None:
    class FailsOpen(InMemoryQuotaProvider):
        async def check(
            self, security_context: SecurityContext, limits: QuotaLimits
        ) -> QuotaDecision:
            return QuotaDecision(outcome=QuotaOutcome.ALLOWED)

    with pytest.raises(kits.ContractViolationError):
        await kits.check_budget_never_fails_open(
            FailsOpen(), ctx, QuotaLimits(monthly_budget_usd=1.0)
        )


# --- Catalog resolver kits (Phase 3.1, P3-F1) ---------------------------------------

_KB, _CONNECTOR, _POLICY = "kb-kyc-policies", "conn-companies-house", "gp-kyc-strict"


def test_catalog_kits_pass_for_reference_catalog() -> None:
    catalog = FakeCatalog()
    kits.check_catalog_echoes_requested_id(catalog, FIXTURE_TENANT, _KB, _CONNECTOR, _POLICY)
    kits.check_catalog_unknown_is_none(catalog, FIXTURE_TENANT)
    kits.check_catalog_cross_tenant_refused(catalog, "tenant-other", _KB, _CONNECTOR, _POLICY)


@pytest.mark.parametrize("kind", ["knowledge_base", "connector", "guardrail_policy"])
def test_catalog_echo_kit_catches_wrong_id(kind: str) -> None:
    broken = FakeCatalog(wrong_id=frozenset({kind}))
    with pytest.raises(kits.ContractViolationError, match="echo"):
        kits.check_catalog_echoes_requested_id(broken, FIXTURE_TENANT, _KB, _CONNECTOR, _POLICY)


def test_catalog_kits_catch_substitution_and_tenant_leak() -> None:
    class Leaky(FakeCatalog):
        def resolve_knowledge_base(self, tenant_id: str, kb_id: str) -> KnowledgeBaseRef | None:
            return KnowledgeBaseRef(kb_id=kb_id, provider_kb_ref="ANY")

    with pytest.raises(kits.ContractViolationError, match="unknown knowledge base"):
        kits.check_catalog_unknown_is_none(Leaky(), FIXTURE_TENANT)
    with pytest.raises(kits.ContractViolationError, match="another tenant"):
        kits.check_catalog_cross_tenant_refused(Leaky(), "tenant-other", _KB, _CONNECTOR, _POLICY)


def test_registry_echo_kit_passes_for_reference_and_catches_broken() -> None:
    kits.check_catalog_registry_echo(FakeCatalog(), FIXTURE_TENANT, "companies-house", "conn-jira")
    with pytest.raises(kits.ContractViolationError, match=r"echo|requested connector"):
        kits.check_catalog_registry_echo(
            FakeCatalog(wrong_id=frozenset({"tool_registry"})),
            FIXTURE_TENANT,
            "companies-house",
            "conn-jira",
        )


async def test_state_compare_and_set_kit() -> None:
    from panasa_runtime_core.registry.noop import InMemoryStateProvider as DevStateProvider

    await kits.check_state_compare_and_set(InMemoryStateProvider(), make_ctx())
    await kits.check_state_compare_and_set(DevStateProvider(), make_ctx())

    class LastWriteWins(InMemoryStateProvider):
        async def save(self, checkpoint: Checkpoint, expected_sequence: int | None) -> None:
            self._checkpoints[checkpoint.run_id] = checkpoint

    with pytest.raises(kits.ContractViolationError, match="created twice"):
        await kits.check_state_compare_and_set(LastWriteWins(), make_ctx())
