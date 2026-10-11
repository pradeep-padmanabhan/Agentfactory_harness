"""draft.8 (C8-1..C8-7): contracts, kits and broken-provider proofs."""

import asyncio
from datetime import timedelta
from typing import Any

import pytest
from pydantic import ValidationError

from panasa_runtime_core.config import (
    GuardrailRef as ConfigGuardrailRef,
)
from panasa_runtime_core.config import (
    KnowledgeBaseRef as ConfigKnowledgeBaseRef,
)
from panasa_runtime_core.config import Severity, to_requirements, validate_definition
from panasa_runtime_core.contracts import (
    AuditEventType,
    BudgetReservation,
    ContentTrust,
    GuardrailAction,
    GuardrailContextRequest,
    GuardrailDecision,
    GuardrailRef,
    GuardrailRequest,
    GuardrailStage,
    KnowledgeBaseRef,
    QuotaLimits,
    QuotaOutcome,
    RAGQuery,
    RetrievalResult,
    RetrievedChunk,
    UsageRecord,
)
from panasa_runtime_core.contracts.rag import MAX_RETRIEVAL_CHARS
from panasa_runtime_core.registry import CapabilityName, RequirementLevel, RuntimeEnvironment
from panasa_runtime_core.testing import kits
from panasa_runtime_core.testing.builders import (
    GUARDRAIL_REF,
    KB_REF,
    NOW,
    make_ctx,
    make_definition,
)
from panasa_runtime_core.testing.kits import ContractViolationError
from panasa_runtime_core.testing.reference_fakes import (
    InMemoryQuotaProvider,
    InMemoryRAGProvider,
)

CTX = make_ctx()
OTHER_KB = KnowledgeBaseRef(kb_id="kb-2", provider_kb_ref="BDRKB0002")


# --- C8-1 / C8-2 guardrails ------------------------------------------------------------------


def test_guardrail_requests_name_policy_and_run() -> None:
    with pytest.raises(ValidationError):
        GuardrailRequest(security_context=CTX, text="x")  # type: ignore[call-arg]
    request = GuardrailRequest(security_context=CTX, policy=GUARDRAIL_REF, run_id="r", text="x")
    assert request.policy == GUARDRAIL_REF and request.run_id == "r"


@pytest.mark.parametrize(
    "trust",
    [ContentTrust.UNTRUSTED_HISTORY, ContentTrust.UNTRUSTED_RETRIEVED, ContentTrust.UNTRUSTED_TOOL],
)
def test_context_stage_accepts_untrusted_context(trust: ContentTrust) -> None:
    GuardrailContextRequest(
        security_context=CTX, policy=GUARDRAIL_REF, run_id="r", trust=trust, text="x"
    )


@pytest.mark.parametrize("trust", [ContentTrust.TRUSTED_SYSTEM, ContentTrust.UNTRUSTED_USER])
def test_context_stage_refuses_system_and_user_content(trust: ContentTrust) -> None:
    with pytest.raises(ValidationError):
        GuardrailContextRequest(
            security_context=CTX, policy=GUARDRAIL_REF, run_id="r", trust=trust, text="x"
        )


def test_context_stage_decision() -> None:
    decision = GuardrailDecision(
        stage=GuardrailStage.CONTEXT, action=GuardrailAction.BLOCK, reason_code="injection"
    )
    assert decision.stage is GuardrailStage.CONTEXT


def test_references_moved_but_identical() -> None:
    assert ConfigGuardrailRef is GuardrailRef and ConfigKnowledgeBaseRef is KnowledgeBaseRef


def test_new_audit_types() -> None:
    assert AuditEventType.GUARDRAIL_CONTEXT_BLOCKED.value == "guardrail.context_blocked"
    assert AuditEventType.GUARDRAIL_EXCEPTION_USED.value == "guardrail.exception_used"


class FailOpenGuardrail:
    """Broken: returns ALLOW when its backend is down."""

    def __init__(self) -> None:
        self.broken = False

    async def _decide(self, stage: GuardrailStage) -> GuardrailDecision:
        return GuardrailDecision(stage=stage, action=GuardrailAction.ALLOW)

    async def check_input(self, request: Any) -> GuardrailDecision:
        return await self._decide(GuardrailStage.INPUT)

    async def check_output(self, response: Any) -> GuardrailDecision:
        return await self._decide(GuardrailStage.OUTPUT)

    async def check_context(self, request: Any) -> GuardrailDecision:
        return await self._decide(GuardrailStage.CONTEXT)


class FailClosedGuardrail(FailOpenGuardrail):
    async def _decide(self, stage: GuardrailStage) -> GuardrailDecision:
        if self.broken:
            return GuardrailDecision(stage=stage, action=GuardrailAction.BLOCK, reason_code="down")
        return GuardrailDecision(stage=stage, action=GuardrailAction.ALLOW)


async def test_guardrail_kit() -> None:
    good = FailClosedGuardrail()
    await kits.check_guardrail_fails_closed(
        good, CTX, GUARDRAIL_REF, lambda: setattr(good, "broken", True)
    )
    bad = FailOpenGuardrail()
    with pytest.raises(ContractViolationError, match="fail closed"):
        await kits.check_guardrail_fails_closed(
            bad, CTX, GUARDRAIL_REF, lambda: setattr(bad, "broken", True)
        )


# --- C8-4 RAG -------------------------------------------------------------------------------


def test_rag_query_names_the_knowledge_base() -> None:
    with pytest.raises(ValidationError):
        RAGQuery(query="q")  # type: ignore[call-arg]
    assert RAGQuery(knowledge_base=KB_REF, query="q").knowledge_base == KB_REF


def test_retrieval_result_total_size_is_bounded() -> None:
    chunk = RetrievedChunk(content="x" * 100_000, source_ref="doc")
    RetrievalResult(chunks=(chunk, chunk))
    with pytest.raises(ValidationError, match="total size"):
        RetrievalResult(chunks=(chunk, chunk, RetrievedChunk(content="x", source_ref="d")))
    assert MAX_RETRIEVAL_CHARS == 200_000


def _rag() -> InMemoryRAGProvider:
    rag = InMemoryRAGProvider()
    rag.add("tenant-a", "agent-a", "kb-1", RetrievedChunk(content="refunds", source_ref="doc-1"))
    rag.add("tenant-a", "agent-a", "kb-2", RetrievedChunk(content="other", source_ref="doc-2"))
    return rag


async def test_rag_kit() -> None:
    others = [make_ctx(tenant_id="tenant-b"), make_ctx(agent_id="agent-b")]
    await kits.check_rag_scoped_to_tenant_agent_and_kb(_rag(), CTX, others, KB_REF, OTHER_KB)


class LeakyRAG(InMemoryRAGProvider):
    """Broken: ignores the caller's tenant."""

    async def retrieve(self, query: RAGQuery, security_context: Any) -> RetrievalResult:
        return RetrievalResult(
            chunks=tuple(self._corpus.get(("tenant-a", "agent-a", query.knowledge_base.kb_id), []))
        )


async def test_rag_kit_catches_cross_tenant_leak() -> None:
    rag = LeakyRAG()
    rag.add("tenant-a", "agent-a", "kb-1", RetrievedChunk(content="secret", source_ref="doc-1"))
    with pytest.raises(ContractViolationError, match="leaked"):
        await kits.check_rag_scoped_to_tenant_agent_and_kb(
            rag, CTX, [make_ctx(tenant_id="tenant-b")], KB_REF, OTHER_KB
        )


# --- C8-5 quota -----------------------------------------------------------------------------


def test_reservation_and_usage_rules() -> None:
    with pytest.raises(ValidationError):
        BudgetReservation(reservation_id="r", outcome=QuotaOutcome.RATE_LIMITED, reason_code="x")
    with pytest.raises(ValidationError):
        BudgetReservation(reservation_id="r", outcome=QuotaOutcome.BUDGET_EXCEEDED)
    with pytest.raises(ValidationError):
        BudgetReservation(
            reservation_id="r",
            outcome=QuotaOutcome.BUDGET_EXCEEDED,
            reason_code="b",
            reserved_usd=1.0,
        )
    with pytest.raises(ValidationError):
        UsageRecord(cost_usd=-0.1)
    assert UsageRecord().cost_usd is None


@pytest.mark.parametrize(
    "check",
    [
        kits.check_budget_reservations_atomic,
        kits.check_reservation_and_reconcile_idempotent,
        kits.check_release_frees_the_hold,
    ],
)
async def test_quota_kits_on_reference(check: Any) -> None:
    await check(InMemoryQuotaProvider(), CTX)


class RacyQuota(InMemoryQuotaProvider):
    """Broken: check-then-hold without the lock."""

    async def reserve(
        self, security_context: Any, limits: QuotaLimits, *, reservation_id: str, amount_usd: float
    ) -> BudgetReservation:  # type: ignore[override]
        scope = self._scope(security_context)
        committed = self.spent(security_context) + self.held(security_context)
        await asyncio.sleep(0)
        if (
            limits.monthly_budget_usd is not None
            and committed + amount_usd > limits.monthly_budget_usd
        ):
            return BudgetReservation(
                reservation_id=reservation_id, outcome=QuotaOutcome.BUDGET_EXCEEDED, reason_code="b"
            )
        self._held.setdefault(scope, {})[reservation_id] = amount_usd
        return BudgetReservation(
            reservation_id=reservation_id, outcome=QuotaOutcome.ALLOWED, reserved_usd=amount_usd
        )


class DoubleCountingQuota(InMemoryQuotaProvider):
    """Broken: counts every reconciliation."""

    async def reconcile(
        self, security_context: Any, *, reservation_id: str, usage: UsageRecord
    ) -> bool:
        scope = self._scope(security_context)
        self._held.get(scope, {}).pop(reservation_id, None)
        self._spent[scope] = self.spent(security_context) + (usage.cost_usd or 0)
        if (*scope, reservation_id) not in self._decisions:
            raise LookupError
        return True


async def test_quota_kits_catch_broken_providers() -> None:
    with pytest.raises(ContractViolationError, match="concurrent"):
        await kits.check_budget_reservations_atomic(RacyQuota(), CTX)
    with pytest.raises(ContractViolationError, match=r"counted again|more than once"):
        await kits.check_reservation_and_reconcile_idempotent(DoubleCountingQuota(), CTX)


async def test_reconcile_with_unknown_cost_releases_without_spending() -> None:
    quota = InMemoryQuotaProvider()
    limits = QuotaLimits(monthly_budget_usd=1.0)
    await quota.reserve(CTX, limits, reservation_id="u1", amount_usd=0.9)
    assert await quota.reconcile(CTX, reservation_id="u1", usage=UsageRecord(input_tokens=3))
    assert quota.spent(CTX) == 0.0 and quota.held(CTX) == 0.0
    assert quota.unpriced_calls[("tenant-a", "agent-a")] == 1


async def test_budgets_are_scoped_per_tenant_and_agent() -> None:
    quota = InMemoryQuotaProvider()
    limits = QuotaLimits(monthly_budget_usd=1.0)
    await quota.reserve(CTX, limits, reservation_id="a", amount_usd=1.0)
    other = await quota.reserve(
        make_ctx(tenant_id="tenant-b"), limits, reservation_id="a", amount_usd=1.0
    )
    assert other.outcome is QuotaOutcome.ALLOWED


# --- C8-6 planning, C8-7 guardrail exception ------------------------------------------------


def test_planning_disabled_by_default_and_requirement_follows() -> None:
    d = make_definition()
    assert d.capabilities.planning.enabled is False
    assert (
        to_requirements(d).for_capability(CapabilityName.PLANNING).level
        is RequirementLevel.DISABLED
    )
    enabled = make_definition(capabilities={"planning": {"enabled": True}})
    assert (
        to_requirements(enabled).for_capability(CapabilityName.PLANNING).level
        is RequirementLevel.REQUIRED
    )


def _exception(**overrides: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "exception_id": "gx-1",
        "tenant_id": "tenant-a",
        "agent_id": "agent-a",
        "approved_by_ref": "customer-approver-1",
        "approved_at": NOW - timedelta(days=1),
        "expires_at": NOW + timedelta(days=30),
        "reason_code": "legacy_guardrail_migration",
    }
    data.update(overrides)
    return data


def _legacy(**guardrails: Any) -> Any:
    return make_definition(provenance="legacy_projection", capabilities={"guardrails": guardrails})


def test_guardrail_exception_rules() -> None:
    _legacy(legacy_exception=_exception())
    with pytest.raises(ValidationError, match="legacy-projected"):
        make_definition(capabilities={"guardrails": {"legacy_exception": _exception()}})
    with pytest.raises(ValidationError, match="another tenant"):
        _legacy(legacy_exception=_exception(tenant_id="tenant-b"))
    with pytest.raises(ValidationError, match="90 days"):
        _legacy(legacy_exception=_exception(expires_at=NOW + timedelta(days=95)))
    with pytest.raises(ValidationError, match="without a policy"):
        _legacy(policy=GUARDRAIL_REF.model_dump(), legacy_exception=_exception())


def _codes(definition: Any, as_of: Any = None) -> dict[str, Severity]:
    return {
        p.code: p.severity
        for p in validate_definition(definition, RuntimeEnvironment.PRODUCTION, as_of=as_of)
    }


def test_production_requires_a_guardrail_policy() -> None:
    assert _codes(make_definition())["no_guardrail_policy_in_production"] is Severity.ERROR
    assert "no_guardrail_policy_in_production" not in _codes(
        make_definition(capabilities={"guardrails": {"policy": GUARDRAIL_REF.model_dump()}})
    )
    legacy = _legacy(legacy_exception=_exception())
    assert _codes(legacy, NOW)["guardrail_exception_in_use"] is Severity.WARNING
    expired = _codes(legacy, NOW + timedelta(days=31))
    assert expired["no_guardrail_policy_in_production"] is Severity.ERROR
    assert _codes(_legacy())["no_guardrail_policy_in_production"] is Severity.ERROR
