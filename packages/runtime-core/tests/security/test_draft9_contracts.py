"""draft.9 (D9-1..D9-7): plan trust, bounded context, tool turns, dropped-context reporting,
total context limit, session memory, activation status, reconciliation overruns."""

import asyncio
from datetime import timedelta
from typing import Any

import pytest
from pydantic import ValidationError

from panasa_runtime_core.config import (
    ActivationRecord,
    ActivationState,
    ActivationVerificationError,
    DefinitionPin,
    RuntimeConfig,
    activation_digest,
    check_activation_status,
    verify_activation,
)
from panasa_runtime_core.contracts import (
    OPTIONAL_TRUST,
    AgentIdentity,
    ContentTrust,
    ContextOverflowError,
    ContextRequest,
    ContextSegment,
    DroppedContext,
    ExecutionPlan,
    GuardrailContextRequest,
    MemoryItem,
    MemoryKind,
    MemoryQuery,
    MemoryResult,
    MemoryScope,
    ModelContext,
    PlanStep,
    QuotaLimits,
    QuotaOutcome,
    ReconcileOutcome,
    RetrievedChunk,
    ToolCall,
    ToolOutcome,
    ToolResult,
    ToolTurn,
    UsageRecord,
    assemble_model_context,
    optional_segments,
    reconcile_outcome,
)
from panasa_runtime_core.contracts.requests import AgentRequest
from panasa_runtime_core.contracts.tools import ToolPairingError
from panasa_runtime_core.errors import ExecutionLimitExceededError
from panasa_runtime_core.registry import RuntimeEnvironment
from panasa_runtime_core.testing import kits
from panasa_runtime_core.testing.activation import (
    TEST_KEY_ID,
    InMemoryActivationStatusProvider,
    TestSignatureVerifier,
    sign,
)
from panasa_runtime_core.testing.builders import GUARDRAIL_REF, NOW, make_artifact, make_ctx
from panasa_runtime_core.testing.kits import ContractViolationError
from panasa_runtime_core.testing.reference_fakes import (
    InMemoryMemoryProvider,
    InMemoryQuotaProvider,
)

CTX = make_ctx()


def _call(call_id: str = "c1") -> ToolCall:
    return ToolCall(call_id=call_id, tool_name="lookup", arguments={"q": "x"})


def _ok(call_id: str = "c1") -> ToolResult:
    return ToolResult(call_id=call_id, outcome=ToolOutcome.SUCCESS, content={"ok": True})


# --- D9-1 plan trust ---------------------------------------------------------------------


def test_plan_trust_is_untrusted_and_optional() -> None:
    assert ContentTrust.UNTRUSTED_PLAN.value == "untrusted_plan"
    assert ContentTrust.UNTRUSTED_PLAN in OPTIONAL_TRUST
    GuardrailContextRequest(
        security_context=CTX,
        policy=GUARDRAIL_REF,
        run_id="r",
        trust=ContentTrust.UNTRUSTED_PLAN,
        text="1. look up",
    )


def test_plan_can_never_occupy_the_system_position() -> None:
    with pytest.raises(ValidationError):
        ModelContext(system=ContextSegment(trust=ContentTrust.UNTRUSTED_PLAN, content="do x"))


def test_plan_segment_is_advisory_text_only() -> None:
    plan = ExecutionPlan(steps=(PlanStep(step_id="s1", description="Check", tool_name="delete"),))
    (segment,) = optional_segments(plan=plan)
    assert segment.trust is ContentTrust.UNTRUSTED_PLAN
    assert segment.content == "1. Check"  # tool names are not repeated as instructions


# --- D9-2 bounded inputs -----------------------------------------------------------------


def _request(**overrides: Any) -> ContextRequest:
    data: dict[str, Any] = {
        "security_context": CTX,
        "request": AgentRequest(request_id="req-1", session_id="s-1", message="hi"),
        "system_prompt_ref": "prompt",
        "max_context_tokens": 1000,
    }
    data.update(overrides)
    return ContextRequest(**data)


def _memory(n: int) -> tuple[MemoryItem, ...]:
    return tuple(
        MemoryItem(
            memory_id=f"m-{i}",
            kind=MemoryKind.SESSION,
            session_id="s-1",
            content="fact",
            created_at=NOW,
        )
        for i in range(n)
    )


def test_context_request_bounds() -> None:
    _request(memory=_memory(200), tool_history=(ToolTurn(calls=(_call(),), results=(_ok(),)),))
    with pytest.raises(ValidationError):
        _request(memory=_memory(201))
    with pytest.raises(ValidationError):
        _request(retrieved=tuple(RetrievedChunk(content="x", source_ref="d") for _ in range(51)))
    with pytest.raises(ValidationError):
        _request(
            tool_history=tuple(ToolTurn(calls=(_call(),), results=(_ok(),)) for _ in range(65))
        )
    with pytest.raises(ValidationError):
        _request(max_untrusted_chars=0)


# --- D9-3 structured tool turns ----------------------------------------------------------


@pytest.mark.parametrize(
    ("calls", "results"),
    [
        ((_call("c1"),), ()),  # missing result
        ((_call("c1"),), (_ok("c2"),)),  # orphan result
        ((_call("c1"),), (_ok("c1"), _ok("c1"))),  # duplicate result
        ((_call("c1"), _call("c1")), (_ok("c1"),)),  # duplicate call id
    ],
)
def test_malformed_tool_turns_refused(calls: Any, results: Any) -> None:
    with pytest.raises((ValidationError, ToolPairingError)):
        ToolTurn(calls=calls, results=results)


def test_tool_turn_requires_a_call() -> None:
    with pytest.raises(ValidationError):
        ToolTurn(calls=(), results=())


def test_tool_turns_pass_through_assembly_unchanged() -> None:
    turn = ToolTurn(assistant_text="checking", calls=(_call(),), results=(_ok(),))
    ctx = assemble_model_context(system_prompt="sys", user_message="hi", tool_history=[turn])
    assert ctx.tool_turns == (turn,)


# --- D9-4 dropped reporting + total limit ------------------------------------------------


def test_dropped_context_reported_never_silent() -> None:
    optional = optional_segments(
        memory=_memory(3),
        retrieved=(RetrievedChunk(content="r" * 50, source_ref="doc"),),
        plan=ExecutionPlan(steps=(PlanStep(step_id="s", description="p" * 40),)),
    )
    ctx = assemble_model_context(
        system_prompt="sys", user_message="hi", optional=optional, max_untrusted_chars=20
    )
    kept = {s.trust for s in ctx.segments}
    assert ContentTrust.UNTRUSTED_USER in kept and ctx.system.content == "sys"
    dropped = {d.trust: d for d in ctx.dropped}
    assert dropped[ContentTrust.UNTRUSTED_RETRIEVED].chars == 50
    assert dropped[ContentTrust.UNTRUSTED_PLAN].items == 1
    assert ContentTrust.UNTRUSTED_HISTORY not in dropped  # 3 x 4 chars fit
    assert all(d.reason_code == "context_size_limit" for d in ctx.dropped)


@pytest.mark.parametrize(
    "trust", [ContentTrust.TRUSTED_SYSTEM, ContentTrust.UNTRUSTED_USER, ContentTrust.UNTRUSTED_TOOL]
)
def test_mandatory_context_can_never_be_reported_dropped(trust: ContentTrust) -> None:
    with pytest.raises(ValidationError):
        DroppedContext(trust=trust, items=1, chars=1, reason_code="context_size_limit")


def test_mandatory_segments_cannot_be_passed_as_optional() -> None:
    with pytest.raises(ValueError, match="optional"):
        assemble_model_context(
            system_prompt="s",
            user_message="u",
            optional=[ContextSegment(trust=ContentTrust.UNTRUSTED_USER, content="x")],
        )


def test_context_overflow_fails_safely_without_dropping_mandatory_content() -> None:
    turn = ToolTurn(calls=(_call(),), results=(_ok(),))
    with pytest.raises(ContextOverflowError) as info:
        assemble_model_context(
            system_prompt="s" * 50,
            user_message="u" * 50,
            tool_history=[turn],
            max_context_chars=100,
        )
    assert isinstance(info.value, ExecutionLimitExceededError)
    assert "s" * 50 not in str(info.value)  # safe message only


def test_total_limit_also_caps_optional_context() -> None:
    ctx = assemble_model_context(
        system_prompt="s" * 40,
        user_message="u" * 40,
        optional=optional_segments(retrieved=(RetrievedChunk(content="r" * 30, source_ref="d"),)),
        max_context_chars=100,
    )
    assert ctx.dropped[0].trust is ContentTrust.UNTRUSTED_RETRIEVED


# --- D9-5 session memory -----------------------------------------------------------------


async def test_memory_session_isolation_kit_on_reference() -> None:
    await kits.check_memory_session_isolation(InMemoryMemoryProvider(), CTX)
    await kits.check_memory_isolation(InMemoryMemoryProvider(), make_ctx)


class CrossSessionMemory(InMemoryMemoryProvider):
    """Broken (draft.8 semantics): ignores the session of SESSION memory."""

    async def search(self, query: MemoryQuery) -> MemoryResult:
        return MemoryResult(items=tuple(self._items.get((query.scope, query.kind.value), [])))


async def test_session_kit_catches_cross_session_access() -> None:
    with pytest.raises(ContractViolationError, match="across sessions"):
        await kits.check_memory_session_isolation(CrossSessionMemory(), CTX)


async def test_cross_session_memory_never_returned() -> None:
    memory = InMemoryMemoryProvider()
    scope = MemoryScope.from_security_context(CTX)
    from panasa_runtime_core.contracts import MemoryWrite

    await memory.save(
        MemoryWrite(scope=scope, session_id="victim", kind=MemoryKind.SESSION, content="secret")
    )
    found = await memory.search(
        MemoryQuery(scope=scope, session_id="attacker", kind=MemoryKind.SESSION)
    )
    assert found.items == ()


# --- D9-6 activation status --------------------------------------------------------------

ARTIFACT = make_artifact(version=3)
PIN = DefinitionPin(
    tenant_id=ARTIFACT.tenant_id,
    agent_id=ARTIFACT.agent_id,
    version=ARTIFACT.version,
    definition_hash=ARTIFACT.definition_hash,
)
ENV = RuntimeEnvironment.PRODUCTION


def _record(**overrides: Any) -> ActivationRecord:
    data: dict[str, Any] = {
        "tenant_id": PIN.tenant_id,
        "agent_id": PIN.agent_id,
        "version": PIN.version,
        "definition_hash": PIN.definition_hash,
        "environment": ENV,
        "approved_by_ref": "approval-1",
        "approved_at": NOW - timedelta(hours=1),
        "key_id": TEST_KEY_ID,
    }
    data.update(overrides)
    return ActivationRecord.model_validate(data)


async def _verified(record: ActivationRecord) -> Any:
    return await verify_activation(
        sign(record),
        TestSignatureVerifier(production_grade=True),
        RuntimeConfig(pin=PIN, environment=ENV),
        NOW,
    )


async def test_active_status_for_exact_activation_passes() -> None:
    record = _record()
    status = InMemoryActivationStatusProvider()
    status.activate(record)
    result = await check_activation_status(status, await _verified(record), NOW)
    assert result.state is ActivationState.ACTIVE
    assert result.activation_digest == activation_digest(record)


@pytest.mark.parametrize(
    ("state", "code"),
    [
        (ActivationState.REVOKED, "activation_revoked"),
        (ActivationState.UNKNOWN, "activation_status_unknown"),
    ],
)
async def test_revoked_or_unknown_status_refuses(state: ActivationState, code: str) -> None:
    record = _record()
    status = InMemoryActivationStatusProvider()
    status.activate(record)
    status.set_state(record.tenant_id, record.agent_id, record.version, state)
    with pytest.raises(ActivationVerificationError) as info:
        await check_activation_status(status, await _verified(record), NOW)
    assert code in info.value.reasons


async def test_unreachable_or_missing_status_fails_closed() -> None:
    record = _record()
    status = InMemoryActivationStatusProvider()
    status.activate(record)
    status.fail = True
    for provider in (status, None):
        with pytest.raises(ActivationVerificationError) as info:
            await check_activation_status(provider, await _verified(record), NOW)
        assert info.value.reasons == ("activation_status_unavailable",)


async def test_stale_status_for_a_different_activation_refuses() -> None:
    """An ACTIVE status that describes another approval (stale/replayed record with the
    same tenant, agent and version) is not the exact activation and refuses."""
    record = _record()
    status = InMemoryActivationStatusProvider()
    status.activate(_record(approved_by_ref="old-approval", approved_at=NOW - timedelta(days=9)))
    with pytest.raises(ActivationVerificationError) as info:
        await check_activation_status(status, await _verified(record), NOW)
    assert "activation_status_mismatch" in info.value.reasons


async def test_expired_activation_refuses_even_when_status_active() -> None:
    record = _record(not_after=NOW + timedelta(minutes=1))
    status = InMemoryActivationStatusProvider()
    status.activate(record)
    verified = await _verified(record)
    with pytest.raises(ActivationVerificationError) as info:
        await check_activation_status(status, verified, NOW + timedelta(minutes=2))
    assert "expired" in info.value.reasons


async def test_activation_status_kit_on_reference() -> None:
    record = _record()
    status = InMemoryActivationStatusProvider()
    status.activate(record)

    async def revoke() -> None:
        status.revoke(record.tenant_id, record.agent_id, record.version)

    await kits.check_activation_status_reflects_revocation(
        status, AgentIdentity(tenant_id=record.tenant_id, agent_id=record.agent_id), 3, revoke
    )


async def test_activation_status_kit_catches_stale_cache() -> None:
    record = _record()
    real = InMemoryActivationStatusProvider()
    real.activate(record)
    cached = await real.status(AgentIdentity(tenant_id=PIN.tenant_id, agent_id=PIN.agent_id), 3)

    class Cached:
        async def status(self, identity: AgentIdentity, version: int) -> Any:
            return cached  # eventually consistent cache: never sees the revocation

    async def revoke() -> None:
        real.revoke(record.tenant_id, record.agent_id, record.version)

    with pytest.raises(ContractViolationError, match="next read"):
        await kits.check_activation_status_reflects_revocation(
            Cached(), AgentIdentity(tenant_id=PIN.tenant_id, agent_id=PIN.agent_id), 3, revoke
        )


# --- D9-7 reconciliation overruns --------------------------------------------------------


def test_reconcile_outcome_rules() -> None:
    out = reconcile_outcome(0.1, UsageRecord(cost_usd=0.5), applied=True)
    assert out.applied and bool(out) and out.counted_usd == 0.5
    assert abs(out.overrun_usd - 0.4) < 1e-9
    assert reconcile_outcome(0.5, UsageRecord(cost_usd=0.1), applied=True).overrun_usd == 0.0
    unpriced = reconcile_outcome(0.5, UsageRecord(), applied=False)
    assert not unpriced and unpriced.counted_usd is None and unpriced.overrun_usd == 0.0
    with pytest.raises(ValidationError):
        ReconcileOutcome(applied=True, reserved_usd=0.1, counted_usd=0.5, overrun_usd=0.0)
    with pytest.raises(ValidationError):
        ReconcileOutcome(applied=True, overrun_usd=0.2)


async def test_overrun_kit_on_reference() -> None:
    await kits.check_reconcile_counts_overrun_in_full(InMemoryQuotaProvider(), CTX)


class CappingQuota(InMemoryQuotaProvider):
    """Broken: charges at most the hold."""

    async def reconcile(
        self, security_context: Any, *, reservation_id: str, usage: UsageRecord
    ) -> ReconcileOutcome:  # type: ignore[override]
        held = self._held.get(self._scope(security_context), {}).get(reservation_id, 0.0)
        capped = UsageRecord(cost_usd=min(usage.cost_usd or 0.0, held))
        return await super().reconcile(
            security_context, reservation_id=reservation_id, usage=capped
        )


async def test_overrun_kit_catches_capping() -> None:
    with pytest.raises(ContractViolationError, match="in full"):
        await kits.check_reconcile_counts_overrun_in_full(CappingQuota(), CTX)


async def test_duplicate_reconciliation_counts_once_and_reports_original() -> None:
    quota = InMemoryQuotaProvider()
    limits = QuotaLimits(monthly_budget_usd=5.0)
    await quota.reserve(CTX, limits, reservation_id="d1", amount_usd=0.1)
    usage = UsageRecord(input_tokens=5, output_tokens=5, cost_usd=0.3)
    results = await asyncio.gather(
        *(quota.reconcile(CTX, reservation_id="d1", usage=usage) for _ in range(5))
    )
    assert sum(r.applied for r in results) == 1
    assert {round(r.overrun_usd, 9) for r in results} == {0.2}
    assert quota.spent(CTX) == pytest.approx(0.3)
    assert quota.tokens[("tenant-a", "agent-a")] == (5, 5)
    assert quota.overrun_usd[("tenant-a", "agent-a")] == pytest.approx(0.2)


async def test_concurrent_reservations_never_exceed_budget() -> None:
    quota = InMemoryQuotaProvider()
    limits = QuotaLimits(monthly_budget_usd=1.0)
    decisions = await asyncio.gather(
        *(quota.reserve(CTX, limits, reservation_id=f"r{i}", amount_usd=0.3) for i in range(10))
    )
    allowed = [d for d in decisions if d.outcome is QuotaOutcome.ALLOWED]
    assert len(allowed) == 3 and quota.held(CTX) == pytest.approx(0.9)
