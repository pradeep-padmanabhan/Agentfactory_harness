"""Core contract kits on the local providers (exit criterion MG-B3)."""

from datetime import datetime, timedelta
from pathlib import Path

import pytest
from panasa_runtime_core.contracts import (
    GuardrailRef,
    HITLRequest,
    QuotaLimits,
    ReviewKind,
    ReviewStatus,
    UsageRecord,
    utc_now,
)
from panasa_runtime_core.testing import kits
from panasa_runtime_core.testing.builders import make_call, make_ctx

from panasa_providers_local.auth_context import LocalContextProvider, LocalDeveloperAuthenticator
from panasa_providers_local.db import LocalDatabase
from panasa_providers_local.guardrails import RulesGuardrailProvider
from panasa_providers_local.hitl import SqliteHITLProvider
from panasa_providers_local.memory import SqliteMemoryProvider
from panasa_providers_local.quota import SqliteQuotaProvider
from panasa_providers_local.state import SqliteStateProvider
from panasa_providers_local.tools import LocalToolProvider

CTX = make_ctx()
OTHERS = [make_ctx(tenant_id="tenant-b"), make_ctx(agent_id="agent-b")]


@pytest.fixture
def db(tmp_path: Path) -> LocalDatabase:
    return LocalDatabase(tmp_path / "local.sqlite")


class Clock:
    def __init__(self) -> None:
        self.now = utc_now()

    def __call__(self) -> datetime:
        return self.now


def _hitl(db: LocalDatabase) -> tuple[SqliteHITLProvider, Clock]:
    clock = Clock()
    return SqliteHITLProvider(db, clock), clock


def _request() -> HITLRequest:
    return HITLRequest(
        security_context=CTX,
        run_id="run-1",
        kind=ReviewKind.TOOL_APPROVAL,
        trigger_code="tool_risk",
        tool_call=make_call(),
    )


async def _decide(provider: SqliteHITLProvider, review_id: str, status: ReviewStatus) -> None:
    await provider.decide(review_id, status)


async def test_hitl_kits(db: LocalDatabase) -> None:
    hitl, clock = _hitl(db)

    async def decide(review_id: str, status: ReviewStatus) -> None:
        await _decide(hitl, review_id, status)

    await kits.check_hitl_claim_single_use(hitl, CTX, _request(), decide)
    await kits.check_hitl_concurrent_claims_single_winner(hitl, CTX, _request(), decide)
    await kits.check_hitl_unknown_review_never_approved(hitl, CTX)
    await kits.check_hitl_binds_tool_call(hitl, CTX, _request(), decide)
    await kits.check_hitl_cross_tenant_refused(hitl, CTX, OTHERS, _request(), decide)

    async def expire() -> None:
        clock.now += timedelta(hours=48)

    await kits.check_hitl_expired_approval_never_claimable(hitl, CTX, decide, expire)

    async def shift(delta: timedelta) -> None:
        clock.now += delta

    fresh, fresh_clock = _hitl(db)

    async def shift_fresh(delta: timedelta) -> None:
        fresh_clock.now += delta

    async def decide_fresh(review_id: str, status: ReviewStatus) -> None:
        await _decide(fresh, review_id, status)

    await kits.check_hitl_expiry_is_early_and_never_reverts(fresh, CTX, decide_fresh, shift_fresh)


async def test_hitl_expiry_survives_a_new_process(db: LocalDatabase) -> None:
    hitl, clock = _hitl(db)
    review = await hitl.request_review(_request())
    clock.now += timedelta(days=2)
    assert (await hitl.get_decision(review.review_id, CTX)).status is ReviewStatus.TIMED_OUT
    reopened = SqliteHITLProvider(LocalDatabase(db.path), lambda: utc_now())  # clock back
    assert (await reopened.get_decision(review.review_id, CTX)).status is ReviewStatus.TIMED_OUT
    assert not await reopened.decide(review.review_id, ReviewStatus.APPROVED)


async def test_state_kits(db: LocalDatabase) -> None:
    state = SqliteStateProvider(db)
    await kits.check_state_compare_and_set(state, CTX)
    await kits.check_state_cross_tenant_refused(SqliteStateProvider(db), CTX, OTHERS)
    await kits.check_state_concurrent_create_single_winner(SqliteStateProvider(db), CTX)


async def test_memory_kits(db: LocalDatabase) -> None:
    await kits.check_memory_isolation(SqliteMemoryProvider(db), make_ctx)
    await kits.check_memory_session_isolation(SqliteMemoryProvider(db), CTX)


async def test_tool_kits_and_cross_tenant_denial() -> None:
    tools = LocalToolProvider(CTX.tenant_id, CTX.agent_id)
    await kits.check_tool_result_echoes_call_id(tools, CTX, make_call("call-77", "lookup"))
    await kits.check_unknown_tool_is_an_outcome(tools, CTX)
    for other in OTHERS:
        result = await tools.execute(make_call("call-9", "lookup"), other)
        assert result.outcome.value == "denied"
        assert await tools.list_tools(other) == []
    assert tools.executed == ["lookup"]


async def test_quota_kits(db: LocalDatabase) -> None:
    quota = SqliteQuotaProvider(db)
    await quota.record_cost(CTX, 100.0)
    await kits.check_budget_never_fails_open(quota, CTX, QuotaLimits(monthly_budget_usd=50.0))
    fresh = make_ctx(tenant_id="tenant-q")
    await kits.check_budget_reservations_atomic(SqliteQuotaProvider(db), fresh)
    await kits.check_reservation_and_reconcile_idempotent(
        SqliteQuotaProvider(db), make_ctx(tenant_id="tenant-r")
    )
    await kits.check_release_frees_the_hold(SqliteQuotaProvider(db), make_ctx(tenant_id="tenant-s"))
    await kits.check_reconcile_counts_overrun_in_full(
        SqliteQuotaProvider(db), make_ctx(tenant_id="tenant-t")
    )
    await kits.check_reconcile_returns_outcome(
        SqliteQuotaProvider(db), make_ctx(tenant_id="tenant-u")
    )


async def test_quota_rate_limits_and_cross_tenant_accounting(db: LocalDatabase) -> None:
    quota = SqliteQuotaProvider(db, clock=lambda: 1_000_000.0)
    limits = QuotaLimits(rpm=2)
    outcomes = [(await quota.check(CTX, limits)).outcome.value for _ in range(3)]
    assert outcomes == ["allowed", "allowed", "rate_limited"]
    reservation = await quota.reserve(CTX, QuotaLimits(), reservation_id="r1", amount_usd=0.1)
    assert reservation.reserved_usd == 0.1
    with pytest.raises(LookupError):
        await quota.reconcile(OTHERS[0], reservation_id="r1", usage=UsageRecord(cost_usd=1.0))
    assert (await quota.totals(OTHERS[0].tenant_id, OTHERS[0].agent_id))["spent_usd"] == 0.0


async def test_guardrails_fail_closed_and_rules() -> None:
    guardrails = RulesGuardrailProvider()
    ref = GuardrailRef(
        policy_id="local", provider_guardrail_ref="local", provider_guardrail_version="1"
    )
    await kits.check_guardrail_fails_closed(
        guardrails, CTX, ref, lambda: setattr(guardrails, "broken", True)
    )


async def test_context_provider_is_advisory_and_authenticator_fails_closed(tmp_path: Path) -> None:
    await kits.check_context_provider_is_advisory(LocalContextProvider(), CTX)
    from panasa_runtime_core.contracts import AgentIdentity, Credentials
    from pydantic import SecretStr

    from panasa_providers_local.auth_context import local_token

    auth = LocalDeveloperAuthenticator(tmp_path / "token", CTX.tenant_id, CTX.agent_id)
    token = local_token(tmp_path / "token")
    own = AgentIdentity(tenant_id=CTX.tenant_id, agent_id=CTX.agent_id)
    assert await auth.authenticate(Credentials(token=SecretStr(token)), own) is not None
    assert await auth.authenticate(Credentials(token=SecretStr("wrong")), own) is None
    other = AgentIdentity(tenant_id="tenant-b", agent_id=CTX.agent_id)
    assert await auth.authenticate(Credentials(token=SecretStr(token)), other) is None


def test_protocol_shapes(db: LocalDatabase, tmp_path: Path) -> None:
    from panasa_runtime_core.contracts import (
        Authenticator,
        ContextProvider,
        GuardrailProvider,
        HITLProvider,
        MemoryProvider,
        QuotaProvider,
        StateProvider,
        ToolProvider,
    )

    pairs = [
        (SqliteHITLProvider(db), HITLProvider),
        (SqliteStateProvider(db), StateProvider),
        (SqliteMemoryProvider(db), MemoryProvider),
        (SqliteQuotaProvider(db), QuotaProvider),
        (RulesGuardrailProvider(), GuardrailProvider),
        (LocalToolProvider("t", "a"), ToolProvider),
        (LocalContextProvider(), ContextProvider),
        (LocalDeveloperAuthenticator(tmp_path / "t", "t", "a"), Authenticator),
    ]
    for implementation, protocol in pairs:
        kits.assert_protocol_shape(implementation, protocol)
