"""Regression tests for the Phase 4A.3 architecture decisions A43-1..A43-5 and A43-7."""

from datetime import timedelta
from typing import Any

import pytest
from panasa_runtime_core.config import ActivationState
from panasa_runtime_core.contracts import (
    PrincipalType,
    QuotaLimits,
    RetrievedChunk,
    ReviewStatus,
    UsageRecord,
    utc_now,
)
from panasa_runtime_core.errors import AuthorizationError, ConfigurationError
from panasa_runtime_core.testing.builders import KB_REF, make_ctx, policy, tool_binding
from panasa_runtime_core.testing.reference_engine import InMemoryPayloadStore
from panasa_runtime_core.testing.reference_fakes import InMemoryQuotaProvider

from agent_harness.controls import (
    MAX_CONTEXT_CHARS,
    PendingReconciliation,
    replay_reconciliation,
)
from agent_harness.errors import ActivationRefusedError, HarnessStartupError
from agent_harness.execution import HarnessExecutionLoop
from agent_harness.loop import LoopRequest, LoopStatus, ModelReply
from agent_harness.resume_refusal import ResumeRefusalReason, ResumeRefusedError
from agent_harness.runtime import start_harness
from tests.helpers import DEV, environment, make_artifact, operator_ctx, registry
from tests.loop_fixtures import (
    TOOL_SCHEMA,
    ScriptedGuardrail,
    StandInEngineFactory,
    deployment,
    tool_call,
)

JWT = {"subject_id": "user-1", "principal_type": PrincipalType.JWT}
HIGH = ModelReply(tool_calls=(tool_call("wire_transfer"),))


def _artifact(**caps: Any) -> Any:
    identity = caps.pop("identity", None)
    tools = {
        "bindings": [
            tool_binding("lookup", input_schema=TOOL_SCHEMA),
            tool_binding("wire_transfer", input_schema=TOOL_SCHEMA),
        ],
        "policies": [policy("lookup", "LOW"), policy("wire_transfer", "HIGH")],
    }
    extra = {"identity": identity} if identity else {}
    return make_artifact(
        capabilities={"tools": tools, "hitl": {"enabled": True, "timeout_hours": 24}, **caps},
        **extra,
    )


def _refusals(d: Any, event: str) -> list[dict[str, Any]]:
    return [dict(e.attributes) for e in d.world.audit.events if e.event_type.value == event]


class CountingActivations:
    """Activation source that answers ``allowed`` loads, then reports the record revoked."""

    def __init__(self, inner: Any, allowed: int) -> None:
        self.inner = inner
        self.allowed = allowed
        self.loads = 0

    async def load(self, identity: Any, version: int) -> Any:
        self.loads += 1
        if self.loads > self.allowed:
            raise LookupError("activation revoked")
        return await self.inner.load(identity, version)


class CountingStatus:
    """Activation status that answers ``allowed`` reads, then reports REVOKED."""

    def __init__(self, inner: Any, allowed: int) -> None:
        self.inner = inner
        self.allowed = allowed
        self.reads = 0

    async def status(self, identity: Any, version: int) -> Any:
        self.reads += 1
        status = await self.inner.status(identity, version)
        if self.reads > self.allowed:
            return status.model_copy(update={"state": ActivationState.REVOKED})
        return status


# --- A43-1 authoritative activation status ------------------------------------------------


async def test_revoked_activation_refuses_new_runs_immediately() -> None:
    d = await deployment("never", artifact=_artifact())
    d.world.activations.records.clear()  # the customer revokes the activation
    with pytest.raises(ActivationRefusedError) as info:
        await d.loop.start(d.request(), make_ctx())
    assert info.value.reasons == ("activation_revoked",)
    assert d.model.requests == []
    assert _refusals(d, "agent.activation_refused")[-1] == {"reason_codes": "activation_revoked"}


async def test_expired_activation_refuses_new_runs() -> None:
    artifact = _artifact()
    d = await deployment("x", artifact=artifact)
    d.world.activate(
        artifact,
        approved_at=d.world.clock.now - timedelta(hours=2),
        not_after=d.world.clock.now + timedelta(minutes=1),
    )
    loop = d.make_loop(await start_harness(environment(d.artifact), d.world.deps()))
    d.world.clock.now += timedelta(minutes=2)
    with pytest.raises(ActivationRefusedError) as info:
        await loop.start(d.request(), make_ctx())
    assert "expired" in info.value.reasons


async def test_unreachable_activation_source_fails_closed() -> None:
    d = await deployment("x", artifact=_artifact())

    d.world.status.fail = True  # the customer status store is unreachable
    with pytest.raises(ActivationRefusedError) as info:
        await d.loop.start(d.request(), make_ctx())
    assert info.value.reasons == ("activation_status_unavailable",)


async def test_every_replica_sees_a_revocation_on_its_next_run() -> None:
    d = await deployment("a", "b", artifact=_artifact())
    other = d.make_loop(await start_harness(environment(d.artifact), d.world.deps()))
    assert (await d.loop.start(d.request(), make_ctx())).status is LoopStatus.COMPLETED
    d.world.activations.records.clear()
    for loop in (d.loop, other):
        with pytest.raises(ActivationRefusedError):
            await loop.start(d.request(), make_ctx())


async def test_resume_of_the_active_version_rechecks_activation() -> None:
    d = await deployment(HIGH, "done", artifact=_artifact())
    paused = await d.loop.start(d.request(), make_ctx(**JWT))
    await d.hitl.decide(paused.review_id, ReviewStatus.APPROVED)
    d.world.activations.records.clear()
    with pytest.raises(ResumeRefusedError) as info:
        await d.loop.resume(paused.run_id, paused.review_id, make_ctx(**JWT))
    assert info.value.reason is ResumeRefusalReason.ACTIVATION_INVALID
    assert d.tools.calls == []


async def test_sensitive_tool_action_rechecks_activation_just_before_execution() -> None:
    d = await deployment(HIGH, "done", artifact=_artifact())
    paused = await d.loop.start(d.request(), make_ctx(**JWT))  # load 1
    await d.hitl.decide(paused.review_id, ReviewStatus.APPROVED)
    status = CountingStatus(d.world.status, allowed=10)
    runtime = await start_harness(environment(d.artifact), d.world.deps(activation_status=status))
    status.reads = 0
    # The resume reads the status twice (definition selection + resume context) and
    # passes; the read immediately before the approved tool executes finds it revoked.
    status.allowed = 2
    loop = d.make_loop(runtime)
    result = await loop.resume(paused.run_id, paused.review_id, make_ctx(**JWT))
    # RV-1: a refused activation check before a tool call fails the run closed.
    assert result.status is LoopStatus.FAILED and result.error_code == "policy_blocked"
    assert d.tools.calls == []
    assert "tool.denied" in d.audit.types()


# --- A43-2 memory identity and session scope ----------------------------------------------


async def test_delegated_user_without_delegation_policy_fails_closed() -> None:
    d = await deployment("x", artifact=_artifact(memory={"memory_type": "session"}))
    result = await d.loop.start(d.request(), make_ctx(subject_id="user-1"))  # API key: delegated
    assert result.status is LoopStatus.FAILED and result.error_code == "memory_error"


async def test_delegated_user_with_customer_approved_delegation_is_scoped() -> None:
    identity = {"delegated_subjects": "enabled", "delegation_origin": "customer_approved"}
    d = await deployment(
        "one", "two", artifact=_artifact(memory={"memory_type": "persistent"}, identity=identity)
    )
    await d.loop.start(d.request("remember blue"), make_ctx(subject_id="user-1"))
    await d.loop.start(d.request("colour?"), make_ctx(subject_id="user-2"))
    assert "remember blue" not in d.model.requests[1]


async def test_session_memory_is_bound_to_the_session() -> None:
    d = await deployment(
        "one", "two", "three", artifact=_artifact(memory={"memory_type": "session"})
    )
    await d.loop.start(d.request("session fact"), make_ctx(**JWT))
    await d.loop.start(d.request("again"), make_ctx(**JWT))
    assert "session fact" in d.model.requests[1]
    other_session = LoopRequest(session_id="session-2", message="new")
    await d.loop.start(other_session, make_ctx(**JWT))
    assert "session fact" not in d.model.requests[2]


def test_callers_cannot_supply_a_user_identity() -> None:
    # draft.16 (N7, approved): an optional business reference for duplicate prevention. It
    # is never an identity: it scopes nothing and authorises nothing.
    assert set(LoopRequest.model_fields) == {"session_id", "message", "business_reference"}
    with pytest.raises(ValueError):
        LoopRequest.model_validate({"session_id": "s", "message": "m", "user_id": "x"})
    with pytest.raises(ValueError):  # H-5: a caller can never choose the run id either
        LoopRequest.model_validate({"run_id": "r", "session_id": "s", "message": "m"})


# --- A43-3 budget reservation requirements -------------------------------------------------


async def test_production_requires_an_explicit_reservation() -> None:
    artifact = _artifact()
    d = await deployment("x", artifact=artifact)
    env = environment(artifact)
    del env["QUOTA_MODEL_CALL_RESERVATION_USD"]
    with pytest.raises(HarnessStartupError) as info:
        await start_harness(env, d.world.deps())
    assert info.value.reasons == ("missing:QUOTA_MODEL_CALL_RESERVATION_USD",)
    dev = make_artifact()
    from tests.helpers import World

    world = World(dev)
    world.activate(dev, environment=DEV)
    dev_env = environment(dev, DEV)
    del dev_env["QUOTA_MODEL_CALL_RESERVATION_USD"]
    runtime = await start_harness(dev_env, world.deps())
    assert runtime.model_call_reservation_usd == pytest.approx(0.10)  # development default only


async def test_every_model_request_carries_the_token_bound() -> None:
    d = await deployment("ok", artifact=_artifact())
    await d.loop.start(d.request(), make_ctx())
    import json

    options = json.loads(d.model.requests[0])["options"]
    assert options["max_tokens"] == 2048
    # H-2: the definition's model selection travels with every request; no pin yet.
    assert options["model_id"] == _artifact().definition.model.model_id
    assert "model_pin" not in options


async def test_reply_beyond_the_token_bound_fails_after_accounting() -> None:
    d = await deployment(
        ModelReply(text="long", output_tokens=5000, cost_usd=0.02), artifact=_artifact()
    )
    result = await d.loop.start(d.request(), make_ctx())
    assert result.status is LoopStatus.FAILED and result.error_code == "model_error"
    assert d.quota.spent(make_ctx()) == pytest.approx(0.02)
    assert any(m[0] == "model.token_bound.exceeded" for m in d.telemetry.metrics)


async def test_cost_above_the_hold_is_reported() -> None:
    d = await deployment(ModelReply(text="ok", cost_usd=0.75), artifact=_artifact())
    await d.loop.start(d.request(), make_ctx())
    assert (
        "quota.reservation.insufficient",
        1.0,
        {"reason_code": "cost_above_hold"},
    ) in d.telemetry.metrics


# --- A43-4 reconciliation recovery -----------------------------------------------------------


class FlakyReconcile(InMemoryQuotaProvider):
    failures = 99

    async def reconcile(
        self, security_context: Any, *, reservation_id: str, usage: UsageRecord
    ) -> bool:
        if self.failures > 0:
            self.failures -= 1
            raise OSError("quota store down")
        return await super().reconcile(security_context, reservation_id=reservation_id, usage=usage)


async def test_persistent_reconcile_failure_keeps_hold_records_and_alerts() -> None:
    d = await deployment(ModelReply(text="ok", cost_usd=0.2, input_tokens=7), artifact=_artifact())
    d.quota.__class__ = FlakyReconcile
    result = await d.loop.start(d.request(), make_ctx())
    assert result.status is LoopStatus.COMPLETED
    assert d.quota.held(make_ctx()) == pytest.approx(0.10)  # hold preserved
    [entry] = d.recovery.entries
    assert isinstance(entry, PendingReconciliation)
    assert entry.usage == UsageRecord(input_tokens=7, cost_usd=0.2) and entry.attempts == 3
    assert [code for code, _ in d.alerts.alerts] == ["quota_reconciliation_deferred"]
    assert set(d.alerts.alerts[0][1]) == {"reservation_id", "run_id"}


async def test_transient_reconcile_failure_is_retried_idempotently() -> None:
    d = await deployment(ModelReply(text="ok", cost_usd=0.2), artifact=_artifact())
    d.quota.__class__ = FlakyReconcile
    d.quota.failures = 1  # type: ignore[attr-defined]
    await d.loop.start(d.request(), make_ctx())
    assert d.quota.spent(make_ctx()) == pytest.approx(0.2) and d.recovery.entries == []


async def test_recovery_store_failure_raises_a_distinct_alert() -> None:
    d = await deployment(ModelReply(text="ok", cost_usd=0.2), artifact=_artifact())
    d.quota.__class__ = FlakyReconcile
    d.recovery.fail = True
    await d.loop.start(d.request(), make_ctx())
    assert [code for code, _ in d.alerts.alerts] == ["quota_reconciliation_failed"]


async def test_operator_replay_is_idempotent_and_tenant_bound() -> None:
    quota = InMemoryQuotaProvider()
    ctx = make_ctx()
    await quota.reserve(
        ctx, QuotaLimits(monthly_budget_usd=5.0), reservation_id="r1", amount_usd=0.1
    )
    entry = PendingReconciliation(
        reservation_id="r1",
        tenant_id="tenant-a",
        agent_id="agent-a",
        usage=UsageRecord(cost_usd=0.3),
        attempts=3,
    )
    operator = operator_ctx()
    await replay_reconciliation(quota, operator, entry)
    await replay_reconciliation(quota, operator, entry)
    assert quota.spent(ctx) == pytest.approx(0.3) and quota.held(ctx) == 0.0
    with pytest.raises(AuthorizationError):
        await replay_reconciliation(quota, operator_ctx(tenant_id="tenant-b"), entry)


async def test_production_loop_requires_recovery_and_alerts() -> None:
    d = await deployment("x", artifact=_artifact())
    with pytest.raises(ConfigurationError):
        HarnessExecutionLoop(
            runtime=d.runtime,
            registry=registry(),
            engine_factory=StandInEngineFactory(),
            payload_store=InMemoryPayloadStore(),
            model=d.model,
            settings=d.settings,
        )


# --- A43-5 context cap telemetry ------------------------------------------------------------


async def test_dropped_context_is_reported_and_mandatory_context_kept() -> None:
    d = await deployment(
        "ok", artifact=_artifact(rag={"knowledge_base": KB_REF.model_dump(), "top_k": 50})
    )
    for i in range(3):
        d.rag.add(
            "tenant-a", "agent-a", "kb-1", RetrievedChunk(content="z" * 60_000, source_ref=f"d{i}")
        )
    await d.loop.start(d.request("the user question"), make_ctx())
    import json

    messages = json.loads(d.model.requests[0])["messages"]
    assert messages[0] == {"role": "system", "content": "You are a helpful agent."}
    assert messages[-1] == {"role": "user", "content": "the user question"}
    assert sum(len(m["content"]) for m in messages[1:-1]) <= MAX_CONTEXT_CHARS + 500
    assert (
        "context.items_dropped",
        2.0,
        {"reason_code": "context_size_limit"},
    ) in d.telemetry.metrics


async def test_blocked_context_is_reported() -> None:
    d = await deployment(
        "ok",
        artifact=_artifact(rag={"knowledge_base": KB_REF.model_dump()}),
        guardrails=ScriptedGuardrail({("context", "EVIL"): "block"}),
    )
    d.rag.add("tenant-a", "agent-a", "kb-1", RetrievedChunk(content="EVIL", source_ref="x"))
    await d.loop.start(d.request(), make_ctx())
    assert (
        "context.items_blocked",
        1.0,
        {"reason_code": "guardrail_blocked"},
    ) in d.telemetry.metrics


# --- A43-7 guardrail exception audit on every use -------------------------------------------


async def test_exception_use_is_audited_on_start_runs_and_resumes_with_safe_fields() -> None:
    now = utc_now()
    exception = {
        "exception_id": "gx-1",
        "tenant_id": "tenant-a",
        "agent_id": "agent-a",
        "approved_by_ref": "customer-approver-1",
        "approved_at": now - timedelta(hours=1),
        "expires_at": now + timedelta(days=5),
        "reason_code": "legacy_guardrail_migration",
    }
    tools = {
        "bindings": [tool_binding("wire_transfer", input_schema=TOOL_SCHEMA)],
        "policies": [policy("wire_transfer", "HIGH")],
    }
    artifact = make_artifact(
        provenance="legacy_projection",
        capabilities={
            "guardrails": {"legacy_exception": exception},
            "tools": tools,
            "hitl": {"enabled": True},
        },
    )
    d = await deployment(HIGH, "done", artifact=artifact)
    assert _refusals(d, "guardrail.exception_used") == [{"exception_id": "gx-1"}]  # start-up
    paused = await d.loop.start(d.request(), make_ctx(**JWT))
    await d.hitl.decide(paused.review_id, ReviewStatus.APPROVED)
    await d.loop.resume(paused.run_id, paused.review_id, make_ctx(**JWT))
    uses = [
        dict(e.attributes)
        for e in d.audit.events
        if e.event_type.value == "guardrail.exception_used"
    ]
    assert uses == [{"run_id": paused.run_id, "exception_id": "gx-1"}] * 2  # start and resume
    for event in d.audit.events:
        assert "customer-approver-1" not in event.model_dump_json()
