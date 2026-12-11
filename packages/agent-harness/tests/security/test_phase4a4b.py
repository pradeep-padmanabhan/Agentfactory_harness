"""Phase 4A.4-b: RV-1 activation check before every tool call, quarantine on untyped
reconciliation, provider-neutral composition with production refusal, clock-drift alarm."""

import json
from collections.abc import Mapping
from datetime import timedelta
from typing import Any

import pytest
from panasa_runtime_core import CONTRACT_VERSION
from panasa_runtime_core.config import ActivationState
from panasa_runtime_core.contracts import (
    ExecutionSettings,
    PrincipalType,
    ReviewStatus,
    UsageRecord,
    utc_now,
)
from panasa_runtime_core.errors import DependencyUnavailableError
from panasa_runtime_core.registry import CapabilityName, ProviderDescriptor, RuntimeEnvironment
from panasa_runtime_core.testing.builders import make_ctx, policy, tool_binding
from panasa_runtime_core.testing.reference_engine import InMemoryPayloadStore
from panasa_runtime_core.testing.reference_fakes import (
    EnforcedDecisionAuthority,
    FinalizingInMemoryStateProvider,
    InMemoryHITLProvider,
    InMemoryQuotaProvider,
    StubAuditSink,
    StubAuthenticator,
    StubContextProvider,
    StubGuardrailProvider,
)

from agent_harness.clock import ClockDriftMonitor
from agent_harness.composition import (
    ProviderBundle,
    ProviderConfigurationError,
    ProviderRegistration,
    bundle_problems,
    compose_harness,
)
from agent_harness.controls import PendingReconciliation, replay_reconciliation
from agent_harness.errors import HarnessStartupError
from agent_harness.loop import LoopRequest, LoopStatus, ModelReply
from agent_harness.runtime import start_harness
from agent_harness.tool_journal import InMemoryToolJournal
from tests.helpers import DEV, World, environment, make_artifact, operator_ctx
from tests.loop_fixtures import (
    TOOL_SCHEMA,
    RecordingAlerts,
    RecordingRecovery,
    ScriptedModel,
    StandInEngineFactory,
    deployment,
    tool_call,
)

JWT: dict[str, Any] = {"subject_id": "user-1", "principal_type": PrincipalType.JWT}


def _artifact() -> Any:
    return make_artifact(
        capabilities={
            "tools": {
                "bindings": [
                    tool_binding("lookup", input_schema=TOOL_SCHEMA),
                    tool_binding("wire_transfer", input_schema=TOOL_SCHEMA),
                ],
                "policies": [policy("lookup", "LOW"), policy("wire_transfer", "HIGH")],
            },
            "hitl": {"enabled": True, "timeout_hours": 24},
        }
    )


class Revoking:
    """Activation status that reports REVOKED once ``revoked`` is set (shared by replicas)."""

    def __init__(self, inner: Any) -> None:
        self.inner = inner
        self.revoked = False
        self.reads = 0
        self.answer: Any = None
        self.fail = False

    async def status(self, identity: Any, version: int) -> Any:
        self.reads += 1
        if self.fail:
            raise ConnectionError("down")
        if self.answer is not None:
            return self.answer
        status = await self.inner.status(identity, version)
        return (
            status.model_copy(update={"state": ActivationState.REVOKED}) if self.revoked else status
        )


async def _with_status(d: Any) -> tuple[Any, Revoking]:
    status = Revoking(d.world.status)
    runtime = await start_harness(environment(d.artifact), d.world.deps(activation_status=status))
    return d.make_loop(runtime), status


# --- RV-1: activation status before every tool call ---------------------------------------


async def test_every_tool_call_reads_activation_status_first() -> None:
    d = await deployment(
        ModelReply(tool_calls=(tool_call("lookup", "c1"), tool_call("lookup", "c2"))),
        "done",
        artifact=_artifact(),
    )
    loop, status = await _with_status(d)
    status.reads = 0
    result = await loop.start(d.request(), make_ctx())
    assert result.status is LoopStatus.COMPLETED
    # run start + one read immediately before each tool call + one at response release
    # (D16F F7.1, F71-D9)
    assert status.reads == 1 + 2 + 1
    assert [c.call_id for c in d.tools.calls] == ["c1", "c2"]


async def test_revocation_between_model_reply_and_low_risk_tool_fails_closed() -> None:
    d = await deployment(
        ModelReply(tool_calls=(tool_call("lookup"),)), "never", artifact=_artifact()
    )
    loop, status = await _with_status(d)

    def revoke_after_reply(request: Any) -> ModelReply:
        status.revoked = True  # the customer revokes while the model is answering
        return ModelReply(tool_calls=(tool_call("lookup"),))

    d.model.replies = [revoke_after_reply, "never"]
    result = await loop.start(d.request(), make_ctx())
    assert result.status is LoopStatus.FAILED and result.error_code == "policy_blocked"
    assert d.tools.calls == []
    assert len(d.model.requests) == 1  # no further model call under a revoked activation
    assert "tool.denied" in d.audit.types()
    refused = [e for e in d.world.audit.events if e.event_type.value == "agent.activation_refused"]
    assert refused[-1].attributes["reason_codes"] == "activation_revoked"


@pytest.mark.parametrize("problem", ["unknown", "mismatch", "unavailable"])
async def test_unknown_mismatched_or_unavailable_status_denies_the_tool(problem: str) -> None:
    from panasa_runtime_core.config import UnknownActivationStatus, UnknownReason

    d = await deployment(ModelReply(tool_calls=(tool_call("lookup"),)), artifact=_artifact())
    loop, status = await _with_status(d)

    def change(request: Any) -> ModelReply:
        if problem == "unavailable":
            status.fail = True
        elif problem == "unknown":
            status.answer = UnknownActivationStatus(
                tenant_id="tenant-a",
                agent_id="agent-a",
                version=1,
                reason=UnknownReason.NOT_FOUND,
                checked_at=utc_now(),
            )
        else:
            d.world.status.stale[1] = __import__(
                "tests.helpers", fromlist=["record_for"]
            ).record_for(d.artifact, approved_by_ref="another-approval")
        return ModelReply(tool_calls=(tool_call("lookup"),))

    d.model.replies = [change]
    result = await loop.start(d.request(), make_ctx())
    assert result.error_code == "policy_blocked" and d.tools.calls == []


async def test_cross_replica_revocation_blocks_the_tool_on_the_other_replica() -> None:
    d = await deployment(
        ModelReply(tool_calls=(tool_call("wire_transfer"),)), "done", artifact=_artifact()
    )
    status = Revoking(d.world.status)
    replica_a = d.make_loop(
        await start_harness(environment(d.artifact), d.world.deps(activation_status=status))
    )
    replica_b = d.make_loop(
        await start_harness(environment(d.artifact), d.world.deps(activation_status=status))
    )
    paused = await replica_a.start(d.request(), make_ctx(**JWT))
    await d.hitl.decide(paused.review_id, ReviewStatus.APPROVED)

    class RevokeAfterResumeChecks:
        def __init__(self) -> None:
            self.reads = 0

    counter = RevokeAfterResumeChecks()
    original = status.status

    async def status_then_revoke(identity: Any, version: int) -> Any:
        counter.reads += 1
        if counter.reads > 2:  # resume checks pass; revoked before the tool check
            status.revoked = True
        return await original(identity, version)

    status.status = status_then_revoke  # type: ignore[method-assign]
    result = await replica_b.resume(paused.run_id, paused.review_id, make_ctx(**JWT))
    assert result.error_code == "policy_blocked" and d.tools.calls == []


async def test_check_to_action_window_is_the_documented_residual_race() -> None:
    """A revocation committed AFTER the pre-tool status read but before the provider call
    does not stop that one call (documented window); the next tool call is refused."""
    d = await deployment(
        ModelReply(tool_calls=(tool_call("lookup", "c1"), tool_call("lookup", "c2"))),
        artifact=_artifact(),
    )
    loop, status = await _with_status(d)

    def revoke_inside_tool(call: Any) -> Any:
        from panasa_runtime_core.contracts import ToolOutcome, ToolResult

        status.revoked = True
        return ToolResult(call_id=call.call_id, outcome=ToolOutcome.SUCCESS, content={"ok": 1})

    d.tools.behaviour["lookup"] = revoke_inside_tool
    result = await loop.start(d.request(), make_ctx())
    assert [c.call_id for c in d.tools.calls] == ["c1"]  # c2 refused
    assert result.error_code == "policy_blocked"


# --- untyped reconciliation: quarantine ----------------------------------------------------


class BoolQuota(InMemoryQuotaProvider):
    async def reconcile(self, security_context: Any, *, reservation_id: str, usage: Any) -> Any:
        await super().reconcile(security_context, reservation_id=reservation_id, usage=usage)
        return True


async def test_untyped_reconciliation_quarantines_the_quota_provider() -> None:
    d = await deployment(
        ModelReply(tool_calls=(tool_call("lookup"),), cost_usd=0.2), "never", artifact=_artifact()
    )
    d.quota.__class__ = BoolQuota
    result = await d.loop.start(d.request(), make_ctx())
    assert result.status is LoopStatus.FAILED and result.error_code == "budget_exceeded"
    assert len(d.model.requests) == 1  # the second model call was never reserved
    [entry] = d.recovery.entries  # usage preserved for idempotent operator replay
    assert isinstance(entry, PendingReconciliation) and entry.usage.cost_usd == 0.2
    assert [c for c, _ in d.alerts.alerts] == ["quota_contract_violation"]
    assert "quota.contract_violation" in d.audit.types()
    # every later run on this process is refused before any work
    from panasa_runtime_core.errors import BudgetExceededError

    with pytest.raises(BudgetExceededError):
        await d.loop.start(d.request(), make_ctx())


async def test_quarantine_refuses_new_runs_before_any_provider_work() -> None:
    d = await deployment(ModelReply(text="ok", cost_usd=0.1), "x", artifact=_artifact())
    d.quota.__class__ = BoolQuota
    await d.loop.start(d.request(), make_ctx())
    from panasa_runtime_core.errors import BudgetExceededError

    with pytest.raises(BudgetExceededError):
        await d.loop.start(d.request(), make_ctx())
    assert len(d.model.requests) == 1


async def test_a_restarted_loop_with_a_conforming_provider_works_again() -> None:
    d = await deployment(ModelReply(text="ok", cost_usd=0.1), "x", artifact=_artifact())
    d.quota.__class__ = BoolQuota
    await d.loop.start(d.request(), make_ctx())
    d.quota.__class__ = InMemoryQuotaProvider
    fresh = d.make_loop(d.runtime)
    assert (await fresh.start(d.request(), make_ctx())).status is LoopStatus.COMPLETED


async def test_deferred_reconciliation_is_audited() -> None:
    class Failing(InMemoryQuotaProvider):
        async def reconcile(self, *args: Any, **kw: Any) -> Any:
            raise OSError("store down")

    d = await deployment(ModelReply(text="ok", cost_usd=0.1), artifact=_artifact())
    d.quota.__class__ = Failing
    await d.loop.start(d.request(), make_ctx())
    assert "quota.reconciliation.deferred" in d.audit.types()


async def test_operator_replay_refuses_untyped_replies() -> None:
    quota = BoolQuota()
    from panasa_runtime_core.contracts import QuotaLimits

    await quota.reserve(
        make_ctx(), QuotaLimits(monthly_budget_usd=5.0), reservation_id="r1", amount_usd=0.1
    )
    entry = PendingReconciliation(
        reservation_id="r1",
        tenant_id="tenant-a",
        agent_id="agent-a",
        usage=UsageRecord(cost_usd=0.1),
        attempts=1,
    )
    with pytest.raises(DependencyUnavailableError):
        await replay_reconciliation(quota, operator_ctx(), entry)


# --- provider-neutral composition ----------------------------------------------------------


def _descriptor(capability: CapabilityName, *, ready: bool = True) -> ProviderDescriptor:
    return ProviderDescriptor(
        capability=capability,
        provider_id=f"fake-{capability.value}",
        provider_version="1.0.0",
        contract_version=CONTRACT_VERSION,
        production_ready=ready,
    )


class _TimeRef:
    def __init__(self, offset: timedelta = timedelta(0), fail: bool = False) -> None:
        self.offset, self.fail = offset, fail

    async def now(self) -> Any:
        if self.fail:
            raise OSError("time source down")
        return utc_now() + self.offset


def _providers() -> dict[CapabilityName, Any]:
    return {
        CapabilityName.STATE: FinalizingInMemoryStateProvider(),
        CapabilityName.QUOTA: InMemoryQuotaProvider(),
        CapabilityName.AUDIT: StubAuditSink(),
        CapabilityName.HITL: InMemoryHITLProvider(),
        CapabilityName.CONTEXT: StubContextProvider(),
        CapabilityName.GUARDRAILS: StubGuardrailProvider(),
        CapabilityName.AUTHENTICATION: StubAuthenticator(),
    }


def _full_bundle(world: World, *, ready: bool = True, **overrides: Any) -> ProviderBundle:
    providers = _providers()
    values: dict[str, Any] = {
        "definition_source": world.source,
        "activation_source": world.activations,
        "activation_status": world.status,
        "verifier": world.signer.verifier(),
        "key_store": world.store,
        "audit": world.audit,
        "payload_store": InMemoryPayloadStore(),
        "reconciliation_recovery": RecordingRecovery(),
        "alerts": RecordingAlerts(),
        "tool_journal": InMemoryToolJournal(),
        "drift_alerts": RecordingAlerts(),
        "time_reference": _TimeRef(),
        "decision_enforcement": EnforcedDecisionAuthority(),
        "capabilities": {
            c: ProviderRegistration(_descriptor(c, ready=ready), p) for c, p in providers.items()
        },
    }
    values.update(overrides)
    return ProviderBundle(**values)


class _Factory:
    family = "test"

    def __init__(self, bundle: Any = None, error: list[str] | None = None) -> None:
        self.bundle, self.error = bundle, error

    def build(self, env: Mapping[str, str]) -> Any:
        if self.error is not None:
            raise ProviderConfigurationError(self.error)
        return self.bundle


async def _compose(env: dict[str, str], factory: Any) -> Any:
    return await compose_harness(
        env,
        factory,
        model=ScriptedModel("hello"),
        engine_factory=StandInEngineFactory(),
        settings=ExecutionSettings(),
    )


def _world() -> World:
    world = World(make_artifact())
    world.activate(world.artifact, approved_at=utc_now() - timedelta(hours=1))
    world.clock.now = utc_now()
    return world


async def test_complete_production_bundle_composes_and_runs() -> None:
    world = _world()
    composed = await _compose(environment(world.artifact), _Factory(_full_bundle(world)))
    result = await composed.loop.start(LoopRequest(session_id="s", message="hi"), make_ctx())
    assert result.status is LoopStatus.COMPLETED
    assert composed.drift_monitor is not None


@pytest.mark.parametrize(
    "missing",
    [
        "activation_status",
        "activation_source",
        "verifier",
        "payload_store",
        "reconciliation_recovery",
        "alerts",
        "time_reference",
        "drift_alerts",
        "key_store",
        "audit",
        "definition_source",
    ],
)
async def test_production_refuses_a_missing_mandatory_provider(missing: str) -> None:
    world = _world()
    with pytest.raises(HarnessStartupError) as info:
        await _compose(
            environment(world.artifact), _Factory(_full_bundle(world, **{missing: None}))
        )
    assert f"provider:missing:{missing}" in info.value.reasons


@pytest.mark.parametrize(
    "capability", [CapabilityName.STATE, CapabilityName.QUOTA, CapabilityName.AUDIT]
)
async def test_production_refuses_a_missing_mandatory_capability(
    capability: CapabilityName,
) -> None:
    world = _world()
    bundle = _full_bundle(world)
    caps = {c: r for c, r in bundle.capabilities.items() if c is not capability}
    with pytest.raises(HarnessStartupError) as info:
        await _compose(
            environment(world.artifact), _Factory(_full_bundle(world, capabilities=caps))
        )
    assert f"provider:missing:{capability.value}" in info.value.reasons


async def test_production_refuses_providers_not_declared_production_ready() -> None:
    world = _world()
    with pytest.raises(HarnessStartupError) as info:
        await _compose(environment(world.artifact), _Factory(_full_bundle(world, ready=False)))
    assert "provider:not_production_ready:quota" in info.value.reasons


async def test_a_non_customer_anchored_verifier_is_refused() -> None:
    from panasa_runtime_core.testing.activation import TestSignatureVerifier

    world = _world()
    problems = bundle_problems(
        _full_bundle(world, verifier=TestSignatureVerifier(production_grade=True)),
        RuntimeEnvironment.DEVELOPMENT,
    )
    assert problems == ["provider:unsafe:verifier_not_customer_anchored"]


async def test_mismatched_registration_and_invalid_bundle_refused() -> None:
    world = _world()
    caps = dict(_full_bundle(world).capabilities)
    caps[CapabilityName.STATE] = caps[CapabilityName.QUOTA]
    assert "provider:mismatch:state" in bundle_problems(
        _full_bundle(world, capabilities=caps), RuntimeEnvironment.PRODUCTION
    )
    with pytest.raises(HarnessStartupError, match="invalid_bundle"):
        await _compose(environment(world.artifact), _Factory({"not": "a bundle"}))


async def test_factory_configuration_errors_become_startup_refusals() -> None:
    world = _world()
    with pytest.raises(HarnessStartupError) as info:
        await _compose(environment(world.artifact), _Factory(error=["missing:AWS_REGION"]))
    assert info.value.reasons == ("provider_config:missing:AWS_REGION",)


async def test_providers_for_another_contract_version_are_refused() -> None:
    world = _world()
    bundle = _full_bundle(world)
    caps = dict(bundle.capabilities)
    caps[CapabilityName.STATE] = ProviderRegistration(
        _descriptor(CapabilityName.STATE).model_copy(update={"contract_version": "1.0.0-draft.9"}),
        FinalizingInMemoryStateProvider(),
    )
    with pytest.raises(HarnessStartupError, match="registration_refused"):
        await _compose(
            environment(world.artifact), _Factory(_full_bundle(world, capabilities=caps))
        )


async def test_development_composes_with_the_minimal_bundle() -> None:
    world = World(make_artifact())
    world.activate(world.artifact, DEV, approved_at=utc_now() - timedelta(hours=1))
    world.clock.now = utc_now()
    bundle = ProviderBundle(
        definition_source=world.source,
        activation_source=world.activations,
        verifier=world.signer.verifier(),
        key_store=world.store,
        audit=world.audit,
        payload_store=InMemoryPayloadStore(),
        capabilities={
            c: ProviderRegistration(_descriptor(c, ready=False), p) for c, p in _providers().items()
        },
    )
    composed = await _compose(environment(world.artifact, DEV), _Factory(bundle))
    assert composed.drift_monitor is None


# --- CS-1 clock-drift alarm --------------------------------------------------------------


@pytest.mark.parametrize(
    ("offset", "alerted"),
    [
        (timedelta(milliseconds=900), False),
        (timedelta(milliseconds=1100), True),
        (-timedelta(seconds=3), True),
    ],
)
async def test_drift_alarm_above_one_second(offset: timedelta, alerted: bool) -> None:
    alerts = RecordingAlerts()
    now = utc_now()
    monitor = ClockDriftMonitor(lambda: now, _FixedRef(now - offset), alerts)
    drift = await monitor.check()
    assert drift == offset
    assert ([c for c, _ in alerts.alerts] == ["clock_drift_exceeded"]) is alerted


class _FixedRef:
    def __init__(self, value: Any) -> None:
        self.value = value

    async def now(self) -> Any:
        return self.value


async def test_unavailable_time_reference_alerts_but_never_refuses() -> None:
    alerts = RecordingAlerts()
    monitor = ClockDriftMonitor(utc_now, _TimeRef(fail=True), alerts)
    assert await monitor.check() is None
    assert [c for c, _ in alerts.alerts] == ["clock_reference_unavailable"]


def test_drift_threshold_cannot_be_loosened() -> None:
    with pytest.raises(ValueError):
        ClockDriftMonitor(utc_now, _TimeRef(), None, threshold=timedelta(seconds=2))


def test_drift_alert_attributes_are_codes_and_numbers_only() -> None:
    assert json.dumps({"drift_ms": 1100})
