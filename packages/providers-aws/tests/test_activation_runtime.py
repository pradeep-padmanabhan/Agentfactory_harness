"""End to end on emulated AWS: the composed Harness uses the real DynamoDB activation adapter
and local ECDSA verification. Every other store is a test double standing in for its
Phase 4A.5-2+ adapter (so PRODUCTION composition can be exercised)."""

import dataclasses
from collections.abc import Callable, Mapping
from datetime import datetime
from typing import Any

import pytest
from agent_harness.composition import ComposedHarness, ProviderRegistration, compose_harness
from agent_harness.errors import ActivationRefusedError, HarnessStartupError
from agent_harness.key_ring import StoredSubjectKey
from agent_harness.loop import LoopRequest, LoopStatus, ModelReply
from agent_harness.tool_journal import InMemoryToolJournal
from panasa_runtime_core import CONTRACT_VERSION
from panasa_runtime_core.config import InMemoryDefinitionSource
from panasa_runtime_core.contracts import (
    ExecutionSettings,
    PrincipalType,
    SecurityContext,
    ToolCall,
    ToolDefinition,
    ToolOutcome,
    ToolResult,
    utc_now,
)
from panasa_runtime_core.contracts.auth import AgentIdentity
from panasa_runtime_core.registry import CapabilityName, ProviderDescriptor
from panasa_runtime_core.testing.builders import NOW
from panasa_runtime_core.testing.reference_engine import InMemoryPayloadStore, ReferenceEngine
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

from panasa_providers_aws.factory import AwsProviderFactory
from tests.conftest import (
    ARTIFACT,
    KEY_1,
    REGION,
    TABLE,
    ActivationWorld,
    RecordingAudit,
    record_for,
)

IDENTITY = AgentIdentity(tenant_id=ARTIFACT.tenant_id, agent_id=ARTIFACT.agent_id)


def _ctx() -> SecurityContext:
    return SecurityContext.issue(
        tenant_id=ARTIFACT.tenant_id,
        agent_id=ARTIFACT.agent_id,
        principal_id="backend-app",
        principal_type=PrincipalType.SERVICE,
        authenticated_at=NOW,
    )


class SecretStore:
    async def generation(self) -> int:
        return 1

    async def load(self) -> list[StoredSubjectKey]:
        return [StoredSubjectKey(1, bytes(range(32)))]

    async def revoke(self, version: int, at: datetime) -> None:
        return None


class Tools:
    def __init__(self) -> None:
        self.calls: list[ToolCall] = []

    async def list_tools(self, security_context: Any) -> list[ToolDefinition]:
        return [ToolDefinition(name="lookup")]

    async def execute(self, call: ToolCall, security_context: Any) -> ToolResult:
        self.calls.append(call)
        return ToolResult(call_id=call.call_id, outcome=ToolOutcome.SUCCESS, content={"ok": 1})


class Model:
    def __init__(self, *replies: Any) -> None:
        self.replies = list(replies)
        self.calls = 0

    async def complete(self, request: Any) -> ModelReply:
        self.calls += 1
        reply = self.replies.pop(0) if self.replies else "done"
        if callable(reply):
            reply = await reply()
        return reply if isinstance(reply, ModelReply) else ModelReply(text=str(reply))


class Alerts:
    def __init__(self) -> None:
        self.alerts: list[str] = []

    async def raise_alert(self, code: str, attributes: dict[str, str | int]) -> None:
        self.alerts.append(code)


class Recovery:
    async def record(self, entry: Any) -> None:
        return None


class TimeRef:
    async def now(self) -> datetime:
        return utc_now()


def _ready(capability: CapabilityName) -> ProviderDescriptor:
    return ProviderDescriptor(
        capability=capability,
        provider_id=f"double-{capability.value}",
        provider_version="1.0.0",
        contract_version=CONTRACT_VERSION,
        production_ready=True,
    )


class EmulatedDeployment:
    """``AwsProviderFactory`` output with the not-yet-implemented stores replaced by doubles
    (exactly what Phase 4A.5-2+ will replace with real adapters)."""

    family = "aws-emulated"

    def __init__(self, tools: Tools, artifact: Any = None) -> None:
        self.tools = tools
        self.artifact = artifact or ARTIFACT
        self.audit = RecordingAudit()

    def build(self, env: Mapping[str, str]) -> Any:
        bundle = AwsProviderFactory().build(env)
        source = InMemoryDefinitionSource()
        source.put(self.artifact)
        doubles: dict[CapabilityName, object] = {
            CapabilityName.STATE: FinalizingInMemoryStateProvider(),
            CapabilityName.QUOTA: InMemoryQuotaProvider(),
            CapabilityName.AUDIT: StubAuditSink(),
            CapabilityName.HITL: InMemoryHITLProvider(),
            CapabilityName.CONTEXT: StubContextProvider(),
            CapabilityName.GUARDRAILS: StubGuardrailProvider(),
            CapabilityName.AUTHENTICATION: StubAuthenticator(),
            CapabilityName.TOOLS: self.tools,
        }
        alerts = Alerts()
        return dataclasses.replace(
            bundle,
            definition_source=source,
            key_store=SecretStore(),
            audit=self.audit,
            payload_store=InMemoryPayloadStore(),
            reconciliation_recovery=Recovery(),
            tool_journal=InMemoryToolJournal(),
            alerts=alerts,
            drift_alerts=alerts,
            time_reference=TimeRef(),
            decision_enforcement=EnforcedDecisionAuthority(),  # P2-R1 D-F25-1
            capabilities={c: ProviderRegistration(_ready(c), p) for c, p in doubles.items()},
            not_production_ready=frozenset(),
        )


class _StandInEngineFactory:
    """Stand-in for the approved production engine adapter (Harness Phase 5 H-3)."""

    production_grade = True

    def __call__(self, state: Any, payloads: Any) -> ReferenceEngine:
        return ReferenceEngine(state, payloads)


def _env(world: ActivationWorld, **overrides: str) -> dict[str, str]:
    env = {
        "RUNTIME_ENVIRONMENT": "production",
        "PANASA_DEPLOYMENT_TARGET": "customer_aws",
        "PANASA_MODEL_MODE": "bedrock",
        "AWS_REGION": REGION,
        "PANASA_TRUST_ANCHORS_FILE": world.anchors_file(),
        "PANASA_AWS_RUN_PAYLOAD_BUCKET": "customer-run-payloads",
        "PANASA_AWS_ALERTS_TOPIC_ARN": f"arn:aws:sns:{REGION}:123456789012:panasa-alerts",
        "PANASA_RATE_LIMIT_REDIS_URL": "rediss://cache.internal:6379/0",
        "TENANT_ID": ARTIFACT.tenant_id,
        "AGENT_ID": ARTIFACT.agent_id,
        "AGENT_DEFINITION_VERSION": str(ARTIFACT.version),
        "AGENT_DEFINITION_HASH": ARTIFACT.definition_hash,
        "QUOTA_MODEL_CALL_RESERVATION_USD": "0.10",
    }
    from panasa_providers_aws.settings import TABLE_VARIABLES

    env.update({name: f"customer-{key.replace('_', '-')}" for key, name in TABLE_VARIABLES.items()})
    env["PANASA_AWS_ACTIVATIONS_TABLE"] = TABLE
    env.update(overrides)
    return env


async def _compose(
    world: ActivationWorld, model: Model, tools: Tools, **env: str
) -> ComposedHarness:
    return await compose_harness(
        _env(world, **env),
        EmulatedDeployment(tools),
        model=model,
        engine_factory=_StandInEngineFactory(),
        settings=ExecutionSettings(max_iterations=6, timeout_seconds=10.0),
    )


def _request() -> LoopRequest:
    return LoopRequest(session_id="s-1", message="hello")


LOOKUP = ModelReply(tool_calls=(ToolCall(call_id="c1", tool_name="lookup", arguments={"q": "x"}),))


async def test_production_composes_and_runs_with_the_real_activation_adapter(
    world: ActivationWorld,
) -> None:
    await world.activate(record_for(key_id=KEY_1))
    tools = Tools()
    composed = await _compose(world, Model(LOOKUP, "done"), tools)
    result = await composed.loop.start(_request(), _ctx())
    assert result.status is LoopStatus.COMPLETED
    assert [c.call_id for c in tools.calls] == ["c1"]


async def test_revocation_during_execution_blocks_the_next_tool_call(
    world: ActivationWorld,
) -> None:
    _, write = await world.activate()
    tools = Tools()

    async def revoke_then_call_tool() -> ModelReply:
        await world.writer().revoke(IDENTITY, write.activation_id, reason_code="customer_revoked")
        return LOOKUP

    model = Model(revoke_then_call_tool, "never")
    composed = await _compose(world, model, tools)
    result = await composed.loop.start(_request(), _ctx())
    assert result.status is LoopStatus.FAILED and result.error_code == "policy_blocked"
    assert tools.calls == [] and model.calls == 1
    with pytest.raises(ActivationRefusedError) as info:
        await composed.loop.start(_request(), _ctx())
    assert info.value.reasons == ("activation_revoked",)


async def test_a_new_approval_during_execution_supersedes_the_running_activation(
    world: ActivationWorld,
) -> None:
    await world.activate()
    tools = Tools()

    async def reapprove_then_call_tool() -> ModelReply:
        await world.activate(record_for(approved_by_ref="customer-approval-2"))
        return LOOKUP

    composed = await _compose(world, Model(reapprove_then_call_tool, "never"), tools)
    result = await composed.loop.start(_request(), _ctx())
    assert result.error_code == "policy_blocked" and tools.calls == []


async def test_startup_refused_without_an_activation(world: ActivationWorld) -> None:
    with pytest.raises(HarnessStartupError) as info:
        await _compose(world, Model(), Tools())
    assert "activation:activation_record_missing" in info.value.reasons


async def test_startup_refused_when_the_status_store_is_unavailable(world: ActivationWorld) -> None:
    await world.activate()
    with pytest.raises(HarnessStartupError) as info:
        await _compose(
            world, Model(), Tools(), PANASA_AWS_ACTIVATIONS_TABLE="customer-missing-table"
        )
    assert "activation:activation_record_missing" in info.value.reasons


async def test_startup_refused_for_a_revoked_activation(world: ActivationWorld) -> None:
    _, write = await world.activate()
    await world.writer().revoke(IDENTITY, write.activation_id, reason_code="customer_revoked")
    with pytest.raises(HarnessStartupError):
        await _compose(world, Model(), Tools())


async def test_startup_refused_when_signing_trust_is_unavailable(world: ActivationWorld) -> None:
    await world.activate()
    with pytest.raises(HarnessStartupError) as info:
        await _compose(
            world, Model(), Tools(), PANASA_TRUST_ANCHORS_FILE=str(world.tmp_path / "none")
        )
    assert info.value.reasons == ("provider_config:unreadable:PANASA_TRUST_ANCHORS_FILE",)


async def test_startup_refused_for_an_activation_signed_by_a_compromised_key(
    world: ActivationWorld,
) -> None:
    await world.activate(record_for(key_id=KEY_1))
    world.revoked_key_ids.append(KEY_1)
    with pytest.raises(HarnessStartupError):
        await _compose(world, Model(), Tools())


async def test_status_reads_are_strongly_consistent_base_table_get_items(
    world: ActivationWorld, monkeypatch: pytest.MonkeyPatch
) -> None:
    await world.activate()
    calls: list[dict[str, Any]] = []
    composed = await _compose(world, Model("done"), Tools())
    status = composed.runtime._deps.activation_status  # type: ignore[attr-defined]
    client = status._store._client
    original: Callable[..., Any] = client.get_item

    def spy(**kwargs: Any) -> Any:
        calls.append(kwargs)
        return original(**kwargs)

    monkeypatch.setattr(client, "get_item", spy)
    await composed.loop.start(_request(), _ctx())
    assert calls and all(c["ConsistentRead"] is True and c["TableName"] == TABLE for c in calls)
    assert all("IndexName" not in c for c in calls)


async def test_an_orchestrator_is_refused_by_the_aws_composed_harness(
    world: ActivationWorld,
) -> None:
    """H-6 stays enabled on the AWS composition: an orchestrator definition, customer-signed
    and active in the (emulated) DynamoDB store, is refused at start-up; no single-agent
    fallback, and the model is never called."""
    from panasa_runtime_core.testing.builders import orchestration

    from tests.conftest import make_artifact

    orchestrator = make_artifact(
        role="orchestrator",
        capabilities={"orchestration": orchestration("specialist-1", "specialist-2")},
    )
    await world.activate(record_for(orchestrator))
    model = Model("would have answered as a single agent")
    with pytest.raises(HarnessStartupError) as info:
        await compose_harness(
            _env(
                world,
                AGENT_DEFINITION_VERSION=str(orchestrator.version),
                AGENT_DEFINITION_HASH=orchestrator.definition_hash,
            ),
            EmulatedDeployment(Tools(), orchestrator),
            model=model,
            engine_factory=_StandInEngineFactory(),
            settings=ExecutionSettings(max_iterations=6, timeout_seconds=10.0),
        )
    assert any("orchestration_not_available" in r for r in info.value.reasons), info.value.reasons
    assert model.calls == 0
