"""An orchestrator (controlled H-6 test activation) and N pinned specialists, each a
SEPARATE Harness instance with its own receiver, connected over a JSON wire."""

import asyncio
from datetime import timedelta
from typing import Any

from panasa_runtime_core import CONTRACT_VERSION
from panasa_runtime_core.contracts import ExecutionSettings, utc_now
from panasa_runtime_core.contracts.delegation import (
    DelegationAssertion,
    DelegationOperation,
    DelegationRequest,
    DelegationResult,
)
from panasa_runtime_core.registry import CapabilityName, ProviderDescriptor
from panasa_runtime_core.testing.clocks import AnchoredClock
from panasa_runtime_core.testing.delegation import (
    InMemoryDelegationLedger,
    InMemoryNonceCache,
    InMemoryRoundRobinCursor,
    InMemorySpecialistWaitStore,
    InMemoryTreeBudgetLedger,
)
from panasa_runtime_core.testing.reference_engine import InMemoryPayloadStore
from panasa_runtime_core.testing.reference_fakes import InMemoryQuotaProvider, InMemoryStateProvider

from agent_harness.delegation_issuer import DelegationIssuer
from agent_harness.delegation_receiver import DelegationReceiver
from agent_harness.delegation_signing import delegation_trust_domain
from agent_harness.orchestration import OrchestrationDependencies, OrchestratorExecutionLoop
from agent_harness.runtime import start_orchestrator_test_runtime
from agent_harness.signing import AsymmetricSignatureVerifier
from agent_harness.tool_journal import InMemoryToolJournal
from tests.delegation_fixtures import (
    DELEGATION_KEY_ID,
    HIGH_SCOPE,
    TENANT,
    KmsSigner,
    PinRegistry,
    initiator,
    specialist_artifact,
)
from tests.helpers import DEV, World, environment, make_artifact, registry
from tests.loop_fixtures import (
    Deployment,
    RecordingAlerts,
    RecordingAuditSink,
    RecordingRecovery,
    ScriptedGuardrail,
    ScriptedModel,
    ScriptedTools,
    StandInEngineFactory,
)

ORCH_SETTINGS = ExecutionSettings(max_iterations=48, timeout_seconds=10.0)
TEST_ACTIVATION = {"PANASA_ORCHESTRATOR_TEST_ACTIVATION": "enabled-incomplete"}


class _Crash(BaseException):
    """A process crash: not an ``Exception``, so nothing converts it into a result."""


class MultiTransport:
    """``DelegationProvider`` over JSON bytes, routed by the EXACT audience pin.

    ``crash_after`` crashes the parent process right after the N-th delivered delegation
    (the specialist executed; the parent never saw the reply). ``in_flight``/``peak``
    measure real concurrency."""

    def __init__(self) -> None:
        self.receivers: dict[tuple[str, int, str], DelegationReceiver] = {}
        self.delivered: list[tuple[str, str]] = []
        self.in_flight = 0
        self.peak = 0
        self.crash_after: int | None = None
        self.delay = 0.0

    def register(self, artifact: Any, receiver: DelegationReceiver) -> None:
        self.receivers[(artifact.agent_id, artifact.version, artifact.definition_hash)] = receiver

    async def _send(
        self, operation: DelegationOperation, assertion: DelegationAssertion, body: Any
    ) -> DelegationResult:
        wire = assertion.model_dump_json().encode()
        audience = assertion.claims.audience
        receiver = self.receivers.get(
            (audience.agent_id, audience.version, audience.definition_hash)
        )
        if receiver is None:
            raise ConnectionError("no runtime serves this pin")
        self.in_flight += 1
        self.peak = max(self.peak, self.in_flight)
        try:
            if self.delay:
                await asyncio.sleep(self.delay)
            result = await receiver.receive(
                operation,
                DelegationAssertion.model_validate_json(wire),
                None
                if body is None
                else DelegationRequest.model_validate_json(body.model_dump_json()),
            )
        finally:
            self.in_flight -= 1
        self.delivered.append((operation.value, audience.agent_id))
        if self.crash_after is not None and operation is DelegationOperation.DELEGATE:
            self.crash_after -= 1
            if self.crash_after <= 0:
                self.crash_after = None
                raise _Crash()
        return DelegationResult.model_validate_json(result.model_dump_json().encode())

    async def delegate(
        self, assertion: DelegationAssertion, request: DelegationRequest, security_context: Any
    ) -> DelegationResult:
        return await self._send(DelegationOperation.DELEGATE, assertion, request)

    async def status(
        self, assertion: DelegationAssertion, security_context: Any
    ) -> DelegationResult:
        return await self._send(DelegationOperation.STATUS, assertion, None)

    async def cancel(
        self, assertion: DelegationAssertion, security_context: Any
    ) -> DelegationResult:
        return await self._send(DelegationOperation.CANCEL, assertion, None)


class Orchestra:
    """One orchestrator test deployment plus its specialists."""

    def __init__(self) -> None:
        self.specialists: dict[str, Deployment] = {}
        self.signer = KmsSigner()
        self.pins = PinRegistry()
        self.transport = MultiTransport()
        self.tree = InMemoryTreeBudgetLedger()
        self.cursor = InMemoryRoundRobinCursor()
        self.audit = RecordingAuditSink()
        self.model = ScriptedModel()
        self.guardrails = ScriptedGuardrail()
        self.state = InMemoryStateProvider()
        self.payloads = InMemoryPayloadStore()
        self.loop: OrchestratorExecutionLoop | None = None
        self.world: World | None = None
        self.waits: InMemorySpecialistWaitStore | None = None
        self.artifact: Any = None

    async def add_specialist(
        self,
        agent_id: str,
        *replies: Any,
        tools: ScriptedTools | None = None,
        accept_risk: str = "MEDIUM",
        approve: bool = True,
        version: int = 1,
        name: str | None = None,
        tenant_id: str = TENANT,
    ) -> Deployment:
        artifact = specialist_artifact(
            agent_id=agent_id, accept_risk=accept_risk, version=version, tenant_id=tenant_id
        )
        deployment = await Deployment(
            ScriptedModel(*replies), tools=tools, artifact=artifact, clock=AnchoredClock()
        ).start_runtime()
        if approve:
            self.pins.approve(artifact)
        runtime, loop = deployment.runtime, deployment.loop
        assert runtime is not None and loop is not None
        receiver = DelegationReceiver(
            runtime=runtime,
            loop=loop,
            trust=delegation_trust_domain(
                AsymmetricSignatureVerifier([self.signer.anchor()]),
                {DELEGATION_KEY_ID: TENANT},
                runtime.environment,
            ),
            nonces=InMemoryNonceCache(clock=runtime.now),
            ledger=InMemoryDelegationLedger(clock=runtime.now),
            audit=deployment.audit,
            issuers=self.pins,
        )
        self.transport.register(artifact, receiver)
        self.specialists[name or agent_id] = deployment
        return deployment

    def ref(self, agent_id: str, order: int, **grant: Any) -> dict[str, Any]:
        artifact = self.specialists[agent_id].artifact
        ref: dict[str, Any] = {
            "agent_id": artifact.agent_id,
            "version": artifact.version,
            "definition_hash": artifact.definition_hash,
            "agent_name": agent_id.title(),
            "capability_description": f"handles {agent_id} requests",
            "order": order,
        }
        if grant:
            ref["grant"] = grant
        return ref

    async def start(
        self,
        order: list[str] | None = None,
        grants: dict[str, dict[str, Any]] | None = None,
        **orchestration: Any,
    ) -> "Orchestra":
        names = order or list(self.specialists)
        grants = grants or {}
        settings: dict[str, Any] = {
            "specialists": [self.ref(n, i, **grants.get(n, {})) for i, n in enumerate(names)],
            **orchestration,
        }
        self.artifact = make_artifact(
            tenant_id=TENANT,
            agent_id="orchestrator-a",
            role="orchestrator",
            capabilities={"orchestration": settings},
            identity={"high_risk_initiator_scopes": [HIGH_SCOPE]},
        )
        self.pins.approve(self.artifact)
        # never behind real time: checkpoints carry real timestamps (testing.clocks)
        self.world = World(self.artifact, clock=AnchoredClock())
        self.world.activate(self.artifact, DEV, approved_at=utc_now() - timedelta(hours=1))
        runtime = await start_orchestrator_test_runtime(
            environment(self.artifact, DEV, **TEST_ACTIVATION), self.world.deps()
        )
        self.waits = InMemorySpecialistWaitStore(clock=runtime.now)
        reg = registry(
            providers={
                CapabilityName.STATE: self.state,
                CapabilityName.AUDIT: self.audit,
                CapabilityName.GUARDRAILS: self.guardrails,
                CapabilityName.QUOTA: InMemoryQuotaProvider(),
            }
        )
        reg.register(
            ProviderDescriptor(
                capability=CapabilityName.DELEGATION,
                provider_id="test-delegation",
                provider_version="1.0.0",
                contract_version=CONTRACT_VERSION,
                production_ready=True,
            ),
            self.transport,
        )
        self.loop = OrchestratorExecutionLoop(
            runtime=runtime,
            registry=reg,
            engine_factory=StandInEngineFactory(),
            payload_store=self.payloads,
            model=self.model,
            settings=ORCH_SETTINGS,
            orchestration=OrchestrationDependencies(
                issuer=DelegationIssuer(
                    runtime=runtime,
                    signer=self.signer,
                    transport=self.transport,
                    specialists=self.pins,
                ),
                tree=self.tree,
                waits=self.waits,
                cursor=self.cursor,
            ),
            reconciliation_recovery=RecordingRecovery(),
            alerts=RecordingAlerts(),
            tool_journal=InMemoryToolJournal(),
        )
        return self

    def ctx(self, *scopes: str) -> Any:
        return initiator(*scopes)

    def request(self, message: str = "orchestrate this synthetic request") -> Any:
        from agent_harness.loop import LoopRequest

        return LoopRequest(session_id="session-orch", message=message)

    def calls(self, agent_id: str) -> int:
        return len(self.specialists[agent_id].model.requests)

    def received(self, agent_id: str) -> list[str]:
        """The user message each specialist model call actually received."""
        import json

        out = []
        for raw in self.specialists[agent_id].model.requests:
            messages = json.loads(raw)["messages"]
            out.append(next(m["content"] for m in messages if m["role"] == "user"))
        return out

    def all_events(self) -> list[Any]:
        """Loop events (capability sink) and delegation events (the runtime's sink)."""
        runtime_events = self.world.audit.events if self.world is not None else []
        return [*self.audit.events, *runtime_events]

    def events(self, prefix: str) -> list[Any]:
        return [e for e in self.all_events() if e.event_type.value.startswith(prefix)]

    def advance(self, seconds: float) -> None:
        """Move every runtime's clock together (orchestrator and specialists)."""
        delta = timedelta(seconds=seconds)
        assert self.world is not None
        self.world.clock.now += delta
        for deployment in self.specialists.values():
            deployment.world.clock.now += delta

    async def parent_state(self, run_id: str) -> Any:
        """The parent's checkpointed RunState (Panasa stores, never LangGraph)."""
        from panasa_runtime_core.framework import run_state_from_payload

        sc = self.ctx()
        checkpoint = await self.state.load(run_id, sc)
        return checkpoint, run_state_from_payload(
            await self.payloads.get(sc, checkpoint.payload_ref)
        )
