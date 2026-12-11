"""Two SEPARATE Harness instances (orchestrator issuer, specialist receiver) connected by a
wire transport that serialises every call to JSON bytes, so nothing but data crosses.

PRIVATE delegation keys exist only here, playing the customer's KMS signer."""

from datetime import timedelta
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from panasa_runtime_core.config import SignatureAlgorithm, SpecialistRecord
from panasa_runtime_core.contracts import PrincipalType, SecurityContext, utc_now
from panasa_runtime_core.contracts.delegation import (
    DelegationAssertion,
    DelegationOperation,
    DelegationRequest,
    DelegationResult,
)
from panasa_runtime_core.testing.builders import policy, tool_binding
from panasa_runtime_core.testing.delegation import InMemoryDelegationLedger, InMemoryNonceCache

from agent_harness.delegation_issuer import DelegationIssuer
from agent_harness.delegation_receiver import DelegationReceiver
from agent_harness.delegation_signing import delegation_trust_domain
from agent_harness.runtime import start_delegation_issuer_runtime
from agent_harness.signing import AsymmetricSignatureVerifier, TrustAnchor
from tests.helpers import Clock, World, environment, make_artifact
from tests.loop_fixtures import TOOL_SCHEMA, Deployment, ScriptedModel, ScriptedTools

TENANT = "tenant-a"
DELEGATION_KEY_ID = "tenant-a-delegation-1"
HIGH_SCOPE = "payments:approve"

SPECIALIST_TOOLS = {
    "bindings": [
        tool_binding("lookup", input_schema=TOOL_SCHEMA, description="Look something up"),
        tool_binding("wire_transfer", input_schema=TOOL_SCHEMA, description="Move money"),
        tool_binding("purge", input_schema=TOOL_SCHEMA, description="Delete everything"),
    ],
    "policies": [
        policy("lookup", "LOW"),
        policy("wire_transfer", "HIGH"),
        policy("purge", "DESTRUCTIVE"),
    ],
}


def specialist_artifact(
    *, accept_risk: str = "MEDIUM", accept_subjects: bool = False, **kw: Any
) -> Any:
    return make_artifact(
        tenant_id=kw.pop("tenant_id", TENANT),
        agent_id=kw.pop("agent_id", "specialist-a"),
        version=kw.pop("version", 1),
        capabilities={"tools": SPECIALIST_TOOLS, "hitl": {"enabled": True, "timeout_hours": 24}},
        identity={
            "accept_delegation_from": [
                {
                    "orchestrator_agent_id": "orchestrator-a",
                    "max_risk": accept_risk,
                    "accept_delegated_subjects": accept_subjects,
                }
            ]
        },
        **kw,
    )


def orchestrator_artifact(specialist: Any, grant: dict[str, Any] | None = None, **kw: Any) -> Any:
    ref: dict[str, Any] = {
        "agent_id": specialist.agent_id,
        "version": specialist.version,
        "definition_hash": specialist.definition_hash,
        "agent_name": "Specialist A",
        "capability_description": "answers synthetic questions",
        "order": 0,
    }
    if grant is not None:
        ref["grant"] = grant
    return make_artifact(
        tenant_id=TENANT,
        agent_id="orchestrator-a",
        version=kw.pop("version", 1),
        role="orchestrator",
        capabilities={"orchestration": {"specialists": [ref]}},
        identity={"high_risk_initiator_scopes": [HIGH_SCOPE]},
        **kw,
    )


class KmsSigner:
    """Test double for the customer's KMS delegation key (production grade by contract)."""

    def __init__(self, key_id: str = DELEGATION_KEY_ID) -> None:
        self._key = ed25519.Ed25519PrivateKey.generate()
        self.key_id = key_id
        self.algorithm = SignatureAlgorithm.ED25519
        self.is_production_grade = True

    async def sign(self, payload: bytes) -> bytes:
        return self._key.sign(payload)

    def anchor(self) -> TrustAnchor:
        pem = self._key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        return TrustAnchor(self.key_id, SignatureAlgorithm.ED25519, pem)


class PinRegistry:
    """Admin-approved agent versions (``SpecialistPinResolver``)."""

    def __init__(self) -> None:
        self.records: dict[tuple[str, str, int], SpecialistRecord] = {}

    def approve(
        self, artifact: Any, *, approved: bool = True, tenant_id: str | None = None
    ) -> None:
        self.records[(tenant_id or artifact.tenant_id, artifact.agent_id, artifact.version)] = (
            SpecialistRecord(
                tenant_id=artifact.tenant_id,
                agent_id=artifact.agent_id,
                version=artifact.version,
                definition_hash=artifact.definition_hash,
                approved=approved,
            )
        )

    async def resolve_specialist_pin(
        self, tenant_id: str, agent_id: str, version: int
    ) -> SpecialistRecord | None:
        return self.records.get((tenant_id, agent_id, version))


class WireTransport:
    """``DelegationProvider`` over JSON bytes. ``fail`` = "request" (lost before delivery)
    or "reply" (delivered and executed, reply lost) for the next call only. The parent's
    SecurityContext is never sent."""

    def __init__(self, receiver: DelegationReceiver) -> None:
        self.receiver = receiver
        self.fail: str | None = None
        self.sent: list[bytes] = []
        self.delivered = 0

    async def _send(
        self, operation: DelegationOperation, assertion: DelegationAssertion, body: Any
    ) -> DelegationResult:
        wire = assertion.model_dump_json().encode()
        self.sent.append(wire)
        fail, self.fail = self.fail, None
        if fail == "request":
            raise ConnectionError("request lost")
        result = await self.receiver.receive(
            operation,
            DelegationAssertion.model_validate_json(wire),
            None if body is None else DelegationRequest.model_validate_json(body.model_dump_json()),
        )
        self.delivered += 1
        reply = result.model_dump_json().encode()
        if fail == "reply":
            raise ConnectionError("reply lost")
        return DelegationResult.model_validate_json(reply)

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


class Stack:
    """Orchestrator (issuer only; H-6 still refuses its runs) + one pinned specialist."""

    specialist: Deployment
    receiver: DelegationReceiver
    issuer: DelegationIssuer
    transport: WireTransport
    orchestrator_world: World
    pins: PinRegistry
    signer: KmsSigner

    @property
    def model(self) -> ScriptedModel:
        return self.specialist.model

    @property
    def tools(self) -> ScriptedTools:
        return self.specialist.tools


async def build_stack(
    *replies: Any,
    grant: dict[str, Any] | None = None,
    accept_risk: str = "MEDIUM",
    accept_subjects: bool = False,
    tools: ScriptedTools | None = None,
    approve_specialist: bool = True,
    approve_orchestrator: bool = True,
) -> Stack:
    stack = Stack()
    spec_artifact = specialist_artifact(accept_risk=accept_risk, accept_subjects=accept_subjects)
    stack.specialist = await Deployment(
        ScriptedModel(*replies), tools=tools, artifact=spec_artifact
    ).start_runtime()
    orch_artifact = orchestrator_artifact(spec_artifact, grant)
    stack.orchestrator_world = World(orch_artifact, clock=Clock(utc_now()))
    stack.orchestrator_world.activate(orch_artifact, approved_at=utc_now() - timedelta(hours=1))
    stack.pins = PinRegistry()
    if approve_specialist:
        stack.pins.approve(spec_artifact)
    if approve_orchestrator:
        stack.pins.approve(orch_artifact)
    stack.signer = KmsSigner()
    runtime = stack.specialist.runtime
    assert runtime is not None and stack.specialist.loop is not None
    stack.receiver = DelegationReceiver(
        runtime=runtime,
        loop=stack.specialist.loop,
        trust=delegation_trust_domain(
            AsymmetricSignatureVerifier([stack.signer.anchor()]),
            {DELEGATION_KEY_ID: TENANT},
            runtime.environment,
        ),
        nonces=InMemoryNonceCache(clock=runtime.now),
        ledger=InMemoryDelegationLedger(),
        audit=stack.specialist.audit,
        issuers=stack.pins,
    )
    stack.transport = WireTransport(stack.receiver)
    orchestrator_runtime = await start_delegation_issuer_runtime(
        environment(orch_artifact), stack.orchestrator_world.deps()
    )
    stack.issuer = DelegationIssuer(
        runtime=orchestrator_runtime,
        signer=stack.signer,
        transport=stack.transport,
        specialists=stack.pins,
    )
    return stack


def initiator(*scopes: str, subject_id: str | None = None) -> SecurityContext:
    from panasa_runtime_core.contracts.security import Subject, SubjectSource
    from panasa_runtime_core.testing.builders import NOW

    subject = (
        Subject(subject_id=subject_id, source=SubjectSource.AUTHENTICATED)
        if subject_id
        else Subject()
    )
    return SecurityContext.issue(
        tenant_id=TENANT,
        agent_id="orchestrator-a",
        principal_id="user-app",
        principal_type=PrincipalType.JWT,
        authenticated_at=NOW,
        scopes=scopes,
        subject=subject,
    )


def question(text: str = "What is the synthetic answer?") -> DelegationRequest:
    return DelegationRequest(input=text, input_trust="user")
