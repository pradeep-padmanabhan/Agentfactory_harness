"""Test-only builders. PRIVATE signing keys exist only here, to play the customer's signer;
the Harness itself never sees one."""

import base64
from collections.abc import Callable, Mapping, Sequence
from datetime import datetime, timedelta
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from panasa_runtime_core import CONTRACT_VERSION
from panasa_runtime_core.config import (
    ActivationRecord,
    ActivationState,
    ActivationStatus,
    DefinitionArtifact,
    InMemoryDefinitionSource,
    KnownActivationStatus,
    SignatureAlgorithm,
    SignedActivationRecord,
    UnknownActivationStatus,
    UnknownReason,
    activation_digest,
    canonical_activation_payload,
)
from panasa_runtime_core.contracts import AuditEvent
from panasa_runtime_core.contracts.audit import AuditUnavailableError
from panasa_runtime_core.contracts.auth import AgentIdentity
from panasa_runtime_core.registry import (
    CapabilityName,
    CapabilityRegistry,
    ProviderDescriptor,
)
from panasa_runtime_core.testing.builders import GUARDRAIL_REF, NOW
from panasa_runtime_core.testing.builders import make_artifact as core_make_artifact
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
    StubTelemetryProvider,
)

from agent_harness.key_ring import StoredSubjectKey
from agent_harness.runtime import HarnessDependencies
from agent_harness.signing import AsymmetricSignatureVerifier, TrustAnchor


def make_artifact(**overrides: Any) -> DefinitionArtifact:
    """Core builder, but production-ready by default: a guardrail policy is set unless the
    test passes its own ``guardrails`` settings (D43-1 requires one in production)."""
    capabilities = dict(overrides.pop("capabilities", {}) or {})
    capabilities.setdefault("guardrails", {"policy": GUARDRAIL_REF.model_dump()})
    return core_make_artifact(capabilities=capabilities, **overrides)


ED_KEY_ID = "customer-ed25519-1"
EC_KEY_ID = "customer-p256-1"
PROD, DEV, TEST = "production", "development", "test"


class Signer:
    """The customer's signing side (test double for a KMS/HSM signer)."""

    def __init__(self) -> None:
        self.ed = ed25519.Ed25519PrivateKey.generate()
        self.ec = ec.generate_private_key(ec.SECP256R1())

    def public_pem(self, algorithm: SignatureAlgorithm) -> bytes:
        key = (
            self.ed.public_key()
            if algorithm is SignatureAlgorithm.ED25519
            else self.ec.public_key()
        )
        return key.public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )

    def private_pem(self) -> bytes:
        return self.ed.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )

    def verifier(self) -> AsymmetricSignatureVerifier:
        return AsymmetricSignatureVerifier(
            [
                TrustAnchor(
                    ED_KEY_ID,
                    SignatureAlgorithm.ED25519,
                    self.public_pem(SignatureAlgorithm.ED25519),
                ),
                TrustAnchor(
                    EC_KEY_ID,
                    SignatureAlgorithm.ECDSA_P256_SHA256,
                    self.public_pem(SignatureAlgorithm.ECDSA_P256_SHA256),
                ),
            ]
        )

    def sign(
        self, record: ActivationRecord, algorithm: SignatureAlgorithm = SignatureAlgorithm.ED25519
    ) -> SignedActivationRecord:
        payload = canonical_activation_payload(record)
        if algorithm is SignatureAlgorithm.ED25519:
            signature = self.ed.sign(payload)
        else:
            signature = self.ec.sign(payload, ec.ECDSA(hashes.SHA256()))
        return SignedActivationRecord(
            record=record,
            algorithm=algorithm,
            signature_b64=base64.b64encode(signature).decode("ascii"),
        )


def record_for(
    artifact: DefinitionArtifact, environment: str = PROD, **overrides: Any
) -> ActivationRecord:
    data: dict[str, Any] = {
        "tenant_id": artifact.tenant_id,
        "agent_id": artifact.agent_id,
        "version": artifact.version,
        "definition_hash": artifact.definition_hash,
        "environment": environment,
        "approved_by_ref": "customer-approval-1",
        "approved_at": NOW - timedelta(hours=1),
        "key_id": overrides.pop("key_id", ED_KEY_ID),
    }
    data.update(overrides)
    return ActivationRecord.model_validate(data)


class Activations:
    def __init__(self, records: Mapping[int, SignedActivationRecord] | None = None) -> None:
        self.records = dict(records or {})

    async def load(self, identity: AgentIdentity, version: int) -> SignedActivationRecord:
        if version not in self.records:
            raise LookupError("no activation record")
        return self.records[version]


class RecordStatus:
    """Strongly consistent activation status (D9-6) derived from the customer's signed
    records: present -> ACTIVE for exactly that record; removed -> REVOKED; never seen ->
    UNKNOWN. ``states`` overrides a version's state, ``stale`` answers with another record,
    ``fail`` makes the store unreachable."""

    def __init__(self, activations: Activations, clock: Callable[[], datetime]) -> None:
        self.activations = activations
        self.clock = clock
        self.states: dict[int, ActivationState] = {}
        self.stale: dict[int, ActivationRecord] = {}
        self.known: dict[int, ActivationRecord] = {}
        self.fail = False
        self.reads = 0

    async def status(self, identity: AgentIdentity, version: int) -> ActivationStatus:
        self.reads += 1
        if self.fail:
            raise ConnectionError("status store unreachable")
        signed = self.activations.records.get(version)
        state = self.states.get(version, ActivationState.ACTIVE)
        if signed is not None:
            self.known[version] = signed.record
        elif version in self.known:
            state = ActivationState.REVOKED  # the customer removed (revoked) the record
        record = self.stale.get(version) or self.known.get(version)
        if record is None or state is ActivationState.UNKNOWN:
            return UnknownActivationStatus(
                tenant_id=identity.tenant_id,
                agent_id=identity.agent_id,
                version=version,
                reason=UnknownReason.NOT_FOUND,
                checked_at=self.clock(),
            )
        return KnownActivationStatus(
            tenant_id=record.tenant_id,
            agent_id=record.agent_id,
            version=record.version,
            definition_hash=record.definition_hash,
            environment=record.environment,
            activation_digest=activation_digest(record),
            state=state,
            checked_at=self.clock(),
        )


class RecordingAudit:
    def __init__(self, *, fail: bool = False) -> None:
        self.events: list[AuditEvent] = []
        self.fail = fail

    async def write(self, event: AuditEvent) -> None:
        if self.fail:
            raise OSError("audit store unavailable")
        self.events.append(event)

    async def write_required(self, event: AuditEvent) -> None:
        if self.fail:
            raise AuditUnavailableError("audit_unavailable")
        if all(e.event_id != event.event_id for e in self.events):
            self.events.append(event)


def key_bytes(version: int) -> bytes:
    return bytes((version * 13 + i) % 256 for i in range(32))


class InMemorySecretStore:
    """Customer secret-store double: versions with supersede/revoke timestamps."""

    def __init__(self, clock: Callable[[], datetime]) -> None:
        self.clock = clock
        self.versions: dict[int, dict[str, Any]] = {
            1: {"material": key_bytes(1), "superseded_at": None, "revoked_at": None}
        }
        self.fail_load = False
        self.fail_revoke = False
        self.fail_generation = False
        self.revocations: list[int] = []
        self._generation = 1

    async def generation(self) -> int:
        if self.fail_generation:
            raise OSError("secret store unavailable")
        return self._generation

    def rotate(self) -> int:
        current = max(v for v, d in self.versions.items() if d["superseded_at"] is None)
        self.versions[current]["superseded_at"] = self.clock()
        new = max(self.versions) + 1
        self.versions[new] = {"material": key_bytes(new), "superseded_at": None, "revoked_at": None}
        self._generation += 1
        return new

    async def load(self) -> Sequence[StoredSubjectKey]:
        if self.fail_load:
            raise OSError("secret store unavailable")
        return [
            StoredSubjectKey(
                v, d["material"], superseded_at=d["superseded_at"], revoked_at=d["revoked_at"]
            )
            for v, d in self.versions.items()
        ]

    async def revoke(self, version: int, at: datetime) -> None:
        if self.fail_revoke:
            raise OSError("secret store unavailable")
        self.versions[version]["revoked_at"] = at
        self.revocations.append(version)
        self._generation += 1


class Clock:
    def __init__(self, now: datetime = NOW) -> None:
        self.now = now

    def __call__(self) -> datetime:
        return self.now


def environment(
    artifact: DefinitionArtifact, runtime_environment: str | None = PROD, **extra: str
) -> dict[str, str]:
    env = {
        "TENANT_ID": artifact.tenant_id,
        "AGENT_ID": artifact.agent_id,
        "AGENT_DEFINITION_VERSION": str(artifact.version),
        "AGENT_DEFINITION_HASH": artifact.definition_hash,
    }
    if runtime_environment is not None:
        env["RUNTIME_ENVIRONMENT"] = runtime_environment
    if runtime_environment == PROD:  # Phase 5 H-1: production names target and model path
        env["PANASA_DEPLOYMENT_TARGET"] = "customer_aws"
        env["PANASA_MODEL_MODE"] = "bedrock"
    env["QUOTA_MODEL_CALL_RESERVATION_USD"] = "0.10"  # explicit, as production requires
    env.update(extra)
    return env


class World:
    """One customer deployment: definitions, signer, activations, secret store, audit."""

    def __init__(self, *artifacts: DefinitionArtifact, clock: Clock | None = None) -> None:
        self.clock = clock or Clock()
        self.artifacts = list(artifacts) or [make_artifact()]
        self.source = InMemoryDefinitionSource()
        for artifact in self.artifacts:
            self.source.put(artifact)
        self.signer = Signer()
        self.activations = Activations()
        self.status = RecordStatus(self.activations, self.clock)
        self.store = InMemorySecretStore(self.clock)
        self.audit = RecordingAudit()

    @property
    def artifact(self) -> DefinitionArtifact:
        return self.artifacts[0]

    def activate(self, artifact: DefinitionArtifact, environment: str = PROD, **kw: Any) -> None:
        algorithm = kw.pop("algorithm", SignatureAlgorithm.ED25519)
        self.activations.records[artifact.version] = self.signer.sign(
            record_for(artifact, environment, **kw), algorithm
        )

    def deps(self, **overrides: Any) -> HarnessDependencies:
        values: dict[str, Any] = {
            "definition_source": self.source,
            "activation_source": self.activations,
            "verifier": self.signer.verifier(),
            "key_store": self.store,
            "audit": self.audit,
            "clock": self.clock,
            "activation_status": self.status,
        }
        values.update(overrides)
        return HarnessDependencies(**values)


FACTORIES: Mapping[CapabilityName, Callable[[], object]] = {
    CapabilityName.CONTEXT: StubContextProvider,
    CapabilityName.MEMORY: InMemoryMemoryProvider,
    CapabilityName.PLANNING: StubPlanningProvider,
    CapabilityName.TOOLS: lambda: DictToolProvider({}),
    CapabilityName.RAG: StubRAGProvider,
    CapabilityName.GUARDRAILS: StubGuardrailProvider,
    CapabilityName.RECOVERY: StubRecoveryProvider,
    CapabilityName.STATE: InMemoryStateProvider,
    CapabilityName.HITL: InMemoryHITLProvider,
    CapabilityName.EVALUATION: StubEvaluationProvider,
    CapabilityName.TELEMETRY: StubTelemetryProvider,
    CapabilityName.AUTHENTICATION: StubAuthenticator,
    CapabilityName.QUOTA: InMemoryQuotaProvider,
    CapabilityName.AUDIT: StubAuditSink,
}


def registry(
    *,
    without: tuple[CapabilityName, ...] = (),
    providers: Mapping[CapabilityName, object] | None = None,
) -> CapabilityRegistry:
    """Production-ready test providers for every capability except ``without``;
    ``providers`` supplies specific instances."""
    reg = CapabilityRegistry()
    chosen = dict(providers or {})
    for capability, factory in FACTORIES.items():
        if capability in without:
            continue
        reg.register(
            ProviderDescriptor(
                capability=capability,
                provider_id=f"test-{capability.value}",
                provider_version="1.0.0",
                contract_version=CONTRACT_VERSION,
                production_ready=True,
            ),
            chosen[capability] if capability in chosen else factory(),
        )
    return reg


def operator_ctx(*scopes: str, tenant_id: str = "tenant-a", agent_id: str = "agent-a") -> Any:
    """A customer operator context (draft.10, X10-5) for one tenant/agent."""
    from panasa_runtime_core.contracts import PrincipalType, SecurityContext

    return SecurityContext.issue(
        tenant_id=tenant_id,
        agent_id=agent_id,
        principal_id="operator-1",
        principal_type=PrincipalType.OPERATOR,
        authenticated_at=NOW,
        scopes=scopes or ("quota:reconcile",),
    )


def reseal_as_compromised_runtime(runtime: Any, state: Any, payloads: Any) -> None:
    """TEST ONLY (P2-R1 SEC-F03): simulate a COMPROMISED RUNTIME, which holds the key ring and
    can therefore re-MAC a payload it modified. Used to keep exercising the independent
    controls behind D-F03-1 (which explicitly does not claim this attacker)."""
    from panasa_runtime_core.contracts.checkpoint_integrity import payload_digest

    for run_id, checkpoint in list(state._checkpoints.items()):
        entry = payloads._payloads.get(checkpoint.payload_ref)
        if entry is not None:
            state._checkpoints[run_id] = runtime.checkpoint_sealer.seal(
                checkpoint, payload_digest(entry[2])
            )


def strip_integrity(state: Any) -> None:
    """TEST ONLY (P2-R1 Gap 1): turn every stored checkpoint into a pre-P2R1 one (no MAC)."""
    for run_id, checkpoint in list(state._checkpoints.items()):
        state._checkpoints[run_id] = checkpoint.model_copy(
            update={"payload_digest": None, "payload_mac": None, "payload_key_version": None}
        )


def rebind_commitments(hitl: Any, state: Any) -> None:
    """TEST ONLY (P2-R1 SEC-F03 Gap 2): re-record each pending review's commitment to the run's
    CURRENT stored checkpoint, as if that checkpoint had been the one written at the pause.
    Models a legitimately written older format; no runtime credential can do this to a real
    commitment store (the commitment is written once, by the store)."""
    from panasa_runtime_core.contracts.hitl import CheckpointCommitment

    by_run = {cp.run_id: cp for cp in state._checkpoints.values()}
    for review_id, commitment in list(hitl._commitments.items()):
        checkpoint = by_run.get(commitment.run_id)
        if checkpoint is not None and checkpoint.payload_digest is not None:
            hitl._commitments[review_id] = CheckpointCommitment(
                run_id=checkpoint.run_id,
                sequence=checkpoint.sequence,
                payload_digest=checkpoint.payload_digest,
            )
