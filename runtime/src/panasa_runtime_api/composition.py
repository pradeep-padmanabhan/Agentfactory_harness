"""Runtime composition from the deployment environment only (I-9). LOCAL providers in this
milestone; the Harness and the local factory refuse local providers in production.

- standard agent: the real Harness (``LocalRunner`` → ``compose_harness``). If the
  deployer configured delegation trust (``PANASA_DELEGATION_TRUST_FILES``: the approved
  orchestrators' PUBLIC keys) it also serves ``POST /delegations`` through its own
  ``DelegationReceiver`` (independent verification, durable nonces and ledger).
- orchestrator: ONLY through the H-6 controlled test activation
  (``LocalOrchestrator.start_test``); without ``PANASA_ORCHESTRATOR_TEST_ACTIVATION`` it
  refuses to start, exactly like the Harness. Specialists are reached over loopback HTTP at
  deployer-provided endpoints bound to exact pins (``PANASA_SPECIALIST_ENDPOINTS``).
"""

import contextlib
import json
import os
import uuid
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path
from typing import Any, Final, Literal

from agent_harness.delegation_receiver import DelegationReceiver
from agent_harness.errors import HarnessStartupError
from agent_harness.execution import HarnessExecutionLoop
from agent_harness.orchestration import RECOVERY_MARGIN, OrchestratorExecutionLoop
from agent_harness.resume_refusal import ResumeRefusedError
from agent_harness.runtime import HarnessRuntime
from panasa_providers_local.auth_context import (
    LocalOperatorAuthenticator,
    local_recovery_context,
    local_token,
)
from panasa_providers_local.delegation import LocalDelegationSigner
from panasa_providers_local.factory import LocalProviders
from panasa_providers_local.faults import faults, with_transport_faults
from panasa_providers_local.http_delegation import HttpDelegationTransport, trust_from_file
from panasa_providers_local.orchestrator import LocalOrchestrator
from panasa_providers_local.runner import LocalRunner, runner_environment
from panasa_providers_local.settings import load_local_settings
from panasa_providers_local.stores import build_stores
from panasa_runtime_core.config import DefinitionArtifact, FileDefinitionSource
from panasa_runtime_core.contracts import (
    AgentIdentity,
    AuditEvent,
    AuditEventType,
    AuditResult,
    Credentials,
    SecurityContext,
)
from panasa_runtime_core.contracts.lineage import SpecialistPin
from panasa_runtime_core.errors import PanasaRuntimeError
from pydantic import SecretStr

ENV_TRUST_FILES: Final = "PANASA_DELEGATION_TRUST_FILES"
ENV_APPROVED_ORCHESTRATORS: Final = "PANASA_APPROVED_ORCHESTRATORS"
ENV_SPECIALIST_ENDPOINTS: Final = "PANASA_SPECIALIST_ENDPOINTS"
OPERATOR_TOKEN_FILE: Final = "operator_token"
DELEGATION_KEY_FILE: Final = "delegation_key.pem"

Role = Literal["standard", "orchestrator"]


@dataclass
class RuntimeComposition:
    role: Role
    runtime: HarnessRuntime
    loop: HarnessExecutionLoop
    providers: LocalProviders
    tenant_id: str
    agent_id: str
    engine: str
    operator: LocalOperatorAuthenticator
    receiver: DelegationReceiver | None = None
    waits: Any = None
    recovered: list[str] = field(default_factory=list)

    @property
    def orchestrator(self) -> OrchestratorExecutionLoop | None:
        return self.loop if isinstance(self.loop, OrchestratorExecutionLoop) else None

    async def authenticate(self, token: str) -> SecurityContext | None:
        """Agent API credential → SecurityContext, ONLY through the registered
        Authenticator capability (the Harness-side authentication step)."""
        return await self.providers.authenticator.authenticate(
            Credentials(token=SecretStr(token)),
            AgentIdentity(tenant_id=self.tenant_id, agent_id=self.agent_id),
        )

    def authenticate_operator(self, token: str) -> SecurityContext | None:
        return self.operator.authenticate(token)

    async def local_context(self) -> SecurityContext | None:
        token = local_token(self.providers.settings.data_dir / "developer_token")
        return await self.authenticate(token)

    async def recovery_sweep(self) -> list[str]:
        """Continue orchestrator runs whose process crashed (draft.12 ``recover``): only
        RUNNING, unpaused runs whose last checkpoint is older than the lease; claimed
        once by compare-and-set; never re-executes a specialist (same delegation keys).
        draft.14: the sweep acts as the runtime's least-privilege RECOVERY principal
        (``run:recover`` only); the Harness continues each run as its checkpointed
        initiator, whoever that was (local developer or a verified Factory user)."""
        loop = self.orchestrator
        if loop is None:
            return []
        lease = timedelta(seconds=loop.settings.timeout_seconds) + RECOVERY_MARGIN
        candidates = await self.providers.state.run_ids(
            self.tenant_id, self.agent_id, self.runtime.now() - lease
        )
        context = local_recovery_context(self.tenant_id, self.agent_id)
        done: list[str] = []
        for run_id in candidates:
            try:
                await loop.recover(run_id, context)
            except (ResumeRefusedError, PanasaRuntimeError, LookupError):
                continue  # not recoverable (fresh, paused, terminal) or refused
            done.append(run_id)
        self.recovered.extend(done)
        return done

    async def reconciliation_sweep(self) -> list[dict[str, Any]]:
        """D16-C recovery review: open a reconciliation item for every tool attempt that
        started and never finished, and every approved review whose claimed resume never
        reached its tool, once the lease has passed. Nothing is executed again: an
        unknown external outcome is for a human to resolve. Alerted and audited."""
        reconciliation = self.providers.stores.reconciliation
        if reconciliation is None:
            return []
        lease = timedelta(seconds=self.loop.settings.timeout_seconds) + RECOVERY_MARGIN
        now = self.runtime.now()
        opened = await reconciliation.detect(now - lease, now)
        for item in opened:
            attributes: dict[str, str | int] = {
                "item_id": item.item_id,
                "kind": item.kind,
                "run_id": item.run_id,
                "tool_name": item.tool_name or "",
            }
            with contextlib.suppress(Exception):
                await self.providers.alerts.raise_alert(item.kind, attributes)
            await self.audit_reconciliation("reconciliation.opened", item, "system", None)
        return [item.summary() for item in opened]

    async def audit_reconciliation(
        self, action: str, item: Any, principal: str, resolution: str | None
    ) -> None:
        event = AuditEvent(
            event_id=uuid.uuid4().hex,
            timestamp=self.runtime.now(),
            tenant_id=self.tenant_id,
            agent_id=self.agent_id,
            event_type=AuditEventType.TOOL_FAILED,
            principal_id=principal,
            action=action,
            resource=item.item_id,
            result=AuditResult.ERROR if resolution is None else AuditResult.SUCCESS,
            attributes={
                "kind": item.kind,
                "run_id": item.run_id,
                **({"resolution": resolution} if resolution else {}),
            },
        )
        with contextlib.suppress(Exception):
            await self.providers.audit.write(event)


async def _artifact(env: Mapping[str, str]) -> DefinitionArtifact | None:
    """The pinned artifact, read only to choose the composition path. The Harness
    verifies it independently either way (H-6 still refuses a mislabelled orchestrator)."""
    try:
        settings = load_local_settings(env)
        source = FileDefinitionSource(settings.definitions_dir)
        identity = AgentIdentity(tenant_id=env["TENANT_ID"], agent_id=env["AGENT_ID"])
        return await source.load(identity, int(env["AGENT_DEFINITION_VERSION"]))
    except Exception:
        return None


def _pins(text: str) -> list[tuple[str, int]]:
    out: list[tuple[str, int]] = []
    for item in filter(None, (part.strip() for part in text.split(","))):
        agent, _, version = item.partition("@")
        out.append((agent, int(version)))
    return out


def _read_endpoints(path: str) -> dict[str, str]:
    document = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(document, dict) or not all(
        isinstance(k, str) and isinstance(v, str) for k, v in document.items()
    ):
        raise ValueError("malformed specialist endpoints file")
    return document


async def compose_runtime(env: Mapping[str, str]) -> RuntimeComposition:
    """Raises ``HarnessStartupError`` (reason codes only) when the Harness refuses."""
    merged = runner_environment(env)
    try:
        faults(merged)  # development/test-only fault injection, refused anywhere else
    except ValueError:
        raise HarnessStartupError(["fault_injection_refused"]) from None
    artifact = await _artifact(merged)
    if artifact is not None and artifact.definition.role == "orchestrator":
        return await _orchestrator(merged, artifact)
    return await _standard(merged)


async def _standard(env: dict[str, str]) -> RuntimeComposition:
    runner = await LocalRunner.start(env)
    providers = runner.providers
    composed = runner.composed
    receiver = None
    trust_files = env.get(ENV_TRUST_FILES, "")
    if trust_files:
        registry = providers.stores.agent_registry(
            FileDefinitionSource(providers.settings.definitions_dir)
        )
        if providers.stores.backend == "sqlite":
            # Local deployer behaviour. On PostgreSQL the runtime role can only READ
            # approvals; the Factory (deployer) approves pins with its own credential.
            for agent_id, version in _pins(env.get(ENV_APPROVED_ORCHESTRATORS, "")):
                await registry.approve(runner.tenant_id, agent_id, version)
        receiver = DelegationReceiver(
            runtime=composed.runtime,
            loop=composed.loop,
            trust=trust_from_file(
                [Path(p) for p in trust_files.split(os.pathsep) if p],
                composed.runtime.environment,
            ),
            nonces=providers.stores.nonces(),
            ledger=providers.stores.delegation_ledger(clock=composed.runtime.now),
            audit=providers.audit,
            issuers=registry,
        )
    return RuntimeComposition(
        role="standard",
        runtime=composed.runtime,
        loop=composed.loop,
        providers=providers,
        tenant_id=runner.tenant_id,
        agent_id=runner.agent_id,
        engine=env.get("PANASA_ENGINE", "local"),
        operator=LocalOperatorAuthenticator(
            providers.settings.data_dir / OPERATOR_TOKEN_FILE, runner.tenant_id, runner.agent_id
        ),
        receiver=receiver,
    )


async def _orchestrator(env: dict[str, str], artifact: DefinitionArtifact) -> RuntimeComposition:
    settings = load_local_settings(env)
    tenant = env["TENANT_ID"]
    orchestration = artifact.definition.capabilities.orchestration
    refs = orchestration.specialists if orchestration is not None else ()
    endpoints_file = env.get(ENV_SPECIALIST_ENDPOINTS, "")
    urls = _read_endpoints(endpoints_file) if endpoints_file else {}
    endpoints = {
        SpecialistPin(agent_id=r.agent_id, version=r.version, definition_hash=r.definition_hash): (
            urls[f"{r.agent_id}@{r.version}"]
        )
        for r in refs
        if f"{r.agent_id}@{r.version}" in urls
    }
    stores = build_stores(settings, env)
    registry = stores.agent_registry(FileDefinitionSource(settings.definitions_dir))
    if stores.backend == "sqlite":  # on PostgreSQL the Factory (deployer) approves pins
        for ref in refs:
            try:
                await registry.approve(tenant, ref.agent_id, ref.version)
            except Exception:  # an unavailable pin stays unapproved: refused at delegation
                continue
    orchestrator = await LocalOrchestrator.start_test(
        env,
        signer=LocalDelegationSigner(settings.data_dir / DELEGATION_KEY_FILE, tenant),
        transport=with_transport_faults(HttpDelegationTransport(endpoints), env),
        specialists=registry,
    )
    return RuntimeComposition(
        role="orchestrator",
        runtime=orchestrator.runtime,
        loop=orchestrator.loop,
        providers=orchestrator.providers,
        tenant_id=orchestrator.tenant_id,
        agent_id=orchestrator.agent_id,
        engine=env.get("PANASA_ENGINE", "local"),
        operator=LocalOperatorAuthenticator(
            settings.data_dir / OPERATOR_TOKEN_FILE, tenant, orchestrator.agent_id
        ),
        waits=orchestrator.waits,
    )


__all__ = [
    "DELEGATION_KEY_FILE",
    "ENV_APPROVED_ORCHESTRATORS",
    "ENV_SPECIALIST_ENDPOINTS",
    "ENV_TRUST_FILES",
    "OPERATOR_TOKEN_FILE",
    "RuntimeComposition",
    "compose_runtime",
]
