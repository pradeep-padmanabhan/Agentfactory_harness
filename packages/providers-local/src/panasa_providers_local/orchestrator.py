"""LOCAL orchestrator composition: H-6 CONTROLLED TEST ACTIVATION ONLY.

The orchestrator graph is incomplete until every O1-O10 gate passes, so this composition
starts the parent ONLY through ``start_orchestrator_test_runtime`` (explicit
``PANASA_ORCHESTRATOR_TEST_ACTIVATION=enabled-incomplete``, never in production, audited).
Without that variable it refuses, exactly as the normal Harness does.

The parent's run-tree budget, specialist waits and round-robin cursor are the durable
SQLite stores; each specialist is a SEPARATE local runtime reached through the delegation
transport (never in-process shared state).
"""

from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Final

from agent_harness.delegation_issuer import DelegationIssuer
from agent_harness.delegation_signing import DelegationSigner
from agent_harness.loop import LoopRequest, LoopResult
from agent_harness.orchestration import OrchestrationDependencies, OrchestratorExecutionLoop
from agent_harness.runtime import (
    HarnessDependencies,
    HarnessRuntime,
    start_orchestrator_test_runtime,
)
from panasa_runtime_core import CONTRACT_VERSION
from panasa_runtime_core.config import FileDefinitionSource
from panasa_runtime_core.config.specialist_pins import SpecialistPinResolver
from panasa_runtime_core.contracts import (
    AgentIdentity,
    Credentials,
    ExecutionSettings,
    SecurityContext,
    utc_now,
)
from panasa_runtime_core.contracts.delegation_provider import DelegationProvider
from panasa_runtime_core.errors import AuthenticationError
from panasa_runtime_core.registry import CapabilityName, CapabilityRegistry, ProviderDescriptor
from pydantic import SecretStr

from panasa_providers_local import __version__
from panasa_providers_local.auth_context import local_token
from panasa_providers_local.engine import local_engine_factory
from panasa_providers_local.factory import LocalProviders, build_local_providers, bundle_of
from panasa_providers_local.faults import with_model_faults
from panasa_providers_local.model import build_model_gateway
from panasa_providers_local.orchestration import (
    SqliteRoundRobinCursor,
    SqliteSpecialistWaitStore,
    SqliteTreeBudgetLedger,
)
from panasa_providers_local.runner import run_settings, runner_environment

ORCHESTRATOR_SETTINGS: Final = ExecutionSettings(max_iterations=48, timeout_seconds=120.0)


@dataclass
class LocalOrchestrator:
    loop: OrchestratorExecutionLoop
    runtime: HarnessRuntime
    providers: LocalProviders
    tenant_id: str
    agent_id: str
    waits: SqliteSpecialistWaitStore

    @classmethod
    async def start_test(
        cls,
        env: Mapping[str, str],
        *,
        signer: DelegationSigner,
        transport: DelegationProvider,
        specialists: SpecialistPinResolver,
        clock: Callable[[], datetime] = utc_now,
    ) -> "LocalOrchestrator":
        merged = runner_environment(env)
        providers = build_local_providers(merged)
        gateway, _ = build_model_gateway(providers.settings, merged)
        bundle = bundle_of(providers)
        runtime = await start_orchestrator_test_runtime(
            merged,
            HarnessDependencies(
                definition_source=FileDefinitionSource(providers.settings.definitions_dir),
                activation_source=None,
                verifier=None,
                key_store=providers.keys,
                audit=providers.audit,
                clock=clock,
            ),
        )
        registry = CapabilityRegistry()
        for registration in bundle.capabilities.values():
            registry.register(registration.descriptor, registration.provider)
        registry.register(
            ProviderDescriptor(
                capability=CapabilityName.DELEGATION,
                provider_id="local-delegation",
                provider_version=__version__,
                contract_version=CONTRACT_VERSION,
                production_ready=False,
                description="Local delegation transport (development and test only)",
            ),
            transport,
        )
        waits = SqliteSpecialistWaitStore(providers.db, clock=runtime.now)
        loop = OrchestratorExecutionLoop(
            runtime=runtime,
            registry=registry,
            engine_factory=local_engine_factory(merged),
            payload_store=providers.payloads,
            model=with_model_faults(gateway, merged),
            settings=run_settings(merged, ORCHESTRATOR_SETTINGS),
            orchestration=OrchestrationDependencies(
                issuer=DelegationIssuer(
                    runtime=runtime, signer=signer, transport=transport, specialists=specialists
                ),
                tree=SqliteTreeBudgetLedger(providers.db),
                waits=waits,
                cursor=SqliteRoundRobinCursor(providers.db),
            ),
            reconciliation_recovery=providers.recovery,
            alerts=providers.alerts,
        )
        return cls(loop, runtime, providers, merged["TENANT_ID"], merged["AGENT_ID"], waits)

    async def context(self) -> SecurityContext:
        token = local_token(self.providers.settings.data_dir / "developer_token")
        identity = AgentIdentity(tenant_id=self.tenant_id, agent_id=self.agent_id)
        ctx = await self.providers.authenticator.authenticate(
            Credentials(token=SecretStr(token)), identity
        )
        if ctx is None:
            raise AuthenticationError()
        return ctx

    async def run(self, message: str) -> LoopResult:
        request = LoopRequest(session_id="local-orchestrator-session", message=message)
        return await self.loop.start(request, await self.context())


__all__ = ["ORCHESTRATOR_SETTINGS", "LocalOrchestrator"]
