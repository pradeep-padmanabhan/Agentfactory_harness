"""``LocalProviderFactory``: the Harness ``ProviderFactory`` for LOCAL_MOCK / LOCAL_BEDROCK.

Every capability is registered with ``production_ready=False`` and the factory refuses to
build in production, with a non-local target, or alongside AWS infrastructure settings
(correction 8). Activation in local modes is pin-only (``PANASA_ALLOW_PIN_ONLY=true``,
MB-4); no AWS account, credentials or network is involved for LOCAL_MOCK (correction 9).
"""

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any, Final

from agent_harness.composition import (
    ProviderBundle,
    ProviderConfigurationError,
    ProviderRegistration,
)
from panasa_rag_engine.retrieval import RetrievalService
from panasa_runtime_core import CONTRACT_VERSION
from panasa_runtime_core.config import FileDefinitionSource
from panasa_runtime_core.registry import CapabilityName, ProviderDescriptor

from panasa_providers_local import __version__
from panasa_providers_local.auth_context import (
    ENV_DEVELOPER_SCOPES,
    LocalContextProvider,
    LocalDeveloperAuthenticator,
)
from panasa_providers_local.db import LocalDatabase
from panasa_providers_local.faults import with_principal_status_faults, with_tool_faults
from panasa_providers_local.guardrails import RulesGuardrailProvider
from panasa_providers_local.keys import LocalKeyFile
from panasa_providers_local.rag import retrieval_service_from_env
from panasa_providers_local.settings import LocalSettings, load_local_settings
from panasa_providers_local.standard_recovery import (
    ENV_RECOVERY_IDENTITY_TTL,
    LocalPrincipalStatus,
    environment_refusals,
    requested,
)
from panasa_providers_local.stores import Stores, build_stores
from panasa_providers_local.telemetry import LocalTelemetry
from panasa_providers_local.tools import LocalToolProvider, local_tools

FAMILY: Final = "local"


def _descriptor(capability: CapabilityName) -> ProviderDescriptor:
    return ProviderDescriptor(
        capability=capability,
        provider_id=f"local-{capability.value}",
        provider_version=__version__,
        contract_version=CONTRACT_VERSION,
        production_ready=False,
        description="Local developer provider (development and test only)",
    )


@dataclass(frozen=True, slots=True)
class LocalProviders:
    """The concrete objects behind the bundle (for the runner and tests). The durable
    stores come from ``stores`` (``PANASA_STORE_BACKEND``: SQLite or PostgreSQL)."""

    settings: LocalSettings
    stores: Stores
    guardrails: RulesGuardrailProvider
    telemetry: LocalTelemetry
    tools: LocalToolProvider
    keys: LocalKeyFile
    authenticator: LocalDeveloperAuthenticator
    context: LocalContextProvider
    rag: RetrievalService | None = None
    """Step 6: bound only when a KB store is configured (``PANASA_KB_BACKEND``)."""
    recovery_identities: Any = None
    """F3T-E1: only with ``PANASA_RECOVER_STANDARD_RUNS`` in development/test on PostgreSQL
    (the runner also proves the database disposable and 0024 activated before composing)."""
    current_authorization: LocalPrincipalStatus | None = None

    @property
    def db(self) -> LocalDatabase | None:
        return self.stores.db

    @property
    def state(self) -> Any:
        return self.stores.state

    @property
    def payloads(self) -> Any:
        return self.stores.payloads

    @property
    def hitl(self) -> Any:
        return self.stores.hitl

    @property
    def quota(self) -> Any:
        return self.stores.quota

    @property
    def memory(self) -> Any:
        return self.stores.memory

    @property
    def audit(self) -> Any:
        return self.stores.audit

    @property
    def recovery(self) -> Any:
        return self.stores.recovery

    @property
    def alerts(self) -> Any:
        return self.stores.alerts


def build_local_providers(env: Mapping[str, str], pools: Any = None) -> LocalProviders:
    settings = load_local_settings(env)  # raises ProviderConfigurationError (codes only)
    try:
        recover = requested(env)
    except ValueError as invalid:
        raise ProviderConfigurationError([str(invalid)]) from None
    if recover and (problems := environment_refusals(env)):
        raise ProviderConfigurationError(problems)
    stores = build_stores(settings, env, pools)
    identities = None
    status = None
    if recover:
        from panasa_providers_postgres.recovery_identity import PgRecoveryIdentityStore

        ttl = env.get(ENV_RECOVERY_IDENTITY_TTL, "")
        identities = PgRecoveryIdentityStore(
            stores.pools, **({"ttl_seconds": int(ttl)} if ttl.isdigit() else {})
        )
        status = with_principal_status_faults(
            LocalPrincipalStatus(
                settings.data_dir, env.get("TENANT_ID", ""), env.get("AGENT_ID", "")
            ),
            env,
        )
    return LocalProviders(
        settings=settings,
        stores=stores,
        recovery_identities=identities,
        current_authorization=status,
        guardrails=RulesGuardrailProvider(),
        telemetry=LocalTelemetry(),
        tools=with_tool_faults(local_tools(settings, env), env),
        keys=LocalKeyFile(settings.data_dir / "subject_keys.json"),
        authenticator=LocalDeveloperAuthenticator(
            settings.data_dir / "developer_token",
            env.get("TENANT_ID", ""),
            env.get("AGENT_ID", ""),
            tuple(s for s in env.get(ENV_DEVELOPER_SCOPES, "").split(",") if s),
        ),
        context=LocalContextProvider(),
        rag=retrieval_service_from_env(env),
    )


def _decision_enforcement(providers: LocalProviders) -> Any:
    """P2-R1 D-F25-1: the read-only enforcement probe on PostgreSQL (the SQLite development
    store records no operator decisions and is refused in production)."""
    if providers.stores.backend != "postgres":
        return None
    from panasa_providers_postgres.decision_enforcement_probe import PgDecisionEnforcementProbe

    return PgDecisionEnforcementProbe(providers.stores.pools, providers.stores.tenant_id)


def bundle_of(providers: LocalProviders, activation: Any = None) -> ProviderBundle:
    """``activation`` (D16F F5-D2, AR-1123-7): an object with ``source``, ``status`` and
    ``verifier`` (the customer-signed activation path, e.g.
    ``panasa_providers_aws.factory.SignedActivation``). ``None``: no activation source, so the
    Harness uses pin-only loading where it is explicitly permitted (development/test only)."""
    capabilities: dict[CapabilityName, object] = {
        CapabilityName.STATE: providers.state,
        CapabilityName.HITL: providers.hitl,
        CapabilityName.QUOTA: providers.quota,
        CapabilityName.MEMORY: providers.memory,
        CapabilityName.AUDIT: providers.audit,
        CapabilityName.GUARDRAILS: providers.guardrails,
        CapabilityName.TELEMETRY: providers.telemetry,
        CapabilityName.TOOLS: providers.tools,
        CapabilityName.AUTHENTICATION: providers.authenticator,
        CapabilityName.CONTEXT: providers.context,
    }
    if providers.rag is not None:
        capabilities[CapabilityName.RAG] = providers.rag
    return ProviderBundle(
        definition_source=FileDefinitionSource(providers.settings.definitions_dir),
        key_store=providers.keys,
        audit=providers.audit,
        payload_store=providers.payloads,
        reconciliation_recovery=providers.recovery,
        alerts=providers.alerts,
        tool_journal=providers.stores.tool_journal,
        business_guard=providers.stores.business_guard,
        recovery_identities=providers.recovery_identities,
        current_authorization=providers.current_authorization,
        drift_alerts=providers.alerts,
        decision_enforcement=_decision_enforcement(providers),
        capabilities={c: ProviderRegistration(_descriptor(c), p) for c, p in capabilities.items()},
        not_production_ready=frozenset(
            {"definition_source", "key_store", "audit", "payload_store", "alerts"}
        ),
        activation_source=None if activation is None else activation.source,
        activation_status=None if activation is None else activation.status,
        verifier=None if activation is None else activation.verifier,
    )


class LocalProviderFactory:
    """Harness ``ProviderFactory``. ``last`` exposes the providers it built (runner, tests)."""

    def __init__(self, pools: Any = None, activation: Any = None) -> None:
        self.last: LocalProviders | None = None
        self._pools = pools
        self._activation = activation

    @property
    def family(self) -> str:
        return FAMILY

    def build(self, env: Mapping[str, str]) -> ProviderBundle:
        self.last = build_local_providers(env, self._pools)
        return bundle_of(self.last, self._activation)
