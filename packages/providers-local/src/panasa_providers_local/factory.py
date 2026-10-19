"""``LocalProviderFactory``: the Harness ``ProviderFactory`` for LOCAL_MOCK / LOCAL_BEDROCK.

Every capability is registered with ``production_ready=False`` and the factory refuses to
build in production, with a non-local target, or alongside AWS infrastructure settings
(correction 8). Activation in local modes is pin-only (``PANASA_ALLOW_PIN_ONLY=true``,
MB-4); no AWS account, credentials or network is involved for LOCAL_MOCK (correction 9).
"""

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from agent_harness.composition import ProviderBundle, ProviderRegistration
from panasa_rag_engine.retrieval import RetrievalService
from panasa_runtime_core import CONTRACT_VERSION
from panasa_runtime_core.config import FileDefinitionSource
from panasa_runtime_core.registry import CapabilityName, ProviderDescriptor

from panasa_providers_local import __version__
from panasa_providers_local.audit import JsonlAlerts, JsonlAuditSink, JsonlReconciliationRecovery
from panasa_providers_local.auth_context import (
    ENV_DEVELOPER_SCOPES,
    LocalContextProvider,
    LocalDeveloperAuthenticator,
)
from panasa_providers_local.db import LocalDatabase
from panasa_providers_local.guardrails import RulesGuardrailProvider
from panasa_providers_local.hitl import SqliteHITLProvider
from panasa_providers_local.keys import LocalKeyFile
from panasa_providers_local.memory import SqliteMemoryProvider
from panasa_providers_local.quota import SqliteQuotaProvider
from panasa_providers_local.rag import ENV_KB_STORE, local_retrieval_service
from panasa_providers_local.settings import LocalSettings, load_local_settings
from panasa_providers_local.state import SqlitePayloadStore, SqliteStateProvider
from panasa_providers_local.telemetry import LocalTelemetry
from panasa_providers_local.tools import LocalToolProvider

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
    """The concrete objects behind the bundle (for the runner and tests)."""

    settings: LocalSettings
    db: LocalDatabase
    state: SqliteStateProvider
    payloads: SqlitePayloadStore
    hitl: SqliteHITLProvider
    quota: SqliteQuotaProvider
    memory: SqliteMemoryProvider
    audit: JsonlAuditSink
    recovery: JsonlReconciliationRecovery
    alerts: JsonlAlerts
    guardrails: RulesGuardrailProvider
    telemetry: LocalTelemetry
    tools: LocalToolProvider
    keys: LocalKeyFile
    authenticator: LocalDeveloperAuthenticator
    context: LocalContextProvider
    rag: RetrievalService | None = None
    """Step 6: bound only when the Factory provisioned a tenant KB store."""


def build_local_providers(env: Mapping[str, str]) -> LocalProviders:
    settings = load_local_settings(env)  # raises ProviderConfigurationError (codes only)
    db = LocalDatabase(settings.database)
    return LocalProviders(
        settings=settings,
        db=db,
        state=SqliteStateProvider(db),
        payloads=SqlitePayloadStore(db),
        hitl=SqliteHITLProvider(db),
        quota=SqliteQuotaProvider(db),
        memory=SqliteMemoryProvider(db),
        audit=JsonlAuditSink(settings.data_dir / "audit.jsonl"),
        recovery=JsonlReconciliationRecovery(settings.data_dir / "pending_reconciliations.jsonl"),
        alerts=JsonlAlerts(settings.data_dir / "alerts.jsonl"),
        guardrails=RulesGuardrailProvider(),
        telemetry=LocalTelemetry(),
        tools=LocalToolProvider(env.get("TENANT_ID", ""), env.get("AGENT_ID", "")),
        keys=LocalKeyFile(settings.data_dir / "subject_keys.json"),
        authenticator=LocalDeveloperAuthenticator(
            settings.data_dir / "developer_token",
            env.get("TENANT_ID", ""),
            env.get("AGENT_ID", ""),
            tuple(s for s in env.get(ENV_DEVELOPER_SCOPES, "").split(",") if s),
        ),
        context=LocalContextProvider(),
        rag=local_retrieval_service(Path(env[ENV_KB_STORE])) if env.get(ENV_KB_STORE) else None,
    )


def bundle_of(providers: LocalProviders) -> ProviderBundle:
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
        drift_alerts=providers.alerts,
        capabilities={c: ProviderRegistration(_descriptor(c), p) for c, p in capabilities.items()},
        not_production_ready=frozenset(
            {"definition_source", "key_store", "audit", "payload_store", "alerts"}
        ),
    )


class LocalProviderFactory:
    """Harness ``ProviderFactory``. ``last`` exposes the providers it built (runner, tests)."""

    def __init__(self) -> None:
        self.last: LocalProviders | None = None

    @property
    def family(self) -> str:
        return FAMILY

    def build(self, env: Mapping[str, str]) -> ProviderBundle:
        self.last = build_local_providers(env)
        return bundle_of(self.last)
