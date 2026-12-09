"""Provider-neutral registration and composition (Phase 4A.4-b).

A deployment-specific provider package (for example ``panasa-providers-aws``) implements
``ProviderFactory``: it reads its own configuration from the deployment environment and
returns a ``ProviderBundle`` of objects that implement Core / Harness Protocols. The Harness
never imports a provider package or a cloud SDK; it only validates the bundle, registers the
capability providers and starts the runtime.

``compose_harness`` fails closed. In PRODUCTION it refuses to start when a mandatory
provider or security configuration is missing, when a registered provider is not declared
production-ready, or when any provider targets another contract version. Reasons are codes
only (``provider:missing:<name>``, ``provider_config:<code>``, ``capability:<code>``), never
configuration values.
"""

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from typing import Protocol, runtime_checkable

from panasa_runtime_core.config import (
    ActivationRecordSource,
    ActivationStatusProvider,
    AgentDefinitionSource,
    VerifiedDefinition,
    exposed_operations,
)
from panasa_runtime_core.contracts import AuditSink, ExecutionSettings
from panasa_runtime_core.contracts.common import utc_now
from panasa_runtime_core.contracts.state import RunFinalizer
from panasa_runtime_core.contracts.tool_idempotency import (
    BusinessOperationGuard,
    IdempotentToolProvider,
    OperationJournal,
    ToolIdempotency,
    tool_idempotency_key,
)
from panasa_runtime_core.framework import CheckpointPayloadStore
from panasa_runtime_core.registry import (
    CapabilityName,
    CapabilityRegistrationError,
    CapabilityRegistry,
    CapabilityResolutionError,
    ProviderDescriptor,
    ResolvedCapabilities,
    RuntimeEnvironment,
)

from agent_harness.audit_integrity import audit_confirmable
from agent_harness.clock import ClockDriftMonitor, DriftAlerts, TimeReference
from agent_harness.controls import ReconciliationRecovery, RecoveryAlerts
from agent_harness.decision_enforcement import DecisionEnforcementProbe, enforcement_problems
from agent_harness.deployment import load_deployment_config
from agent_harness.errors import HarnessStartupError
from agent_harness.execution import EngineFactory, HarnessExecutionLoop
from agent_harness.key_ring import SubjectKeySecretStore
from agent_harness.loop import ModelGateway
from agent_harness.runtime import HarnessDependencies, HarnessRuntime, start_harness
from agent_harness.signing import AsymmetricSignatureVerifier
from agent_harness.standard_recovery import CurrentAuthorizationSource, RecoveryIdentityStore
from agent_harness.tool_journal import ToolJournal


class ProviderConfigurationError(Exception):
    """Raised by a ``ProviderFactory`` for unusable configuration. Codes only."""

    def __init__(self, reasons: list[str] | tuple[str, ...]) -> None:
        self.reasons: tuple[str, ...] = tuple(reasons)
        super().__init__(f"Provider configuration refused: {', '.join(self.reasons)}")


@dataclass(frozen=True, slots=True)
class ProviderRegistration:
    descriptor: ProviderDescriptor
    provider: object


@dataclass(frozen=True, slots=True)
class ProviderBundle:
    """Everything a deployment supplies to the Harness. ``None`` means "not provided"."""

    definition_source: AgentDefinitionSource | None = None
    activation_source: ActivationRecordSource | None = None
    activation_status: ActivationStatusProvider | None = None
    verifier: AsymmetricSignatureVerifier | None = None
    key_store: SubjectKeySecretStore | None = None
    audit: AuditSink | None = None
    payload_store: CheckpointPayloadStore | None = None
    reconciliation_recovery: ReconciliationRecovery | None = None
    alerts: RecoveryAlerts | None = None
    tool_journal: ToolJournal | None = None
    business_guard: BusinessOperationGuard | None = None
    """draft.16: generic business duplicate prevention; required by any operation whose
    verified policy declares ``business_dedupe``."""
    drift_alerts: DriftAlerts | None = None
    time_reference: TimeReference | None = None
    recovery_identities: RecoveryIdentityStore | None = None
    """F3T-E1: the short-lived ORIGINAL-initiator record of standard runs (gated migration
    0024). Supplied ONLY when automatic standard-run recovery is enabled, which the local
    providers allow only in development/test on a positively disposable database. PRODUCTION
    refuses it: automatic recovery is not approved for any persistent environment."""
    current_authorization: CurrentAuthorizationSource | None = None
    """F3T-E1/F3T-D3: the customer's CURRENT view of an initiator, read before recovery and
    before every external operation of a recovered run. Required with the identity store."""
    decision_enforcement: DecisionEnforcementProbe | None = None
    """P2-R1 D-F25-1: read-only probe of the tenant's human-decision enforcement. REQUIRED in
    PRODUCTION whenever the HITL capability is bound; the runtime then refuses to start (and
    refuses each resume) unless the tenant is ``authority_enforced`` and the gated decision
    contract (0019) is activated."""
    capabilities: Mapping[CapabilityName, ProviderRegistration] = field(default_factory=dict)
    not_production_ready: frozenset[str] = frozenset()
    """Names of bundle dependencies (fields above) the factory declares not production-ready
    (e.g. placeholders before the real adapter exists). PRODUCTION refuses them."""


@runtime_checkable
class ProviderFactory(Protocol):
    """Implemented by a deployment provider package. Must not contact the Factory."""

    @property
    def family(self) -> str: ...

    def build(self, env: Mapping[str, str]) -> ProviderBundle:
        """Validate the deployment configuration and return the bundle, or raise
        ``ProviderConfigurationError``."""
        ...


PRODUCTION_MANDATORY_DEPENDENCIES: tuple[str, ...] = (
    "definition_source",
    "activation_source",
    "activation_status",
    "verifier",
    "key_store",
    "audit",
    "payload_store",
    "reconciliation_recovery",
    "alerts",
    "tool_journal",
    "drift_alerts",
    "time_reference",
)
PRODUCTION_MANDATORY_CAPABILITIES: tuple[CapabilityName, ...] = (
    CapabilityName.STATE,
    CapabilityName.QUOTA,
    CapabilityName.AUDIT,
)
ALWAYS_MANDATORY_DEPENDENCIES: tuple[str, ...] = (
    "definition_source",
    "key_store",
    "audit",
    "payload_store",
)


def bundle_problems(bundle: ProviderBundle, environment: RuntimeEnvironment) -> list[str]:
    """Missing or unsafe pieces of a bundle for ``environment`` (codes only)."""
    production = environment is RuntimeEnvironment.PRODUCTION
    names = PRODUCTION_MANDATORY_DEPENDENCIES if production else ALWAYS_MANDATORY_DEPENDENCIES
    problems = [f"provider:missing:{name}" for name in names if getattr(bundle, name) is None]
    if bundle.verifier is not None and not isinstance(bundle.verifier, AsymmetricSignatureVerifier):
        problems.append("provider:unsafe:verifier_not_customer_anchored")
    for capability, registration in bundle.capabilities.items():
        if registration.descriptor.capability is not capability:
            problems.append(f"provider:mismatch:{capability.value}")
        elif production and not registration.descriptor.production_ready:
            problems.append(f"provider:not_production_ready:{capability.value}")
    if (bundle.recovery_identities is None) != (bundle.current_authorization is None):
        problems.append("provider:standard_recovery:incomplete")
    if production and (
        bundle.recovery_identities is not None or bundle.current_authorization is not None
    ):
        problems.append("provider:standard_recovery:not_approved")
    # P2-R1 D-F02-1 (A2): a mandatory audit event can only be satisfied by a sink that
    # confirms a durable commit; any other sink is refused before the first request.
    audit_providers = [bundle.audit]
    audit_registration = bundle.capabilities.get(CapabilityName.AUDIT)
    if audit_registration is not None:
        audit_providers.append(audit_registration.provider)  # type: ignore[arg-type]
    if any(p is not None and not audit_confirmable(p) for p in audit_providers):
        problems.append("provider:audit_not_confirmable")
    if production:
        state_registration = bundle.capabilities.get(CapabilityName.STATE)
        if state_registration is not None and not isinstance(
            state_registration.provider, RunFinalizer
        ):
            # F7.2: the final checkpoint and the final mandatory event commit together
            problems.append("provider:state_not_finalizer")
        if CapabilityName.HITL in bundle.capabilities and bundle.decision_enforcement is None:
            problems.append("provider:missing:decision_enforcement")  # P2-R1 D-F25-1
        problems += [f"provider:not_production_ready:{n}" for n in bundle.not_production_ready]
        problems += [
            f"provider:missing:{c.value}"
            for c in PRODUCTION_MANDATORY_CAPABILITIES
            if c not in bundle.capabilities
        ]
    return sorted(set(problems))


_SAMPLE_KEY = tool_idempotency_key("op1-" + "0" * 64)


def tool_idempotency_problems(
    definition: VerifiedDefinition,
    capabilities: ResolvedCapabilities,
    journal: ToolJournal | None,
    business_guard: BusinessOperationGuard | None,
    now: datetime,
) -> list[str]:
    """draft.16 start-up check (fail closed; plan revision 3, §3.4-§3.5). A keyed or natural
    operation needs an approved, current capability that names THIS tool adapter (and
    version), a key format the external API accepts and an ``OperationJournal``. A business
    dedupe policy needs a ``BusinessOperationGuard`` and, for ``require_approval``, HITL."""
    tools = definition.definition.capabilities.tools
    provider = capabilities.tools if capabilities.is_bound(CapabilityName.TOOLS) else None
    problems: list[str] = []
    for op in exposed_operations(tools):
        name = op.model_visible_name
        if op.idempotency is not ToolIdempotency.NONE:
            cap = op.idempotency_capability
            if not isinstance(journal, OperationJournal):
                problems.append(f"tool_idempotency:operation_journal_required:{name}")
            if cap is None or cap.status != "approved":
                problems.append(f"tool_idempotency:capability_unapproved:{name}")
            elif not cap.is_current(now):
                problems.append(f"tool_idempotency:capability_expired:{name}")
            elif not cap.accepts_key(_SAMPLE_KEY):
                problems.append(f"tool_idempotency:key_format_incompatible:{name}")
            identity = (
                provider.adapter_identity()
                if isinstance(provider, IdempotentToolProvider)
                else None
            )
            if (
                cap is None
                or identity is None
                or identity.adapter_id != cap.adapter_id
                or identity.adapter_version not in cap.adapter_versions
            ):
                problems.append(f"tool_idempotency:adapter_mismatch:{name}")
        policy = op.business_dedupe
        if policy is not None:
            if business_guard is None:
                problems.append(f"business_dedupe:guard_required:{name}")
            if policy.on_duplicate == "require_approval" and not capabilities.is_bound(
                CapabilityName.HITL
            ):
                problems.append(f"business_dedupe:hitl_required:{name}")
    return sorted(set(problems))


@dataclass(frozen=True, slots=True)
class ComposedHarness:
    runtime: HarnessRuntime
    loop: HarnessExecutionLoop
    registry: CapabilityRegistry
    drift_monitor: ClockDriftMonitor | None


async def compose_harness(
    env: Mapping[str, str],
    factory: ProviderFactory,
    *,
    model: ModelGateway,
    engine_factory: EngineFactory,
    settings: ExecutionSettings,
    clock: Callable[[], datetime] | None = None,
) -> ComposedHarness:
    """Build and start the Harness from a provider factory. Raises ``HarnessStartupError``."""
    config = load_deployment_config(env)  # environment comes from deployment only (I-9)
    try:
        bundle = factory.build(env)
    except ProviderConfigurationError as exc:
        raise HarnessStartupError([f"provider_config:{r}" for r in exc.reasons]) from None
    if not isinstance(bundle, ProviderBundle):
        raise HarnessStartupError(["provider:invalid_bundle"])
    problems = bundle_problems(bundle, config.environment)
    if problems:
        raise HarnessStartupError(problems)
    if (
        bundle.definition_source is None
        or bundle.key_store is None
        or bundle.audit is None
        or bundle.payload_store is None
    ):  # unreachable after bundle_problems; kept explicit (no asserts in production code)
        raise HarnessStartupError(["provider:invalid_bundle"])
    deps = HarnessDependencies(
        definition_source=bundle.definition_source,
        activation_source=bundle.activation_source,
        verifier=bundle.verifier,
        key_store=bundle.key_store,
        audit=bundle.audit,
        clock=clock or utc_now,
        activation_status=bundle.activation_status,
    )
    runtime = await start_harness(env, deps)
    enforcement = None
    if (
        config.environment is RuntimeEnvironment.PRODUCTION
        and CapabilityName.HITL in bundle.capabilities
    ):
        # P2-R1 D-F25-1: never start a production runtime that could act on a
        # runtime-recorded human decision (refused before any request is served).
        enforcement = bundle.decision_enforcement
        if enforcement is None:  # unreachable after bundle_problems; kept explicit
            raise HarnessStartupError(["provider:missing:decision_enforcement"])
        problems = await enforcement_problems(enforcement, runtime.definition.definition.tenant_id)
        if problems:
            raise HarnessStartupError(problems)
    registry = CapabilityRegistry()
    try:
        for registration in bundle.capabilities.values():
            registry.register(registration.descriptor, registration.provider)
    except CapabilityRegistrationError:
        raise HarnessStartupError(["capability:registration_refused"]) from None
    try:
        resolved = runtime.resolve_capabilities(registry)
    except CapabilityResolutionError as exc:
        raise HarnessStartupError(
            [f"capability:{capability}:{code}" for capability, code in exc.problems]
            or ["capability:resolution_failed"]
        ) from None
    problems = tool_idempotency_problems(
        runtime.definition, resolved, bundle.tool_journal, bundle.business_guard, runtime.now()
    )
    if problems:
        raise HarnessStartupError(problems)
    loop = HarnessExecutionLoop(
        runtime=runtime,
        registry=registry,
        engine_factory=engine_factory,
        payload_store=bundle.payload_store,
        model=model,
        settings=settings,
        reconciliation_recovery=bundle.reconciliation_recovery,
        alerts=bundle.alerts,
        tool_journal=bundle.tool_journal,
        recovery_identities=bundle.recovery_identities,
        current_authorization=bundle.current_authorization,
        business_guard=bundle.business_guard,
        decision_enforcement=enforcement,
    )
    monitor = None
    if bundle.time_reference is not None:
        monitor = ClockDriftMonitor(runtime.now, bundle.time_reference, bundle.drift_alerts)
        await monitor.check()  # alarm only; never refuses start-up
    return ComposedHarness(runtime=runtime, loop=loop, registry=registry, drift_monitor=monitor)
