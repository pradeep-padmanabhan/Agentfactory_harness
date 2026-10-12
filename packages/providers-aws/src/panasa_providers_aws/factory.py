"""``AwsProviderFactory``: the provider-neutral registration entry point for AWS.

Phase 4A.4-b: validates the deployment configuration, loads the customer trust anchors,
and returns a ``ProviderBundle`` whose stores are Phase 4A.5 placeholders — all declared
NOT production-ready, so ``compose_harness`` refuses PRODUCTION until the real adapters
replace them. The factory never contacts the Panasa Factory or any network endpoint.
"""

from collections.abc import Mapping
from pathlib import Path
from typing import Final

from agent_harness.composition import (
    ProviderBundle,
    ProviderConfigurationError,
    ProviderRegistration,
)
from agent_harness.errors import TrustAnchorError
from agent_harness.signing import AsymmetricSignatureVerifier, load_trust_anchors
from panasa_runtime_core import CONTRACT_VERSION
from panasa_runtime_core.registry import CapabilityName, ProviderDescriptor

from panasa_providers_aws import __version__
from panasa_providers_aws.pending import (
    PendingActivationSource,
    PendingActivationStatus,
    PendingAlerts,
    PendingAuditSink,
    PendingDefinitionSource,
    PendingHITLProvider,
    PendingPayloadStore,
    PendingQuotaProvider,
    PendingRecoveryStore,
    PendingStateProvider,
    PendingSubjectKeyStore,
    PendingTimeReference,
)
from panasa_providers_aws.settings import (
    ENV_TRUST_ANCHORS_FILE,
    AwsProviderSettings,
    load_aws_settings,
)

PENDING_DEPENDENCIES: Final = frozenset(
    {
        "definition_source",
        "activation_source",
        "activation_status",
        "key_store",
        "audit",
        "payload_store",
        "reconciliation_recovery",
        "alerts",
        "drift_alerts",
        "time_reference",
    }
)


def _descriptor(capability: CapabilityName) -> ProviderDescriptor:
    return ProviderDescriptor(
        capability=capability,
        provider_id=f"aws-{capability.value}",
        provider_version=__version__,
        contract_version=CONTRACT_VERSION,
        production_ready=False,  # Phase 4A.5 replaces the placeholder
        description="AWS adapter placeholder (Phase 4A.5)",
    )


def _verifier(settings: AwsProviderSettings) -> AsymmetricSignatureVerifier | None:
    if settings.trust_anchors_file is None:
        return None
    try:
        document = Path(settings.trust_anchors_file).read_bytes()
    except OSError:
        raise ProviderConfigurationError([f"unreadable:{ENV_TRUST_ANCHORS_FILE}"]) from None
    try:
        return load_trust_anchors(document)
    except TrustAnchorError as exc:
        raise ProviderConfigurationError([f"{exc.reason}:{ENV_TRUST_ANCHORS_FILE}"]) from None


class AwsProviderFactory:
    """Implements ``agent_harness.composition.ProviderFactory``."""

    family = "aws"

    def build(self, env: Mapping[str, str]) -> ProviderBundle:
        settings = load_aws_settings(env)
        alerts = PendingAlerts()
        return ProviderBundle(
            definition_source=PendingDefinitionSource(),
            activation_source=PendingActivationSource(),
            activation_status=PendingActivationStatus(),
            verifier=_verifier(settings),
            key_store=PendingSubjectKeyStore(),
            audit=PendingAuditSink(),
            payload_store=PendingPayloadStore(),
            reconciliation_recovery=PendingRecoveryStore(),
            alerts=alerts,
            drift_alerts=alerts,
            time_reference=PendingTimeReference(),
            capabilities={
                CapabilityName.STATE: ProviderRegistration(
                    _descriptor(CapabilityName.STATE), PendingStateProvider()
                ),
                CapabilityName.HITL: ProviderRegistration(
                    _descriptor(CapabilityName.HITL), PendingHITLProvider()
                ),
                CapabilityName.QUOTA: ProviderRegistration(
                    _descriptor(CapabilityName.QUOTA), PendingQuotaProvider()
                ),
                CapabilityName.AUDIT: ProviderRegistration(
                    _descriptor(CapabilityName.AUDIT), PendingAuditSink()
                ),
            },
            not_production_ready=PENDING_DEPENDENCIES,
        )
