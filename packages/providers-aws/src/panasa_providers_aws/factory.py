"""``AwsProviderFactory``: the provider-neutral registration entry point for AWS.

Validates the deployment configuration, loads the customer trust anchors and returns a
``ProviderBundle``. Phase 4A.5-1: the activation record source and activation status are
the real DynamoDB adapter (``activation_store``) whenever the activation table and trust
anchors are configured; every other store is still a Phase 4A.5 placeholder declared NOT
production-ready, so ``compose_harness`` refuses PRODUCTION until those adapters land.

Trust anchors (P4A4-D3): a customer-controlled, read-only file; in PRODUCTION every anchor
must be an ECDSA P-256 key and the file must not be group/world-writable. The factory never
contacts the Panasa Factory.
"""

import os
import stat
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from agent_harness.composition import (
    ProviderBundle,
    ProviderConfigurationError,
    ProviderRegistration,
)
from agent_harness.errors import TrustAnchorError
from agent_harness.signing import AsymmetricSignatureVerifier, load_trust_anchors
from panasa_runtime_core import CONTRACT_VERSION
from panasa_runtime_core.config import SignatureAlgorithm
from panasa_runtime_core.registry import CapabilityName, ProviderDescriptor, RuntimeEnvironment

from panasa_providers_aws import __version__, _sdk
from panasa_providers_aws.activation_store import DynamoDbActivationStatus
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
    PendingToolJournal,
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
        "tool_journal",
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
    production = settings.environment is RuntimeEnvironment.PRODUCTION
    path = Path(settings.trust_anchors_file)
    try:
        mode = os.stat(path).st_mode
        document = path.read_bytes()
    except OSError:
        raise ProviderConfigurationError([f"unreadable:{ENV_TRUST_ANCHORS_FILE}"]) from None
    if production and mode & (stat.S_IWGRP | stat.S_IWOTH):
        raise ProviderConfigurationError([f"writable:{ENV_TRUST_ANCHORS_FILE}"])
    try:
        verifier = load_trust_anchors(document)
    except TrustAnchorError as exc:
        raise ProviderConfigurationError([f"{exc.reason}:{ENV_TRUST_ANCHORS_FILE}"]) from None
    if production and any(
        algorithm is not SignatureAlgorithm.ECDSA_P256_SHA256
        for algorithm in verifier.key_algorithms().values()
    ):
        raise ProviderConfigurationError([f"non_ecdsa_p256_anchor:{ENV_TRUST_ANCHORS_FILE}"])
    return verifier


class AwsProviderFactory:
    """Implements ``agent_harness.composition.ProviderFactory``."""

    family = "aws"

    def build(self, env: Mapping[str, str]) -> ProviderBundle:
        settings = load_aws_settings(env)
        verifier = _verifier(settings)
        alerts = PendingAlerts()
        activation_source: Any = PendingActivationSource()
        activation_status: Any = PendingActivationStatus()
        pending = set(PENDING_DEPENDENCIES)
        table = settings.tables.get("activations")
        if table is not None and verifier is not None:
            adapter = DynamoDbActivationStatus(_sdk.client("dynamodb", settings), table, verifier)
            activation_source = activation_status = adapter
            pending -= {"activation_source", "activation_status"}
        return ProviderBundle(
            definition_source=PendingDefinitionSource(),
            activation_source=activation_source,
            activation_status=activation_status,
            verifier=verifier,
            key_store=PendingSubjectKeyStore(),
            audit=PendingAuditSink(),
            payload_store=PendingPayloadStore(),
            reconciliation_recovery=PendingRecoveryStore(),
            tool_journal=PendingToolJournal(),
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
            not_production_ready=frozenset(pending),
        )


@dataclass(frozen=True, slots=True)
class SignedActivation:
    """The customer-signed activation path for a runtime that composes its other providers
    elsewhere (D16F F5-D2, AR-1123-7: the shared tenant runtime). ``source`` and ``status`` are
    the same DynamoDB adapter; ``verifier`` holds the customer's PUBLIC trust anchors only.
    Nothing here can sign: the signing key stays with the customer's approval system."""

    source: Any
    status: Any
    verifier: AsymmetricSignatureVerifier


def signed_activation(env: Mapping[str, str]) -> SignedActivation:
    """Build the signed activation path from the deployment environment, with the same
    validation as ``AwsProviderFactory`` (trust-anchor file permissions and ECDSA P-256 in
    production, no endpoint override in production). Refuses (codes only) unless BOTH the
    activation table and the trust anchors are configured: there is no pin-only fallback."""
    settings = load_aws_settings(env)
    verifier = _verifier(settings)
    table = settings.tables.get("activations")
    missing = []
    if table is None:
        missing.append("missing:PANASA_AWS_ACTIVATIONS_TABLE")
    if verifier is None:
        missing.append(f"missing:{ENV_TRUST_ANCHORS_FILE}")
    if missing or table is None or verifier is None:
        raise ProviderConfigurationError(missing)
    adapter = DynamoDbActivationStatus(_sdk.client("dynamodb", settings), table, verifier)
    return SignedActivation(source=adapter, status=adapter, verifier=verifier)
