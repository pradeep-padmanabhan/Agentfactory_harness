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
import re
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


def signed_activation(env: Mapping[str, str], revocations: Any = None) -> SignedActivation:
    """Build the signed activation path from the deployment environment, with the same
    validation as ``AwsProviderFactory`` (trust-anchor file permissions and ECDSA P-256 in
    production, no endpoint override in production). Refuses (codes only) unless BOTH the
    activation table and the trust anchors are configured: there is no pin-only fallback.

    ``revocations`` (D16F F7-D3): the host's ``RevocationState``. When given, the verifier
    used by the status adapter AND lent to the Harness is bound to it, so a key revoked at
    run time (or every key while revocation information is stale) is refused everywhere."""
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
    if revocations is not None:
        verifier = verifier.bind_revocations(revocations)
    adapter = DynamoDbActivationStatus(_sdk.client("dynamodb", settings), table, verifier)
    return SignedActivation(source=adapter, status=adapter, verifier=verifier)


ENV_REVOCATIONS_ARN: Final = "PANASA_TRUST_REVOCATIONS_ARN"
MAX_REVOCATION_DOCUMENT_BYTES: Final = 64 * 1024
_SECRET_ARN: Final = re.compile(
    r"^arn:aws[a-z-]*:secretsmanager:[a-z0-9-]+:[0-9]{12}:secret:[A-Za-z0-9/_+=.@-]{1,512}$"
)


class RevocationSourceError(Exception):
    """The revocation document could not be read. ``reason`` is a code (no content)."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class SecretRevocationSource:
    """D16F F7-D3: reads the tenant's customer-signed revocation document from its own
    Secrets Manager secret with the task role (written only by the customer trust publisher;
    the secret policy is in Terraform). The bytes are AUTHENTICATED by the Harness
    (``agent_harness.trust_revocation``), never trusted because of where they came from."""

    def __init__(self, client: Any, secret_arn: str) -> None:
        self._client = client
        self._arn = secret_arn

    async def read(self) -> bytes:
        try:
            response = await _sdk.call(self._client.get_secret_value, SecretId=self._arn)
        except Exception as exc:
            code = _sdk.error_code(exc)
            if code == "ResourceNotFoundException":
                raise RevocationSourceError("revocation_document_missing") from None
            if code in ("AccessDeniedException", "AccessDenied"):
                raise RevocationSourceError("revocation_source_denied") from None
            if code in _sdk.THROTTLING_CODES:
                raise RevocationSourceError("revocation_source_throttled") from None
            raise RevocationSourceError("revocation_source_unavailable") from None
        if "SecretString" in response:
            raw = str(response["SecretString"]).encode("utf-8")
        elif "SecretBinary" in response:
            raw = bytes(response["SecretBinary"])
        else:
            raise RevocationSourceError("revocation_document_missing")
        if len(raw) > MAX_REVOCATION_DOCUMENT_BYTES:
            raise RevocationSourceError("revocation_document_too_large")
        return raw


def revocation_source(env: Mapping[str, str]) -> SecretRevocationSource:
    """The revocation document source from the deployment environment (codes only)."""
    arn = env.get(ENV_REVOCATIONS_ARN, "")
    if not arn:
        raise ProviderConfigurationError([f"missing:{ENV_REVOCATIONS_ARN}"])
    if not _SECRET_ARN.fullmatch(arn):
        raise ProviderConfigurationError([f"invalid:{ENV_REVOCATIONS_ARN}"])
    settings = load_aws_settings(env)
    return SecretRevocationSource(_sdk.client("secretsmanager", settings), arn)
