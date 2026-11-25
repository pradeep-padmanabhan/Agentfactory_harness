"""D16F F5 (AR-1123-7): the shared tenant runtime's AWS pieces, behind the optional ``aws``
extra. The ONLY runtime module allowed to import ``panasa_providers_aws``, and only two of its
modules (``tests/test_boundaries.py``):

* ``panasa_providers_aws.artifact_store`` (F5-D1, ``runtime_store_from_env``): a READ-ONLY
  S3 store bound to this tenant's prefix and KMS key. Every read is re-verified there
  (checksum, tenant metadata, the tenant's key, an active Object Lock retention) and again by
  the reconciler against the exact pin.
* ``panasa_providers_aws.factory`` (F5-D2): the customer-signed activation path (DynamoDB
  activation records verified LOCALLY against the customer's PUBLIC trust anchors). The
  runtime never holds a signing key; nor does the Factory.

Both are imported lazily, only when the host is configured for them, so a runtime without the
extra (local development, the default image configuration) never loads the AWS SDK. Errors are
reason codes only; values (bucket names, ARNs, paths) are never logged or echoed."""

import hashlib
import importlib
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from panasa_runtime_core.config.artifact_store import ArtifactStoreError, Kind

ENV_BUCKET: Final = "PANASA_ARTIFACT_BUCKET"
ENV_BUCKET_OWNER: Final = "PANASA_ARTIFACT_BUCKET_OWNER"
ENV_KMS_KEY: Final = "PANASA_ARTIFACT_KMS_KEY_ARN"
S3_VARIABLES: Final = (ENV_BUCKET, ENV_BUCKET_OWNER, ENV_KMS_KEY)

ENV_ACTIVATION: Final = "PANASA_TENANT_ACTIVATION"
ACTIVATION_MODES: Final = ("pin-only", "signed")
"""``pin-only`` (development/test only, refused in production by the Harness) or ``signed``
(every version needs a valid customer-signed activation record). F7-D2 (AR-1124-5): there is
NO default; the mode must be configured explicitly."""
ENV_ANCHORS_FILE: Final = "PANASA_TRUST_ANCHORS_FILE"
ENV_ANCHORS_SHA256: Final = "PANASA_TRUST_ANCHORS_SHA256"
"""F6-D1 (AR-1124-1): the SHA-256 (64 lowercase hex) of the exact trust-anchor document the
deployer approved. Delivered by Terraform, separately from the document itself (which the
customer's trust publisher writes), so changing the anchors needs both parties."""
SIGNED_VARIABLES: Final = ("PANASA_AWS_ACTIVATIONS_TABLE", ENV_ANCHORS_FILE, ENV_ANCHORS_SHA256)
ECS_METADATA_VARIABLES: Final = ("ECS_CONTAINER_METADATA_URI_V4", "ECS_CONTAINER_METADATA_URI")
"""Set by ECS in every task container; their presence means the host runs on AWS."""
ECS_CREDENTIAL_VARIABLES: Final = (
    "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
    "AWS_CONTAINER_CREDENTIALS_FULL_URI",
)
"""F7-D2 L2: set by ECS for the task role's credentials."""
ENV_EXECUTION: Final = "AWS_EXECUTION_ENV"
"""F7-D2 L2: ``AWS_ECS_FARGATE`` / ``AWS_ECS_EC2`` under ECS."""
IMAGE_PROFILE_FILE: Final = Path("/etc/panasa/image-profile")
"""F7-D2 L1: written read-only at image build time (``PANASA_IMAGE_PROFILE``); part of the
digest-pinned, signature-verified image, so no environment setting can change it. ``aws``:
the release image (pin-only always refused); ``local``: development builds."""
IMAGE_PROFILES: Final = ("aws", "local")

ENV_LEDGER_BUCKET: Final = "PANASA_TRUST_LEDGER_BUCKET"
ENV_LEDGER_BUCKET_OWNER: Final = "PANASA_TRUST_LEDGER_BUCKET_OWNER"
ENV_REVOCATION_POLL: Final = "PANASA_TRUST_REVOCATION_POLL_SECONDS"
ENV_REVOCATION_MAX_STALE: Final = "PANASA_TRUST_REVOCATION_MAX_STALE_SECONDS"
ENV_REVOCATION_MAX_VALIDITY: Final = "PANASA_TRUST_REVOCATION_MAX_VALIDITY_SECONDS"
ENV_REVOCATION_MIN_SEQUENCE: Final = "PANASA_TRUST_REVOCATION_MIN_SEQUENCE"
ENV_LEDGER_CHECKPOINT_INTERVAL: Final = "PANASA_TRUST_LEDGER_CHECKPOINT_INTERVAL"
ENV_ALLOW_COMBINED_USAGE: Final = "PANASA_TRUST_ANCHORS_ALLOW_COMBINED_USAGE"
LEDGER_VARIABLES: Final = (ENV_LEDGER_BUCKET, ENV_LEDGER_BUCKET_OWNER)
REVOCATION_VARIABLES: Final = (
    *LEDGER_VARIABLES,
    ENV_REVOCATION_POLL,
    ENV_REVOCATION_MAX_STALE,
    ENV_REVOCATION_MAX_VALIDITY,
    ENV_REVOCATION_MIN_SEQUENCE,
    ENV_LEDGER_CHECKPOINT_INTERVAL,
    ENV_ALLOW_COMBINED_USAGE,
)
"""F7.1 (AR-1124-9, F71-D1/D1b/D3): the customer's revocation LEDGER (the only revocation
source; the F7 secret channel is retired), poll and freshness settings, the deployer-pinned
floor, and the explicit local-development switch for legacy combined-usage anchors."""
AWS_VARIABLES: Final = ("AWS_REGION", "PANASA_AWS_ENDPOINT_URL")
HOST_ONLY: Final = frozenset(
    {*S3_VARIABLES, ENV_ACTIVATION, *SIGNED_VARIABLES, *REVOCATION_VARIABLES}
)
"""Consumed by the host, never passed into an agent's composition (the local providers refuse
AWS infrastructure settings, and an agent has no business with them)."""

_BUCKET: Final = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
_ARTIFACT_STORE_MODULE: Final = "panasa_providers_aws.artifact_store"
_FACTORY_MODULE: Final = "panasa_providers_aws.factory"


def _aws(module: str) -> Any:
    try:
        return importlib.import_module(module)
    except ImportError:
        raise ArtifactStoreError("aws_extra_not_installed") from None


def s3_configuration_problems(env: Mapping[str, str]) -> list[str]:
    """Start-up refusals for ``PANASA_ARTIFACT_STORE=s3`` (codes only)."""
    problems = [f"tenant_host_missing:{n}" for n in (*S3_VARIABLES, "AWS_REGION") if not env.get(n)]
    bucket = env.get(ENV_BUCKET, "")
    if bucket and (not _BUCKET.fullmatch(bucket) or ".." in bucket):
        problems.append(f"tenant_host_invalid:{ENV_BUCKET}")
    return problems


class _StoreAdapter:
    """Maps the AWS store's own error type onto Runtime Core's, keeping the reason code, so the
    reconciler reports exactly why a version was refused."""

    def __init__(self, store: Any, errors: tuple[type[BaseException], ...]) -> None:
        self._store = store
        self._errors = errors

    async def get(self, tenant_id: str, kind: Kind, digest: str) -> bytes:
        try:
            raw: bytes = await self._store.get(tenant_id, kind, digest)
        except self._errors as exc:
            raise ArtifactStoreError(str(getattr(exc, "reason", "artifact_store_error"))) from None
        return raw

    async def put(self, tenant_id: str, kind: Kind, digest: str, raw: bytes) -> str:
        raise ArtifactStoreError("runtime_store_is_read_only")


def s3_artifact_store(env: Mapping[str, str], tenant_id: str) -> _StoreAdapter:
    """The tenant's read-only S3 store; ``preflight`` runs NOW (fail closed at start-up: no
    Object Lock, a non-GOVERNANCE default, no versioning or no SSE-KMS refuses the host).
    Raises ``ArtifactStoreError`` (reason code)."""
    problems = s3_configuration_problems(env)
    if problems:
        raise ArtifactStoreError(problems[0])
    store_module = _aws(_ARTIFACT_STORE_MODULE)
    errors = (store_module.ArtifactStoreError,)
    aws_env = {k: env[k] for k in ("RUNTIME_ENVIRONMENT", *AWS_VARIABLES) if env.get(k)}
    try:
        location = store_module.ArtifactLocation(
            bucket=env[ENV_BUCKET],
            owner_account_id=env[ENV_BUCKET_OWNER],
            tenant_id=tenant_id,
            kms_key_arn=env[ENV_KMS_KEY],
        )
        store = store_module.runtime_store_from_env(location, aws_env)
        store.preflight()
    except errors as exc:
        raise ArtifactStoreError(str(getattr(exc, "reason", "artifact_store_error"))) from None
    except Exception as exc:  # provider settings refused (codes only)
        reasons = getattr(exc, "reasons", None) or ["aws_settings_invalid"]
        raise ArtifactStoreError(f"tenant_host_{reasons[0]}") from None
    return _StoreAdapter(store, errors)


def image_profile(path: Path | None = None) -> str | None:
    """F7-D2 L1: the build-time image profile, or ``None`` when no profile file exists (a
    source checkout, e.g. tests). Any other content refuses (``ValueError``)."""
    target = path if path is not None else IMAGE_PROFILE_FILE
    try:
        raw = target.read_bytes()
    except FileNotFoundError:
        return None
    except OSError:
        raise ValueError("tenant_host_image_profile_unreadable") from None
    profile = raw.decode("ascii", "replace").strip()
    if profile not in IMAGE_PROFILES:
        raise ValueError("tenant_host_image_profile_invalid")
    return profile


def signed_required(env: Mapping[str, str], profile: str | None = None) -> list[str]:
    """F6-D2 + F7-D2 (AR-1124-1, AR-1124-5): the deployment invariant. Signed activation is
    MANDATORY (pin-only refused) when ANY trigger applies:

    * ``image_profile``: the AWS release image (L1), independent of the environment;
    * ``s3_delivery``: the host pulls artifacts from S3;
    * ``ecs`` / ``ecs_execution_env`` / ``ecs_container_credentials``: variables ECS injects
      into every task (L2), so removing one of them is not enough.

    Returns the triggers that apply (empty: local development, pin-only still permitted)."""
    triggers = []
    if profile == "aws":
        triggers.append("image_profile")
    if env.get("PANASA_ARTIFACT_STORE") == "s3":
        triggers.append("s3_delivery")
    if any(env.get(n) for n in ECS_METADATA_VARIABLES):
        triggers.append("ecs")
    if env.get(ENV_EXECUTION, "").startswith("AWS_ECS"):
        triggers.append("ecs_execution_env")
    if any(env.get(n) for n in ECS_CREDENTIAL_VARIABLES):
        triggers.append("ecs_container_credentials")
    return triggers


_SHA256: Final = re.compile(r"^[0-9a-f]{64}$")
MAX_ANCHOR_BYTES: Final = 64 * 1024


def anchor_digest_problems(env: Mapping[str, str], *, required: bool) -> list[str]:
    """F6-D1: the delivered anchor document must be exactly the approved one. ``required``
    (the invariant applies): the pinned digest must be present. Codes only; the file is read
    once and never logged."""
    pinned = env.get(ENV_ANCHORS_SHA256, "")
    if not pinned:
        return ["tenant_host_trust_anchors_digest_missing"] if required else []
    if not _SHA256.fullmatch(pinned):
        return ["tenant_host_trust_anchors_digest_invalid"]
    path = env.get(ENV_ANCHORS_FILE, "")
    if not path:
        return [f"tenant_host_missing:{ENV_ANCHORS_FILE}"]
    try:
        with open(path, "rb") as handle:
            document = handle.read(MAX_ANCHOR_BYTES + 1)
    except OSError:
        return ["tenant_host_trust_anchors_unreadable"]
    if len(document) > MAX_ANCHOR_BYTES:
        return ["tenant_host_trust_anchors_too_large"]
    if hashlib.sha256(document).hexdigest() != pinned:
        return ["tenant_host_trust_anchors_digest_mismatch"]
    return []


def activation_mode(env: Mapping[str, str]) -> str:
    """The configured mode. F7-D2: absent or empty refuses (no implicit pin-only)."""
    mode = env.get(ENV_ACTIVATION)
    if not mode:
        raise ValueError("tenant_host_activation_mode_missing")
    if mode not in ACTIVATION_MODES:
        raise ValueError("tenant_host_activation_invalid")
    return mode


@dataclass(frozen=True)
class RevocationSettings:
    poll_seconds: float
    max_stale_seconds: float
    max_validity_seconds: float
    checkpoint_interval: int
    min_sequence: int


def revocation_settings(env: Mapping[str, str]) -> tuple[RevocationSettings, list[str]]:
    """The ledger poll and freshness settings within the approved limits
    (``agent_harness.trust_revocation.validate_limits``) and reason codes."""
    from agent_harness.trust_revocation import (
        CHECKPOINT_INTERVAL_DEFAULT,
        MAX_STALE_SECONDS_DEFAULT,
        MAX_VALIDITY_SECONDS_DEFAULT,
        POLL_SECONDS_DEFAULT,
        validate_limits,
    )

    problems = [f"tenant_host_missing:{n}" for n in LEDGER_VARIABLES if not env.get(n)]
    defaults = RevocationSettings(
        POLL_SECONDS_DEFAULT,
        MAX_STALE_SECONDS_DEFAULT,
        MAX_VALIDITY_SECONDS_DEFAULT,
        CHECKPOINT_INTERVAL_DEFAULT,
        0,
    )
    try:
        poll = float(env.get(ENV_REVOCATION_POLL) or POLL_SECONDS_DEFAULT)
        max_stale = float(env.get(ENV_REVOCATION_MAX_STALE) or MAX_STALE_SECONDS_DEFAULT)
        validity = float(env.get(ENV_REVOCATION_MAX_VALIDITY) or MAX_VALIDITY_SECONDS_DEFAULT)
        interval = int(env.get(ENV_LEDGER_CHECKPOINT_INTERVAL) or CHECKPOINT_INTERVAL_DEFAULT)
    except ValueError:
        return defaults, [*problems, "tenant_host_trust_revocation_settings_invalid"]
    raw_floor = env.get(ENV_REVOCATION_MIN_SEQUENCE) or "0"
    if not raw_floor.isdigit():
        return defaults, [*problems, "tenant_host_trust_revocation_min_sequence_invalid"]
    problems.extend(
        f"tenant_host_{p}" for p in validate_limits(poll, max_stale, validity, interval)
    )
    return RevocationSettings(poll, max_stale, validity, interval, int(raw_floor)), problems


def usage_problems(verifier: Any, env: Mapping[str, str], *, required: bool) -> list[str]:
    """F71-D2 (AR-1124-9): AWS signed mode requires SEPARATE activation and revocation
    authorities (no combined-usage anchor). Legacy combined anchors are accepted only in local
    development with the explicit switch, which is itself refused under the AWS invariant."""
    roles = verifier.usage_summary()
    allow = env.get(ENV_ALLOW_COMBINED_USAGE)
    if allow not in (None, "", "true", "false"):
        return ["tenant_host_trust_anchors_allow_combined_usage_invalid"]
    if required:
        problems = []
        if allow == "true":
            problems.append("tenant_host_trust_anchors_combined_usage_forbidden")
        if roles["combined"]:
            problems.append("tenant_host_trust_anchors_usage_not_separated")
        if not roles["activation"]:
            problems.append("tenant_host_trust_anchors_no_activation_authority")
        if not roles["revocation"]:
            problems.append("tenant_host_trust_anchors_no_revocation_authority")
        return problems
    if roles["combined"] and allow != "true":
        return ["tenant_host_trust_anchors_usage_not_separated"]
    if not (roles["revocation"] or roles["combined"]):
        return ["tenant_host_trust_anchors_no_revocation_authority"]
    return []


def _factory_env(env: Mapping[str, str], names: tuple[str, ...]) -> dict[str, str]:
    # an empty value is a missing value, never a path
    return {k: env[k] for k in ("RUNTIME_ENVIRONMENT", *AWS_VARIABLES, *names) if env.get(k)}


def ledger_source(env: Mapping[str, str]) -> Any:
    """F7.1 (F71-D1): the tenant's revocation ledger reader (``list(tenant)``,
    ``fetch(tenant, keys)``) from ``panasa_providers_aws.factory``."""
    try:
        factory = importlib.import_module(_FACTORY_MODULE)
    except ImportError:
        raise ValueError("aws_extra_not_installed") from None
    try:
        return factory.revocation_ledger_source(_factory_env(env, LEDGER_VARIABLES))
    except Exception as exc:
        reasons = getattr(exc, "reasons", None) or [
            f"revocation_source_unavailable:{type(exc).__name__}"
        ]
        raise ValueError(f"tenant_host_{reasons[0]}") from None


def signed_activation(env: Mapping[str, str], revocations: Any = None) -> Any:
    """The customer-signed activation path (``panasa_providers_aws.factory.SignedActivation``),
    its verifier bound to ``revocations`` (F7-D3). Raises ``ValueError`` with a reason code;
    there is no pin-only fallback."""
    try:
        factory = importlib.import_module(_FACTORY_MODULE)
    except ImportError:
        raise ValueError("aws_extra_not_installed") from None
    try:
        return factory.signed_activation(_factory_env(env, SIGNED_VARIABLES), revocations)
    except Exception as exc:
        reasons = getattr(exc, "reasons", None) or [
            f"signed_activation_unavailable:{type(exc).__name__}"
        ]
        raise ValueError(f"tenant_host_{reasons[0]}") from None


__all__ = [
    "ACTIVATION_MODES",
    "ENV_ACTIVATION",
    "ENV_ANCHORS_SHA256",
    "HOST_ONLY",
    "IMAGE_PROFILE_FILE",
    "REVOCATION_VARIABLES",
    "RevocationSettings",
    "activation_mode",
    "anchor_digest_problems",
    "image_profile",
    "ledger_source",
    "revocation_settings",
    "s3_artifact_store",
    "s3_configuration_problems",
    "signed_activation",
    "signed_required",
    "usage_problems",
]
