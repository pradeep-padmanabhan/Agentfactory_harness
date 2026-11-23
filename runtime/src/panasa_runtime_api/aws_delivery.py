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

import importlib
import re
from collections.abc import Mapping
from typing import Any, Final

from panasa_runtime_core.config.artifact_store import ArtifactStoreError, Kind

ENV_BUCKET: Final = "PANASA_ARTIFACT_BUCKET"
ENV_BUCKET_OWNER: Final = "PANASA_ARTIFACT_BUCKET_OWNER"
ENV_KMS_KEY: Final = "PANASA_ARTIFACT_KMS_KEY_ARN"
S3_VARIABLES: Final = (ENV_BUCKET, ENV_BUCKET_OWNER, ENV_KMS_KEY)

ENV_ACTIVATION: Final = "PANASA_TENANT_ACTIVATION"
ACTIVATION_MODES: Final = ("pin-only", "signed")
"""``pin-only`` (default; unchanged behaviour: development/test only, refused in production by
the Harness) or ``signed`` (every version needs a valid customer-signed activation record)."""
SIGNED_VARIABLES: Final = ("PANASA_AWS_ACTIVATIONS_TABLE", "PANASA_TRUST_ANCHORS_FILE")
AWS_VARIABLES: Final = ("AWS_REGION", "PANASA_AWS_ENDPOINT_URL")
HOST_ONLY: Final = frozenset({*S3_VARIABLES, ENV_ACTIVATION, *SIGNED_VARIABLES})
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


def activation_mode(env: Mapping[str, str]) -> str:
    mode = env.get(ENV_ACTIVATION) or "pin-only"
    if mode not in ACTIVATION_MODES:
        raise ValueError("tenant_host_activation_invalid")
    return mode


def signed_activation(env: Mapping[str, str]) -> Any:
    """The customer-signed activation path (``panasa_providers_aws.factory.SignedActivation``).
    Raises ``ValueError`` with a reason code; there is no pin-only fallback."""
    try:
        factory = importlib.import_module(_FACTORY_MODULE)
    except ImportError:
        raise ValueError("aws_extra_not_installed") from None
    try:
        return factory.signed_activation(
            {
                k: env[k]
                for k in ("RUNTIME_ENVIRONMENT", *AWS_VARIABLES, *SIGNED_VARIABLES)
                if env.get(k)  # an empty value is a missing value, never a path
            }
        )
    except Exception as exc:
        reasons = getattr(exc, "reasons", None) or ["signed_activation_unavailable"]
        raise ValueError(f"tenant_host_{reasons[0]}") from None


__all__ = [
    "ACTIVATION_MODES",
    "ENV_ACTIVATION",
    "HOST_ONLY",
    "activation_mode",
    "s3_artifact_store",
    "s3_configuration_problems",
    "signed_activation",
]
