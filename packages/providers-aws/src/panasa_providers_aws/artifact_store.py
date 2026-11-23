"""D16F-F2-R3 (D-R3-1..6, AR-1120-1): the AWS artifact store for published agent artifacts.
Publisher side wired into the Factory under the approved narrow boundary exception (D16F-R3-R1,
AR-1123-1: the Factory's ``artifact_publisher`` module may import this module only, through
``platform_store``). The tenant runtime retrieves through ``runtime_store`` (read-only; D16F F5,
AR-1123-7: the runtime's ``aws_delivery`` module may import this module). No bucket exists
(Terraform ``modules/artifact_store`` is prepared, not applied), and this module has been
exercised only against in-process emulation (moto) and the local AWS Emulator. It never
contacts AWS by itself; the caller supplies the S3 client.

Same shape as ``panasa_runtime_core.config.artifact_store.ArtifactStore`` (the packages share
no code here: the slim install has no Runtime Core, D16F-C7), so the key rule is a copy
pinned by a cross-package test vector.

One store instance serves exactly ONE tenant (``ArtifactLocation.tenant_id``):

* keys are content addresses in that tenant's prefix only
  (``tenants/<tenant>/artifacts/sha256-<definition hash>.json``,
  ``tenants/<tenant>/catalogs/sha256-<sha256 of bytes>.json``); a request for another tenant is
  refused before any call;
* objects are encrypted with the TENANT's own customer-managed KMS key (D-R3-3) and an
  encryption context naming the tenant, so a key grant or policy for one tenant can never
  decrypt another's;
* ``put`` is write-once (``If-None-Match: *``) with Object Lock GOVERNANCE retention (D-R3-4,
  non-production; COMPLIANCE needs a separate decision) and a SHA-256 checksum; re-publishing
  identical bytes is idempotent, different bytes are refused;
* ``get`` re-verifies on every read: checksum, tenant metadata, the tenant's KMS key and an
  active Object Lock retention. Any failure fails closed (``ArtifactStoreError``).

Object Lock protects stored bytes from change or early deletion; it AUTHORISES NOTHING. A
stored artifact runs only if PostgreSQL's desired-version record asks for it, the bytes
verify against the exact pin and the Harness verifies the customer-signed activation. No
token, key or credential is ever stored here (D-R3-6). Artifact retention (here) and audit-log
retention (the audit stores) are separate policies.

Every request carries ``ExpectedBucketOwner``. Errors are reason codes; object bodies are
never logged."""

import asyncio
import base64
import hashlib
import json
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any, Final, Literal

from panasa_providers_aws import _sdk

if TYPE_CHECKING:  # the slim install (no Harness, D16F-C7) must import this module
    from collections.abc import Mapping

    from panasa_providers_aws.settings import AwsProviderSettings

Kind = Literal["artifacts", "catalogs"]
KINDS: Final[tuple[Kind, ...]] = ("artifacts", "catalogs")
TENANT: Final = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
DIGEST: Final = re.compile(r"^[0-9a-f]{64}$")
ACCOUNT: Final = re.compile(r"^[0-9]{12}$")
LOCK_MODE: Final = "GOVERNANCE"
MIN_RETENTION: Final = timedelta(days=1)
MAX_RETENTION: Final = timedelta(days=3650)
MAX_BYTES: Final = 5 * 1024 * 1024
META_TENANT: Final = "panasa-tenant"
META_SHA256: Final = "panasa-sha256"
CONTEXT_KEY: Final = "panasa-tenant"


class ArtifactStoreError(Exception):
    """A reason code only."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class ArtifactNotFoundError(ArtifactStoreError):
    def __init__(self) -> None:
        super().__init__("artifact_not_found")


class ArtifactConflictError(ArtifactStoreError):
    def __init__(self) -> None:
        super().__init__("artifact_conflict")


def object_key(tenant_id: str, kind: Kind, digest: str) -> str:
    """Copy of ``panasa_runtime_core.config.artifact_store.object_key`` (pinned vector)."""
    if not TENANT.fullmatch(tenant_id) or tenant_id in {".", ".."}:
        raise ArtifactStoreError("tenant_invalid")
    if kind not in KINDS:
        raise ArtifactStoreError("kind_invalid")
    if not DIGEST.fullmatch(digest):
        raise ArtifactStoreError("digest_invalid")
    return f"tenants/{tenant_id}/{kind}/sha256-{digest}.json"


def same_content(stored: bytes, offered: bytes) -> bool:
    """Copy of ``panasa_runtime_core.config.artifact_store.same_content``: identical bytes or
    the identical JSON value serialised differently; anything else conflicts."""
    if stored == offered:
        return True
    try:
        return bool(json.loads(stored) == json.loads(offered))
    except ValueError:
        return False


def encryption_context(tenant_id: str) -> dict[str, str]:
    return {CONTEXT_KEY: tenant_id}


@dataclass(frozen=True, slots=True)
class ArtifactLocation:
    """One tenant's slice of the artifact bucket. Every value comes from customer (or, for
    Panasa non-production, platform) configuration; nothing defaults to an account or key."""

    bucket: str
    owner_account_id: str
    tenant_id: str
    kms_key_arn: str
    retention: timedelta = timedelta(days=30)

    def __post_init__(self) -> None:
        if not ACCOUNT.fullmatch(self.owner_account_id):
            raise ArtifactStoreError("account_id_invalid")
        if not TENANT.fullmatch(self.tenant_id) or self.tenant_id in {".", ".."}:
            raise ArtifactStoreError("tenant_invalid")
        if not self.kms_key_arn.startswith("arn:aws:kms:") or (
            f":{self.owner_account_id}:" not in self.kms_key_arn
        ):
            raise ArtifactStoreError("kms_key_not_in_owner_account")
        if not MIN_RETENTION <= self.retention <= MAX_RETENTION:
            raise ArtifactStoreError("retention_out_of_range")


def _checksum(raw: bytes) -> str:
    return base64.b64encode(hashlib.sha256(raw).digest()).decode("ascii")


class S3ArtifactStore:
    """Publisher (``put``) and tenant-runtime (``get``) operations on one tenant's prefix. In
    AWS the publisher and the runtime are different principals (``iam_policies``)."""

    production_ready = False  # prepared; real-AWS validation and wiring outstanding

    def __init__(self, s3_client: Any, location: ArtifactLocation) -> None:
        self._s3 = s3_client
        self.location = location
        self._checked = False

    @property
    def _owner(self) -> dict[str, str]:
        return {
            "Bucket": self.location.bucket,
            "ExpectedBucketOwner": self.location.owner_account_id,
        }

    def _key(self, tenant_id: str, kind: Kind, digest: str) -> str:
        if tenant_id != self.location.tenant_id:
            raise ArtifactStoreError("tenant_mismatch")  # never another tenant's prefix
        return object_key(tenant_id, kind, digest)

    # --- configuration --------------------------------------------------------------------

    def preflight(self) -> None:
        """Refuse a bucket that cannot hold immutable artifacts: Object Lock enabled with a
        GOVERNANCE default retention, versioning enabled, default encryption SSE-KMS."""
        try:
            lock = self._s3.get_object_lock_configuration(**self._owner)
            versioning = self._s3.get_bucket_versioning(**self._owner)
            encryption = self._s3.get_bucket_encryption(**self._owner)
        except Exception as exc:
            raise ArtifactStoreError(_sdk.error_code(exc) or "s3_unreachable") from None
        config = lock.get("ObjectLockConfiguration", {})
        if config.get("ObjectLockEnabled") != "Enabled":
            raise ArtifactStoreError("object_lock_disabled")
        default = config.get("Rule", {}).get("DefaultRetention", {})
        if default.get("Mode") != LOCK_MODE:
            raise ArtifactStoreError("default_retention_not_governance")
        if versioning.get("Status") != "Enabled":
            raise ArtifactStoreError("versioning_not_enabled")
        rules = encryption.get("ServerSideEncryptionConfiguration", {}).get("Rules", [])
        defaults = [r.get("ApplyServerSideEncryptionByDefault", {}) for r in rules]
        if not any(x.get("SSEAlgorithm") == "aws:kms" for x in defaults):
            raise ArtifactStoreError("encryption_not_kms")

    def _ensure_preflight(self) -> None:
        if not self._checked:
            self.preflight()
            self._checked = True

    # --- publisher ------------------------------------------------------------------------

    async def put(self, tenant_id: str, kind: Kind, digest: str, raw: bytes) -> str:
        return await asyncio.to_thread(self.put_sync, tenant_id, kind, digest, raw)

    def put_sync(self, tenant_id: str, kind: Kind, digest: str, raw: bytes) -> str:
        key = self._key(tenant_id, kind, digest)
        if len(raw) > MAX_BYTES:
            raise ArtifactStoreError("artifact_too_large")
        if kind == "catalogs" and hashlib.sha256(raw).hexdigest() != digest:
            raise ArtifactStoreError("catalog_hash_mismatch")
        self._ensure_preflight()
        context = base64.b64encode(json.dumps(encryption_context(tenant_id)).encode()).decode()
        try:
            self._s3.put_object(
                Key=key,
                Body=raw,
                ContentType="application/json",
                IfNoneMatch="*",  # write once: never overwrite a published artifact
                ObjectLockMode=LOCK_MODE,
                ObjectLockRetainUntilDate=datetime.now(UTC) + self.location.retention,
                ChecksumAlgorithm="SHA256",
                ChecksumSHA256=_checksum(raw),
                ServerSideEncryption="aws:kms",
                SSEKMSKeyId=self.location.kms_key_arn,
                SSEKMSEncryptionContext=context,
                Metadata={META_TENANT: tenant_id, META_SHA256: hashlib.sha256(raw).hexdigest()},
                **self._owner,
            )
        except Exception as exc:
            if _sdk.error_code(exc) in {"PreconditionFailed", "ConditionalRequestConflict"}:
                if same_content(self.get_sync(tenant_id, kind, digest), raw):
                    return key  # the identical artifact is already published: idempotent
                raise ArtifactConflictError() from None
            raise ArtifactStoreError(_sdk.error_code(exc) or "s3_unreachable") from None
        return key

    # --- tenant runtime -------------------------------------------------------------------

    async def get(self, tenant_id: str, kind: Kind, digest: str) -> bytes:
        return await asyncio.to_thread(self.get_sync, tenant_id, kind, digest)

    def get_sync(self, tenant_id: str, kind: Kind, digest: str) -> bytes:
        """The verified bytes, or ``ArtifactStoreError``. Never returns unverified content."""
        key = self._key(tenant_id, kind, digest)
        try:
            response = self._s3.get_object(Key=key, ChecksumMode="ENABLED", **self._owner)
            raw = response["Body"].read(MAX_BYTES + 1)
        except Exception as exc:
            if _sdk.error_code(exc) in {"NoSuchKey", "404", "NotFound"}:
                raise ArtifactNotFoundError() from None
            raise ArtifactStoreError(_sdk.error_code(exc) or "s3_unreachable") from None
        if len(raw) > MAX_BYTES:
            raise ArtifactStoreError("artifact_too_large")
        metadata = {k.lower(): v for k, v in (response.get("Metadata") or {}).items()}
        if (
            response.get("ChecksumSHA256") != _checksum(raw)
            or metadata.get(META_SHA256) != hashlib.sha256(raw).hexdigest()
        ):
            raise ArtifactStoreError("artifact_checksum_mismatch")
        if metadata.get(META_TENANT) != tenant_id:
            raise ArtifactStoreError("artifact_tenant_mismatch")
        if (
            response.get("ServerSideEncryption") != "aws:kms"
            or response.get("SSEKMSKeyId") != self.location.kms_key_arn
        ):
            raise ArtifactStoreError("artifact_not_tenant_kms")
        retain = response.get("ObjectLockRetainUntilDate")
        if response.get("ObjectLockMode") != LOCK_MODE or not isinstance(retain, datetime):
            raise ArtifactStoreError("artifact_not_locked")
        if kind == "catalogs" and hashlib.sha256(raw).hexdigest() != digest:
            raise ArtifactStoreError("catalog_hash_mismatch")
        return bytes(raw)


def platform_store(location: ArtifactLocation, region: str) -> S3ArtifactStore:
    """The store a platform service (the Factory publisher, D16F-R3-R1 / AR-1123-1) uses: an
    S3 client with the task role's credentials only (no static keys, profiles or endpoint
    override), bound to ONE tenant's location."""
    return S3ArtifactStore(_sdk.platform_client("s3", region), location)


class ReadOnlyArtifactStore:
    """The tenant RUNTIME's view (D16F F5, AR-1123-7): ``get`` only. Publishing is never
    possible through it, whatever the runtime's IAM policy says (defence in depth)."""

    production_ready = False  # real-AWS validation outstanding (separately gated)

    def __init__(self, store: S3ArtifactStore) -> None:
        self._store = store
        self.location = store.location

    def preflight(self) -> None:
        self._store.preflight()

    async def get(self, tenant_id: str, kind: Kind, digest: str) -> bytes:
        return await self._store.get(tenant_id, kind, digest)

    def get_sync(self, tenant_id: str, kind: Kind, digest: str) -> bytes:
        return self._store.get_sync(tenant_id, kind, digest)


def runtime_store(
    location: ArtifactLocation, settings: "AwsProviderSettings"
) -> ReadOnlyArtifactStore:
    """The store a tenant runtime retrieves from (D16F F5, AR-1123-7): read-only, bound to ONE
    tenant's location, client built from the validated provider settings (task role; the
    endpoint override is accepted only outside production, as for every other adapter)."""
    if settings.environment.value == "production" and settings.endpoint_url is not None:
        raise ArtifactStoreError("endpoint_override_forbidden_in_production")
    return ReadOnlyArtifactStore(S3ArtifactStore(_sdk.client("s3", settings), location))


def runtime_store_from_env(
    location: ArtifactLocation, env: "Mapping[str, str]"
) -> ReadOnlyArtifactStore:
    """``runtime_store`` with the provider settings validated from the deployment environment
    (needs the ``runtime`` extra; raises ``ProviderConfigurationError`` with codes only)."""
    from panasa_providers_aws.settings import load_aws_settings

    return runtime_store(location, load_aws_settings(env))


def iam_policies(location: ArtifactLocation) -> dict[str, dict[str, Any]]:
    """Least-privilege policy documents for ONE tenant's prefix and key (to be attached by
    customer/platform Terraform; validated against real IAM only in the separately approved
    real-AWS validation):

    * ``publisher``: write-once PUT (with the lock parameters) and the read needed for the
      idempotency check, only under the tenant prefix, only with the tenant's key and context.
      Explicitly denied: deleting versions, bypassing governance retention, changing bucket
      or lock configuration.
    * ``runtime``: GET under the tenant prefix and Decrypt with the tenant's key and context.
      No PUT, no DELETE, no LIST.

    Both read the bucket's Object Lock, versioning and encryption settings (``preflight``)."""
    bucket = f"arn:aws:s3:::{location.bucket}"
    prefix = f"{bucket}/tenants/{location.tenant_id}/*"
    context = {f"kms:EncryptionContext:{CONTEXT_KEY}": location.tenant_id}
    deny = {
        "Sid": "NeverWeakenImmutability",
        "Effect": "Deny",
        "Action": [
            "s3:DeleteObject",
            "s3:DeleteObjectVersion",
            "s3:BypassGovernanceRetention",
            "s3:PutObjectLegalHold",
            "s3:PutBucketObjectLockConfiguration",
            "s3:PutBucketVersioning",
            "s3:PutBucketPolicy",
            "s3:PutEncryptionConfiguration",
            "s3:PutLifecycleConfiguration",
        ],
        "Resource": [bucket, f"{bucket}/*"],
    }
    # ``preflight`` (publisher and runtime) reads these bucket settings; read-only, this bucket
    # only (D16F F5 finding: missing in R3, every first publish or pull would be denied).
    bucket_settings = {
        "Sid": "ReadBucketSafetySettings",
        "Effect": "Allow",
        "Action": [
            "s3:GetBucketObjectLockConfiguration",
            "s3:GetBucketVersioning",
            "s3:GetEncryptionConfiguration",
        ],
        "Resource": bucket,
        "Condition": {"StringEquals": {"s3:ResourceAccount": location.owner_account_id}},
    }
    return {
        "publisher": {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "PublishTenantArtifacts",
                    "Effect": "Allow",
                    # GetObject is NOT here: the encryption condition keys exist only on
                    # uploads, so a GET under this statement would never match (D16F F5 finding)
                    "Action": ["s3:PutObject", "s3:PutObjectRetention"],
                    "Resource": prefix,
                    "Condition": {
                        "StringEquals": {
                            "s3:x-amz-server-side-encryption": "aws:kms",
                            "s3:x-amz-server-side-encryption-aws-kms-key-id": (
                                location.kms_key_arn
                            ),
                            "s3:ResourceAccount": location.owner_account_id,
                        }
                    },
                },
                {
                    "Sid": "ReadOwnPublishedArtifacts",  # the write-once idempotency check
                    "Effect": "Allow",
                    "Action": "s3:GetObject",
                    "Resource": prefix,
                    "Condition": {
                        "StringEquals": {"s3:ResourceAccount": location.owner_account_id}
                    },
                },
                bucket_settings,
                {
                    "Sid": "EncryptWithTenantKey",
                    "Effect": "Allow",
                    "Action": ["kms:GenerateDataKey", "kms:Decrypt"],
                    "Resource": location.kms_key_arn,
                    "Condition": {"StringEquals": context},
                },
                deny,
            ],
        },
        "runtime": {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "ReadTenantArtifacts",
                    "Effect": "Allow",
                    "Action": ["s3:GetObject", "s3:GetObjectVersion"],
                    "Resource": prefix,
                    "Condition": {
                        "StringEquals": {"s3:ResourceAccount": location.owner_account_id}
                    },
                },
                bucket_settings,
                {
                    "Sid": "DecryptWithTenantKey",
                    "Effect": "Allow",
                    "Action": "kms:Decrypt",
                    "Resource": location.kms_key_arn,
                    "Condition": {"StringEquals": context},
                },
                {**deny, "Action": [*deny["Action"], "s3:PutObject", "s3:ListBucket"]},
            ],
        },
    }


__all__ = [
    "KINDS",
    "LOCK_MODE",
    "ArtifactConflictError",
    "ArtifactLocation",
    "ArtifactNotFoundError",
    "ArtifactStoreError",
    "S3ArtifactStore",
    "encryption_context",
    "iam_policies",
    "object_key",
    "platform_store",
]
