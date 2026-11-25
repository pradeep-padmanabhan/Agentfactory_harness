"""D16F F7.1 (F71-D1, F71-D1b, F71-D4; AR-1124-9): the customer-owned durable revocation
ledger, AWS side. PREPARED, NOT DEPLOYED: no bucket exists (the Terraform module is prepared
and mocked only, F71-D1a) and this module has been exercised only against in-process emulation
(moto) and the local AWS Emulator. It never contacts AWS by itself; the caller supplies the S3
client (the runtime obtains a reader only through ``factory.revocation_ledger_source``).

Ledger objects (one tenant prefix each, one object per sequence)::

    revocations/<tenant_id>/<sequence:010d>.json      sequence >= 1, contiguous

The object body is the signed envelope ``{"payload_b64", "key_id", "algorithm",
"signature_b64"}``; the payload (``panasa.trust-revocations/v2``) is cumulative and chained by
``previous_sha256``. This module does NOT authenticate envelopes or judge the chain: the Agent
Harness verifier does that from the bytes returned here (never trusted because of where they
came from). This module guarantees only what S3 can tell it:

* **Write once** (``LedgerPublisher``): ``If-None-Match: *`` (a conditional-write conflict is
  ``LedgerConflictError``; the publisher re-reads and retries with the next sequence), Object
  Lock (COMPLIANCE by default), a SHA-256 checksum, SSE-KMS with the customer's key,
  ``ExpectedBucketOwner`` and the tenant/sequence/payload-digest metadata.
* **Logical replacement and deletion are DETECTED, not assumed impossible** (``LedgerReader``):
  the listing is ``ListObjectVersions`` paginated to the end; every key reports its number of
  versions and whether a delete marker exists. Only single-version objects are ever fetched,
  by version id, with checksum validation and the tenant metadata checked. An incomplete
  listing, a checksum, owner or tenant mismatch, throttling, denial or an unreachable endpoint
  is a ``LedgerUnavailableError`` with a reason code: the caller fails closed.

Errors are reason codes; object bodies are never logged here."""

import asyncio
import base64
import binascii
import hashlib
import json
import re
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Final, Literal

from panasa_providers_aws import _sdk

KEY_PREFIX: Final = "revocations/"
TENANT: Final = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
ACCOUNT: Final = re.compile(r"^[0-9]{12}$")
BUCKET: Final = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
SEQUENCE_DIGITS: Final = 10
MAX_SEQUENCE: Final = 10**SEQUENCE_DIGITS - 1
MAX_OBJECT_BYTES: Final = 256 * 1024
MAX_LIST_PAGES: Final = 10_000
META_TENANT: Final = "panasa-tenant"
META_SEQUENCE: Final = "panasa-sequence"
META_PAYLOAD_SHA256: Final = "panasa-payload-sha256"
DEFAULT_LOCK_MODE: Final = "COMPLIANCE"
DEFAULT_RETENTION: Final = timedelta(days=365)
MIN_RETENTION: Final = timedelta(days=1)
MAX_RETENTION: Final = timedelta(days=3650)
_THROTTLED: Final = _sdk.THROTTLING_CODES | {"SlowDown", "503"}
_DENIED: Final = frozenset({"AccessDenied", "AccessDeniedException", "403", "Forbidden"})
_CONFLICT: Final = frozenset({"PreconditionFailed", "ConditionalRequestConflict", "412", "409"})

LockMode = Literal["COMPLIANCE", "GOVERNANCE"]
UnavailableReason = Literal[
    "throttled", "denied", "unreachable", "incomplete", "checksum", "owner", "tenant"
]


class LedgerError(Exception):
    """A reason code only."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class LedgerUnavailableError(LedgerError):
    """The ledger cannot be read or written trustworthily: ``throttled``, ``denied``,
    ``unreachable``, ``incomplete`` (listing), ``checksum``, ``owner`` or ``tenant``. The
    caller fails closed (the runtime goes stale; the tool refuses)."""


class LedgerConflictError(LedgerError):
    """A conditional write found the key already present (another publisher won the race)."""

    def __init__(self) -> None:
        super().__init__("ledger_conflict")


class LedgerConfigurationError(LedgerError):
    """The bucket or the arguments cannot hold write-once, customer-owned evidence."""


def _unavailable(exc: BaseException) -> LedgerUnavailableError:
    code = _sdk.error_code(exc)
    if code in _THROTTLED:
        return LedgerUnavailableError("throttled")
    if code in _DENIED:
        return LedgerUnavailableError("denied")
    return LedgerUnavailableError("unreachable")


def tenant_prefix(tenant_id: str) -> str:
    if not TENANT.fullmatch(tenant_id) or tenant_id in {".", ".."}:
        raise LedgerConfigurationError("tenant_invalid")
    return f"{KEY_PREFIX}{tenant_id}/"


def object_key(tenant_id: str, sequence: int) -> str:
    """``revocations/<tenant>/<sequence:010d>.json`` (sequence >= 1)."""
    if not isinstance(sequence, int) or isinstance(sequence, bool):
        raise LedgerConfigurationError("sequence_invalid")
    if not 1 <= sequence <= MAX_SEQUENCE:
        raise LedgerConfigurationError("sequence_invalid")
    return f"{tenant_prefix(tenant_id)}{sequence:0{SEQUENCE_DIGITS}d}.json"


def parse_sequence(tenant_id: str, key: str) -> int | None:
    """The sequence a well-formed ledger key names, or ``None`` for any other key."""
    prefix = tenant_prefix(tenant_id)
    match = re.fullmatch(rf"{re.escape(prefix)}([0-9]{{{SEQUENCE_DIGITS}}})\.json", key)
    if match is None:
        return None
    sequence = int(match[1])
    return sequence if sequence >= 1 else None


def _checksum(raw: bytes) -> str:
    return base64.b64encode(hashlib.sha256(raw).digest()).decode("ascii")


def payload_sha256(body: bytes) -> str:
    """SHA-256 hex of the envelope's decoded PAYLOAD bytes (the chain's ``previous_sha256``
    is computed over exactly these bytes). Raises ``LedgerConfigurationError`` when the body
    is not an envelope with a valid ``payload_b64``."""
    try:
        envelope = json.loads(body)
        payload = base64.b64decode(envelope["payload_b64"], validate=True)
    except (ValueError, TypeError, KeyError, binascii.Error):
        raise LedgerConfigurationError("body_invalid") from None
    return hashlib.sha256(payload).hexdigest()


@dataclass(frozen=True, slots=True)
class LedgerLocation:
    """The customer's ledger bucket. Every value comes from customer configuration (Terraform
    outputs); nothing defaults to a Panasa account or key. ``kms_key_arn`` is required to
    publish and to preflight; a runtime reader does not need it."""

    bucket: str
    owner_account_id: str
    kms_key_arn: str | None = None
    lock_mode: LockMode = DEFAULT_LOCK_MODE
    retention: timedelta = DEFAULT_RETENTION

    def __post_init__(self) -> None:
        if not BUCKET.fullmatch(self.bucket) or ".." in self.bucket:
            raise LedgerConfigurationError("bucket_invalid")
        if not ACCOUNT.fullmatch(self.owner_account_id):
            raise LedgerConfigurationError("owner")
        if self.kms_key_arn is not None and (
            not re.fullmatch(r"arn:aws[a-z-]*:kms:[a-z0-9-]+:[0-9]{12}:key/.+", self.kms_key_arn)
            or f":{self.owner_account_id}:" not in self.kms_key_arn
        ):
            raise LedgerConfigurationError("kms_key_not_in_owner_account")
        if self.lock_mode not in ("COMPLIANCE", "GOVERNANCE"):
            raise LedgerConfigurationError("lock_mode_invalid")
        if not MIN_RETENTION <= self.retention <= MAX_RETENTION:
            raise LedgerConfigurationError("retention_out_of_range")


@dataclass(frozen=True, slots=True)
class LedgerObject:
    """One key under the tenant prefix as the version listing reports it. ``sequence`` is
    ``None`` for a key that is not a well-formed ledger key (the verifier fails closed on it).
    ``version_id`` is the single live version (``None`` when there is not exactly one).
    ``body`` is filled only by ``LedgerReader.read`` for single-version keys."""

    key: str
    sequence: int | None
    version_count: int
    delete_marker: bool
    version_id: str | None = None
    body: bytes | None = None


@dataclass(frozen=True, slots=True)
class LedgerListing:
    """Every key under ``revocations/<tenant>/``, sorted by key. A listing that could not be
    completed is never returned (``LedgerUnavailableError("incomplete")``), so ``complete`` is
    always ``True`` on a returned listing; it is kept explicit for the verifier's evidence."""

    objects: tuple[LedgerObject, ...]
    complete: bool


def _owner(location: LedgerLocation) -> dict[str, str]:
    return {"Bucket": location.bucket, "ExpectedBucketOwner": location.owner_account_id}


def preflight(s3_client: Any, location: LedgerLocation) -> None:
    """Refuse a bucket that cannot hold write-once, customer-owned revocation evidence: owned
    by the configured account (``ExpectedBucketOwner`` on every call), versioning enabled,
    Object Lock enabled with the configured default mode (COMPLIANCE unless a test says
    otherwise) and default SSE-KMS with the configured customer key. Blocking; call it off the
    event loop (``LedgerPublisher`` does)."""
    if location.kms_key_arn is None:
        raise LedgerConfigurationError("kms_key_required")
    try:
        lock = s3_client.get_object_lock_configuration(**_owner(location))
        versioning = s3_client.get_bucket_versioning(**_owner(location))
        encryption = s3_client.get_bucket_encryption(**_owner(location))
    except Exception as exc:
        code = _sdk.error_code(exc)
        if code in _DENIED:
            raise LedgerUnavailableError("denied") from None
        if code in _THROTTLED:
            raise LedgerUnavailableError("throttled") from None
        if code == "ObjectLockConfigurationNotFoundError":
            raise LedgerConfigurationError("object_lock_disabled") from None
        if code == "ServerSideEncryptionConfigurationNotFoundError":
            raise LedgerConfigurationError("encryption_not_customer_kms") from None
        raise LedgerUnavailableError("unreachable") from None
    config = lock.get("ObjectLockConfiguration", {})
    if config.get("ObjectLockEnabled") != "Enabled":
        raise LedgerConfigurationError("object_lock_disabled")
    if config.get("Rule", {}).get("DefaultRetention", {}).get("Mode") != location.lock_mode:
        raise LedgerConfigurationError("default_retention_mode_mismatch")
    if versioning.get("Status") != "Enabled":
        raise LedgerConfigurationError("versioning_not_enabled")
    rules = encryption.get("ServerSideEncryptionConfiguration", {}).get("Rules", [])
    defaults = [r.get("ApplyServerSideEncryptionByDefault", {}) for r in rules]
    if not any(
        x.get("SSEAlgorithm") == "aws:kms" and x.get("KMSMasterKeyID") == location.kms_key_arn
        for x in defaults
    ):
        raise LedgerConfigurationError("encryption_not_customer_kms")


class LedgerReader:
    """Read-only view of the ledger (the tenant runtime's task role, or the customer tool).
    One reader may serve several tenants (the customer tool takes exactly one per run); the
    runtime's IAM policy restricts it to its own prefix (``iam_policies``)."""

    def __init__(self, s3_client: Any, location: LedgerLocation) -> None:
        self._s3 = s3_client
        self.location = location
        self._versions: dict[tuple[str, str], str] = {}

    async def list(self, tenant_id: str) -> LedgerListing:
        return await asyncio.to_thread(self.list_sync, tenant_id)

    def list_sync(self, tenant_id: str) -> LedgerListing:
        prefix = tenant_prefix(tenant_id)
        versions: dict[str, list[str]] = {}
        markers: set[str] = set()
        key_marker: str | None = None
        version_marker: str | None = None
        for _ in range(MAX_LIST_PAGES):
            kwargs: dict[str, Any] = {"Prefix": prefix, **_owner(self.location)}
            if key_marker is not None:
                kwargs["KeyMarker"] = key_marker
            if version_marker is not None:
                kwargs["VersionIdMarker"] = version_marker
            try:
                page = self._s3.list_object_versions(**kwargs)
            except Exception as exc:
                raise _unavailable(exc) from None
            for version in page.get("Versions", []) or []:
                key = version.get("Key")
                if not isinstance(key, str) or not key.startswith(prefix):
                    raise LedgerUnavailableError("tenant")
                versions.setdefault(key, []).append(str(version.get("VersionId") or ""))
            for marker in page.get("DeleteMarkers", []) or []:
                key = marker.get("Key")
                if not isinstance(key, str) or not key.startswith(prefix):
                    raise LedgerUnavailableError("tenant")
                markers.add(key)
            if not page.get("IsTruncated"):
                break
            key_marker = page.get("NextKeyMarker")
            version_marker = page.get("NextVersionIdMarker")
            if not key_marker:  # truncated without a continuation point: never assume the end
                raise LedgerUnavailableError("incomplete")
        else:
            raise LedgerUnavailableError("incomplete")
        objects = []
        for key in sorted(set(versions) | markers):
            ids = versions.get(key, [])
            only = ids[0] if len(ids) == 1 and key not in markers and ids[0] else None
            if only is not None:
                self._versions[(tenant_id, key)] = only
            else:
                self._versions.pop((tenant_id, key), None)
            objects.append(
                LedgerObject(
                    key=key,
                    sequence=parse_sequence(tenant_id, key),
                    version_count=len(ids),
                    delete_marker=key in markers,
                    version_id=only,
                )
            )
        return LedgerListing(objects=tuple(objects), complete=True)

    async def fetch(self, tenant_id: str, keys: Iterable[str | LedgerObject]) -> dict[str, bytes]:
        return await asyncio.to_thread(self.fetch_sync, tenant_id, list(keys))

    def fetch_sync(self, tenant_id: str, keys: Iterable[str | LedgerObject]) -> dict[str, bytes]:
        """The verified bodies of the requested keys that the latest ``list`` of this tenant
        reported as single-version, non-deleted objects (fetched by that version id). Keys
        with zero, several or deleted versions are never fetched (absent from the result: the
        verifier fails closed on them from the listing). A key outside the tenant prefix is
        refused (``tenant``)."""
        prefix = tenant_prefix(tenant_id)
        out: dict[str, bytes] = {}
        for item in keys:
            key = item.key if isinstance(item, LedgerObject) else item
            if not isinstance(key, str) or not key.startswith(prefix):
                raise LedgerUnavailableError("tenant")
            version = self._versions.get((tenant_id, key))
            if isinstance(item, LedgerObject) and item.version_id != version:
                version = None  # a stale listing object: never fetch another version
            if version is None:
                continue
            out[key] = self._get(tenant_id, key, version)
        return out

    def _get(self, tenant_id: str, key: str, version: str) -> bytes:
        try:
            response = self._s3.get_object(
                Key=key, VersionId=version, ChecksumMode="ENABLED", **_owner(self.location)
            )
            raw = response["Body"].read(MAX_OBJECT_BYTES + 1)
        except Exception as exc:
            raise _unavailable(exc) from None
        if len(raw) > MAX_OBJECT_BYTES:
            raise LedgerUnavailableError("checksum")
        if response.get("ChecksumSHA256") != _checksum(raw):
            raise LedgerUnavailableError("checksum")
        if str(response.get("VersionId") or "") != version:
            raise LedgerUnavailableError("checksum")
        metadata = {k.lower(): v for k, v in (response.get("Metadata") or {}).items()}
        if metadata.get(META_TENANT) != tenant_id:
            raise LedgerUnavailableError("tenant")
        sequence = parse_sequence(tenant_id, key)
        if sequence is None or metadata.get(META_SEQUENCE) != str(sequence):
            raise LedgerUnavailableError("tenant")
        try:
            digest = payload_sha256(raw)
        except LedgerConfigurationError:
            digest = None
        if digest is not None and metadata.get(META_PAYLOAD_SHA256) != digest:
            raise LedgerUnavailableError("checksum")
        return bytes(raw)

    async def read(self, tenant_id: str) -> LedgerListing:
        """``list`` followed by ``fetch`` of every single-version key: the listing with the
        verified bodies filled in (``body`` stays ``None`` for every other key)."""
        return await asyncio.to_thread(self.read_sync, tenant_id)

    def read_sync(self, tenant_id: str) -> LedgerListing:
        listing = self.list_sync(tenant_id)
        bodies = self.fetch_sync(tenant_id, listing.objects)
        objects = tuple(
            LedgerObject(
                key=o.key,
                sequence=o.sequence,
                version_count=o.version_count,
                delete_marker=o.delete_marker,
                version_id=o.version_id,
                body=bodies.get(o.key),
            )
            for o in listing.objects
        )
        return LedgerListing(objects=objects, complete=listing.complete)


class LedgerPublisher:
    """The customer trust publisher's write path: write once, never replace. The envelope is
    signed by the caller (customer KMS); this class holds no key and signs nothing."""

    production_ready = False  # prepared; customer-account acceptance outstanding

    def __init__(self, s3_client: Any, location: LedgerLocation) -> None:
        if location.kms_key_arn is None:
            raise LedgerConfigurationError("kms_key_required")
        self._s3 = s3_client
        self.location = location
        self._checked = False

    def preflight(self) -> None:
        preflight(self._s3, self.location)

    async def publish(self, tenant_id: str, sequence: int, body: bytes) -> None:
        await asyncio.to_thread(self.publish_sync, tenant_id, sequence, body)

    def publish_sync(self, tenant_id: str, sequence: int, body: bytes) -> None:
        key = object_key(tenant_id, sequence)
        if not isinstance(body, bytes | bytearray) or not 0 < len(body) <= MAX_OBJECT_BYTES:
            raise LedgerConfigurationError("body_invalid")
        body = bytes(body)
        digest = payload_sha256(body)
        try:
            payload = json.loads(base64.b64decode(json.loads(body)["payload_b64"]))
        except (ValueError, TypeError, KeyError, binascii.Error):
            raise LedgerConfigurationError("body_invalid") from None
        if (
            not isinstance(payload, dict)
            or payload.get("tenant_id") != tenant_id
            or payload.get("sequence") != sequence
        ):
            raise LedgerConfigurationError("payload_does_not_match_key")
        if not self._checked:
            self.preflight()
            self._checked = True
        try:
            self._s3.put_object(
                Key=key,
                Body=body,
                ContentType="application/json",
                IfNoneMatch="*",  # write once: never replace an existing entry
                ObjectLockMode=self.location.lock_mode,
                ObjectLockRetainUntilDate=datetime.now(UTC) + self.location.retention,
                ChecksumAlgorithm="SHA256",
                ChecksumSHA256=_checksum(body),
                ServerSideEncryption="aws:kms",
                SSEKMSKeyId=self.location.kms_key_arn,
                Metadata={
                    META_TENANT: tenant_id,
                    META_SEQUENCE: str(sequence),
                    META_PAYLOAD_SHA256: digest,
                },
                **_owner(self.location),
            )
        except Exception as exc:
            if _sdk.error_code(exc) in _CONFLICT:
                raise LedgerConflictError() from None
            raise _unavailable(exc) from None


def iam_policies(
    location: LedgerLocation, publisher_role_arn: str, tenant_ids: Iterable[str]
) -> dict[str, Any]:
    """Least-privilege documents mirroring the Terraform intent (to be reviewed and applied by
    the customer; enforcement is verified only in the separately approved live acceptance):

    * ``publisher``: write-once PUT (with retention) under ``revocations/*``, read-back and
      version listing for the chain checks, the bucket safety settings and the customer key.
    * ``runtime`` (one document per tenant): list versions and read ONLY
      ``revocations/<tenant>/``; Decrypt with the customer key. No write, no delete.
    * ``bucket``: only the publisher writes, every PUT must be conditional (``If-None-Match``)
      and use the customer key, TLS only. Nobody (no statement grants it) deletes, bypasses
      retention or changes lock, versioning, encryption or policy configuration."""
    if location.kms_key_arn is None:
        raise LedgerConfigurationError("kms_key_required")
    bucket = f"arn:aws:s3:::{location.bucket}"
    ledger = f"{bucket}/{KEY_PREFIX}*"
    owner = {"s3:ResourceAccount": location.owner_account_id}
    never = {
        "Sid": "NeverAlterRevocationEvidence",
        "Effect": "Deny",
        "Action": [
            "s3:DeleteObject",
            "s3:DeleteObjectVersion",
            "s3:BypassGovernanceRetention",
            "s3:PutObjectLegalHold",
            "s3:PutBucketObjectLockConfiguration",
            "s3:PutBucketVersioning",
            "s3:PutEncryptionConfiguration",
            "s3:PutBucketPolicy",
            "s3:DeleteBucketPolicy",
            "s3:PutLifecycleConfiguration",
        ],
        "Resource": [bucket, f"{bucket}/*"],
    }
    settings = {
        "Sid": "ReadBucketSafetySettings",
        "Effect": "Allow",
        "Action": [
            "s3:GetBucketObjectLockConfiguration",
            "s3:GetBucketVersioning",
            "s3:GetEncryptionConfiguration",
        ],
        "Resource": bucket,
        "Condition": {"StringEquals": owner},
    }
    publisher = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "WriteOnceLedgerEntries",
                "Effect": "Allow",
                "Action": ["s3:PutObject", "s3:PutObjectRetention"],
                "Resource": ledger,
                "Condition": {
                    "StringEquals": {
                        **owner,
                        "s3:x-amz-server-side-encryption": "aws:kms",
                        "s3:x-amz-server-side-encryption-aws-kms-key-id": location.kms_key_arn,
                    }
                },
            },
            {
                "Sid": "ReadLedgerForChainChecks",
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:GetObjectVersion"],
                "Resource": ledger,
                "Condition": {"StringEquals": owner},
            },
            {
                "Sid": "ListLedgerVersions",
                "Effect": "Allow",
                "Action": ["s3:ListBucket", "s3:ListBucketVersions"],
                "Resource": bucket,
                "Condition": {"StringEquals": owner, "StringLike": {"s3:prefix": KEY_PREFIX + "*"}},
            },
            settings,
            {
                "Sid": "CustomerLedgerKey",
                "Effect": "Allow",
                "Action": ["kms:GenerateDataKey", "kms:Decrypt"],
                "Resource": location.kms_key_arn,
            },
            never,
        ],
    }
    runtime: dict[str, Any] = {}
    for tenant in tenant_ids:
        prefix = tenant_prefix(tenant)
        runtime[tenant] = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "ListOwnTenantLedger",
                    "Effect": "Allow",
                    "Action": ["s3:ListBucket", "s3:ListBucketVersions"],
                    "Resource": bucket,
                    "Condition": {
                        "StringEquals": owner,
                        "StringLike": {"s3:prefix": [prefix, prefix + "*"]},
                    },
                },
                {
                    "Sid": "ReadOwnTenantLedger",
                    "Effect": "Allow",
                    "Action": ["s3:GetObject", "s3:GetObjectVersion"],
                    "Resource": f"{bucket}/{prefix}*",
                    "Condition": {"StringEquals": owner},
                },
                {
                    "Sid": "DecryptLedger",
                    "Effect": "Allow",
                    "Action": "kms:Decrypt",
                    "Resource": location.kms_key_arn,
                },
                {
                    **never,
                    "Action": [*never["Action"], "s3:PutObject", "s3:PutObjectRetention"],
                },
            ],
        }
    bucket_policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "OnlyThePublisherWrites",
                "Effect": "Deny",
                "Principal": "*",
                "Action": ["s3:PutObject", "s3:PutObjectRetention"],
                "Resource": [ledger],
                "Condition": {"ArnNotEquals": {"aws:PrincipalArn": publisher_role_arn}},
            },
            {
                # write-once at the bucket: an unconditional PutObject (which could add a
                # replacing version) is refused. Condition key ASSUMED from AWS's conditional
                # write enforcement; verified only in live acceptance. The reader DETECTS a
                # replacement regardless (version listing).
                "Sid": "RequireWriteOnce",
                "Effect": "Deny",
                "Principal": "*",
                "Action": "s3:PutObject",
                "Resource": [ledger],
                "Condition": {"Null": {"s3:if-none-match": "true"}},
            },
            {
                "Sid": "CustomerKeyOnly",
                "Effect": "Deny",
                "Principal": "*",
                "Action": "s3:PutObject",
                "Resource": [ledger],
                "Condition": {
                    "StringNotEquals": {
                        "s3:x-amz-server-side-encryption-aws-kms-key-id": location.kms_key_arn
                    }
                },
            },
            {
                "Sid": "TlsOnly",
                "Effect": "Deny",
                "Principal": "*",
                "Action": "s3:*",
                "Resource": [bucket, f"{bucket}/*"],
                "Condition": {"Bool": {"aws:SecureTransport": "false"}},
            },
        ],
    }
    return {"publisher": publisher, "runtime": runtime, "bucket": bucket_policy}


__all__ = [
    "KEY_PREFIX",
    "LedgerConfigurationError",
    "LedgerConflictError",
    "LedgerError",
    "LedgerListing",
    "LedgerLocation",
    "LedgerObject",
    "LedgerPublisher",
    "LedgerReader",
    "LedgerUnavailableError",
    "iam_policies",
    "object_key",
    "parse_sequence",
    "payload_sha256",
    "preflight",
    "tenant_prefix",
]
