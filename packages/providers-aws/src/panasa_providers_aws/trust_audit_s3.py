"""K2E2-F3a (D16-C, 2026-11-13): the customer-controlled immutable destination for the
emergency-reset audit evidence (gated migration 0025's ``trust_audit_outbox``). PREPARED, NOT
WIRED: nothing composes it, no bucket exists, and it has been exercised only against in-process
emulation (moto). It never contacts AWS by itself; the caller supplies the S3 client.

Two principals, both in the CUSTOMER's account, neither Panasa:

* the EXPORTER (``S3ObjectLockAuditStore``): structural match of
  ``panasa_providers_postgres.trust_audit_export.ImmutableAuditStore`` (the packages share no
  code, F8). ``put`` writes once (``If-None-Match: *``) with ``ObjectLockMode=COMPLIANCE``, a
  retain-until date, a SHA-256 content checksum, SSE-KMS with the CUSTOMER's key and the chain
  metadata; ``head`` reads the object back and re-verifies content, chain digest, key digest,
  encryption and lock before reporting the stored digest.
* the VERIFIER (``TrustAuditVerifier``): read-only, run on a schedule by the customer in the
  logging account. It re-derives the hash chain from the bucket ALONE and compares it with the
  database's acknowledged rows: missing, altered, conflicting or unlocked records and chain gaps
  are findings, never repaired.

Independent custody: every request carries ``ExpectedBucketOwner`` (the logging account), and
``preflight`` refuses a bucket that is in the workload account, is not versioned, has Object
Lock disabled or not defaulting to COMPLIANCE, or is not encrypted with the configured customer
key. The exporter role can write but never delete, shorten retention or change lock or
encryption configuration (``iam_policies``); the verifier role can only read.

Errors are reason codes; object bodies and keys' tenant data are never logged here."""

import base64
import hashlib
import json
import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Final

from panasa_providers_aws import _sdk

KEY_PREFIX: Final = "panasa-trust-audit/"
KEY_PATTERN: Final = re.compile(
    r"^panasa-trust-audit/(?P<tenant>[^/]{1,128})/(?P<environment>[^/]{1,64})/"
    r"(?P<seq>[0-9]{12})-(?P<digest>[0-9a-f]{64})\.json$"
)
DIGEST: Final = re.compile(r"^[0-9a-f]{64}$")
ACCOUNT: Final = re.compile(r"^[0-9]{12}$")
META_DIGEST: Final = "panasa-digest"
META_PREV: Final = "panasa-prev-digest"
NO_PREV: Final = "none"
MIN_RETENTION: Final = timedelta(days=1)
MAX_LIST_PAGES: Final = 10_000
RUN_AUDIT_STREAM: Final = "run-audit."
"""D16F F7 closure (AR-1124-14): the run-audit evidence stream of a tenant lives under
``panasa-trust-audit/<tenant>/run-audit.<environment>/``; a tenant's exporter role may write only
there, never into the tenant's trust-audit (emergency-reset) stream."""
RUN_AUDIT_GENESIS: Final = "0" * 64
"""The run-audit chain's genesis ``previous_hash`` (``panasa.append_audit_event``): the first
record of a run-audit stream links to it, not to "no previous digest"."""
TENANT_ID: Final = re.compile(r"^[A-Za-z0-9._-]{1,128}$")
S3_BUCKET_POLICY_MAX_BYTES: Final = 20_480
"""AWS limit on a bucket policy. Policies are measured compactly here (no whitespace); the
Terraform module refuses a rendered policy above this size too."""
KMS_KEY_POLICY_MAX_BYTES: Final = 32_768
MAX_TENANT_EXPORTERS_PER_BUCKET: Final = 25
"""Per-tenant exporter principals one evidence bucket accepts. Each tenant adds an Allow
statement and two principal entries (about 0.6 KB with long tenant ids) to the bucket policy;
25 such tenants measure 17.2 KB, inside the 20 KB limit with room for the template's
additional Deny (tests and the Terraform precondition check it). More tenants are
SHARDED onto additional evidence buckets (one ``audit_bucket`` module instance per tenant
cohort); no wildcard principal is ever used to save space."""


def chain_digest(prev_digest: str | None, body: str) -> str:
    """The outbox chain rule (0025): ``sha256(prev_digest || body)``. A copy of
    ``panasa_providers_postgres.trust_audit_export.chain_digest``, pinned by the same vector in
    both packages' tests."""
    return hashlib.sha256(((prev_digest or "") + body).encode("utf-8")).hexdigest()


class AuditDestinationError(Exception):
    """A reason code. ``alert`` is what the exporter reports (``STORE_ALERTS`` there)."""

    def __init__(self, reason: str, *, alert: str = "destination_unavailable") -> None:
        super().__init__(f"audit destination: {reason}")
        self.reason = reason
        self.alert = alert


def _misconfigured(reason: str) -> AuditDestinationError:
    return AuditDestinationError(reason, alert="destination_misconfigured")


@dataclass(frozen=True, slots=True)
class AuditDestination:
    """The customer's logging-account bucket. Every value comes from customer configuration
    (Terraform outputs); nothing is defaulted to a Panasa account or key."""

    bucket: str
    logging_account_id: str
    workload_account_id: str
    kms_key_arn: str
    min_retention: timedelta = MIN_RETENTION

    def __post_init__(self) -> None:
        if not ACCOUNT.fullmatch(self.logging_account_id) or not ACCOUNT.fullmatch(
            self.workload_account_id
        ):
            raise _misconfigured("account_id_invalid")
        if self.logging_account_id == self.workload_account_id:
            raise _misconfigured("custody_not_independent")
        if not self.kms_key_arn.startswith("arn:aws:kms:") or (
            f":{self.logging_account_id}:" not in self.kms_key_arn
        ):
            raise _misconfigured("kms_key_not_in_logging_account")
        if self.min_retention < MIN_RETENTION:
            raise _misconfigured("retention_below_minimum")


@dataclass(frozen=True, slots=True)
class AuditObject:
    """Field-compatible with ``trust_audit_export.StoredObject``."""

    digest: str
    retain_until: datetime
    mode: str
    receipt: str


@dataclass(frozen=True, slots=True)
class _Read:
    key: str
    seq: int
    key_digest: str
    body: str
    prev_digest: str | None
    meta_digest: str | None
    content_ok: bool
    mode: str | None
    retain_until: datetime | None
    encryption_ok: bool
    version: str


def _parse_key(key: str) -> re.Match[str]:
    match = KEY_PATTERN.fullmatch(key)
    if match is None:
        raise _misconfigured("key_not_allowed")
    return match


def _checksum(body: bytes) -> str:
    return base64.b64encode(hashlib.sha256(body).digest()).decode("ascii")


def _code(exc: BaseException) -> str | None:
    return _sdk.error_code(exc)


class _Bucket:
    def __init__(self, s3_client: Any, destination: AuditDestination) -> None:
        self._s3 = s3_client
        self.destination = destination

    @property
    def _owner(self) -> dict[str, str]:
        return {
            "Bucket": self.destination.bucket,
            "ExpectedBucketOwner": self.destination.logging_account_id,
        }

    def read(self, key: str) -> _Read | None:
        match = _parse_key(key)
        try:
            response = self._s3.get_object(Key=key, ChecksumMode="ENABLED", **self._owner)
            raw = response["Body"].read()
        except Exception as exc:
            if _code(exc) in {"NoSuchKey", "404", "NotFound"}:
                return None
            raise AuditDestinationError(_code(exc) or "s3_unreachable") from None
        metadata = {k.lower(): v for k, v in (response.get("Metadata") or {}).items()}
        prev = metadata.get(META_PREV)
        prev_digest = None if prev in (None, NO_PREV) else prev
        body = raw.decode("utf-8", errors="replace")
        meta_digest = metadata.get(META_DIGEST)
        content_ok = (
            response.get("ChecksumSHA256") == _checksum(raw)
            and meta_digest is not None
            and chain_digest(prev_digest, body) == meta_digest == match["digest"]
        )
        retain = response.get("ObjectLockRetainUntilDate")
        return _Read(
            key=key,
            seq=int(match["seq"]),
            key_digest=match["digest"],
            body=body,
            prev_digest=prev_digest,
            meta_digest=meta_digest,
            content_ok=content_ok,
            mode=response.get("ObjectLockMode"),
            retain_until=retain if isinstance(retain, datetime) else None,
            encryption_ok=response.get("ServerSideEncryption") == "aws:kms"
            and response.get("SSEKMSKeyId") == self.destination.kms_key_arn,
            version=str(response.get("VersionId") or ""),
        )

    def keys(self, prefix: str) -> list[str]:
        found: list[str] = []
        token: str | None = None
        for _ in range(MAX_LIST_PAGES):
            kwargs: dict[str, Any] = {"Prefix": prefix, **self._owner}
            if token:
                kwargs["ContinuationToken"] = token
            try:
                page = self._s3.list_objects_v2(**kwargs)
            except Exception as exc:
                raise AuditDestinationError(_code(exc) or "s3_unreachable") from None
            found += [o["Key"] for o in page.get("Contents", [])]
            token = page.get("NextContinuationToken")
            if not page.get("IsTruncated") or not token:
                return found
        raise AuditDestinationError("listing_too_large")

    def versions(self, prefix: str) -> tuple[dict[str, int], set[str]]:
        """Version count per key and the keys hidden by a delete marker. A locked version can
        never be removed, but a later PUT (if any principal could write) or a delete marker
        would SHADOW it: the verifier reports both."""
        counts: dict[str, int] = {}
        markers: set[str] = set()
        key_marker: str | None = None
        version_marker: str | None = None
        for _ in range(MAX_LIST_PAGES):
            kwargs: dict[str, Any] = {"Prefix": prefix, **self._owner}
            if key_marker:
                kwargs["KeyMarker"] = key_marker
            if version_marker:
                kwargs["VersionIdMarker"] = version_marker
            try:
                page = self._s3.list_object_versions(**kwargs)
            except Exception as exc:
                raise AuditDestinationError(_code(exc) or "s3_unreachable") from None
            for version in page.get("Versions", []):
                counts[version["Key"]] = counts.get(version["Key"], 0) + 1
            markers |= {m["Key"] for m in page.get("DeleteMarkers", [])}
            if not page.get("IsTruncated"):
                return counts, markers
            key_marker = page.get("NextKeyMarker")
            version_marker = page.get("NextVersionIdMarker")
        raise AuditDestinationError("listing_too_large")


class S3ObjectLockAuditStore(_Bucket):
    """The exporter's destination. Write-once, compliance-locked, customer-KMS-encrypted."""

    production_ready = False  # prepared; acceptance package 3 (customer account) outstanding

    def __init__(self, s3_client: Any, destination: AuditDestination) -> None:
        super().__init__(s3_client, destination)
        self._checked = False

    def _ensure_preflight(self) -> None:
        """Fail closed: no write or read-back before the destination passed ``preflight``
        (once per store instance; a misconfiguration raises every time until fixed)."""
        if not self._checked:
            self.preflight()
            self._checked = True

    def preflight(self) -> None:
        """Refuse a destination that cannot hold immutable, independently owned evidence.
        Run before the first export and by the scheduled verifier."""
        d = self.destination
        try:
            lock = self._s3.get_object_lock_configuration(**self._owner)
            versioning = self._s3.get_bucket_versioning(**self._owner)
            encryption = self._s3.get_bucket_encryption(**self._owner)
        except Exception as exc:
            raise _misconfigured(_code(exc) or "s3_unreachable") from None
        config = lock.get("ObjectLockConfiguration", {})
        if config.get("ObjectLockEnabled") != "Enabled":
            raise _misconfigured("object_lock_disabled")
        default = config.get("Rule", {}).get("DefaultRetention", {})
        if default.get("Mode") != "COMPLIANCE":
            raise _misconfigured("default_retention_not_compliance")
        if versioning.get("Status") != "Enabled":
            raise _misconfigured("versioning_not_enabled")
        rules = encryption.get("ServerSideEncryptionConfiguration", {}).get("Rules", [])
        defaults = [r.get("ApplyServerSideEncryptionByDefault", {}) for r in rules]
        if not any(
            x.get("SSEAlgorithm") == "aws:kms" and x.get("KMSMasterKeyID") == d.kms_key_arn
            for x in defaults
        ):
            raise _misconfigured("encryption_not_customer_kms")

    def put(
        self,
        key: str,
        body: bytes,
        digest: str,
        retain_until: datetime,
        *,
        prev_digest: str | None = None,
    ) -> AuditObject:
        match = _parse_key(key)
        self._ensure_preflight()
        if not DIGEST.fullmatch(digest) or match["digest"] != digest:
            raise _misconfigured("key_digest_mismatch")
        if prev_digest is not None and not DIGEST.fullmatch(prev_digest):
            raise _misconfigured("prev_digest_invalid")
        if chain_digest(prev_digest, body.decode("utf-8")) != digest:
            raise _misconfigured("body_does_not_match_digest")
        if retain_until < datetime.now(UTC) + self.destination.min_retention:
            raise _misconfigured("retention_below_minimum")
        try:
            response = self._s3.put_object(
                Key=key,
                Body=body,
                ContentType="application/json",
                IfNoneMatch="*",  # write once: never overwrite an existing key
                ObjectLockMode="COMPLIANCE",
                ObjectLockRetainUntilDate=retain_until,
                ChecksumAlgorithm="SHA256",
                ChecksumSHA256=_checksum(body),
                ServerSideEncryption="aws:kms",
                SSEKMSKeyId=self.destination.kms_key_arn,
                Metadata={META_DIGEST: digest, META_PREV: prev_digest or NO_PREV},
                **self._owner,
            )
        except Exception as exc:
            if _code(exc) in {"PreconditionFailed", "ConditionalRequestConflict"}:
                raise FileExistsError(key) from None
            raise AuditDestinationError(_code(exc) or "s3_unreachable") from None
        return AuditObject(digest, retain_until, "COMPLIANCE", f"s3:{response.get('VersionId')}")

    def head(self, key: str) -> AuditObject | None:
        """Read back and RE-VERIFY. A tampered or mis-encrypted object reports a digest the
        exporter can never match (so it is never acknowledged); a missing lock reports its
        real mode (so the exporter refuses it as ``retention_insufficient``)."""
        self._ensure_preflight()
        read = self.read(key)
        if read is None:
            return None
        if not read.encryption_ok:
            raise _misconfigured("object_not_customer_kms")
        digest = read.key_digest if read.content_ok else "altered"
        return AuditObject(
            digest,
            read.retain_until or datetime.min.replace(tzinfo=UTC),
            read.mode or "NONE",
            f"s3:{read.version}",
        )


@dataclass(frozen=True, slots=True)
class Finding:
    code: str  # missing | altered | conflicting (incl. shadowed) | chain_gap | not_locked |
    #           retention_insufficient | encryption_mismatch | unexpected_key
    seq: int | None
    detail: str


@dataclass
class VerificationReport:
    tenant_id: str
    environment: str
    objects: int = 0
    findings: list[Finding] = field(default_factory=list)
    alert: str | None = None  # destination_unavailable | destination_misconfigured

    @property
    def ok(self) -> bool:
        return self.alert is None and not self.findings


class TrustAuditVerifier(_Bucket):
    """READ-ONLY scheduled check of one tenant/environment chain in the bucket.

    ``acknowledged`` is the database's view (seq, digest) of rows it believes are exported,
    read by a read-only principal; every one must be present and intact. Objects without an
    acknowledgement are allowed (an export in flight) but must still chain."""

    def verify(
        self,
        tenant_id: str,
        environment: str,
        acknowledged: Iterable[tuple[int, str]],
        *,
        now: Callable[[], datetime] | None = None,
    ) -> VerificationReport:
        report = VerificationReport(tenant_id, environment)
        clock = now or (lambda: datetime.now(UTC))
        prefix = f"{KEY_PREFIX}{tenant_id}/{environment}/"
        try:
            S3ObjectLockAuditStore(self._s3, self.destination).preflight()
            keys = self.keys(prefix)
            counts, markers = self.versions(prefix)
        except AuditDestinationError as exc:
            report.alert = exc.alert
            return report
        by_seq: dict[int, list[_Read]] = {}
        for key in keys:
            if KEY_PATTERN.fullmatch(key) is None:
                report.findings.append(Finding("unexpected_key", None, "key_not_allowed"))
                continue
            try:
                read = self.read(key)
            except AuditDestinationError as exc:
                report.alert = exc.alert
                return report
            if read is not None:
                by_seq.setdefault(read.seq, []).append(read)
        report.objects = sum(len(v) for v in by_seq.values())
        for key in sorted(markers):
            match = KEY_PATTERN.fullmatch(key)
            report.findings.append(
                Finding("missing", int(match["seq"]) if match else None, "delete_marker")
            )
        for key, count in sorted(counts.items()):
            match = KEY_PATTERN.fullmatch(key)
            if count > 1 and match:
                report.findings.append(Finding("conflicting", int(match["seq"]), "shadowed"))
        minimum = clock() + self.destination.min_retention
        previous: str | None = None
        first = True
        for seq in sorted(by_seq):
            reads = by_seq[seq]
            if len({r.key_digest for r in reads}) > 1:
                report.findings.append(Finding("conflicting", seq, "two_digests_for_one_seq"))
            for read in reads:
                if not read.content_ok:
                    report.findings.append(Finding("altered", seq, "content_or_chain_mismatch"))
                if not read.encryption_ok:
                    report.findings.append(Finding("encryption_mismatch", seq, "not_customer_kms"))
                if read.mode != "COMPLIANCE":
                    report.findings.append(Finding("not_locked", seq, str(read.mode)))
                elif read.retain_until is None or read.retain_until < minimum:
                    report.findings.append(Finding("retention_insufficient", seq, "retain_until"))
            read = reads[0]
            if first and read.prev_digest not in (None, RUN_AUDIT_GENESIS):
                # the bucket keeps the whole history (retention): the genesis row must be here
                report.findings.append(Finding("chain_gap", seq, "earliest_record_missing"))
            elif not first and read.prev_digest != previous:
                report.findings.append(Finding("chain_gap", seq, "prev_digest_not_linked"))
            first = False
            previous = read.key_digest
        present = {(seq, r.key_digest) for seq, reads in by_seq.items() for r in reads}
        for seq, digest in acknowledged:
            if (seq, digest) not in present:
                code = "conflicting" if seq in by_seq else "missing"
                report.findings.append(Finding(code, seq, "acknowledged_not_in_store"))
        return report


ROLE_ARN: Final = re.compile(r"^arn:aws:iam::(?P<account>[0-9]{12}):role/[A-Za-z0-9+=,.@_/-]+$")


def custody_findings(
    destination: AuditDestination,
    *,
    exporter_role_arn: str,
    verifier_role_arn: str,
    migration_role_arn: str,
    tenant_exporter_role_arns: Mapping[str, str] | None = None,
) -> list[str]:
    """K2E2-N2: the database MIGRATION role (which owns the evidence tables and can tamper
    with them) must have no part in the external evidence: it is neither the exporter nor the
    verifier, does not live in the logging account, and the verifier does (custody
    independent of both workload and migration). Empty list = separated."""
    reasons: list[str] = []
    roles = {
        "exporter": exporter_role_arn,
        "verifier": verifier_role_arn,
        "migration": migration_role_arn,
    }
    accounts: dict[str, str] = {}
    for name, arn in roles.items():
        match = ROLE_ARN.fullmatch(arn)
        if match is None:
            reasons.append(f"{name}_role_arn_invalid")
        else:
            accounts[name] = match["account"]
    if migration_role_arn in (exporter_role_arn, verifier_role_arn):
        reasons.append("migration_role_is_audit_principal")
    if exporter_role_arn == verifier_role_arn:
        reasons.append("exporter_is_verifier")
    if accounts.get("migration") == destination.logging_account_id:
        reasons.append("migration_role_in_logging_account")
    if "verifier" in accounts and accounts["verifier"] != destination.logging_account_id:
        reasons.append("verifier_not_in_logging_account")
    reasons += _tenant_exporter_findings(
        destination,
        tenant_exporter_role_arns or {},
        others={
            "exporter": exporter_role_arn,
            "verifier": verifier_role_arn,
            "migration": migration_role_arn,
        },
    )
    return reasons


def _tenant_exporter_findings(
    destination: AuditDestination, tenants: Mapping[str, str], *, others: Mapping[str, str]
) -> list[str]:
    """D16F F7 closure (Option A): one exporter role PER TENANT, in the workload account, used
    by nobody else (no other tenant, not the trust-audit exporter, verifier or migration
    role), and at most ``MAX_TENANT_EXPORTERS_PER_BUCKET`` per bucket."""
    reasons: list[str] = []
    if len(tenants) > MAX_TENANT_EXPORTERS_PER_BUCKET:
        reasons.append("too_many_tenant_exporters_for_one_bucket")
    seen: dict[str, str] = {}
    for tenant, arn in sorted(tenants.items()):
        if not TENANT_ID.fullmatch(tenant):
            reasons.append("tenant_id_invalid")
            continue
        match = ROLE_ARN.fullmatch(arn)
        if match is None:
            reasons.append("tenant_exporter_role_arn_invalid")
            continue
        if match["account"] != destination.workload_account_id:
            reasons.append("tenant_exporter_not_in_workload_account")
        for name, other in others.items():
            if arn == other:
                reasons.append(f"tenant_exporter_is_{name}")
        if arn in seen:
            reasons.append("tenant_exporter_role_shared_by_tenants")
        seen[arn] = tenant
    return reasons


@dataclass(frozen=True, slots=True)
class TenantExporter:
    tenant_id: str
    role_arn: str


def _tenant_exporters(tenants: Mapping[str, str] | None) -> list[TenantExporter]:
    out = [TenantExporter(t, arn) for t, arn in sorted((tenants or {}).items())]
    if len(out) > MAX_TENANT_EXPORTERS_PER_BUCKET:
        raise _misconfigured("too_many_tenant_exporters_for_one_bucket")
    for e in out:
        if not TENANT_ID.fullmatch(e.tenant_id) or ROLE_ARN.fullmatch(e.role_arn) is None:
            raise _misconfigured("tenant_exporter_invalid")
    return out


def run_audit_objects(destination: AuditDestination, tenant_id: str) -> str:
    """The object ARN pattern of one tenant's run-audit stream."""
    return f"arn:aws:s3:::{destination.bucket}/{KEY_PREFIX}{tenant_id}/{RUN_AUDIT_STREAM}*"


def compact_size(policy: Mapping[str, Any]) -> int:
    return len(json.dumps(policy, separators=(",", ":")).encode("utf-8"))


def tenant_exporter_policy(
    destination: AuditDestination, tenant_id: str, region: str
) -> dict[str, Any]:
    """The identity policy the customer's IAM administrator attaches to ONE tenant's exporter
    role (mirrors the security-evidence stack output ``tenant_exporter_policy_json``): write
    once and read back under that tenant's run-audit stream only; destination checks; the
    customer key only through S3 for this bucket; never another tenant; never alter evidence.
    The key's encryption context is the BUCKET ARN because the bucket uses S3 Bucket Keys."""
    if not TENANT_ID.fullmatch(tenant_id):
        raise _misconfigured("tenant_id_invalid")
    bucket = f"arn:aws:s3:::{destination.bucket}"
    own = run_audit_objects(destination, tenant_id)
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "WriteOnceAndReadBackOwnTenantOnly",
                "Effect": "Allow",
                "Action": ["s3:PutObject", "s3:PutObjectRetention", "s3:GetObject"],
                "Resource": [own],
            },
            {
                "Sid": "CheckDestination",
                "Effect": "Allow",
                "Action": [
                    "s3:GetBucketObjectLockConfiguration",
                    "s3:GetBucketVersioning",
                    "s3:GetEncryptionConfiguration",
                ],
                "Resource": [bucket],
            },
            {
                "Sid": "CustomerKeyThroughS3ForThisBucketOnly",
                "Effect": "Allow",
                "Action": ["kms:GenerateDataKey", "kms:Decrypt"],
                "Resource": [destination.kms_key_arn],
                "Condition": {
                    "StringEquals": {
                        "kms:ViaService": f"s3.{region}.amazonaws.com",
                        "kms:EncryptionContext:aws:s3:arn": bucket,
                    }
                },
            },
            {
                "Sid": "NeverAnotherTenant",
                "Effect": "Deny",
                "Action": ["s3:PutObject", "s3:PutObjectRetention", "s3:GetObject"],
                "NotResource": [own],
            },
            {
                "Sid": "NeverAlterEvidence",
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
                "Resource": "*",
            },
        ],
    }


def iam_policies(
    destination: AuditDestination,
    exporter_role_arn: str,
    *,
    migration_role_arn: str | None = None,
    tenant_exporter_role_arns: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Least-privilege policy documents for the customer to review and apply (Terraform). The
    exporter writes and reads back under the prefix; the verifier reads; NOBODY may delete,
    bypass governance, shorten retention or change lock/encryption/policy configuration. With
    ``migration_role_arn`` the bucket policy also denies the database migration role every S3
    action on the bucket (K2E2-N2)."""
    bucket = f"arn:aws:s3:::{destination.bucket}"
    objects = f"{bucket}/{KEY_PREFIX}*"
    tenants = _tenant_exporters(tenant_exporter_role_arns)
    # One principal (the trust-audit exporter) stays a plain string, exactly as before; with
    # per-tenant exporters (D16F F7 closure, Option A) every principal is named explicitly.
    writers: str | list[str] = (
        [exporter_role_arn, *(e.role_arn for e in tenants)] if tenants else exporter_role_arn
    )
    tenant_statements = [
        {
            "Sid": f"TenantExporterWrite{index}",
            "Effect": "Allow",
            "Principal": {"AWS": e.role_arn},
            "Action": ["s3:PutObject", "s3:PutObjectRetention", "s3:GetObject"],
            "Resource": [run_audit_objects(destination, e.tenant_id)],
        }
        for index, e in enumerate(tenants)
    ]
    never = [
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
    ]
    deny = {"Sid": "NeverAlterEvidence", "Effect": "Deny", "Action": never, "Resource": "*"}
    exporter = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "WriteOnceUnderPrefix",
                "Effect": "Allow",
                "Action": ["s3:PutObject", "s3:PutObjectRetention", "s3:GetObject"],
                "Resource": [objects],
            },
            {
                "Sid": "CheckDestination",
                "Effect": "Allow",
                "Action": [
                    "s3:GetBucketObjectLockConfiguration",
                    "s3:GetBucketVersioning",
                    "s3:GetEncryptionConfiguration",
                ],
                "Resource": [bucket],
            },
            {
                "Sid": "CustomerKey",
                "Effect": "Allow",
                "Action": ["kms:GenerateDataKey", "kms:Decrypt"],
                "Resource": [destination.kms_key_arn],
            },
            deny,
        ],
    }
    verifier = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "ReadEvidence",
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:GetObjectVersion", "s3:GetObjectRetention"],
                "Resource": [objects],
            },
            {
                "Sid": "ListAndCheck",
                "Effect": "Allow",
                "Action": [
                    "s3:ListBucket",
                    "s3:ListBucketVersions",
                    "s3:GetBucketObjectLockConfiguration",
                    "s3:GetBucketVersioning",
                    "s3:GetEncryptionConfiguration",
                ],
                "Resource": [bucket],
            },
            {
                "Sid": "CustomerKey",
                "Effect": "Allow",
                "Action": ["kms:Decrypt"],
                "Resource": [destination.kms_key_arn],
            },
            deny,
        ],
    }
    bucket_policy = {
        "Version": "2012-10-17",
        "Statement": [
            # Custody is always cross-account (AuditDestination refuses one account), and a
            # cross-account principal needs an Allow in the BUCKET policy as well as in its own
            # identity policy: without these two statements every export is refused (D16E F-E1).
            {
                "Sid": "ExporterCrossAccountWrite",
                "Effect": "Allow",
                "Principal": {"AWS": exporter_role_arn},
                "Action": ["s3:PutObject", "s3:PutObjectRetention", "s3:GetObject"],
                "Resource": [objects],
            },
            *tenant_statements,
            {
                "Sid": "ExporterCheckDestination",
                "Effect": "Allow",
                "Principal": {"AWS": writers},
                "Action": [
                    "s3:GetBucketObjectLockConfiguration",
                    "s3:GetBucketVersioning",
                    "s3:GetEncryptionConfiguration",
                ],
                "Resource": [bucket],
            },
            {
                "Sid": "OnlyTheExporterWrites",
                "Effect": "Deny",
                "Principal": "*",
                "Action": ["s3:PutObject", "s3:PutObjectRetention"],
                "Resource": [objects],
                "Condition": {"ArnNotEquals": {"aws:PrincipalArn": writers}},
            },
            *(
                [
                    {
                        "Sid": "MigrationRoleNoAccess",
                        "Effect": "Deny",
                        "Principal": "*",
                        "Action": "s3:*",
                        "Resource": [bucket, f"{bucket}/*"],
                        "Condition": {"ArnEquals": {"aws:PrincipalArn": migration_role_arn}},
                    }
                ]
                if migration_role_arn
                else []
            ),
            {
                "Sid": "TlsOnly",
                "Effect": "Deny",
                "Principal": "*",
                "Action": "s3:*",
                "Resource": [bucket, f"{bucket}/*"],
                "Condition": {"Bool": {"aws:SecureTransport": "false"}},
            },
            {
                # write-once at the bucket: a PutObject without If-None-Match (which could add a
                # shadowing version) is refused. The s3:if-none-match condition key is ASSUMED
                # from AWS's conditional-write enforcement; acceptance package 3 verifies it.
                "Sid": "RequireWriteOnce",
                "Effect": "Deny",
                "Principal": "*",
                "Action": "s3:PutObject",
                "Resource": [objects],
                "Condition": {"Null": {"s3:if-none-match": "true"}},
            },
            {
                "Sid": "CustomerKeyOnly",
                "Effect": "Deny",
                "Principal": "*",
                "Action": "s3:PutObject",
                "Resource": [objects],
                "Condition": {
                    "StringNotEquals": {
                        "s3:x-amz-server-side-encryption-aws-kms-key-id": destination.kms_key_arn
                    }
                },
            },
        ],
    }
    if compact_size(bucket_policy) > S3_BUCKET_POLICY_MAX_BYTES:
        raise _misconfigured("bucket_policy_too_large")
    return {"exporter": exporter, "verifier": verifier, "bucket": bucket_policy}


@dataclass(frozen=True, slots=True)
class EvidenceBucketPlan:
    """D16F F7 final acceptance (AR-1124-15): the tenant-to-evidence-bucket mapping and the
    ACTUAL generated bucket-policy size per bucket."""

    tenant_bucket: dict[str, str]
    policy_bytes: dict[str, int]


def plan_evidence_buckets(
    destinations: Mapping[str, AuditDestination],
    assignments: Mapping[str, Mapping[str, str]],
    *,
    exporter_role_arn: str,
    migration_role_arn: str | None = None,
) -> EvidenceBucketPlan:
    """Validate a sharded evidence layout before provisioning: every bucket in ``assignments``
    (bucket -> {tenant -> exporter role}) has a destination; a tenant is assigned to exactly
    ONE bucket; each bucket's policy is GENERATED and its real compact size checked against
    the 20 KB limit (the 25-per-bucket count is a provisional implementation cap, not an AWS
    limit). Returns the reliable tenant -> bucket mapping."""
    tenant_bucket: dict[str, str] = {}
    sizes: dict[str, int] = {}
    for bucket, tenants in sorted(assignments.items()):
        destination = destinations.get(bucket)
        if destination is None or destination.bucket != bucket:
            raise _misconfigured("evidence_bucket_unknown")
        for tenant in tenants:
            if tenant in tenant_bucket:
                raise _misconfigured("tenant_assigned_to_two_buckets")
            tenant_bucket[tenant] = bucket
        policy = iam_policies(
            destination,
            exporter_role_arn,
            migration_role_arn=migration_role_arn,
            tenant_exporter_role_arns=tenants,
        )["bucket"]
        sizes[bucket] = compact_size(policy)
    return EvidenceBucketPlan(tenant_bucket, sizes)


def bucket_policy_findings(
    s3_client: Any, destination: AuditDestination, expected: Mapping[str, Any]
) -> list[str]:
    """Custody check of the LIVE bucket policy (D16F F7 closure): every statement the
    generator expects (``iam_policies(...)["bucket"]``) must be present and identical by Sid,
    and no Allow statement may exist that the generator does not expect (an added principal
    is a finding, never accepted). Additional Deny statements (e.g. the template's
    retention-control protection) are allowed. Reason codes only."""
    try:
        raw = s3_client.get_bucket_policy(
            Bucket=destination.bucket, ExpectedBucketOwner=destination.logging_account_id
        )["Policy"]
        live = json.loads(raw)
    except Exception as exc:
        raise AuditDestinationError(_code(exc) or "bucket_policy_unreadable") from None
    by_sid = {s.get("Sid"): s for s in live.get("Statement", [])}
    expected_sids = {s["Sid"] for s in expected["Statement"]}
    findings: list[str] = []
    for statement in expected["Statement"]:
        found = by_sid.get(statement["Sid"])
        if found is None:
            findings.append(f"statement_missing:{statement['Sid']}")
        elif found != statement:
            findings.append(f"statement_changed:{statement['Sid']}")
    for sid, statement in sorted(by_sid.items(), key=lambda kv: str(kv[0])):
        if statement.get("Effect") == "Allow" and sid not in expected_sids:
            findings.append(f"unexpected_allow:{sid}")
    if compact_size(live) > S3_BUCKET_POLICY_MAX_BYTES:
        findings.append("bucket_policy_too_large")
    return findings


@dataclass
class ScheduledVerification:
    """One scheduled run (EventBridge Scheduler -> the customer's verifier function in the
    logging account) over every tenant/environment chain. Publishes a SANITISED alert (codes,
    sequence numbers and counts; never object bodies) to the customer's SNS topic when a chain
    fails, and a ``recovered`` notice when a chain that failed is clean again. ``failing`` is
    the durable state the customer persists between runs."""

    verifier: TrustAuditVerifier
    sns_client: Any
    topic_arn: str
    failing: set[tuple[str, str]] = field(default_factory=set)

    def run(
        self, acknowledged: dict[tuple[str, str], list[tuple[int, str]]]
    ) -> list[dict[str, Any]]:
        published: list[dict[str, Any]] = []
        for scope in sorted(acknowledged):
            report = self.verifier.verify(scope[0], scope[1], acknowledged[scope])
            if report.ok and scope not in self.failing:
                continue
            message = {
                "kind": "panasa.trust_audit.verification",
                "tenant_id": scope[0],
                "environment": scope[1],
                "status": "recovered" if report.ok else "failed",
                "alert": report.alert,
                "objects": report.objects,
                "findings": [
                    {"code": f.code, "seq": f.seq, "detail": f.detail} for f in report.findings
                ][:100],
            }
            try:
                self.sns_client.publish(
                    TopicArn=self.topic_arn,
                    Subject="Panasa trust audit verification",
                    Message=json.dumps(message, sort_keys=True),
                )
            except Exception as exc:
                raise AuditDestinationError(_code(exc) or "alert_delivery_failed") from None
            if report.ok:
                self.failing.discard(scope)
            else:
                self.failing.add(scope)
            published.append(message)
        return published


__all__ = [
    "KEY_PREFIX",
    "AuditDestination",
    "AuditDestinationError",
    "AuditObject",
    "EvidenceBucketPlan",
    "Finding",
    "S3ObjectLockAuditStore",
    "ScheduledVerification",
    "TenantExporter",
    "TrustAuditVerifier",
    "VerificationReport",
    "bucket_policy_findings",
    "chain_digest",
    "compact_size",
    "custody_findings",
    "iam_policies",
    "plan_evidence_buckets",
    "run_audit_objects",
    "tenant_exporter_policy",
]
