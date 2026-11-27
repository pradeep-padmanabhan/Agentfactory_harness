"""D16F F7 closure (AR-1124-14, Option A): per-tenant audit evidence exporter roles.

The generator (``iam_policies``), the Terraform template (``modules/audit_bucket``, its tftest
pins the same literal values as this file), the per-tenant identity policy, the custody checks
and the live-policy custody verifier are tested together. Emulation (moto) shows structure and
S3 behaviour only; real IAM/KMS/Object Lock enforcement is acceptance work in a customer account."""

import json
from typing import Any

import pytest

from panasa_providers_aws import _sdk
from panasa_providers_aws.trust_audit_s3 import (
    KEY_PREFIX,
    MAX_TENANT_EXPORTERS_PER_BUCKET,
    RUN_AUDIT_GENESIS,
    S3_BUCKET_POLICY_MAX_BYTES,
    AuditDestination,
    AuditDestinationError,
    S3ObjectLockAuditStore,
    TrustAuditVerifier,
    bucket_policy_findings,
    chain_digest,
    compact_size,
    custody_findings,
    iam_policies,
    tenant_exporter_policy,
)
from tests.aws_emulator import selected_backend
from tests.test_trust_audit_s3 import BUCKET, make_bucket

LOGGING = "000000000000" if selected_backend() == "emulator" else "123456789012"
WORKLOAD = "111111111111"
EXPORTER = f"arn:aws:iam::{WORKLOAD}:role/panasa-nonprod-trust-audit-exporter-task"
MIGRATION = f"arn:aws:iam::{WORKLOAD}:role/panasa-nonprod-db-migration-task"
VERIFIER = f"arn:aws:iam::{LOGGING}:role/panasa-nonprod-trust-audit-verifier"
TENANTS = {
    "synthetic-b": f"arn:aws:iam::{WORKLOAD}:role/panasa-nonprod-evidence-exporter-synthetic-b",
    "synthetic-a": f"arn:aws:iam::{WORKLOAD}:role/panasa-nonprod-evidence-exporter-synthetic-a",
}
KMS = f"arn:aws:kms:eu-west-2:{LOGGING}:key/evidence"


def _destination(
    bucket: str = "panasa-nonprod-trust-audit-222222222222", kms: str = KMS
) -> AuditDestination:
    return AuditDestination(bucket, LOGGING, WORKLOAD, kms)


def _by_sid(policy: dict[str, Any], sid: str) -> dict[str, Any]:
    [statement] = [s for s in policy["Statement"] if s["Sid"] == sid]
    return statement


def _allows(policy: dict[str, Any], principal: str, resource: str) -> bool:
    """Does any Allow statement of a RESOURCE policy name ``principal`` for an object ARN
    (S3 wildcard semantics: ``*`` matches any characters, including ``/``)?"""
    import fnmatch

    for s in policy["Statement"]:
        if s["Effect"] != "Allow":
            continue
        named = s["Principal"]["AWS"]
        names = named if isinstance(named, list) else [named]
        if principal in names and any(fnmatch.fnmatchcase(resource, r) for r in s["Resource"]):
            return True
    return False


# --- the generator, pinned to the same literals as the Terraform tests ----------------------


def test_without_tenants_the_bucket_policy_is_unchanged() -> None:
    policy = iam_policies(_destination(), EXPORTER)["bucket"]
    assert _by_sid(policy, "ExporterCheckDestination")["Principal"] == {"AWS": EXPORTER}
    assert not [s for s in policy["Statement"] if s["Sid"].startswith("TenantExporter")]


def test_each_tenant_exporter_is_confined_to_its_own_run_audit_stream() -> None:
    policy = iam_policies(_destination(), EXPORTER, tenant_exporter_role_arns=TENANTS)["bucket"]
    a = _by_sid(policy, "TenantExporterWrite0")
    assert a["Resource"] == [
        "arn:aws:s3:::panasa-nonprod-trust-audit-222222222222/panasa-trust-audit/synthetic-a/run-audit.*"
    ]
    assert a["Principal"] == {"AWS": TENANTS["synthetic-a"]}
    assert _by_sid(policy, "TenantExporterWrite1")["Principal"] == {"AWS": TENANTS["synthetic-b"]}
    writers = _by_sid(policy, "OnlyTheExporterWrites")["Condition"]["ArnNotEquals"]
    assert writers["aws:PrincipalArn"] == [EXPORTER, TENANTS["synthetic-a"], TENANTS["synthetic-b"]]
    assert all(
        s["Principal"] != "*" and s["Principal"] != {"AWS": "*"}
        for s in policy["Statement"]
        if s["Effect"] == "Allow"
    )


def test_cross_tenant_writes_and_reads_are_not_allowed_by_the_bucket_policy() -> None:
    policy = iam_policies(_destination(), EXPORTER, tenant_exporter_role_arns=TENANTS)["bucket"]
    bucket = "arn:aws:s3:::panasa-nonprod-trust-audit-222222222222/"
    own_a = f"{bucket}{KEY_PREFIX}synthetic-a/run-audit.production/000000000001-{'a' * 64}.json"
    own_b = f"{bucket}{KEY_PREFIX}synthetic-b/run-audit.production/000000000001-{'b' * 64}.json"
    trust_a = f"{bucket}{KEY_PREFIX}synthetic-a/production/000000000001-{'c' * 64}.json"
    assert _allows(policy, TENANTS["synthetic-a"], own_a)
    assert not _allows(policy, TENANTS["synthetic-a"], own_b)  # another tenant
    assert not _allows(policy, TENANTS["synthetic-b"], own_a)
    assert not _allows(policy, TENANTS["synthetic-a"], trust_a)  # own tenant's reset stream


def test_the_identity_policy_denies_every_other_tenant_and_any_evidence_change() -> None:
    policy = tenant_exporter_policy(_destination(), "synthetic-a", "eu-west-2")
    own = (
        "arn:aws:s3:::panasa-nonprod-trust-audit-222222222222/"
        "panasa-trust-audit/synthetic-a/run-audit.*"
    )
    assert _by_sid(policy, "WriteOnceAndReadBackOwnTenantOnly")["Resource"] == [own]
    assert _by_sid(policy, "NeverAnotherTenant")["NotResource"] == [own]
    never = _by_sid(policy, "NeverAlterEvidence")["Action"]
    for action in (
        "s3:DeleteObject",
        "s3:DeleteObjectVersion",
        "s3:PutBucketPolicy",
        "s3:BypassGovernanceRetention",
    ):
        assert action in never
    key = _by_sid(policy, "CustomerKeyThroughS3ForThisBucketOnly")["Condition"]["StringEquals"]
    assert key == {
        "kms:ViaService": "s3.eu-west-2.amazonaws.com",
        "kms:EncryptionContext:aws:s3:arn": "arn:aws:s3:::panasa-nonprod-trust-audit-222222222222",
    }
    with pytest.raises(AuditDestinationError):
        tenant_exporter_policy(_destination(), "../other", "eu-west-2")


def test_twenty_five_long_tenants_fit_and_a_twenty_sixth_is_refused() -> None:
    long = {
        f"tenant-with-a-long-identifier-for-sizing-{i:02d}": (
            f"arn:aws:iam::{WORKLOAD}:role/panasa-nonprod-evidence-exporter-"
            f"tenant-with-a-long-identifier-for-sizing-{i:02d}"
        )
        for i in range(MAX_TENANT_EXPORTERS_PER_BUCKET)
    }
    policy = iam_policies(
        _destination(), EXPORTER, migration_role_arn=MIGRATION, tenant_exporter_role_arns=long
    )["bucket"]
    size = compact_size(policy)
    assert size <= S3_BUCKET_POLICY_MAX_BYTES
    # measured 17.2 KB: the template's extra Deny (ProtectRetentionControls, ~0.5 KB) still fits
    assert size <= S3_BUCKET_POLICY_MAX_BYTES - 1024
    long["one-too-many"] = f"arn:aws:iam::{WORKLOAD}:role/one-too-many"
    with pytest.raises(AuditDestinationError, match="tenant"):
        iam_policies(_destination(), EXPORTER, tenant_exporter_role_arns=long)


# --- custody checks ---------------------------------------------------------------------


def test_custody_accepts_one_workload_role_per_tenant() -> None:
    assert (
        custody_findings(
            _destination(),
            exporter_role_arn=EXPORTER,
            verifier_role_arn=VERIFIER,
            migration_role_arn=MIGRATION,
            tenant_exporter_role_arns=TENANTS,
        )
        == []
    )


@pytest.mark.parametrize(
    ("tenants", "reason"),
    [
        ({"a": "arn:aws:iam::999999999999:role/x"}, "tenant_exporter_not_in_workload_account"),
        (
            {"a": f"arn:aws:iam::{WORKLOAD}:role/x", "b": f"arn:aws:iam::{WORKLOAD}:role/x"},
            "tenant_exporter_role_shared_by_tenants",
        ),
        ({"a": EXPORTER}, "tenant_exporter_is_exporter"),
        ({"a": MIGRATION}, "tenant_exporter_is_migration"),
        ({"a": "not-an-arn"}, "tenant_exporter_role_arn_invalid"),
        ({"bad/tenant": f"arn:aws:iam::{WORKLOAD}:role/x"}, "tenant_id_invalid"),
    ],
)
def test_custody_refuses_unsafe_tenant_exporters(tenants: dict[str, str], reason: str) -> None:
    assert reason in custody_findings(
        _destination(),
        exporter_role_arn=EXPORTER,
        verifier_role_arn=VERIFIER,
        migration_role_arn=MIGRATION,
        tenant_exporter_role_arns=tenants,
    )


# --- live bucket policy custody (emulation) ----------------------------------------------


@pytest.fixture
def live(settings: Any) -> tuple[Any, AuditDestination]:
    s3 = _sdk.client("s3", settings)
    kms_key = _sdk.client("kms", settings).create_key()["KeyMetadata"]["Arn"]
    make_bucket(s3, kms_key)
    return s3, AuditDestination(BUCKET, LOGGING, WORKLOAD, kms_key)


@pytest.mark.emulation
def test_the_live_policy_matching_the_generator_has_no_findings(
    live: tuple[Any, AuditDestination],
) -> None:
    s3, destination = live
    expected = iam_policies(destination, EXPORTER, tenant_exporter_role_arns=TENANTS)["bucket"]
    s3.put_bucket_policy(Bucket=BUCKET, Policy=json.dumps(expected))
    assert bucket_policy_findings(s3, destination, expected) == []


@pytest.mark.emulation
def test_an_added_principal_or_a_widened_tenant_is_a_custody_finding(
    live: tuple[Any, AuditDestination],
) -> None:
    s3, destination = live
    expected = iam_policies(destination, EXPORTER, tenant_exporter_role_arns=TENANTS)["bucket"]
    tampered = json.loads(json.dumps(expected))
    widened = _by_sid(tampered, "TenantExporterWrite0")
    widened["Resource"] = [f"arn:aws:s3:::{BUCKET}/{KEY_PREFIX}*"]  # tenant A over every tenant
    tampered["Statement"].append(
        {
            "Sid": "Extra",
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{WORKLOAD}:role/intruder"},
            "Action": ["s3:GetObject"],
            "Resource": [f"arn:aws:s3:::{BUCKET}/*"],
        }
    )
    tampered["Statement"] = [s for s in tampered["Statement"] if s["Sid"] != "TenantExporterWrite1"]
    s3.put_bucket_policy(Bucket=BUCKET, Policy=json.dumps(tampered))
    findings = bucket_policy_findings(s3, destination, expected)
    assert "statement_changed:TenantExporterWrite0" in findings
    assert "statement_missing:TenantExporterWrite1" in findings
    assert "unexpected_allow:Extra" in findings


# --- the run-audit stream through the existing store and verifier (emulation) ------------


@pytest.mark.emulation
def test_a_run_audit_chain_is_stored_and_verified_from_its_genesis(
    live: tuple[Any, AuditDestination],
) -> None:
    """The run audit chain (``event_hash = sha256(previous_hash || event)``, genesis 64 zeros)
    is the trust-audit chain rule: the existing store writes it once and the existing verifier
    re-derives it from the bucket alone."""
    from datetime import UTC, datetime, timedelta

    s3, destination = live
    store = S3ObjectLockAuditStore(s3, destination)
    previous = RUN_AUDIT_GENESIS
    acknowledged = []
    for seq in (1, 2, 3):
        body = json.dumps({"event_id": f"e{seq}", "tenant_id": "synthetic-a"}, sort_keys=True)
        digest = chain_digest(previous, body)
        key = f"{KEY_PREFIX}synthetic-a/run-audit.production/{seq:012d}-{digest}.json"
        store.put(
            key, body.encode(), digest, datetime.now(UTC) + timedelta(days=2), prev_digest=previous
        )
        acknowledged.append((seq, digest))
        previous = digest
    report = TrustAuditVerifier(s3, destination).verify(
        "synthetic-a", "run-audit.production", acknowledged
    )
    assert report.ok, report.findings


# --- AR-1124-15: tenant-to-bucket mapping and actual policy size -------------------------


def test_the_bucket_plan_maps_each_tenant_once_and_measures_each_generated_policy() -> None:
    from panasa_providers_aws.trust_audit_s3 import plan_evidence_buckets

    first, second = _destination("evidence-cohort-1"), _destination("evidence-cohort-2")
    plan = plan_evidence_buckets(
        {first.bucket: first, second.bucket: second},
        {
            first.bucket: {"synthetic-a": TENANTS["synthetic-a"]},
            second.bucket: {"synthetic-b": TENANTS["synthetic-b"]},
        },
        exporter_role_arn=EXPORTER,
        migration_role_arn=MIGRATION,
    )
    assert plan.tenant_bucket == {"synthetic-a": first.bucket, "synthetic-b": second.bucket}
    assert all(0 < size <= S3_BUCKET_POLICY_MAX_BYTES for size in plan.policy_bytes.values())


def test_a_tenant_in_two_buckets_or_an_unknown_bucket_is_refused() -> None:
    from panasa_providers_aws.trust_audit_s3 import plan_evidence_buckets

    first, second = _destination("evidence-cohort-1"), _destination("evidence-cohort-2")
    with pytest.raises(AuditDestinationError, match="evidence"):
        plan_evidence_buckets(
            {first.bucket: first},
            {second.bucket: {"synthetic-a": TENANTS["synthetic-a"]}},
            exporter_role_arn=EXPORTER,
        )
    with pytest.raises(AuditDestinationError):
        plan_evidence_buckets(
            {first.bucket: first, second.bucket: second},
            {
                first.bucket: {"synthetic-a": TENANTS["synthetic-a"]},
                second.bucket: {"synthetic-a": TENANTS["synthetic-a"]},
            },
            exporter_role_arn=EXPORTER,
        )


def test_the_actual_generated_size_is_enforced_not_only_the_count() -> None:
    """Very long role paths make even fewer than 25 tenants exceed 20 KB: refused by size."""
    huge = {
        f"t{i:02d}": f"arn:aws:iam::{WORKLOAD}:role/{'p' * 400}/exporter-t{i:02d}"
        for i in range(MAX_TENANT_EXPORTERS_PER_BUCKET)
    }
    with pytest.raises(AuditDestinationError, match="too_large"):
        iam_policies(_destination(), EXPORTER, tenant_exporter_role_arns=huge)
