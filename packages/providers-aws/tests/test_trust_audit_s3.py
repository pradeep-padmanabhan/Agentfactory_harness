"""K2E2-F3a (D16-C, 2026-11-13): the S3 Object Lock audit destination and the scheduled verifier
against IN-PROCESS EMULATION (moto) only. Never contacts AWS; no customer infrastructure.

The end-to-end tests drive the REAL exporter (``panasa_providers_postgres.trust_audit_export``,
loaded from its source file; its two database imports, unused by the exporter itself, are
stubbed because this package does not depend on asyncpg) against this adapter on emulated S3,
with an in-memory outbox that follows 0025's chain and acknowledgement rules. The same exporter
is tested against a real PostgreSQL outbox in providers-postgres.

Emulation limit: moto does not enforce ``ExpectedBucketOwner``; that it is SENT on every
request is asserted here, its enforcement is part of acceptance package 3."""

import importlib.util
import sys
import types
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from panasa_providers_aws import _sdk
from panasa_providers_aws.trust_audit_s3 import (
    AuditDestination,
    AuditDestinationError,
    S3ObjectLockAuditStore,
    ScheduledVerification,
    TrustAuditVerifier,
    chain_digest,
    custody_findings,
    iam_policies,
)
from tests.aws_emulator import selected_backend

pytestmark = pytest.mark.emulation

# The backend's single account plays the customer's LOGGING account: moto's 123456789012, or the
# AWS Emulator's 000000000000 (AWS_TEST_BACKEND=emulator).
LOGGING = "000000000000" if selected_backend() == "emulator" else "123456789012"
WORKLOAD = "210987654321"
BUCKET = "customer-trust-audit"
TENANT, ENV = "tenant-a", "production"

# Pinned in providers-postgres too (tests/test_trust_audit_export.py): the chain rule copies agree.
CHAIN_BODY = '{"action":"reset_requested"}'
CHAIN_FIRST = "0a0fe7311c368d8999610143f5d21930c7b461d1b074087370f14a8616f4c607"
CHAIN_SECOND = "98a2d2da82ad326ce6858737d63ff739427ee8a3a8bbddecc1d4b2da4554953c"


def test_the_chain_rule_matches_the_pinned_cross_package_vector() -> None:
    assert chain_digest(None, CHAIN_BODY) == CHAIN_FIRST
    assert chain_digest(CHAIN_FIRST, CHAIN_BODY) == CHAIN_SECOND


@dataclass
class Env:
    s3: Any
    kms_key: str
    destination: AuditDestination
    sent: list[tuple[str, dict[str, Any]]]


def make_bucket(s3: Any, kms_key: str, *, lock: bool = True, compliance: bool = True) -> None:
    s3.create_bucket(
        Bucket=BUCKET,
        CreateBucketConfiguration={"LocationConstraint": "eu-west-2"},
        ObjectLockEnabledForBucket=lock,
    )
    if lock:
        s3.put_object_lock_configuration(
            Bucket=BUCKET,
            ObjectLockConfiguration={
                "ObjectLockEnabled": "Enabled",
                "Rule": {
                    "DefaultRetention": {
                        "Mode": "COMPLIANCE" if compliance else "GOVERNANCE",
                        "Days": 1,
                    }
                },
            },
        )
    s3.put_bucket_encryption(
        Bucket=BUCKET,
        ServerSideEncryptionConfiguration={
            "Rules": [
                {
                    "ApplyServerSideEncryptionByDefault": {
                        "SSEAlgorithm": "aws:kms",
                        "KMSMasterKeyID": kms_key,
                    },
                    "BucketKeyEnabled": True,
                }
            ]
        },
    )


@pytest.fixture
def env(settings: Any) -> Iterator[Env]:
    s3 = _sdk.client("s3", settings)
    kms_key = _sdk.client("kms", settings).create_key()["KeyMetadata"]["Arn"]
    make_bucket(s3, kms_key)
    sent: list[tuple[str, dict[str, Any]]] = []
    s3.meta.events.register(
        "provide-client-params.s3.*",
        lambda params, model, **_: sent.append((model.name, dict(params))),
    )
    yield Env(s3, kms_key, AuditDestination(BUCKET, LOGGING, WORKLOAD, kms_key), sent)


def rows(n: int, tenant: str = TENANT, start: int = 1) -> list[tuple[int, str, str | None, str]]:
    """(seq, body, prev_digest, digest) chained like 0025's outbox."""
    out: list[tuple[int, str, str | None, str]] = []
    prev: str | None = None
    for i in range(n):
        body = f'{{"action":"reset_requested","n":{i},"tenant":"{tenant}"}}'
        digest = chain_digest(prev, body)
        out.append((start + i, body, prev, digest))
        prev = digest
    return out


def key(seq: int, digest: str, tenant: str = TENANT) -> str:
    return f"panasa-trust-audit/{tenant}/{ENV}/{seq:012d}-{digest}.json"


RETAIN = datetime.now(UTC) + timedelta(days=30)


def put_all(
    store: S3ObjectLockAuditStore,
    chain: list[tuple[int, str, str | None, str]],
    tenant: str = TENANT,
) -> None:
    for seq, body, prev, digest in chain:
        store.put(key(seq, digest, tenant), body.encode(), digest, RETAIN, prev_digest=prev)


# --- destination ---------------------------------------------------------------------------------


def test_custody_must_be_independent_and_customer_keyed(env: Env) -> None:
    for kwargs, reason in (
        ({"workload_account_id": LOGGING}, "custody_not_independent"),
        ({"kms_key_arn": env.kms_key.replace(LOGGING, WORKLOAD)}, "kms_key_not_in_logging"),
        ({"min_retention": timedelta(hours=1)}, "retention_below_minimum"),
        ({"logging_account_id": "12345"}, "account_id_invalid"),
    ):
        base = {
            "bucket": BUCKET,
            "logging_account_id": LOGGING,
            "workload_account_id": WORKLOAD,
            "kms_key_arn": env.kms_key,
        }
        with pytest.raises(AuditDestinationError, match=reason) as exc:
            AuditDestination(**{**base, **kwargs})  # type: ignore[arg-type]
        assert exc.value.alert == "destination_misconfigured"


def test_preflight_accepts_only_a_compliance_locked_versioned_customer_kms_bucket(
    env: Env, settings: Any
) -> None:
    S3ObjectLockAuditStore(env.s3, env.destination).preflight()
    other_key = _sdk.client("kms", settings).create_key()["KeyMetadata"]["Arn"]
    with pytest.raises(AuditDestinationError, match="encryption_not_customer_kms"):
        S3ObjectLockAuditStore(
            env.s3, AuditDestination(BUCKET, LOGGING, WORKLOAD, other_key)
        ).preflight()
    env.s3.put_object_lock_configuration(
        Bucket=BUCKET,
        ObjectLockConfiguration={
            "ObjectLockEnabled": "Enabled",
            "Rule": {"DefaultRetention": {"Mode": "GOVERNANCE", "Days": 1}},
        },
    )
    with pytest.raises(AuditDestinationError, match="default_retention_not_compliance"):
        S3ObjectLockAuditStore(env.s3, env.destination).preflight()


def test_preflight_refuses_a_bucket_without_object_lock(settings: Any) -> None:
    s3 = _sdk.client("s3", settings)
    kms_key = _sdk.client("kms", settings).create_key()["KeyMetadata"]["Arn"]
    make_bucket(s3, kms_key, lock=False)
    with pytest.raises(AuditDestinationError) as exc:
        S3ObjectLockAuditStore(s3, AuditDestination(BUCKET, LOGGING, WORKLOAD, kms_key)).preflight()
    assert exc.value.alert == "destination_misconfigured"


def test_put_is_write_once_compliance_locked_checksummed_and_customer_encrypted(env: Env) -> None:
    store = S3ObjectLockAuditStore(env.s3, env.destination)
    [(seq, body, prev, digest)] = rows(1)
    stored = store.put(key(seq, digest), body.encode(), digest, RETAIN, prev_digest=prev)
    assert stored.mode == "COMPLIANCE" and stored.receipt.startswith("s3:")
    head = store.head(key(seq, digest))
    assert head is not None and head.digest == digest and head.mode == "COMPLIANCE"
    assert head.retain_until >= RETAIN - timedelta(seconds=1)
    with pytest.raises(FileExistsError):  # If-None-Match: never overwritten
        store.put(key(seq, digest), body.encode(), digest, RETAIN, prev_digest=prev)
    version = env.s3.head_object(Bucket=BUCKET, Key=key(seq, digest))["VersionId"]
    with pytest.raises(Exception, match="AccessDenied"):  # compliance: not even deletable
        env.s3.delete_object(Bucket=BUCKET, Key=key(seq, digest), VersionId=version)
    puts = [p for op, p in env.sent if op == "PutObject"]
    by_store = [p for op, p in env.sent if op in {"PutObject", "GetObject"}]
    assert puts and all(p["ExpectedBucketOwner"] == LOGGING for p in by_store)
    assert puts[0]["SSEKMSKeyId"] == env.kms_key and puts[0]["ObjectLockMode"] == "COMPLIANCE"


def test_put_refuses_inconsistent_evidence_before_writing(env: Env) -> None:
    store = S3ObjectLockAuditStore(env.s3, env.destination)
    [(seq, body, prev, digest)] = rows(1)
    cases: list[tuple[dict[str, Any], str]] = [
        ({"k": f"elsewhere/{seq:012d}-{digest}.json"}, "key_not_allowed"),
        ({"k": key(seq, "0" * 64)}, "key_digest_mismatch"),
        ({"body": b'{"rewritten":true}'}, "body_does_not_match_digest"),
        ({"retain": datetime.now(UTC) + timedelta(hours=1)}, "retention_below_minimum"),
    ]
    for override, reason in cases:
        with pytest.raises(AuditDestinationError, match=reason):
            store.put(
                override.get("k", key(seq, digest)),
                override.get("body", body.encode()),
                digest,
                override.get("retain", RETAIN),
                prev_digest=prev,
            )
    assert not [op for op, _ in env.sent if op == "PutObject"]


def test_head_reports_a_shadowing_version_as_altered(env: Env) -> None:
    store = S3ObjectLockAuditStore(env.s3, env.destination)
    [(seq, body, prev, digest)] = rows(1)
    store.put(key(seq, digest), body.encode(), digest, RETAIN, prev_digest=prev)
    env.s3.put_object(  # a principal that could write (the bucket policy forbids it)
        Bucket=BUCKET,
        Key=key(seq, digest),
        Body=b'{"forged":true}',
        Metadata={"panasa-digest": digest, "panasa-prev-digest": "none"},
        ServerSideEncryption="aws:kms",
        SSEKMSKeyId=env.kms_key,
    )
    head = store.head(key(seq, digest))
    assert head is not None and head.digest == "altered"


def test_head_refuses_an_object_not_under_the_customer_key(env: Env) -> None:
    store = S3ObjectLockAuditStore(env.s3, env.destination)
    [(seq, body, _, digest)] = rows(1)
    env.s3.put_object(
        Bucket=BUCKET,
        Key=key(seq, digest),
        Body=body.encode(),
        ServerSideEncryption="AES256",
        Metadata={"panasa-digest": digest, "panasa-prev-digest": "none"},
    )
    with pytest.raises(AuditDestinationError, match="object_not_customer_kms") as exc:
        store.head(key(seq, digest))
    assert exc.value.alert == "destination_misconfigured"


# --- verifier ------------------------------------------------------------------------------------


def test_an_intact_chain_verifies(env: Env) -> None:
    chain = rows(4)
    put_all(S3ObjectLockAuditStore(env.s3, env.destination), chain)
    env.sent.clear()
    report = TrustAuditVerifier(env.s3, env.destination).verify(
        TENANT, ENV, [(s, d) for s, _, _, d in chain]
    )
    assert report.ok and report.objects == 4
    assert {op for op, _ in env.sent} <= {
        "GetObject",
        "ListObjectsV2",
        "ListObjectVersions",
        "GetObjectLockConfiguration",
        "GetBucketVersioning",
        "GetBucketEncryption",
    }  # read-only


def test_the_verifier_finds_missing_conflicting_altered_and_gaps(env: Env) -> None:
    store = S3ObjectLockAuditStore(env.s3, env.destination)
    chain = rows(5)
    put_all(store, [chain[0], chain[1], chain[3], chain[4]])  # seq 3 never delivered
    acknowledged = [(s, d) for s, _, _, d in chain]  # the database believes all 5 exported
    acknowledged.append((99, "f" * 64))
    seq, _, _, digest = chain[4]
    env.s3.put_object(  # shadow the last record
        Bucket=BUCKET,
        Key=key(seq, digest),
        Body=b"{}",
        ServerSideEncryption="aws:kms",
        SSEKMSKeyId=env.kms_key,
    )
    report = TrustAuditVerifier(env.s3, env.destination).verify(TENANT, ENV, acknowledged)
    found = {(f.code, f.seq) for f in report.findings}
    assert ("missing", 3) in found and ("missing", 99) in found
    assert ("chain_gap", 4) in found  # seq 4 links to the missing seq 3
    assert ("altered", 5) in found and ("conflicting", 5) in found  # shadowed
    assert not report.ok


def test_the_verifier_finds_a_missing_genesis_and_insufficient_retention(env: Env) -> None:
    store = S3ObjectLockAuditStore(env.s3, env.destination)
    chain = rows(3)
    put_all(store, chain[1:])
    later = lambda: datetime.now(UTC) + timedelta(days=60)  # noqa: E731 - the retention lapsed
    report = TrustAuditVerifier(env.s3, env.destination).verify(TENANT, ENV, [], now=later)
    found = {(f.code, f.seq) for f in report.findings}
    assert ("chain_gap", 2) in found
    assert ("retention_insufficient", 2) in found and ("retention_insufficient", 3) in found


def test_the_verifier_reports_an_unusable_destination_instead_of_passing(env: Env) -> None:
    env.s3.put_object_lock_configuration(
        Bucket=BUCKET,
        ObjectLockConfiguration={
            "ObjectLockEnabled": "Enabled",
            "Rule": {"DefaultRetention": {"Mode": "GOVERNANCE", "Days": 1}},
        },
    )
    report = TrustAuditVerifier(env.s3, env.destination).verify(TENANT, ENV, [])
    assert report.alert == "destination_misconfigured" and not report.ok


def test_tenants_are_verified_separately(env: Env) -> None:
    store = S3ObjectLockAuditStore(env.s3, env.destination)
    put_all(store, rows(2))
    put_all(store, rows(2, tenant="tenant-b", start=10), tenant="tenant-b")
    assert TrustAuditVerifier(env.s3, env.destination).verify(TENANT, ENV, []).objects == 2


# --- IAM -----------------------------------------------------------------------------------------


def test_iam_policies_are_least_privilege_and_never_alter_evidence(env: Env) -> None:
    exporter_role = f"arn:aws:iam::{WORKLOAD}:role/panasa-trust-audit-exporter"
    docs = iam_policies(env.destination, exporter_role)
    for name in ("exporter", "verifier"):
        allowed = {
            a for st in docs[name]["Statement"] if st["Effect"] == "Allow" for a in st["Action"]
        }
        assert not any("*" in a for a in allowed)
        assert not allowed & {"s3:DeleteObject", "s3:DeleteObjectVersion", "s3:PutBucketPolicy"}
        denied = {
            a for st in docs[name]["Statement"] if st["Effect"] == "Deny" for a in st["Action"]
        }
        assert {"s3:DeleteObjectVersion", "s3:BypassGovernanceRetention"} <= denied
    verifier_allowed = {
        a for st in docs["verifier"]["Statement"] if st["Effect"] == "Allow" for a in st["Action"]
    }
    assert not any(a.startswith(("s3:Put", "kms:GenerateDataKey")) for a in verifier_allowed)
    bucket = docs["bucket"]["Statement"]
    assert any(st["Sid"] == "TlsOnly" for st in bucket)
    assert any(
        st["Condition"].get("ArnNotEquals", {}).get("aws:PrincipalArn") == exporter_role
        for st in bucket
        if st["Sid"] == "OnlyTheExporterWrites"
    )


# --- end to end with the REAL exporter -----------------------------------------------------------


def load_exporter() -> types.ModuleType:
    source = (
        Path(__file__).resolve().parents[2]
        / "providers-postgres/src/panasa_providers_postgres/trust_audit_export.py"
    )
    saved = {k: v for k, v in sys.modules.items() if k.startswith("panasa_providers_postgres")}
    package = types.ModuleType("panasa_providers_postgres")
    package.__path__ = []
    connection = types.ModuleType("panasa_providers_postgres.connection")
    connection.connect = None  # type: ignore[attr-defined]  # PgTrustAuditOutbox only; unused
    settings = types.ModuleType("panasa_providers_postgres.settings")
    settings.DatabaseSettings = object  # type: ignore[attr-defined]
    sys.modules.update(
        {
            "panasa_providers_postgres": package,
            "panasa_providers_postgres.connection": connection,
            "panasa_providers_postgres.settings": settings,
        }
    )
    try:
        spec = importlib.util.spec_from_file_location("_k2e2_trust_audit_export", source)
        assert spec and spec.loader
        module = importlib.util.module_from_spec(spec)
        sys.modules["_k2e2_trust_audit_export"] = module
        spec.loader.exec_module(module)
        return module
    finally:
        for name in ("connection", "settings"):
            sys.modules.pop(f"panasa_providers_postgres.{name}", None)
        sys.modules.pop("panasa_providers_postgres", None)
        sys.modules.update(saved)


class MemoryOutbox:
    """0025's rules in memory: pending in seq order; acknowledgement only with the exact digest,
    once; the reset waits for acknowledgement (``approvable``)."""

    def __init__(self, export: types.ModuleType, chain: list[tuple[int, str, str | None, str]]):
        self.rows = [
            export.OutboxRow(s, TENANT, ENV, "reset_requested", "tfr-1", b, p, d)
            for s, b, p, d in chain
        ]
        self.acked: dict[int, str] = {}
        self.fail_ack = False

    async def pending(self, limit: int = 500) -> list[Any]:
        return [r for r in self.rows if r.seq not in self.acked][:limit]

    async def acknowledge(self, seq: int, digest: str, receipt: str) -> bool:
        if self.fail_ack:
            raise ConnectionError("database unavailable")
        row = next(r for r in self.rows if r.seq == seq)
        if row.digest != digest:
            raise ValueError("digest mismatch")
        if seq in self.acked:
            return False
        self.acked[seq] = receipt
        return True

    def approvable(self) -> bool:
        return all(r.seq in self.acked for r in self.rows)


async def test_end_to_end_export_retry_recovery_and_verification(env: Env) -> None:
    export = load_exporter()
    chain = rows(4)
    outbox = MemoryOutbox(export, chain)
    store = S3ObjectLockAuditStore(env.s3, env.destination)
    store.preflight()

    outbox.fail_ack = True  # the exporter dies after writing seq 1, before acknowledging
    first = await export.TrustAuditExporter(outbox, store).run_once()
    assert first.alert == "acknowledgement_failed" and not outbox.approvable()  # fail closed

    outbox.fail_ack = False
    sleeps: list[float] = []

    async def sleep(seconds: float) -> None:
        sleeps.append(seconds)

    report = await export.drain(export.TrustAuditExporter(outbox, store), sleep=sleep)
    assert report.alert is None and outbox.approvable()
    assert report.acknowledged_existing == [1] and report.delivered == [2, 3, 4]  # no duplicate
    assert all(r.startswith("s3:") for r in outbox.acked.values())
    verified = TrustAuditVerifier(env.s3, env.destination).verify(
        TENANT, ENV, [(s, d) for s, _, _, d in chain]
    )
    assert verified.ok and verified.objects == 4


async def test_end_to_end_conflict_and_misconfiguration_stop_without_acknowledging(
    env: Env, settings: Any
) -> None:
    export = load_exporter()
    chain = rows(2)
    seq, _, _, digest = chain[0]
    env.s3.put_object(  # something else already sits under the first key
        Bucket=BUCKET,
        Key=key(seq, digest),
        Body=b"{}",
        ServerSideEncryption="aws:kms",
        SSEKMSKeyId=env.kms_key,
        ObjectLockMode="COMPLIANCE",
        ObjectLockRetainUntilDate=RETAIN,
        ChecksumAlgorithm="SHA256",
    )
    outbox = MemoryOutbox(export, chain)
    report = await export.drain(
        export.TrustAuditExporter(outbox, S3ObjectLockAuditStore(env.s3, env.destination))
    )
    assert report.alert == "destination_conflict" and outbox.acked == {}

    other_key = _sdk.client("kms", settings).create_key()["KeyMetadata"]["Arn"]
    wrong = S3ObjectLockAuditStore(env.s3, AuditDestination(BUCKET, LOGGING, WORKLOAD, other_key))
    report = await export.TrustAuditExporter(
        MemoryOutbox(export, rows(1, "tenant-c")), wrong
    ).run_once()
    assert report.alert == "destination_misconfigured" and report.delivered == []


async def test_end_to_end_destination_outage_is_retried_then_recovers(env: Env) -> None:
    export = load_exporter()
    chain = rows(2)
    outbox = MemoryOutbox(export, chain)

    class Outage:
        """The real store behind a destination that fails twice."""

        def __init__(self) -> None:
            self.inner = S3ObjectLockAuditStore(env.s3, env.destination)
            self.failures = 2

        def head(self, k: str) -> Any:
            if self.failures:
                self.failures -= 1
                raise AuditDestinationError("ServiceUnavailable")
            return self.inner.head(k)

        def put(self, *a: Any, **kw: Any) -> Any:
            return self.inner.put(*a, **kw)

    sleeps: list[float] = []

    async def sleep(seconds: float) -> None:
        sleeps.append(seconds)

    report = await export.drain(
        export.TrustAuditExporter(outbox, Outage()), sleep=sleep, initial_backoff=1
    )
    assert sleeps == [1, 2] and report.alert is None and outbox.approvable()


# --- K2E2-N2: the migration role has no part in the external evidence ----------------------------


def test_custody_separates_the_migration_role_from_audit_custody(env: Env) -> None:
    exporter = f"arn:aws:iam::{WORKLOAD}:role/panasa-trust-audit-exporter"
    verifier = f"arn:aws:iam::{LOGGING}:role/panasa-trust-audit-verifier"
    migration = f"arn:aws:iam::{WORKLOAD}:role/panasa-db-migration"
    ok = custody_findings(
        env.destination,
        exporter_role_arn=exporter,
        verifier_role_arn=verifier,
        migration_role_arn=migration,
    )
    assert ok == []
    bad = custody_findings(
        env.destination,
        exporter_role_arn=migration,
        verifier_role_arn=f"arn:aws:iam::{WORKLOAD}:role/verifier",
        migration_role_arn=migration,
    )
    assert {"migration_role_is_audit_principal", "verifier_not_in_logging_account"} <= set(bad)
    assert "migration_role_in_logging_account" in custody_findings(
        env.destination,
        exporter_role_arn=exporter,
        verifier_role_arn=verifier,
        migration_role_arn=f"arn:aws:iam::{LOGGING}:role/panasa-db-migration",
    )


def test_the_bucket_policy_denies_the_migration_role_everything(env: Env) -> None:
    migration = f"arn:aws:iam::{WORKLOAD}:role/panasa-db-migration"
    exporter = f"arn:aws:iam::{WORKLOAD}:role/panasa-trust-audit-exporter"
    [deny] = [
        st
        for st in iam_policies(env.destination, exporter, migration_role_arn=migration)["bucket"][
            "Statement"
        ]
        if st["Sid"] == "MigrationRoleNoAccess"
    ]
    assert deny["Effect"] == "Deny" and deny["Action"] == "s3:*"
    assert deny["Condition"]["ArnEquals"]["aws:PrincipalArn"] == migration
    assert not any(
        st["Sid"] == "MigrationRoleNoAccess"
        for st in iam_policies(env.destination, exporter)["bucket"]["Statement"]
    )


# --- scheduled verification: alert delivery and recovery -----------------------------------------


def alert_channel(settings: Any) -> tuple[Any, str, Any, str]:
    sns, sqs = _sdk.client("sns", settings), _sdk.client("sqs", settings)
    topic = sns.create_topic(Name="panasa-trust-audit-alerts")["TopicArn"]
    queue = sqs.create_queue(QueueName="security-operations")["QueueUrl"]
    arn = sqs.get_queue_attributes(QueueUrl=queue, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]
    # As on real AWS, the queue must allow the topic to deliver (moto does not require it).
    policy = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "sns.amazonaws.com"},
                "Action": "sqs:SendMessage",
                "Resource": arn,
                "Condition": {"ArnEquals": {"aws:SourceArn": topic}},
            }
        ],
    }
    import json as _json

    sqs.set_queue_attributes(QueueUrl=queue, Attributes={"Policy": _json.dumps(policy)})
    sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=arn)
    return sns, topic, sqs, queue


def received(sqs: Any, queue: str) -> list[dict[str, Any]]:
    import json as _json

    messages: list[dict[str, Any]] = []
    for _ in range(5):  # delivery is asynchronous on real AWS and on the emulator
        messages = sqs.receive_message(
            QueueUrl=queue, MaxNumberOfMessages=10, WaitTimeSeconds=2
        ).get("Messages", [])
        if messages:
            break
    for m in messages:
        sqs.delete_message(QueueUrl=queue, ReceiptHandle=m["ReceiptHandle"])
    return [_json.loads(_json.loads(m["Body"])["Message"]) for m in messages]


def test_a_failing_chain_alerts_and_its_recovery_is_announced(env: Env, settings: Any) -> None:
    sns, topic, sqs, queue = alert_channel(settings)
    store = S3ObjectLockAuditStore(env.s3, env.destination)
    chain = rows(3)
    put_all(store, chain[:2])  # seq 3 acknowledged by the database but not delivered
    acked = {(TENANT, ENV): [(s, d) for s, _, _, d in chain]}
    schedule = ScheduledVerification(TrustAuditVerifier(env.s3, env.destination), sns, topic)

    [alert] = schedule.run(acked)
    assert alert["status"] == "failed" and {"code": "missing", "seq": 3} in [
        {"code": f["code"], "seq": f["seq"]} for f in alert["findings"]
    ]
    [delivered] = received(sqs, queue)
    assert delivered == alert
    assert "body" not in json_text(delivered) and "reset_requested" not in json_text(delivered)

    assert schedule.run(acked)[0]["status"] == "failed"  # still failing: alerted again
    received(sqs, queue)
    put_all(store, chain[2:])  # the record is restored by a re-export
    [notice] = schedule.run(acked)
    assert notice["status"] == "recovered" and received(sqs, queue) == [notice]
    assert schedule.run(acked) == [] and schedule.failing == set()  # quiet when healthy


def test_an_undeliverable_alert_is_an_error_not_silence(env: Env) -> None:
    class Down:
        def publish(self, **_: Any) -> None:
            raise RuntimeError("sns unavailable")

    store = S3ObjectLockAuditStore(env.s3, env.destination)
    chain = rows(2)
    put_all(store, chain[:1])
    schedule = ScheduledVerification(TrustAuditVerifier(env.s3, env.destination), Down(), "arn")
    with pytest.raises(AuditDestinationError, match="alert_delivery_failed"):
        schedule.run({(TENANT, ENV): [(s, d) for s, _, _, d in chain]})
    assert schedule.failing == set()  # not recorded as alerted: the next run alerts again


def json_text(value: Any) -> str:
    import json as _json

    return _json.dumps(value)
