"""K2E2-F3a ACCEPTANCE TESTS against REAL AWS: the customer's Object Lock audit destination.

SKIPPED unless ``PANASA_F3A_LIVE_CONFIG`` names a configuration file. They never run in the
local gate, and they have NOT been run: only a report from these tests, run by or with the
customer in its NON-PRODUCTION logging and workload accounts after separate approval
(acceptance package 3), can close K2E2-F3a. Every object they write is under the configured
acceptance tenant prefix and is retained (compliance mode cannot be undone): use a short,
approved retention on the non-production bucket.

Configuration (JSON; profiles are the customer's own credential profiles):

    {
      "region": "eu-west-2",
      "bucket": "...", "logging_account_id": "...", "workload_account_id": "...",
      "kms_key_arn": "arn:aws:kms:...:<logging>:key/...",
      "other_kms_key_arn": "arn:aws:kms:...:key/...",        # any key that is NOT allowed
      "exporter_role_arn": "...", "verifier_role_arn": "...", "migration_role_arn": "...",
      "profiles": {"exporter": "...", "verifier": "...", "migration": "...",
                   "outsider": "...", "alert_reader": "..."},
      "alert_topic_arn": "...", "alert_queue_url": "...",   # SNS -> SQS subscription for the test
      "tenant": "acceptance-YYYYMMDD", "environment": "test", "retention_days": 1
    }

What they accept (each test is one acceptance criterion; the report lists PASS/FAIL by name):

1. Object Lock COMPLIANCE: preflight passes; objects are COMPLIANCE-locked with the requested
   retention; deleting a version, shortening retention and bypassing governance are refused,
   for every principal tried.
2. Cross-account bucket-owner enforcement: a request expecting the wrong owner is refused.
3. Customer KMS key permissions: a write with another key is refused; the verifier cannot
   write; the outsider cannot read; the migration role can do nothing on the bucket.
4. Object version integrity: a second write to an existing key is refused (adapter and bucket
   policy: ``RequireWriteOnce``, which also verifies the ``s3:if-none-match`` condition key).
5. Retention enforcement: retain-until on every object at least the requested date.
6. Scheduled verification: the read-only verifier role verifies the acceptance chain.
7. Alert delivery and recovery: a failing chain alerts through SNS to the customer's queue,
   and its recovery is announced.

The report (``f3a_live_report.json`` next to the configuration) holds names, ARNs, keys,
version ids and PASS/FAIL only, never object bodies."""

import json
import os
from collections.abc import Iterator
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
)

CONFIG = os.environ.get("PANASA_F3A_LIVE_CONFIG")
pytestmark = pytest.mark.skipif(
    not CONFIG, reason="F3a acceptance needs the customer accounts (PANASA_F3A_LIVE_CONFIG)"
)
RESULTS: dict[str, str] = {}
RUN = int(datetime.now(UTC).timestamp())  # each run is its own chain (own tenant prefix)


def _config() -> dict[str, Any]:
    assert CONFIG
    data: dict[str, Any] = json.loads(Path(CONFIG).read_text(encoding="utf-8"))
    return data


def _tenant() -> str:
    return f"{_config()['tenant']}-{RUN}"


def _client(service: str, profile: str) -> Any:
    config = _config()
    return _sdk.acceptance_client_for_profile(
        service, config["profiles"][profile], config["region"]
    )


def _destination() -> AuditDestination:
    c = _config()
    return AuditDestination(
        c["bucket"],
        c["logging_account_id"],
        c["workload_account_id"],
        c["kms_key_arn"],
        min_retention=timedelta(days=int(c.get("retention_days", 1))),
    )


def _denied(call: Any) -> bool:
    try:
        call()
    except Exception as exc:
        return _sdk.error_code(exc) in {
            "AccessDenied",
            "AccessDeniedException",
            "InvalidRequest",
            "PreconditionFailed",
            "403",
            "Forbidden",
        }
    return False


@pytest.fixture(scope="module", autouse=True)
def report() -> Iterator[None]:
    yield
    out = Path(CONFIG or ".").with_name("f3a_live_report.json")
    out.write_text(
        json.dumps(
            {"generated_at": datetime.now(UTC).isoformat(), "results": RESULTS},
            indent=2,
            sort_keys=True,
        ),
        encoding="utf-8",
    )


@pytest.fixture(scope="module")
def chain() -> list[tuple[str, int, str | None, str]]:
    """Writes a 3-record acceptance chain with the EXPORTER role; returns (key, seq, prev,
    digest)."""
    c = _config()
    store = S3ObjectLockAuditStore(_client("s3", "exporter"), _destination())
    base = RUN * 10  # 11 digits: fits the 12-digit key field
    retain = datetime.now(UTC) + timedelta(days=int(c.get("retention_days", 1)), hours=1)
    out: list[tuple[str, int, str | None, str]] = []
    prev: str | None = None
    for i in range(3):
        body = json.dumps({"action": "acceptance", "n": i}, sort_keys=True)
        digest = chain_digest(prev, body)
        seq = base + i
        key = f"panasa-trust-audit/{_tenant()}/{c['environment']}/{seq:012d}-{digest}.json"
        store.put(key, body.encode(), digest, retain, prev_digest=prev)
        out.append((key, seq, prev, digest))
        prev = digest
    return out


def record(name: str, passed: bool) -> None:
    RESULTS[name] = "PASS" if passed else "FAIL"
    assert passed, name


def test_01_custody_and_compliance_destination() -> None:
    c = _config()
    S3ObjectLockAuditStore(_client("s3", "exporter"), _destination()).preflight()
    record(
        "custody_separated",
        custody_findings(
            _destination(),
            exporter_role_arn=c["exporter_role_arn"],
            verifier_role_arn=c["verifier_role_arn"],
            migration_role_arn=c["migration_role_arn"],
        )
        == [],
    )


def test_02_objects_are_compliance_locked_and_undeletable(chain: list[Any]) -> None:
    c = _config()
    key = chain[0][0]
    s3 = _client("s3", "verifier")
    head = s3.head_object(Bucket=c["bucket"], Key=key, ExpectedBucketOwner=c["logging_account_id"])
    record("object_lock_compliance", head.get("ObjectLockMode") == "COMPLIANCE")
    version = head["VersionId"]
    earlier = datetime.now(UTC) + timedelta(minutes=5)
    for profile in ("exporter", "verifier", "outsider"):
        client = _client("s3", profile)
        record(
            f"delete_version_refused_{profile}",
            _denied(
                lambda cl=client: cl.delete_object(Bucket=c["bucket"], Key=key, VersionId=version)
            ),
        )
        record(
            f"shorten_retention_refused_{profile}",
            _denied(
                lambda cl=client: cl.put_object_retention(
                    Bucket=c["bucket"],
                    Key=key,
                    VersionId=version,
                    Retention={"Mode": "COMPLIANCE", "RetainUntilDate": earlier},
                    BypassGovernanceRetention=True,
                )
            ),
        )


def test_03_bucket_owner_is_enforced(chain: list[Any]) -> None:
    c = _config()
    s3 = _client("s3", "verifier")
    record(
        "expected_bucket_owner_enforced",
        _denied(
            lambda: s3.head_object(
                Bucket=c["bucket"], Key=chain[0][0], ExpectedBucketOwner=c["workload_account_id"]
            )
        ),
    )


def test_04_kms_and_principal_permissions(chain: list[Any]) -> None:
    c = _config()
    key = chain[0][0].replace(".json", "-x.json")
    exporter = _client("s3", "exporter")
    record(
        "other_kms_key_refused",
        _denied(
            lambda: exporter.put_object(
                Bucket=c["bucket"],
                Key=key,
                Body=b"{}",
                IfNoneMatch="*",
                ServerSideEncryption="aws:kms",
                SSEKMSKeyId=c["other_kms_key_arn"],
                ExpectedBucketOwner=c["logging_account_id"],
            )
        ),
    )
    verifier = _client("s3", "verifier")
    record(
        "verifier_cannot_write",
        _denied(
            lambda: verifier.put_object(
                Bucket=c["bucket"],
                Key=key,
                Body=b"{}",
                IfNoneMatch="*",
                ExpectedBucketOwner=c["logging_account_id"],
            )
        ),
    )
    outsider = _client("s3", "outsider")
    record(
        "outsider_cannot_read",
        _denied(lambda: outsider.get_object(Bucket=c["bucket"], Key=chain[0][0])),
    )
    migration = _client("s3", "migration")
    record(
        "migration_role_has_no_access",
        _denied(lambda: migration.get_object(Bucket=c["bucket"], Key=chain[0][0]))
        and _denied(lambda: migration.list_objects_v2(Bucket=c["bucket"], MaxKeys=1)),
    )


def test_05_versions_cannot_be_added(chain: list[Any]) -> None:
    c = _config()
    key, _, prev, digest = chain[1]
    store = S3ObjectLockAuditStore(_client("s3", "exporter"), _destination())
    try:
        store.put(key, b"{}", digest, datetime.now(UTC) + timedelta(days=2), prev_digest=prev)
        adapter_refused = False
    except (FileExistsError, AuditDestinationError):
        adapter_refused = True
    record("second_write_refused_by_adapter", adapter_refused)
    exporter = _client("s3", "exporter")
    record(
        "write_without_if_none_match_refused_by_bucket_policy",
        _denied(
            lambda: exporter.put_object(
                Bucket=c["bucket"],
                Key=key,
                Body=b"{}",
                ServerSideEncryption="aws:kms",
                SSEKMSKeyId=c["kms_key_arn"],
                ExpectedBucketOwner=c["logging_account_id"],
            )
        ),
    )
    versions = _client("s3", "verifier").list_object_versions(Bucket=c["bucket"], Prefix=key)
    record("single_version_per_key", len(versions.get("Versions", [])) == 1)


def test_06_retention_is_enforced(chain: list[Any]) -> None:
    c = _config()
    minimum = datetime.now(UTC) + timedelta(days=int(c.get("retention_days", 1)))
    s3 = _client("s3", "verifier")
    ok = True
    for key, *_ in chain:
        r = s3.get_object_retention(Bucket=c["bucket"], Key=key)["Retention"]
        ok = ok and r["Mode"] == "COMPLIANCE" and r["RetainUntilDate"] >= minimum
    record("retention_at_least_requested", ok)


def test_07_scheduled_verification_and_alerts(chain: list[Any]) -> None:
    c = _config()
    scope = (_tenant(), c["environment"])
    acknowledged = [(seq, digest) for _, seq, _, digest in chain]
    verifier = TrustAuditVerifier(_client("s3", "verifier"), _destination())
    record("verifier_role_verifies_chain", verifier.verify(*scope, acknowledged).ok)

    schedule = ScheduledVerification(verifier, _client("sns", "verifier"), c["alert_topic_arn"])
    phantom = [*acknowledged, (chain[-1][1] + 1, "0" * 64)]  # acknowledged, never delivered
    [alert] = schedule.run({scope: phantom})
    sqs = _client("sqs", "alert_reader")

    def drain() -> list[dict[str, Any]]:
        got = []
        for _ in range(10):
            msgs = sqs.receive_message(
                QueueUrl=c["alert_queue_url"], MaxNumberOfMessages=10, WaitTimeSeconds=5
            ).get("Messages", [])
            for m in msgs:
                sqs.delete_message(QueueUrl=c["alert_queue_url"], ReceiptHandle=m["ReceiptHandle"])
                got.append(json.loads(json.loads(m["Body"])["Message"]))
            if got:
                return got
        return got

    record("alert_delivered", alert["status"] == "failed" and alert in drain())
    [notice] = schedule.run({scope: acknowledged})
    record("recovery_announced", notice["status"] == "recovered" and notice in drain())
