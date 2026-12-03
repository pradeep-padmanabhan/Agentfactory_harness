"""WORM audit bucket (B2, AR-20261203-RELEASE-SECURITY-02): request-level evaluation of the
rendered bucket policy from tests/worm_controls.tftest.hcl (MOCKED provider).

Adversarial model (worst case for each side):
* WORKLOAD-account principals (111111111111) are untrusted: assume their own account grants them
  anything. Cross-account S3 access then still needs an Allow in this bucket policy and no Deny.
* LOGGING-account principals (222222222222) are assumed to hold ADMINISTRATOR identity policies
  (e.g. this stack's deploy role). Only the bucket policy's Deny statements protect.
Uses the evaluator of ../aws0132/evaluate_policies.py (documented IAM semantics, not AWS).
Object Lock COMPLIANCE itself (no one, including root, can shorten retention or delete a locked
version) is enforced by S3 independently of any policy and is noted, not modelled.

    python -I evaluate_worm_policy.py VERBOSE_OUTPUT
"""

import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "aws0132"))
from evaluate_policies import hcl_to_python, statement_matches  # noqa: E402

WORKLOAD, LOGGING = "111111111111", "222222222222"


def bucket_policy(verbose: str) -> dict:
    text = re.sub(r"\x1b\[[0-9;]*m", "", verbose)
    i = text.index('resource "aws_s3_bucket_policy" "audit"')
    j = text.index("jsonencode(", i) + len("jsonencode(")
    depth, k = 0, j
    while True:
        c = text[k]
        if c == "(":
            depth += 1
        elif c == ")":
            if depth == 0:
                break
            depth -= 1
        k += 1
    return hcl_to_python(text[j:k])


def decide(policy: dict, principal: str, action: str, resource: str, ctx: dict) -> tuple[str, str]:
    ctx = {"aws:PrincipalArn": principal, **ctx}
    account = principal.split(":")[4]
    for s in policy["Statement"]:
        if s["Effect"] == "Deny" and statement_matches(s, action, resource, principal, LOGGING, ctx):
            return "DENY", f"bucket policy {s['Sid']}"
    if account == LOGGING:
        return "ALLOW", "same-account principal with (assumed) admin identity policy, no Deny"
    for s in policy["Statement"]:
        if s["Effect"] == "Allow" and principal in (s["Principal"]["AWS"] if isinstance(s["Principal"]["AWS"], list) else [s["Principal"]["AWS"]]) and statement_matches(s, action, resource, principal, LOGGING, ctx):
            return "ALLOW", f"cross-account, bucket policy {s['Sid']}"
    return "DENY", "cross-account without a bucket-policy Allow"


def main(path: str) -> int:
    policy = bucket_policy(Path(path).read_text(encoding="utf-8"))
    bucket = "arn:aws:s3:::panasa-nonprod-trust-audit-222222222222"
    key = "arn:aws:kms:eu-west-2:222222222222:key/cccccccc-0000-0000-0000-00000000000c"
    exporter = f"arn:aws:iam::{WORKLOAD}:role/panasa-nonprod-trust-audit-exporter-task"
    tenant_a = f"arn:aws:iam::{WORKLOAD}:role/panasa-nonprod-evidence-exporter-synthetic-a"
    tenant_b_guess = f"arn:aws:iam::{WORKLOAD}:role/panasa-nonprod-evidence-exporter-synthetic-b"
    other_workload = f"arn:aws:iam::{WORKLOAD}:role/panasa-nonprod-control-plane-task"
    migration = f"arn:aws:iam::{WORKLOAD}:role/panasa-nonprod-db-migration-task"
    deploy = f"arn:aws:iam::{LOGGING}:role/panasa-logging-deploy"
    verifier = f"arn:aws:iam::{LOGGING}:role/panasa-nonprod-trust-audit-verifier"
    admin = f"arn:aws:iam::{LOGGING}:role/panasa-logging-retention-admin"
    tls = {"aws:SecureTransport": "true"}
    put = {**tls, "s3:if-none-match": "*", "s3:x-amz-server-side-encryption": "aws:kms", "s3:x-amz-server-side-encryption-aws-kms-key-id": key}
    ev = f"{bucket}/panasa-trust-audit/2026/12/03/record.json"
    a_stream = f"{bucket}/panasa-trust-audit/synthetic-a/run-audit.0001.json"
    b_stream = f"{bucket}/panasa-trust-audit/synthetic-b/run-audit.0001.json"
    scenarios = [
        ("P1 trust-audit exporter writes evidence (audit key, write-once, TLS)", exporter, "s3:PutObject", ev, put, "ALLOW"),
        ("P2 tenant A exporter writes its own run-audit stream", tenant_a, "s3:PutObject", a_stream, put, "ALLOW"),
        ("P3 verifier reads evidence over TLS", verifier, "s3:GetObject", ev, tls, "ALLOW"),
        ("P4 retention-admin (break-glass) changes the bucket policy [by design]", admin, "s3:PutBucketPolicy", bucket, tls, "ALLOW"),
        ("N1 exporter PUT without the key header (bucket default)", exporter, "s3:PutObject", ev, {k: v for k, v in put.items() if not k.endswith("key-id")}, "DENY"),
        ("N2 exporter PUT with another key", exporter, "s3:PutObject", ev, {**put, "s3:x-amz-server-side-encryption-aws-kms-key-id": key.replace("cccc", "dddd")}, "DENY"),
        ("N3 exporter overwrite (no If-None-Match)", exporter, "s3:PutObject", ev, {k: v for k, v in put.items() if k != "s3:if-none-match"}, "DENY"),
        ("N4 exporter deletes an evidence version", exporter, "s3:DeleteObjectVersion", ev, tls, "DENY"),
        ("N5 exporter bypasses governance retention", exporter, "s3:BypassGovernanceRetention", ev, tls, "DENY"),
        ("N6 tenant A exporter writes tenant B's stream", tenant_a, "s3:PutObject", b_stream, put, "DENY"),
        ("N7 tenant A exporter writes outside its run-audit stream", tenant_a, "s3:PutObject", ev, put, "DENY"),
        ("N8 unlisted workload role claiming tenant B (no exporter configured)", tenant_b_guess, "s3:PutObject", b_stream, put, "DENY"),
        ("N9 other workload role (Factory) reads evidence", other_workload, "s3:GetObject", ev, tls, "DENY"),
        ("N10 other workload role writes evidence", other_workload, "s3:PutObject", ev, put, "DENY"),
        ("N11 migration role reads anything", migration, "s3:GetObject", ev, tls, "DENY"),
        ("N12 logging deploy role (admin) PutBucketPolicy", deploy, "s3:PutBucketPolicy", bucket, tls, "DENY"),
        ("N13 logging deploy role DeleteBucketPolicy", deploy, "s3:DeleteBucketPolicy", bucket, tls, "DENY"),
        ("N14 logging deploy role PutBucketObjectLockConfiguration", deploy, "s3:PutBucketObjectLockConfiguration", bucket, tls, "DENY"),
        ("N15 logging deploy role PutBucketVersioning (suspend)", deploy, "s3:PutBucketVersioning", bucket, tls, "DENY"),
        ("N16 logging deploy role PutEncryptionConfiguration", deploy, "s3:PutEncryptionConfiguration", bucket, tls, "DENY"),
        ("N17 logging deploy role PutLifecycleConfiguration (expire evidence)", deploy, "s3:PutLifecycleConfiguration", bucket, tls, "DENY"),
        ("N18 logging deploy role DeleteObjectVersion", deploy, "s3:DeleteObjectVersion", ev, tls, "DENY"),
        ("N19 logging deploy role PutObjectLegalHold", deploy, "s3:PutObjectLegalHold", ev, tls, "DENY"),
        ("N20 logging-account principal writes evidence (single writer)", deploy, "s3:PutObject", ev, put, "DENY"),
        ("N21 verifier reads over plain HTTP", verifier, "s3:GetObject", ev, {"aws:SecureTransport": "false"}, "DENY"),
    ]
    bad = 0
    for name, who, action, res, ctx, expect in scenarios:
        got, why = decide(policy, who, action, res, ctx)
        bad += got != expect
        print(f"{got:6} {expect:8} {'OK ' if got == expect else 'BAD'} {name}  [{why}]")
    print("NOTE   exporter s3:PutObjectRetention is allowed (it sets retention); shortening a COMPLIANCE "
          "retention or deleting a locked version is refused by S3 Object Lock for every principal.")
    print(f"\n{len(scenarios) - bad}/{len(scenarios)} scenarios as expected")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
