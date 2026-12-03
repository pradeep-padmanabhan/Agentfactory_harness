# WORM audit bucket (`deploy/aws/modules/audit_bucket`) — scanner coverage and independent validation (B2)

Status: validated locally (mocked Terraform plus documented-semantics policy evaluation). One
scanner-integration correction and two hardening items are **proposed**. No Terraform
configuration was changed. Nothing was applied to AWS.

## 1. Why Checkov could not parse it

`lark.exceptions.UnexpectedToken … line 129, column 21`. `local.tenant_exporter_statements` builds
an object literal containing quoted strings **inside a `${…}` interpolation inside a string
template**. That is valid HCL (Terraform accepts it), but Checkov 3.2.469's python-hcl2/lark grammar
rejects it. Checkov then silently skips the **whole file**: 11 resources, including the most
security-critical bucket, got no Checkov coverage.

## 2. Scanner coverage today

- **Trivy (HCL-native parser) does evaluate the module.** Scanning it alone with passed checks
  included (`trivy_audit_bucket.json`, same pinned image and checks bundle, offline) gives 63 PASS,
  including:
  - AWS-0132 CMK;
  - AWS-0086/0087/0091/0093 public access;
  - AWS-0090 versioning;
  - AWS-0065 key rotation;
  - AWS-0095/0136 SNS encrypted with a CMK.

  It gives 1 FAIL: **AWS-0089 S3 bucket logging (LOW)**. The repository-wide scan hides that LOW
  result because `trivy.yaml` reports HIGH/CRITICAL only. The module is not a Trivy blind spot.
- **Checkov:** blind spot until the correction in §3.

## 3. Proposed scanner-integration correction (Terraform refactor; needs approval)

This is a minimal, behaviour-preserving refactor of `main.tf:124-132`. The statement objects are
built as an ordinary HCL list (`local.tenant_exporter_policy_statements`), and the template string
only encodes them:

```hcl
tenant_exporter_policy_statements = [for e in local.tenant_exporters : { Sid = e.sid, Effect = "Allow", Principal = { AWS = e.arn }, Action = [...], Resource = [...] }]
tenant_exporter_statements        = join("", [for s in local.tenant_exporter_policy_statements : "${jsonencode(s)},\n    "])
```

Validated on a copy outside the repository (`E:\panasa-b1b4\wormfix`):
- **Same output.** `jsonencode` gets the same object, so the bytes are identical by construction.
  Comparing the rendered policies of all 4 policy-producing test runs, the only differences are the
  provider mock's random values (mock KMS ARN, region), which differ between any two runs.
- **All 8 existing module tests pass.**
- **Checkov parses it:** 0 parsing errors, 11 resources, 23 passed, 4 failed (`checkov_wormfix.json`).
  These are exactly the classes the register predicted, and the same ones as on the other buckets:

| Check | Finding | Assessment |
|---|---|---|
| CKV_AWS_18 | no access logging | genuine gap; same as Trivy AWS-0089. Proposal: server-access logging (or CloudTrail S3 data events) to a log bucket in the logging account. Register item C-28 class |
| CKV2_AWS_62 | no event notifications | design choice; the verifier reconciles on a schedule. Optional |
| CKV2_AWS_61 | no lifecycle rule | **intentional**: a lifecycle rule could expire evidence. `PutLifecycleConfiguration` is denied to all but break-glass. Retention is Object Lock COMPLIANCE |
| CKV_AWS_144 | no cross-region replication | needs an architecture decision (register C-36: evidence residency and DR) |

No ignore rule or skip comment is proposed for any of them.

## 4. Independent validation

**New mocked test** `tests/worm_controls.tftest.hcl` (3 runs, 16 assertions; distinct audit-key ARN):
all pass (`worm_controls_verbose.txt`).

**Negative controls** (`tftest_negative_controls.txt`): five mutated copies, each caught by the new
test and **missed by the 8 existing tests**:
- versioning suspended;
- `DeleteObjectVersion` no longer denied;
- default key set to AWS-managed;
- verifier given `s3:PutObject`;
- retention exemption moved to the exporter.

**Request-level evaluation** (`evaluate_worm_policy.py`, adversarial model): **25/25 as expected**
(`evaluation_results.txt`), 4 positive and 21 negative.

| Property (AR-02) | Result |
|---|---|
| Object Lock enabled; never force-destroyed | existing test + Trivy |
| Versioning | tftest run 1; mutation caught |
| COMPLIANCE retention | existing test (mode, days). S3 enforces it for every principal, root included (not modelled) |
| Encryption | default = the logging-account audit key (tftest), rotation on. Every evidence PUT must name that key (N1, N2) |
| Bucket policy | single writer (N10, N20); write-once (N3); TLS (N21); per-tenant stream confinement (N6–N8) |
| Key policy | data-key grants bound to S3/SNS in-region; key admins cannot decrypt; migration role denied `kms:*`; tenant exporters bound to this bucket's ARN context |
| Public access | all four blocks; `BucketOwnerEnforced` |
| Evidence-writer permissions | exporters write and read back only their prefix or stream; no delete, bypass, legal hold or configuration action (N4, N5) |
| Delete / retention-modification restrictions | denied to everyone but the retention-admin role, **including an administrator-level deploy role in the logging account** (N12–N19) |
| Workload vs security account separation | `check "separate_accounts"` (existing test); no workload principal other than the named exporters gets any Allow (N9–N11); key administration stays in the logging account |

**Limitations:** the evaluator models documented IAM semantics, not AWS. Real-AWS acceptance (D16F
report §12 item 5) stays open.

## 5. Findings from the validation (proposals; Terraform security changes need approval)

1. **The per-object lock mode is not enforced by policy.** The exporter code always writes
   `ObjectLockMode=COMPLIANCE` with a retain-until of at least one day (`trust_audit_s3.py`). The
   bucket policy, however, lets an exporter write an object with an explicit **GOVERNANCE** mode or
   a shorter date, because it holds `s3:PutObjectRetention`. Such objects would still be undeletable
   by anyone except the break-glass role, but the break-glass role could then delete them.
   *Proposal:* add a Deny on `s3:PutObject`/`s3:PutObjectRetention` under the evidence prefix when
   `s3:object-lock-mode` is not `COMPLIANCE` (and, optionally, when
   `s3:object-lock-remaining-retention-days` is below the minimum).
2. **Key deletion would make evidence unreadable.** `key_admin_role_arns` may
   `kms:ScheduleKeyDeletion`/`kms:DisableKey`/`kms:PutKeyPolicy` on the audit key. Object Lock keeps
   the bytes, but without the key they become unreadable after the 30-day window. No alarm for
   these events was found in `modules/evidence_monitoring`. *Proposal:* restrict those three actions
   to the retention-admin role with an explicit key-policy Deny for everyone else, and add an
   EventBridge/CloudTrail alarm on any of them. An architecture decision is needed on who may hold
   key administration for evidence keys.
3. **Break-glass can remove every protection** (P4: `PutBucketPolicy`). This is the documented
   design (D16E G6). It is noted so the review confirms the break-glass custody procedure, which is
   outside this module.
