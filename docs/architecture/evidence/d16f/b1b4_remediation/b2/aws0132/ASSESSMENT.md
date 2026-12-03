# AWS-0132 — artifact bucket "does not encrypt data with a customer managed key" (B2)

**Finding:** Trivy `AWS-0132` (HIGH), "S3 encryption should use Customer Managed Keys", at
`deploy/aws/modules/artifact_store/main.tf:196` (`aws_s3_bucket_server_side_encryption_configuration.artifacts`).

**Classification: technically accurate, mitigated by design. Not a vulnerability under the
modelled IAM semantics. Real-AWS confirmation is still pending.** No ignore rule was added and the
encryption architecture is unchanged.

## Why the scanner reports it

The bucket default is `sse_algorithm = "aws:kms"` with **no** `kms_master_key_id`. If a write did not
name a key, S3 would encrypt it with the AWS-managed `aws/s3` key. That is what the rule checks.

The design deliberately uses no single bucket-wide key. Each tenant has its own customer-managed key
(D-R3-3), and the bucket policy decides which key is acceptable for each tenant prefix. A scanner
that reads only the encryption configuration cannot see this.

## What actually enforces per-tenant encryption

| Requirement (AR-02) | Control | Evidence |
|---|---|---|
| Each artifact is encrypted with its authorised tenant key | Bucket policy `TenantKeyOnly<Tenant>`: denies `s3:PutObject` under `tenants/<t>/*` unless `s3:x-amz-server-side-encryption-aws-kms-key-id` equals tenant `t`'s key ARN. The publisher (`artifact_store.py:210-217`) always sends `ServerSideEncryption=aws:kms`, `SSEKMSKeyId=<tenant key ARN>`, the tenant encryption context and `IfNoneMatch=*`. On every read it re-verifies that the object's key is the tenant's key (`:255-258`). | P1, P2 allowed; tftest `each_tenant_prefix_is_bound_to_exactly_its_own_key` |
| Missing or incorrect encryption is rejected | Same statement. The negated operator is **true when the header is absent**, so a missing key header is denied, as are no encryption headers, another tenant's key, or the key named by alias/ID instead of ARN (fail-closed). | N1–N4, N3b |
| Cross-tenant key use is denied | KMS key policies: `GenerateDataKey`/`Decrypt` only via S3 (`kms:ViaService`), only with `kms:EncryptionContext:panasa-tenant = <t>`, only for the publisher and **that** tenant's runtime role (root-delegated, so the task policy must also name that key). The runtime task policy names only its own key and its own prefix. | N6, N13, N14; tftest `tenant_keys_are_usable_only_with_their_own_tenant_context_and_principals` |
| Multipart upload cannot bypass | All multipart calls are authorised as `s3:PutObject`. `UploadPart` carries neither the SSE key header nor `If-None-Match`, so `WriteOnce` and `TenantKeyOnly` deny it. `CompleteMultipartUpload` lacks the SSE key header, so it is denied. **Multipart upload is therefore impossible on this bucket**, not merely constrained. The publisher uses single `PutObject` only. | N7–N7c |
| Copy cannot bypass | `CopyObject` is authorised as `s3:PutObject` on the destination. Without a key header (where the bucket default would apply), or while keeping the source's other-tenant key, it is denied. | N8, N9 |
| Bucket default cannot weaken tenant controls | The default applies only when a PUT names no key, which `TenantKeyOnly` denies under every tenant prefix. `WritesOnlyUnderTenantPrefixes` denies every PUT elsewhere. `PutEncryptionConfiguration` is denied to everyone but break-glass (`ProtectRetention`). | N1, N5, N16, N19; tftest `neither_the_factory_nor_a_runtime_can_weaken_encryption_or_policies` |
| Runtime and Factory identities cannot modify the policies | `ProtectRetention` denies `PutBucketPolicy`/`DeleteBucketPolicy`/`PutEncryptionConfiguration`/versioning/lock changes to all but break-glass. Neither task policy allows any IAM action, KMS policy action or bucket-configuration action. `kms:PutKeyPolicy` is granted only by the `Administration` statement to `key_admin_role_arns`. | N16–N19; evaluator footer; tftest assertion 3 of run 3 |

## Test evidence (local, mocked; nothing applied to AWS)

- **New mocked Terraform test** `deploy/aws/modules/artifact_store/tests/tenant_key_enforcement.tftest.hcl`.
  The existing test mocks every tenant key with the same ARN; this one gives each tenant a distinct
  ARN, so key confusion is detectable. It has 3 runs and 9 assertions; all pass
  (`tenant_key_enforcement_tftest_verbose.txt`).
- **Negative controls for the tftest** (mutated copies of `main.tf` outside the repository;
  `tftest_negative_controls.txt`). Each mutation makes the intended run fail:

| Mutation | Result |
|---|---|
| every prefix bound to the first tenant's key | 2 runs fail |
| writes allowed outside the tenant prefixes | 1 run fails |
| encryption configuration no longer protected | 1 run fails |
| runtime key grant bound to the wrong tenant context | 1 run fails |
- **Request-level evaluation** `evaluate_policies.py` over the rendered policies from that test run:
  **26/26 scenarios as expected**, 3 positive and 23 negative (`evaluation_results.txt`). The same
  evaluator on the cross-tenant-key mutation reports 2 unexpected results, N3b and P2
  (`negative_control_cross_tenant_key.txt`), so it discriminates.
- **Limitation:** the evaluator models AWS's *documented* evaluation semantics for the operators these
  policies use. It is not AWS. Two behaviours must be confirmed in the real-AWS acceptance (D16F
  report §12 item 5):
  - **KMS encryption context with S3 Bucket Keys.** `bucket_key_enabled = true` may change the
    context S3 sends to KMS. If the `panasa-tenant` pair is not present, the key policies deny every
    `GenerateDataKey`/`Decrypt`. That fails **closed** (publishing stops working); it never weakens
    isolation.
  - **The exact value S3 places in `s3:x-amz-server-side-encryption-aws-kms-key-id`** (ARN as sent).
    A mismatch also fails closed.
  - The AWS emulator is not claimed to enforce bucket or key policies.

## Options for the finding (none applied)

1. **Accept as mitigated (recommended), with this assessment as the justification.** Record it as an
   assessed finding in the Checkov/Trivy register. This is not a scanner ignore rule; the finding
   stays visible in every scan.
2. **Defence-in-depth Terraform change (requires approval as a Terraform security change).** Set the
   bucket default `kms_master_key_id` to a dedicated "default-sink" customer-managed key whose key
   policy grants no data-key use to anyone. Any write that ever relied on the default would then also
   fail at KMS, independently of the bucket policy, and AWS-0132 would be satisfied legitimately.
   Cost: one extra KMS key per environment.
   - It does not change the per-tenant architecture.
   - The publisher's preflight (`encryption_not_kms`) already accepts this.
   - The tftest above would gain one assertion.
