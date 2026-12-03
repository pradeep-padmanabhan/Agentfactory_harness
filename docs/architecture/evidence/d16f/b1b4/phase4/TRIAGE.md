# Phase 4 triage — IaC and dependency scanning (2026-12-03)

All runs offline (`--network none`) on the clean clone of `1b87334`, with the tools and databases
fetched in phase 2. Raw reports are in this directory. No suppression, skip, baseline or
exception was added to the repository.

## checkov 3.2.469 (`-d deploy/aws --framework terraform --compact --skip-download`, no API key)

Installed offline from `../checkov_requirements.lock` with `--require-hashes` (install exit 0).
Result: **438 passed, 39 failed, 0 skipped, 1 parsing error**, 209 resources. First local
checkov run: there is no earlier local baseline (CI's checkov step has never run; N-5 inactive).

| Check | Count | Triage |
|---|---|---|
| CKV_AWS_338 log retention ≥ 1 year | 5 | configuration choice (non-prod retention); review before production |
| CKV2_AWS_34 SSM parameter encrypted | 5 | review: confirm the parameters hold no secrets (secrets are in Secrets Manager by design) |
| CKV2_AWS_57 Secrets Manager rotation | 5 | open: rotation not configured in IaC |
| CKV2_AWS_62 S3 event notifications | 4 | hardening, optional |
| CKV_AWS_18 S3 access logging | 4 | hardening; review per bucket |
| CKV_AWS_144 S3 cross-region replication | 4 | availability choice, not security; non-prod |
| CKV2_AWS_61 S3 lifecycle | 3 | review per bucket (WORM buckets use retention instead) |
| CKV2_AWS_5 SG attached | 2 | likely module-isolation false positive (SG attached in the calling module) |
| RDS: CKV_AWS_161 IAM auth, _118 enhanced monitoring, _157 Multi-AZ, _226 minor upgrades | 1 each | non-prod sizing choices except IAM auth (open: design uses password auth via Secrets Manager) |
| CKV_AWS_91 ALB access logging, CKV2_AWS_31 WAF logging, CKV2_AWS_76 WAF AMR Log4j | 1 each | open: logging gaps on ingress; Log4j rule not relevant to a Python stack but cheap to add |

None of these was assessed as a critical exploit path, but **no finding is waived**: they are open
for B2 review. They are not part of the container gate.

**Coverage gap (important):** checkov **could not parse** `deploy/aws/modules/audit_bucket/main.tf`
(lark `UnexpectedToken 's3'` at line 129: a `jsonencode({...})` object inside a `"${...}"`
template in a `for` expression, valid HCL that `terraform validate` accepts but checkov's
python-hcl2 parser rejects). The WORM audit bucket module is therefore **not covered by checkov**.
Excerpt: `checkov_parse_error_excerpt.txt`. Not changed (would be a Terraform change).

## trivy config (Trivy 0.76.2, `trivy.yaml`, cached checks bundle `sha256:a169bfc4…7d`, `--skip-check-update`)

24 targets. **1 HIGH FAIL, 0 CRITICAL, 0 secrets.** All 7 Dockerfiles: 20 successes, 0 failures.

- `AWS-0132` (HIGH) `deploy/aws/modules/artifact_store/main.tf` lines 196–204: "Bucket does not
  encrypt data with a customer managed key." Triage: **design-explained, not a defect.** The
  bucket default is `aws:kms` without a single key on purpose: there is one customer-managed key
  per tenant (`aws_kms_key.tenant`), and the bucket policy denies any `PutObject` whose
  `s3:x-amz-server-side-encryption-aws-kms-key-id` is not that tenant's key (line ~269). The static
  rule cannot see per-object key enforcement. **CI impact:** `d16e-verify.yml` runs `trivy config`
  with `exit-code: 1`, so this finding would fail CI when N-5 is activated. No `trivy.yaml`
  ignore was added (that needs an approved decision: suppress with justification, or set a
  default tenant-agnostic CMK).
- `deploy/aws/modules/audit_bucket/main.tf` is listed as a target with no misconfiguration summary;
  whether Trivy evaluated its resources is **not confirmed** from the report.

## osv-scanner 2.7.1 (`scan source --offline`, 12 locks, offline PyPI DB `a83bd9d4…061e`)

Layout note: v2.7.1 reads the offline DB from `$OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY/osv-scalibr/<ecosystem>/all.zip`
(it reported "no offline version" for the older `osv-scanner/` layout); the same verified archive
was copied there (SHA-256 re-checked equal). "Loaded PyPI local db" confirmed; no network.

- 11 product locks: **0 findings.**
- `packages/rag-engine/evaluation/semantic/uv.lock` (evaluation only, not in any image):
  `filelock` 4.0.12 — 13 advisories (1 HIGH GHSA-v4x8-3wr5-3wq8 / CVE-2026-112940, 9 MODERATE,
  3 LOW), all fixed in 4.2.1; `setuptools` 84.0.0 — GHSA-xmj3-9gf7-h52w (LOW), fixed in 84.1.0.
  This is B3. **Not fixed:** R-D3 stopped (needs `download.pytorch.org`, phase 2).
- `legacy-reference/agent-factory-api/uv.lock` was not scanned (read-only legacy snapshot, not
  built into any image).

## Trivy fs (`--scanners vuln`, 12 locks)

Identical to 2026-11-27 (`../../release_readiness/scans/trivy_fs_dependencies.json`): the same 12
targets, 14 findings, all in the evaluation lock (same packages as osv-scanner). 11 product
locks: 0.
