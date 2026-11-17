# G4 / W10: private ClamAV signature mirror (finding F-C2-1)

**Date:** 2026-11-17. **Status:** PREPARED, NOT WIRED. The code exists and is tested only against in-process emulation (moto) and a local rehearsal (real `sigtool` from the pinned image, a local directory as the bucket). No bucket, role, schedule, topic or task exists. No AWS was contacted and no signatures were downloaded from the internet. Production deployment is **not authorized**.

**Builds on:** `docs/architecture/D16C2_SIGNATURE_MIRROR_DESIGN.md` (§2 topology, §3.1 integrity, §3.5 rollback, §7 option-A fetcher specification) and `D16E_PANASA_AWS_NONPROD_READINESS.md` (G4, W10, E-3). Deviations and contradictions are listed in §8.

**Code:** `packages/providers-aws/src/panasa_providers_aws/clamav_signatures.py`. **Tests:** `packages/providers-aws/tests/test_clamav_signatures.py` (32 tests). **Rehearsal:** `deploy/local/clamav_mirror/rehearsal.py`. **Evidence:** `g4_providers_aws_tests.txt`, `g4_local_rehearsal.json`, `g4_local_rehearsal_log.txt` (this directory).

## 1. Architecture

```text
            ┌──────────────── acquisition subnet (only egress in the scanning path) ────────────────┐
 ClamAV ───►│ signature-acquisition task (scheduled)                                                 │
 upstream   │  Fetcher (cvdupdate via CommandFetcher, or HttpsFetcher for an allowlisted private     │
 (allowlist)│  HTTPS mirror) → staging dir                                                           │
            │  verify: CVD header parse, body MD5, sigtool --info, sigtool --verify (.sign vs CA),   │
            │          daily ≤ 14 d old, versions ≥ last published manifest                          │
            │  publish: objects/sha256/<hex> (If-None-Match:*) → manifests/<seq>.json (signed, KMS)  │
            └──────────────────────────────────────────┬─────────────────────────────────────────────┘
                                                       │ s3:PutObject (write-once), kms:Sign
                                                       ▼
                         private bucket (versioned, Object Lock, SSE-KMS, no public access)
                                                       ▲ s3:GetObject / ListBucket via S3 gateway VPC endpoint
            ┌──────────────────────────────────────────┴─────────────────────────────────────────────┐
            │ scanner task (no egress)                                                               │
            │  init container + periodic sidecar: SignatureInstaller                                 │
            │   latest manifest → verify ECDSA signature with PINNED public key → sequence/version   │
            │   checks → freshness → download to .panasa-staging-* → size + sha256 → header vs       │
            │   manifest → sigtool --info/--verify again → hard-link backup → os.replace → state     │
            │   file → RELOAD hook                                                                   │
            │  clamd (shared volume /var/lib/clamav) ← ingestion workload only (F-C2-3)              │
            └────────────────────────────────────────────────────────────────────────────────────────┘
```

Bucket layout (prefix `clamav-signatures/`):

| Key | Content | Written |
|---|---|---|
| `objects/sha256/<hex>` | a CVD or `.cvd.sign` body, content-addressed | once (`If-None-Match: *`, `ChecksumSHA256`); an existing key is identical content by construction |
| `manifests/<sequence:012d>.json` | `{"manifest": {...}, "signature": {"algorithm": "ECDSA_P256_SHA256", "key_id", "value"}}` | once; the highest sequence is current; a lost race is `manifest_sequence_conflict` |

Each manifest entry: `name, file, sha256, size, cvd_version, build_time, functionality_level, md5, sign_file, sign_sha256, sign_size, acquired_at`, plus `sequence`, `published_at`, `publisher.image_digest`, the verification results and, for rollbacks only, `rollback {of_sequence, approval_ref, operator_ref, reason_code}`. The signature covers `"panasa-clamav-signature-manifest/v1\n" + sha256(canonical JSON)`, which keeps it under KMS's 4096-byte RAW limit. No secrets are stored anywhere.

## 2. Trust chain

1. **Upstream to acquisition.** Each CVD's own RSA header signature and MD5 are checked with `sigtool --info`. The 1.5.x detached `.cvd.sign` is checked with `sigtool --verify` against the ClamAV root CA shipped in the pinned image (`/etc/clamav/certs/clamav.crt`). Both run in the pinned `clamav/clamav:1.5.4@sha256:7054e3f3…` image with `--network none`. Python independently parses the header (9 fields, text time and unix time agree within 24 h) and recomputes the body MD5, so a truncated or partial download fails before `sigtool` runs.
2. **Acquisition to bucket.** The manifest is signed with the deployment's KMS `ECC_NIST_P256` key (`kms:Sign` held by the acquisition role only). Objects are content-addressed, write-once and Object-Locked.
3. **Bucket to scanner.** The scanner trusts nothing in the bucket. It verifies the manifest signature against a public key pinned in its task configuration (no KMS access), then every object's size and SHA-256, then that each CVD header matches the manifest (version, build time, MD5, sign-file name), then `sigtool` again locally. clamd verifies the CVDs a third time on load.
4. **Rollback protection.**
   - The publisher refuses any database version lower than the last published manifest (`version_regression`).
   - The installer refuses a lower version than what is installed unless the manifest is a signed `rollback` manifest, and refuses a manifest sequence lower than the last one it installed (`manifest_sequence_regression`).
5. **Freshness.** The existing policy: newest `daily` build ≤ 14 days (`MAX_SIGNATURE_AGE`). The limit is configurable *down* (for example the design's 24 h production target) and refused above 14 days. The policy is enforced at publish, at rollback and at install. A build time more than 24 h in the future is refused.

## 3. Failure behaviour

| Failure | Result |
|---|---|
| Fetch fails, partial download, bad MD5, bad header | `refused`; nothing published; alert |
| `sigtool` failure (tampered CVD or `.sign`, missing `.sign`) | `refused` (`cvd_signature_invalid` / `detached_signature_missing`); nothing published or installed |
| Stale set (> 14 d) | Never published. At install: refused, previous set kept, report `installed_set_fresh=false` plus an alert. Once the previous set also passes 14 days, `ClamdScanner` refuses uploads (`malware_signatures_stale`), by design |
| Bucket object altered or truncated | `sha256_mismatch` / `size_mismatch`; previous set intact |
| Manifest tampered or signed by an unknown key | `manifest_signature_invalid`. There is **no fallback** to an older manifest: the current set is kept and an alert is sent |
| Install interrupted (rename failure part-way) | Every replaced or removed file is restored from its hard-link backup; staging and backup directories are removed; `install_failed` |
| Reload fails after install | `installed` with `reason=reload_failed`; clamd `SelfCheck` picks the new files up |
| Alert publish fails | Ignored; it never changes the outcome |

Every run returns a sanitised `RunReport` (`schema panasa.clamav-signatures.run-report/v1`): role, status, reason code, sequences, per-database version, build time, sha256 and size, rollback approval refs, and installed-set freshness. It contains no bucket name, account, paths or file contents. Persist it to CloudWatch Logs as audit evidence. Non-OK reports, and installs that leave a stale set, go to the `AlertSink` (`SnsAlertSink`).

## 4. Rollback and recovery

- **Signature rollback (bad upstream daily, false-positive storm).** Run `SignatureAcquisition.rollback(target_sequence, approval_ref=..., operator_ref=..., reason_code=...)` as an operator, using the acquisition role (an ECS run-task override, not on the schedule).
  - It refuses without all three refs.
  - The target set is re-downloaded, re-verified (digests, headers, `sigtool`) and must still be fresh.
  - It is then published under a NEW sequence with `rollback` metadata and `verification.version_monotonic = "overridden_by_approved_rollback"`.
  - Scanners install it on their next refresh.
  - The next scheduled publish must again be ≥ the rolled-back versions (it normally is: upstream moves forward).
  - The audit trail is the immutable manifest itself plus the run report.
- **Recovery from a corrupt or lost scanner volume.** The init container reinstalls the latest manifest into an empty directory (rehearsed).
- **Recovery from bucket corruption.** Bucket versioning and Object Lock keep prior versions. The installer refuses corrupt objects, so the current set is kept until either the next acquisition run (new content, new keys) or an operator restore of the object version.
- **Retained sets.** Keep at least the last 10 manifests and their objects (Object Lock retention ≥ 30 days; lifecycle expiry of noncurrent versions after the retention).
- **Rollback limit.** A rollback to a set older than 14 days is impossible by design (it would be refused at install anyway).

## 5. Needs real AWS (coordinator / W10)

1. The bucket, with the settings in §6.
2. The acquisition role, scanner (installer) role and KMS keys (§7).
3. An EventBridge Scheduler schedule for the acquisition task: every 4 h at a minute that is not a multiple of 10, one retry after 30 min, no retry on HTTP 429 (cvdupdate's 12 h back-off).
4. The SNS alert topic (reuse `PANASA_AWS_ALERTS_TOPIC_ARN`), plus a CloudWatch alarm on report `ok=false` and on `installed_set_fresh=false`.
5. Acquisition egress: a dedicated subnet whose only route out is the egress proxy or Network Firewall, allowlisted to the ClamAV CDN hostnames over 443 (`database.clamav.net` and the CDN names cvdupdate resolves; confirm the list at build time). No other egress. Plus the S3 and KMS (and SNS, Logs) VPC endpoints.
6. The acquisition image: cvdupdate pinned and hash-locked, `sigtool` from the same pinned ClamAV release, and the Panasa module. It does not exist yet (W8 image pipeline).
7. Scanner task wiring:
   - an init container running `SignatureInstaller.install()` before clamd starts (the task must not start clamd unless the init exits 0 **or** a fresh set is already present);
   - a sidecar on a 1 h loop;
   - a shared volume at clamd's `DatabaseDirectory`, with staging and backup created inside it (same filesystem; required for atomic `os.replace`);
   - the reload hook sends `RELOAD` to clamd and then compares `VERSION` with the manifest (to be wired);
   - `FailIfCvdOlderThan` as a backstop;
   - S3 gateway endpoint only, no NAT.
8. The pinned manifest public key distributed to the scanner task configuration (the DER/PEM of the KMS key's public half), with rotation by adding the new key id before switching the signer.

## 6. Bucket settings (Terraform)

- `aws_s3_bucket` with `object_lock_enabled = true`. Versioning `Enabled`.
- `aws_s3_bucket_object_lock_configuration`: default retention GOVERNANCE (non-prod) or COMPLIANCE (prod), 30 days.
- `aws_s3_bucket_server_side_encryption_configuration`: `aws:kms` with a dedicated CMK; `bucket_key_enabled = true`.
- `aws_s3_bucket_public_access_block`: all four true. `aws_s3_bucket_ownership_controls`: `BucketOwnerEnforced`.
- Lifecycle: expire noncurrent versions after 90 days; abort incomplete multipart uploads after 1 day; no expiry of current objects under `clamav-signatures/manifests/` (housekeeping of old sets by retention only).
- Bucket policy:
  - Deny `aws:SecureTransport = false`.
  - Deny `s3:DeleteObject`, `s3:DeleteObjectVersion`, `s3:PutBucketObjectLockConfiguration`, `s3:PutObjectRetention`, `s3:BypassGovernanceRetention` and `s3:PutBucketVersioning` to every principal except the break-glass admin role.
  - Deny `s3:PutObject` unless `s3:if-none-match = "*"` (conditional-write condition key; verify availability in the target region).
  - Deny `s3:PutObject` from any principal other than the acquisition role.
  - Deny `s3:GetObject`/`s3:ListBucket` to the scanner role unless `aws:SourceVpce` = the scanner VPC's S3 endpoint.
  - Deny requests whose `x-amz-server-side-encryption-aws-kms-key-id` differs from the CMK.

## 7. IAM: minimal permissions

**Acquisition role** (ECS task role of the scheduled task):

| Action | Resource / condition |
|---|---|
| `s3:PutObject` | `arn:aws:s3:::<bucket>/clamav-signatures/*`, condition `s3:if-none-match = "*"` |
| `s3:GetObject` | `arn:aws:s3:::<bucket>/clamav-signatures/*` (reads the last manifest; rollback re-downloads objects) |
| `s3:ListBucket` | `arn:aws:s3:::<bucket>`, condition `s3:prefix` like `clamav-signatures/manifests/*` |
| `kms:Sign` | the manifest signing key (ECC_NIST_P256, SIGN_VERIFY), condition `kms:SigningAlgorithm = ECDSA_SHA_256` |
| `kms:GenerateDataKey`, `kms:Decrypt` | the bucket CMK, condition `kms:ViaService = s3.<region>.amazonaws.com` |
| `sns:Publish` | the alert topic |
| `logs:CreateLogStream`, `logs:PutLogEvents` | its own log group (execution role) |

There is no `s3:DeleteObject*`, no `s3:PutObjectRetention`/`PutObjectLegalHold`, and no access to any other bucket, secret or table.

**Scanner / installer role** (ECS task role of the scanner task):

| Action | Resource / condition |
|---|---|
| `s3:GetObject` | `arn:aws:s3:::<bucket>/clamav-signatures/*`, condition `aws:SourceVpce = <endpoint>` |
| `s3:ListBucket` | `arn:aws:s3:::<bucket>`, conditions `s3:prefix` like `clamav-signatures/manifests/*` and `aws:SourceVpce` |
| `kms:Decrypt` | the bucket CMK, `kms:ViaService = s3.<region>.amazonaws.com` |
| `sns:Publish` | the alert topic |

There is no `kms:Sign`, no `kms:GetPublicKey` (the key is pinned), and no write.

**Signing key policy:** `kms:Sign` for the acquisition role only. `kms:GetPublicKey` for the deployment pipeline that distributes the pinned key. No `kms:ScheduleKeyDeletion` outside break-glass.

**Operator rollback:** `ecs:RunTask` on the acquisition task definition with `iam:PassRole` for the acquisition role, granted to the operator role and recorded by CloudTrail. The approval reference is carried in the manifest.

## 8. Contradictions and deviations from `D16C2_SIGNATURE_MIRROR_DESIGN.md` (reported, not resolved)

1. **Freshness: 24 h versus 14 days.**
   - The design (§3.3, §6) sets **24 h** as the production default.
   - This workstream was instructed to enforce the **existing 14-day policy** and not change it (also the code's ceiling in `panasa_factory_api.knowledge`).
   - The module enforces ≤ 14 days by default and accepts any stricter limit (tested with 24 h).
   - **The production value is a decision for the coordinator.**
2. **"Download from an HTTPS upstream" versus the CDN rule.**
   - The design (§1, §7) records that the official CDN permits only `freshclam`/`cvdupdate` and refuses scripted downloads.
   - `HttpsFetcher` is therefore meant for an allowlisted **private** HTTPS mirror only.
   - Against the official CDN, use `CommandFetcher` running pinned cvdupdate. That image does not exist yet.
3. **EICAR test load before promotion (design §3.1 step 4, §7)** is **not implemented**. The acquisition task has no clamd. It should be added in the acquisition image (`clamscan -d <staging>` against an EICAR canary) as an extra `CvdVerifier`. This is an open gap.
4. **Option A (customer-owned fetch)** is the approved model. In the Panasa AWS non-production account Panasa is the account owner, so no third-party redistribution happens. Customer deployments run the same component in their own account. The design's Option B (Panasa redistributing CVDs) is still not pursued.
5. **Distribution** uses the design's preferred §7 scanner-side loader (full CVDs, no CDIFFs, no in-VPC web mirror). The design's freshclam-`DatabaseMirror` alternative is not built.
6. **Post-reload `VERSION` check** (design §7): the installer exposes a `reload` hook. Comparing clamd `VERSION` with the manifest is part of task wiring (§5, item 7) and is not yet implemented.

## 9. Licensing (OPEN, unchanged)

- The ClamAV GPL-2.0 obligations for images (source offer for `clamav-1.5.4`, `COPYING*`) and **the terms for redistributing CVD signature data** remain **open** (D16C2 §4, D16C2_DEPENDENCY_REVIEW §3).
- This work does not resolve them.
- The mirror stores signatures only inside the fetching account's own bucket.

## 10. Verification performed

- `uv run --offline pytest tests/test_clamav_signatures.py tests/test_dependency_isolation.py`: 36 passed (`g4_providers_aws_tests.txt`). Covers:
  - the happy path;
  - unchanged runs;
  - sha256, size and missing-object refusals;
  - `sigtool` failure at acquisition and at install;
  - a missing `.sign`;
  - partial downloads;
  - an interrupted install that restores the previous set;
  - stale sets (publish and install) with the previous set kept;
  - the 14-day boundary and ceiling;
  - future build times;
  - version regression at publish and install;
  - sequence regression;
  - an audited rollback and a stale rollback refused;
  - a tampered manifest, an unknown key and garbage manifests;
  - S3 overwrite refused and concurrent-publisher conflict;
  - the KMS signer with the pinned public key;
  - the SNS sink;
  - real CVD header format;
  - `SigtoolVerifier` exit-code and marker handling;
  - `HttpsFetcher` URL refusal, download and `.part` cleanup.
- Full `packages/providers-aws` suite, `ruff check`, `ruff format --check` and `mypy` (strict): see the final report.
- Local rehearsal (`g4_local_rehearsal.json`): real `sigtool` (`--network none`) on the image's bundled CVDs (daily 28184, main 63, bytecode 339). Steps:
  - a tampered `.sign` is refused;
  - the genuine set is published;
  - a re-run is unchanged;
  - install into an empty directory succeeds;
  - an install from a corrupted bucket object is refused with the previous files intact;
  - after the repair, the install succeeds.
