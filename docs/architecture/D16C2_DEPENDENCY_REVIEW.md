# D16-C C2 dependency review: SeaweedFS and ClamAV

**Date:** 2026-10-21. **Scope:** review in the isolated local development environment only (C2 authorisation §4).

**Outcome:** neither service is approved for production or for production-equivalent acceptance. Pulling and scanning these images does not approve them. The DocumentStore contract is unchanged, and no customer data was used.

Evidence lives in `evidence/d16c2/`:

| File | Content |
|---|---|
| `c2_review_run1.json` | Every check, measurement and resource figure from the review run |
| `image_scan_summary.json` | Vulnerability counts, every critical and high finding, licences |
| `sbom/*.spdx.json.gz` | SPDX 2.3 SBOMs |

Harness: `deploy/local/c2/` (`compose.yaml`, `review.py`, `run_review.py`). Running `python deploy/local/c2/run_review.py <out.json>` reproduces the review.

## 1. Identities (pinned)

| Image | Version / release date | Pinned digest (repository index) | Licence |
|---|---|---|---|
| `chrislusf/seaweedfs` | 4.48 (2026-09-28) | `sha256:4e61d15fd35994cb1e43e1e553dff106794841fd9a99ade2fc8c8bfce4d7872d` | Apache-2.0 |
| `clamav/clamav` | 1.5.4 (2026-08-07); image rebuilt 2026-10-19 with bundled signatures | `sha256:e19130cdebaeacc71fa46eab3ed6f69941f2f22aa5e08d55e9197f8edf43ce5e` | GPL-2.0 |
| `clamav/clamav` `_base` | 1.5.4, no bundled signatures | `sha256:751df8dc649cc977696f107c80db4960b6317a7cb511aebc8066f3b91db6b631` | GPL-2.0 |

Review tools, which are not part of any product image:

| Tool | Version and digest |
|---|---|
| syft (SBOMs) | `anchore/syft:v1.54.1@sha256:3eb5379b…` |
| grype (vulnerability scan) | `anchore/grype:v0.120.1-nonroot@sha256:2b09e745…` |
| Vulnerability database | v6.1.10, built 2026-10-21 |

The local test client was `python:3.12-slim@sha256:2c941e86…`, with the pure-Python boto3 stack mounted read-only.

## 2. Vulnerabilities

| Image | Packages | Critical | High | Medium | Low | Fix available |
|---|---|---|---|---|---|---|
| SeaweedFS 4.48 (Alpine 3.24.2) | 284 | **3** | 23 | 16 | 8 | Critical 3/3, High 14/23 |
| ClamAV 1.5.4 (Alpine 3.24.2) | 42 | 0 | 0 | 3 | 0 | – |
| ClamAV 1.5.4 `_base` | 42 | 0 | 0 | 3 | 0 | – |

The SeaweedFS critical findings all come from the Go toolchain it was built with (go1.26.8, golang.org/x/net 0.58.0):

| ID | Affects | Assessment |
|---|---|---|
| **GO-2026-6612** / CVE-2026-78663 | net/http and x/net HTTP/2 server: a double flow-control refund | **Unresolved; applies.** SeaweedFS serves HTTP (S3, filer, master). Fixed in Go 1.26.9 and x/net 0.60.0 |
| GO-2026-6604 / CVE-2026-56857 | `os.Root` following junctions on **Windows** | Not applicable: the image runs on Linux. Recorded anyway |

**Gate for SeaweedFS:** it cannot be adopted with an unresolved critical finding.

The two ways forward:
- (a) an upstream release built with Go 1.26.9 or later and x/net 0.60.0 or later, re-scanned;
- (b) a reviewed source build of 4.48 with the patched toolchain, under our own image pipeline (scan, then SBOM, then sign).

The 23 high findings, including OpenSSL and curl in the base image, need the same re-scan.

## 3. Licences and redistribution

| Component | Obligation | Status |
|---|---|---|
| ClamAV (GPL-2.0) | Used unmodified, as a separate network service (no linking from Panasa code). **Mirroring the image into customer ECR is redistribution**: we must offer the corresponding source for ClamAV and for every GPL/LGPL package in the image (busybox, apk-tools, libgcc, libstdc++, xz, …) | **Legal review required** before redistribution |
| ClamAV signatures (Cisco Talos CVD databases) | Bundled in the image, and needed offline. Their distribution and mirroring terms are separate from the GPL | **Legal review required**, covering a private signature mirror for customer VPCs |
| SeaweedFS (Apache-2.0) | NOTICE retention | Acceptable |
| SeaweedFS Go modules | 253 modules have no licence data in the image SBOM (Go binaries do not carry it) | **Open:** needs a source-level licence scan (e.g. `go-licenses`) at tag 4.48 |
| Alpine base packages | The usual GPL/LGPL/MPL set (listed in `image_scan_summary.json`) | Covered by the same source-offer process |

## 4. Isolation and offline operation (measured)

All services ran on a Docker `internal` network: no route off the host, no published ports.

| Check | Result |
|---|---|
| Outbound connection from the client to 1.1.1.1, database.clamav.net or github.com | Refused or unresolvable (no egress) |
| Outbound HTTPS from inside the SeaweedFS and ClamAV containers | Refused |
| ClamAV start-up with no update service (`CLAMAV_NO_FRESHCLAMD=true`) | Starts with the bundled signatures in 14 s |
| SeaweedFS start-up (single node: master, volume, filer, S3) | 0.5 s |
| Container hardening (SeaweedFS) | `cap_drop: ALL` plus `CHOWN, SETUID, SETGID`, which its entrypoint needs to drop to its service user; `no-new-privileges` |

## 5. SeaweedFS S3 compatibility and access isolation (24/24 checks)

**DocumentStore operations, using tenant-hashed opaque keys:**
- put, get (byte-exact round trip), head, overwrite;
- `NoSuchKey` for a missing object;
- delete, idempotent repeat delete, list v2;
- SHA-256 checksum upload;
- 12 MiB multipart upload in 5 MiB parts, byte-exact.

**Tenant isolation, with one identity per tenant scoped to its own bucket:**
- Tenant A on tenant B's bucket: get, put, delete, list and copy-from are all `AccessDenied`. A `HEAD` returns a bare `403`, which is S3's denial for `HEAD`.
- Tenant B's object stays intact, and a planted object is absent.
- A tenant identity cannot create or delete buckets.
- A wrong secret is refused.
- Anonymous get and list are refused.
- A presigned URL works for the tenant's own object and is refused for another tenant's.

**Encryption at rest:** `-s3.encryptVolumeData` is set, so SeaweedFS encrypts chunks with per-chunk keys held in filer metadata. This is **not** customer-KMS encryption: key custody and rotation are unreviewed (open).

**Latency (synthetic objects, one client, sequential):**

| Operation | p50 | p95 | p99 |
|---|---|---|---|
| Put 64 KiB | 5.2 ms | 6.6 ms | 6.9 ms |
| Get 64 KiB | 3.7 ms | 5.1 ms | 6.6 ms |
| Put 1 MiB | 15.9 ms | 22.5 ms | 24.0 ms |
| Get 1 MiB | 7.1 ms | 9.8 ms | 11.9 ms |

**Resources:** 70 MiB idle and 477 MiB after the load (1 GiB limit).

## 6. ClamAV detection, limits, freshness and fail-closed behaviour

**Adapter:** `panasa_rag_engine.clamd.ClamdScanner`. It is standard library only and implements the existing `MalwareScanner` interface. `production_ready=False`, and `FailClosedScanner` remains the default.

**Configuration under review:**
- `AlertExceedsMax yes`;
- `MaxFileSize 25M`, `MaxScanSize 100M`, `StreamMaxLength 26M`;
- `MaxRecursion 8`, `MaxFiles 1000`, `MaxScanTime 60s`;
- `AlertEncrypted yes`, `AlertBrokenExecutables yes`.

| Case | Result |
|---|---|
| Clean text | CLEAN |
| EICAR; EICAR in a ZIP; EICAR nested three ZIPs deep | INFECTED (`malware_detected`) |
| ZIP nesting beyond `MaxRecursion` | Refused (`malware_scan_limits_exceeded`) |
| 1,500 files in one ZIP (above `MaxFiles`) | Refused (`malware_scan_limits_exceeded`) |
| 200 MiB GZIP decompression bomb | Refused (`malware_scan_limits_exceeded`) |
| 30 MB stream (above `StreamMaxLength`) | Refused (`malware_scan_too_large`); the adapter reads clamd's early answer while still streaming |
| Truncated ZIP | CLEAN (recorded; Panasa refuses archives anyway, see F-C2-2) |
| Signatures older than the configured maximum age (1 h test) | Refused (`malware_signatures_stale`) before scanning |
| Daemon stopped | Refused (`malware_scanner_unavailable`) |
| 32 concurrent scans | All clean, 0.18 s in total |

**Additional fail-closed unit tests** (22, with a scripted daemon):
- unknown or garbled signature state;
- a hanging daemon (timeout);
- oversized input refused before contacting the daemon;
- an `OK` that arrives before the whole stream was sent is never treated as clean;
- every answer class.

**Findings:**

| # | Finding | Impact | Mitigation / status |
|---|---|---|---|
| **F-C2-1** | The bundled signatures were built 2026-10-18 (3 days old at review). In offline operation they only age | With a 24 h freshness policy, every upload is refused after a day without updates. That is correct fail-closed behaviour, but unusable | Production needs a **private signature mirror** in the VPC (e.g. `cvdupdate` behind the egress allowlist) with freshclam pointed at it, plus monitoring of signature age. Open: design, and licence review (§3) |
| **F-C2-2** | **For a ZIP member, clamd trims the extracted data to `MaxFileSize` and scans only that prefix, raising no alert** (`AlertExceedsMax` does not apply; confirmed in clamd's debug trace). A 200 MiB ZIP bomb scans CLEAN, and **EICAR placed after 27 MiB inside a ZIP is not detected** | ClamAV must not be relied on for archive content or decompression limits | **Mitigated today:** Panasa ingestion accepts only UTF-8 text formats up to 2 MB and refuses every archive or binary, under any name, **before** scanning (14 new tests in `rag-engine/tests/test_archive_refusal.py`). Any future archive support must enforce its own extraction limits |
| F-C2-3 | clamd has no transport encryption or authentication | Anything that reaches the port can scan, or exhaust it | Deployment requirement: a private subnet with a security group limited to the ingestion workload. Not testable locally |

**Latency (clean synthetic text):**

| Size | p50 | p95 | p99 |
|---|---|---|---|
| 64 KiB | 8.1 ms | 18.1 ms | 37.1 ms |
| 1 MiB | 8.8 ms | 14.0 ms | 59.7 ms |
| 2 MB (the ingestion maximum) | 12.5 ms | 23.9 ms | 129.3 ms |

**Resources:** about 1.03 GiB resident with the full signature set loaded, both idle and under load. Plan 1.5–2 GiB per clamd instance, plus a second instance during reloads unless `ConcurrentDatabaseReload no` is set.

## 7. Recommendation

| Service | Decision requested |
|---|---|
| ClamAV 1.5.4 | Approve for **local integration** behind the fail-closed adapter (as tested). Production-equivalent acceptance after: the signature mirror design (F-C2-1), the licence and redistribution review (§3), and a deployment network control (F-C2-3) |
| SeaweedFS 4.48 | **Not approved** while GO-2026-6612 is unresolved. Choose option (a) or (b) in §2; then re-scan, review Go-module licences and review chunk-key custody. The S3 behaviour checked here (24/24) is the acceptance suite to re-run |
| AWS production | Unchanged (D16-3): private S3 with SSE-KMS. SeaweedFS is only the local and non-AWS candidate |

## 8. Local integration (decision 4, 2026-10-21)

ClamAV 1.5.4 is integrated into the isolated local Docker environment **only**. It is not production-approved; the signature mirror (F-C2-1) and the GPL and signature-licence review (§3) stay open.

| Restriction | Implementation | Evidence |
|---|---|---|
| Reject archives before scanning | Ingestion accepts UTF-8 text (`.txt`, `.md`, `.json`) up to 2 MB only; archives and binaries are refused before the scanner is called | `control-plane/tests/test_kb_clamav.py::test_archives_are_refused_before_the_scanner_runs` (scanner call count 0); `rag-engine/tests/test_archive_refusal.py` |
| Fail closed on errors, outages, stale signatures and limits | `ClamdScanner`; misconfiguration falls back to refusing, never to skipping | `test_malware_is_refused…`, `test_stale_signatures_refuse_every_upload`, `test_a_scanner_outage_refuses_every_upload`, `test_misconfiguration_falls_back_to_refusing_not_to_skipping`; adapter unit tests (22) |
| Restrict network access | clamd on an `internal` network (no egress, no published port). A read-only, non-root, capability-free stdlib gateway is the only path (127.0.0.1:3310). The Factory accepts only a loopback scanner address | `test_the_local_clamd_has_no_egress` |
| Upload size and resource limits | API body 512 KiB; document 2 MB; clamd `StreamMaxLength 3M`, `MaxScanSize/MaxFileSize 25M`, `MaxThreads 4`, `MaxQueue 32`; container 2 GiB, 2 CPUs, 256 pids; gateway 128 MiB, 32 connections, 4 MiB per connection | `test_an_oversized_upload_is_refused_before_scanning` |
| No unscanned file in the KB index | Original bytes are stored and chunks indexed only in `activate_document`, after a CLEAN scan and the content screen | `test_malware_is_refused_never_indexed_and_never_stored` (no chunks, no stored object, document REJECTED, audit `kb.document.rejected`) |
| Clean documents | Scanned, then indexed | `test_a_clean_document_is_scanned_by_clamd_then_indexed` (scanner called once) |

**Local signature age:** the bundled signatures cannot update offline, so the local environment accepts them for up to 14 days (`PANASA_CLAMD_MAX_SIGNATURE_AGE_HOURS=336`). The default and production requirement is ≤ 24 h from a private mirror.

**Observation (not a defect):** real ClamAV matches the EICAR test file only at the start of a file. EICAR embedded after other text scans clean, as the EICAR specification intends. Panasa's test-only `TrustedFixtureScanner` flags the marker anywhere and is stricter.

## 9. Re-pin of the local ClamAV image (2026-11-02)

**Why:** the bundled signatures of `sha256:e19130cd…` were built on 2026-10-18. The local
environment accepts them for at most 14 days, so from 2026-11-01 the scanner refused every
document (`malware_signatures_stale`), correctly failing closed. Two ClamAV integration tests
failed as a result. This is open item F-C2-1 (no offline updates), not a defect.

**Decision (2026-11-02):** pin a newer build of the same release, keeping the 14-day local
limit. Widening the limit was rejected.

| | Before | After |
|---|---|---|
| Image | `clamav/clamav:1.5.4@sha256:e19130cdebaeacc71fa46eab3ed6f69941f2f22aa5e08d55e9197f8edf43ce5e` | `clamav/clamav:1.5.4@sha256:6d87c712e3391e13c1ba6e05dfb074d4b1ddb5a6834b23bb9da990d2a4ef042a` |
| Engine | ClamAV 1.5.4 | ClamAV 1.5.4 (`clamscan --version`) |
| Bundled `daily` signatures | built 2026-10-18 | version 28171, built 2026-11-01 06:27 UTC (`sigtool --info`) |
| Packages (syft, same pinned digest) | 42 | 42 |
| Vulnerabilities (grype, same pinned digest; DB v6.1.10 built 2026-11-02) | 0 critical, 0 high, 3 medium | 0 critical, 0 high, **3 medium**: CVE-2025-60876 in busybox, busybox-binsh and ssl_client 1.37.0-r31, no fix listed. The same findings as before |

Evidence: `evidence/d16c2/repin_2026-11-02/clamav_sbom.spdx.json` and
`clamav_grype.json`. Configuration, network isolation and limits are unchanged. The review
harness (`deploy/local/c2/`) still reproduces the original review of the earlier digest.

**Still open, unchanged:** F-C2-1 (a signature mirror; these signatures expire locally on
2026-11-15 and will need the same step again), the licence and redistribution review (§3),
and F-C2-3. Integration remains **local only**.

## 10. Re-pin of the local ClamAV image (2026-11-16)

**Why:** the bundled `daily` signatures of `sha256:6d87c712e339…` were built on 2026-11-01 06:27 UTC, so the
14-day local limit expired on 2026-11-15 06:27 UTC (as §9 predicted). The scanner then refused every
document (`malware_signatures_stale`), correctly failing closed, and the two ClamAV integration tests
of the control-plane gate failed (`evidence/d16c_aws_emulator/failed_attempts/gate_attempt3_clamav_signatures_expired/`).
Open item F-C2-1 (no offline updates), not a defect.

**Decision (2026-11-16, architecture approval "option 1"):** pin a newer official build of the SAME
release. The 14-day limit is unchanged (it is also the code's ceiling); no runtime egress, no
production change.

| | Before | After |
|---|---|---|
| Image (index digest) | `clamav/clamav:1.5.4@sha256:6d87c712e3391e13c1ba6e05dfb074d4b1ddb5a6834b23bb9da990d2a4ef042a` | `clamav/clamav:1.5.4@sha256:7054e3f34308c384ea43cd786ea17abf899bd44af40af9f1b099853d7a5c214e` |
| linux/amd64 manifest | — | `sha256:ed2ee243029c1f3c2e13c1eadd835fbca239bbbb80bbde06627f7676a17314f2` |
| Image created | 2026-11-02 | 2026-11-16 01:47:42 UTC |
| Provenance | — | SLSA BuildKit attestation (attestation manifest `sha256:00a2d824…`): `Dockerfile.add-db` over `docker.io/clamav/clamav:1.5.4_base@sha256:187c76a552c21b8924e08370655c4007eb642baaace9748c5eb46a32672d8d8e`, i.e. ClamAV's standard signature-refresh build of the same base |
| Engine | ClamAV 1.5.4 | ClamAV 1.5.4 (`clamscan --version`: `1.5.4/28184`) |
| Bundled `daily` | version 28171, built 2026-11-01 06:27 UTC | version **28184, built 2026-11-15 06:27 UTC**; valid locally until 2026-11-29 06:27 UTC |
| Bundled `main` / `bytecode` | 63 / 339 | 63 (2025-12-16) / 339 (2025-09-11), unchanged |
| Database signatures | — | `sigtool --info`: **Verification OK** for daily, main and bytecode (run with `--network none`) |
| Packages (syft 1.54.1) | 42 | 42 |
| Vulnerabilities (grype 0.120.1, DB built 2026-11-16 06:30 UTC) | 0 critical, 0 high, 3 medium | 0 critical, 0 high, **3 medium**: CVE-2025-60876 in busybox, busybox-binsh and ssl_client 1.37.0-r31, no fix listed. Same findings |

Evidence: `evidence/d16c_clamav_refresh/` (`new_image_verification.txt`,
`new_image_provenance_slsa.json`, `new_image_signature_databases.txt`, `old_vs_new.txt`,
`clamav_sbom.spdx.json`, `clamav_grype.json`, `isolation_after_repin.txt`). Configuration
(`CLAMAV_NO_FRESHCLAMD=true`), the internal no-egress network and all limits are unchanged.

**Still open, unchanged:** F-C2-1 (a private signature mirror; these signatures expire locally on
2026-11-29 and will need the same step again until it exists), the licence and redistribution
review (§3), and F-C2-3. Integration remains **local only**.


## 11. Product image base: `python:3.12-slim` re-pin (D16-E G2, 2026-11-17)

**Scope:** the base of the three Panasa service images (`runtime/`, `control-plane/`,
`decision-authority/` Dockerfiles, builder and final stage). **Not** the local compose stack:
`deploy/local/compose.yaml` keeps `python:3.12-slim@sha256:2c941e86…` for the clamd gateway
(§1.3 of the register), unchanged.

**Decision (2026-11-17, architecture approval "D16E — Container Remediation and Final Local
Verification", items 1-2):**

| | Before | After |
|---|---|---|
| Base (index digest) | `python:3.12-slim@sha256:2c941e860699f878900b0edc2403613c234d4b32eda3cc9fa7036991a2a63c4a` | `python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b` |
| linux/amd64 manifest | — | `sha256:05a994d2344eb364cc186910f4fc8786a38215f39f00d0acc25bff33a08f4177` |
| Version | Python 3.12.14, Debian 13, created 2026-08-13 | `3.12.16-slim-trixie`, Debian 13, OpenSSL 3.5.7, created 2026-11-05 |
| Provenance | Docker Official Image | Docker Official Image; source `docker-library/python@3d7e95597e56a415d9e4abc0f15877e005d2cb2e:3.12/slim-trixie`; BuildKit attestation manifests present in the index (`evidence/d16e/g2_containers/base_review/provenance_inspect.txt`). Signature not verified (no cosign/Docker Content Trust in this review) |
| Final stage | — | the base image's `pip`/`ensurepip` removed (never used at run time) |
| Licence | PSF-2.0 (CPython); Debian packages under their own OSS licences (GPL source-offer duty on redistribution) | same |

**Scans (grype v0.120.1, DB built 2026-11-16, offline; syft v1.54.1)** — each of the three
images, identical finding sets (`evidence/d16e/g2_containers/remediated_2026-11-17/`):

| | Critical | High | Medium | Low | Negligible | Unknown |
|---|---|---|---|---|---|---|
| Before (`baseline_80dc887_dirty/`) | 15 | 148 | 126 | 32 | 59 | 16 |
| After | **0** | **61** (19 distinct CVEs) | 71 | 17 | 50 | 16 |

All residual findings are in Debian base packages. 2 HIGH (zlib1g, CVE-2026-76844 and
CVE-2026-85091) have a Debian fix not yet in this image; 59 HIGH matches (17 CVEs) are Debian
won't-fix; 14 HIGH matches are in libraries the services actually load (libc6, libsqlite3-0,
libuuid1, libgcc-s1, zlib1g). Alternatives compared (bookworm, distroless, Chainguard, a
self-assembled distroless-cc variant): `evidence/d16e/g2_containers/G2_BASE_IMAGE_REVIEW.md`.

**Verification:** all three images rebuilt, smoke-tested (non-root, read-only root, no
capabilities, no network; health checks; SIGTERM), SBOM and scan recorded. The vulnerability
gate (`panasa_providers_aws.vuln_gate`) **FAILS** all three images — correctly: zlib is
fixable, and the won't-fix HIGHs have only a PROPOSED, unsigned exception register
(`PROPOSED_VULNERABILITY_EXCEPTIONS.json`). **The deployment security gate stays blocked.**

**Still open:** re-pin when a `python:3.12-slim` digest ships the zlib fix; a security-owner
decision on the proposed won't-fix exceptions (signing key custody, per-image approval).
