# ClamAV private signature mirror: design for offline VPCs

**Date:** 2026-10-22. **Status:** DESIGN for review ("C4 Acceptance and Next Gates" §3). Nothing here is built or promoted. ClamAV remains local-integration-only (D16C2 §8).

**Sources:** official ClamAV documentation and source (docs.clamav.net, Cisco-Talos/clamav `NEWS.md`, `freshclam.conf.sample` and `clamd.conf.sample`, the 1.5.4 man pages, Cisco-Talos/cvdupdate). Points marked **[unverified]** could not be confirmed from an official source.

## 1. Facts the design depends on

| Topic | Fact |
|---|---|
| Databases | `main.cvd`, `daily.cvd` and `bytecode.cvd` (signed containers); `.cld` are local working copies. Updated "usually once or twice per day". After the December 2025 retirement: main about 80 MB, daily about 22 MB |
| Integrity (legacy) | An RSA digital signature in the CVD header, verified by freshclam, clamd and `sigtool --info` |
| Integrity (1.5.x) | **Detached signatures** `name-version.cvd.sign` (X.509 chain plus PKCS7-PEM) verified against the root CA in ClamAV's `certs` directory (`CVDCertsDirectory`). FIPS mode requires them. `cvdupdate` mirrors `.sign` files alongside the databases |
| Downloading | Only `freshclam` or `cvdupdate` are permitted against the official CDN; scripted wget or curl is refused. 429 means rate-limited (cvdupdate backs off for 12 h); 403 means blocked |
| Mirroring | **cvdupdate** (Apache-2.0) fetches CVDs, CDIFFs and `.sign` files and serves any static web server (HTTP Range requests required). Clients use `DatabaseMirror <url>` and, without DNS, `DNSDatabaseInfo no`. Alternative: freshclam as the mirror, with clients on `PrivateMirror` (whole files, no CDIFFs) |
| Reload | `SelfCheck` (default 600 s) or `RELOAD`. With `ConcurrentDatabaseReload yes` (default) a second engine loads during a reload, so memory briefly doubles |
| Freshness | clamd `VERSION` reports the daily version and build time. `FailIfCvdOlderThan <days>` in clamd.conf refuses old databases. The latest upstream versions are in DNS TXT `current.cvd.clamav.net` (field meanings partly **[unverified]**) |
| Rollback | **No official procedure [unverified]**: must be designed (§3.5) |
| Signature licence | **No official licence or terms found for the CVD data [unverified].** The GPL-2.0 statements refer to the software |
| EOL | The 1.5 series ends support at "1.7 + 4 months". EOL versions may be blocked from downloads |

## 2. Topology

```text
 Upstream (one controlled host, outside customer VPCs)          Customer VPC (no egress)
 ┌─────────────────────────────────────┐   signed artefacts    ┌─────────────────────────────┐
 │ cvdupdate (pinned version, own UUID) │ ───────────────────► │ Private artefact store      │
 │  → verify (sigtool, .sign, CA)       │  (pull by the VPC's  │ (S3 VPC endpoint, read-only │
 │  → stage → promote (versioned)       │   own pipeline, or   │  to scanners, versioned)    │
 └─────────────────────────────────────┘   customer mirror)    │        │                    │
                                                               │        ▼ HTTPS, Range       │
                                                               │ In-VPC mirror (static web,  │
                                                               │ private subnet, SG-limited) │
                                                               │        │                    │
                                                               │        ▼                    │
                                                               │ freshclam (DatabaseMirror,  │
                                                               │ DNSDatabaseInfo no) → clamd │
                                                               └─────────────────────────────┘
```

**Who fetches upstream (decision required, §6.1):**

| Option | Description | Trade-off |
|---|---|---|
| **A. Customer-owned fetch (preferred while signature terms are unknown)** | Each customer runs cvdupdate in a small, egress-restricted subnet (egress allowlisted to the ClamAV CDN only) and writes into its own artefact store. Panasa never redistributes signatures | Needs one narrowly scoped egress path per customer |
| **B. Panasa-distributed** | Panasa fetches once, verifies and publishes signed bundles; customers import them through their existing artefact pipeline (like images). Fully offline VPCs are possible | Panasa redistributes CVD data to third parties: **blocked until the signature terms are confirmed in writing** |
| C. Manual import | An operator carries verified bundles into an air-gapped VPC | For fully air-gapped customers only; freshness depends on people |

## 3. Design

### 3.1 Trusted source and integrity
- **Fetch:** only with cvdupdate (pinned version, hash-locked), from the official CDN, on a schedule that respects rate limits: every 4 hours at a minute that is not a multiple of 10.
- **Verify before promotion** in the staging area, with no network:
  1. `sigtool --info` on each CVD (header signature and MD5);
  2. verify the `.sign` detached signature against the pinned ClamAV root CA (`sigtool --verify` with `--cvdcertsdir` set to the CA from the ClamAV source release);
  3. require **monotonically increasing** versions, so a rollback attack is refused;
  4. test-load the set in an isolated clamd (`TestDatabases`) and scan the EICAR canary, which must be detected.
- **Promote:** write `manifest.json` (file names, versions, SHA-256, build times, verification results) and sign it with the deployment's signing key (Cosign or KMS, as for images). Store objects immutably and versioned (S3 Object Lock or versioning).
- **Clients verify twice:**
  - the manifest signature and SHA-256 before installing;
  - freshclam and clamd verify the CVD signatures themselves (with `.sign` and the CA in the image).
  - The mirror is therefore **not trusted**: tampering at the mirror is detected end to end.
- **Official databases only:** `OfficialDatabaseOnly yes`. Third-party feeds need a separate review.

### 3.2 Controlled distribution
- An in-VPC static web server (private subnet; security group allows only the scanner subnet; HTTPS with the internal CA; Range requests enabled) serves the latest promoted set.
- Scanners run freshclam with `DatabaseMirror https://clamav-mirror.internal`, `DNSDatabaseInfo no`, `ScriptedUpdates yes` (CDIFFs) and `Checks 24`.
- **Alternative:** a scanner-side sidecar pulls the signed bundle from the artefact store through the S3 VPC endpoint, verifies the manifest, writes the files and sends `RELOAD`. No web server is needed.

### 3.3 Freshness, monitoring and expiry
- **Scanner side (already implemented in `ClamdScanner`):** every scan reads `VERSION`. Signatures older than `max_signature_age` are refused (`malware_signatures_stale`). Production value: **24 h**. The local environment uses 14 days only because it is offline by design.
- **Defence in depth:** `FailIfCvdOlderThan 2` in clamd.conf.
- **Metrics:**

  | Metric | Alarm |
  |---|---|
  | Daily database age (clamd `VERSION`) | Warn above 24 h; critical at the refusal threshold |
  | Upstream lag (the fetcher compares its daily version with DNS TXT) | Above 2 versions behind |
  | Last successful fetch and promotion | Above 12 h |
  | Verification failures | Any |

- **Expiry:** past the refusal threshold, every upload is refused (fail closed). There is no override, by the same "no override for critical controls" rule.

### 3.4 Failure behaviour

| Failure | Behaviour |
|---|---|
| Upstream unreachable or rate-limited | Keep serving the last promoted set; alarm; uploads continue until the freshness threshold, then fail closed |
| Verification fails (bad signature, version regression, EICAR not detected) | Nothing is promoted; alarm; the previous set stays |
| Mirror down | freshclam keeps the current databases; the freshness threshold applies |
| clamd down, reloading or out of memory | `ClamdScanner` refuses (`malware_scanner_unavailable`) |
| Reload memory spike | Sizing 2× the steady state, or `ConcurrentDatabaseReload no` with a brief refusal window (fail closed) |

### 3.5 Rollback (no official procedure, so designed and tested here)
- Keep the last N promoted sets (immutable, versioned).
- **Rollback is a promotion:** re-promote a previous set under a NEW manifest marked `rollback: true`, signed, which overrides the monotonic-version rule only with a recorded approval.
- Clients replace their database directory from the bundle, delete their `.cld` files, `RELOAD`, then verify `VERSION`.
- **Must be tested** before production. **[unverified]:** freshclam's behaviour when a client holds a newer version than the mirror; the bundle and sidecar method avoids relying on it.

### 3.5a Network isolation
- **The fetcher** (option A) is the only component with egress, allowlisted to the ClamAV CDN hostnames over HTTPS. It is not in the scanner or application subnets.
- **Mirror and scanners:** no egress.
- **Scanner ingress:** only from the ingestion workload (clamd is unauthenticated, F-C2-3).

### 3.6 Resource and file-size limits (unchanged from the local integration)
- **Uploads:** at most 2 MB; archives refused before scanning.
- **clamd:** `StreamMaxLength 3M`, `MaxScanSize`/`MaxFileSize 25M`, `MaxRecursion 8`, `MaxFiles 1000`, `MaxScanTime 60s`, `MaxThreads`/`MaxQueue` bounded.
- **Memory:** 3–4 GiB per clamd including reload headroom (ClamAV Docker guidance; likely lower after the 2025 database reduction). Validate on the target instance type.

### 3.7 Scanner outage
- Uploads are refused while no fresh, healthy scanner is reachable. This is the existing fail-closed behaviour, and there is no bypass.
- Ingestion is queued by the user retrying; no unscanned file is indexed.
- **High availability:** two clamd tasks behind an internal load balancer, each with its own freshness check.

## 4. Licensing and legal review (open)

| Question | Status |
|---|---|
| Terms for redistributing CVD signature data to third parties | **Unknown**; no official text found. Get a written position from Cisco/Talos before option B or any redistribution. Option A avoids redistribution |
| ClamAV binaries (GPL-2.0) in images mirrored to customers | Provide the corresponding source (tag `clamav-1.5.4`) or a written offer, plus the licence texts (`COPYING*`) for ClamAV and the GPL/LGPL base packages |
| `libclamunrar` (non-free, separately loaded) | Decide whether to include it. Recommendation: exclude it, since archives are refused anyway |
| cvdupdate | Apache-2.0 (fine) |
| Base image | `clamav/clamav:<ver>_base` (no bundled signatures) plus the mirror is preferred over the image with bundled databases |

## 5. Implementation plan (after approval only)
1. Fetcher job (cvdupdate pinned) with verification, manifest and signing; tests: tampered CVD, missing `.sign`, version regression, EICAR canary.
2. Mirror (static, private) or sidecar loader; client freshclam config; `FailIfCvdOlderThan`.
3. Freshness metrics and alarms; rollback drill.
4. A legal decision on option A vs B; GPL source-offer process.
5. A production-equivalent test in a VPC-like network with no egress except the fetcher.

## 6. Decisions requested
1. Option A (customer-owned fetch) vs B (Panasa-distributed, blocked on the signature terms).
2. Production freshness threshold: 24 h (recommended), with a `FailIfCvdOlderThan` backstop at 2 days.
3. Exclude `libclamunrar` (recommended).
