# B1 — Python 3.12 base image comparison and download request (AR-20261203-RELEASE-SECURITY-02)

Status: assessment from **local evidence only**. No image was downloaded and no Dockerfile or lock
was changed. A download request for additional candidates is in §5.

Sources:
- the D16E G2 review (`d16e/g2_containers/G2_BASE_IMAGE_REVIEW.md`, 2026-11-17: builds, smoke
  tests, loaded shared objects, compatibility);
- the current release scans (`d16f/b1b4/phase3/scans/`);
- a **fresh offline grype rescan of every candidate image already on this machine**, using the
  pinned `anchore/grype@sha256:2b09e745…`, DB v6.1.10 built 2026-12-02T06:27Z
  (`grype_local_candidates_summary.json`, `local_candidate_images.txt`).

## 1. Reconciliation: `libzstd1` and "the 24 Debian CVEs"

Current release base: `python@sha256:191083cd…`, linux/amd64 `4a68d316…`, Debian 13.8, CPython 3.12.16.

| Item | Status now |
|---|---|
| The 24 HIGH CVEs (82 rows, identical in all 3 images) | All in **Debian OS packages**. All are `wont-fix` in the DB of record (DB built 2026-12-02). **None has a fix available.** |
| **Correction to the release report §5** | It says the 9 OpenSSL CVEs (27 rows) are `not-fixed`. The committed scan JSON records them as `wont-fix` (Debian no-DSA). The report text will be corrected to match the evidence. |
| `libzstd1` CVE-2026-124851 | **Not one of the 24.** grype rates it **Low**; Trivy rates it **HIGH**. Both: installed `1.5.7+dfsg-1`, **fixed in `1.5.7+dfsg-1+deb13u1`**. **Still applies** to the current base. `libzstd1` is mapped into the running services (G2 loaded-objects measurement), so this is the one genuinely fixable HIGH (by Trivy's rating). |
| `zlib1g` CVE-2026-76844 and CVE-2026-85091 (the previously fixable HIGHs) | **Resolved** by the current base; absent from the scan. |
| Newly fixable since: `login.defs`, `passwd` (shadow) CVE-2026-135901 | **Medium**, fixed in `1:4.17.4-2+deb13u1`. Present only; used by `useradd` at build time, not by the services. |
| `python` 3.12.16 binary rows grype marks `fixed` (13 rows: Medium, Low, Negligible) | grype lists fix versions **only on 3.13+/3.16** branches. No 3.12.x fix version is in the data, so these cannot be remediated by a 3.12 patch release according to the scanner. Each must be checked manually against the CPython 3.12 security releases before an exception review. Not remediated here. |

**Conclusion:** within the current Python 3.12/Debian 13 slim line, the only remediable OS findings
are `libzstd1` (and shadow, Medium). Both require a **newer base digest** or a reviewed package
upgrade. Neither can be fixed by any change inside this repository without a download.

## 2. Candidates (local evidence)

Rows marked † are older local copies; a refreshed digest would score differently (§5).

| # | Candidate | Python 3.12? | C / H rows [H CVEs] | H/C fixable | H in loaded libs | Size* |
|---|---|---|---|---|---|---|
| A | **current** `python:3.12-slim` trixie `191083cd…` (Docker Official Image) | yes, 3.12.16 | 0 / 82 [24] | 0 (+ `libzstd1` Low/HIGH, fixable) | 19 | 43.3 MB |
| C | `python:3.12-slim-bookworm@935c3c5b…`† (Debian 12, LTS since 2026-06) | yes | 3 / 91 [34] | 5 | 16 | 45.3 MB |
| D/E | `gcr.io/distroless/python3-debian13@60faad2e…`† | **no** (3.13) | 4 / 81 [39] | 28 | 21 | 22.6 MB |
| F | `cgr.dev/chainguard/python:latest@6a467605…` (Wolfi) | **no** (3.15; 3.12 tags need a paid subscription) | 0 / 0 | — | — | 28.2 MB |
| G | **hybrid** (G2 build `g2review/runtime:distroless-cc@17126a8d…`†): CPython 3.12.16 and 8 runtime libraries from the slim image on `gcr.io/distroless/cc-debian13@809d04af…`† | yes | 0 / 32 [22] | 3 (libc6, because the local distroless base is older) | 22 | 49.9 MB (whole runtime image) |
| — | `gcr.io/distroless/cc-debian13@809d04af…`† bare | n/a (no Python) | 0 / 20 [14] | 2 | 14 | 10.7 MB |

\* compressed content size as reported by the local image store. G includes the application.

**Criteria from the AR, applied:**

| Criterion | A slim (current) | G hybrid on distroless-cc | Ubuntu 24.04 chiselled Python 3.12 (not local) | UBI 9 python-312 (not local) |
|---|---|---|---|---|
| Publisher / provenance | Docker Official Images (docker-library); BuildKit provenance and SBOM attestations in the index (G2) | Google distroless (Sigstore-signed upstream) **plus** a self-assembled CPython layer copied from A | Canonical (Docker Hub verified publisher namespace `ubuntu/`) | Red Hat (signed; Red Hat registry) |
| Python version | 3.12.16, upstream CPython | 3.12.16 (from A) | distro 3.12.x with Canonical backports | RHEL AppStream 3.12.x with backports |
| OS maintenance | Debian 13: regular security support to ~2028, then LTS | Debian 13 (distroless follows Debian) | Ubuntu 24.04 LTS: standard to 2029 | RHEL 9: to 2032 |
| CVEs / fix availability | 82 H rows; 0 fixable; `libzstd1` fixable via base refresh | ~20–32 H rows; residual is the loaded-library set only | unknown until scanned | unknown until scanned |
| Native dependency compatibility | proven (current gate) | proven by G2 smoke tests (asyncpg, cryptography, uvicorn, LangGraph, orjson, zstandard) | glibc 2.39: manylinux wheels OK. The **venv must be built against the distro interpreter**, which changes the builder stage | glibc 2.34: manylinux_2_28 wheels OK; same builder change |
| Size | 74.5 MB runtime (G2) | **49.9 MB** runtime | expected small (chiselled) | larger |
| Non-root | yes (`useradd`) | distroless `nonroot` user available | yes | yes (UID 1001) |
| Read-only root filesystem | works today | works (no shell writes) | expected yes | expected yes |
| Health checks / diagnostics | Python-based health check; shell available for debugging | **no shell**: health check must be the Python one; debugging via an ephemeral debug container | no shell | shell present |
| Reproducibility | digest-pinned | two digest pins plus a library manifest **we must maintain** | digest-pinned | digest-pinned |
| Licensing / cost | free; PSF and Debian licences (GPL source-offer duty on redistribution) | same | free; Ubuntu licences; Canonical Pro optional | free UBI redistribution terms |

## 3. Assessment

1. **Fewest CVEs is not the deciding criterion.**
   - **F** (0/0) is excluded: it does not provide Python 3.12 without a paid subscription.
   - **D/E** are excluded: wrong Python minor, and more findings than A.
2. **C (bookworm)** is worse than A on every measure and Debian 12 is in LTS. Rejected.
3. **A stays the supported default.** Its residual HIGHs are Debian `wont-fix` items the project
   cannot fix. The one remediable item (`libzstd1`) needs the next docker-library rebuild. The
   lowest-risk remediation is **re-pinning A to a newer `python:3.12-slim` (trixie) digest** that
   carries `libzstd1 1.5.7+dfsg-1+deb13u1` and shadow `deb13u1`. This needs a download (§5, item 1).
4. **G is the strongest hardening available for Python 3.12.** It removes about 60% of the HIGH rows
   (all present-only packages: perl, ncurses, util-linux tools, apt, bash), with proven
   compatibility. Its cost is a self-maintained library list and no shell. This needs an
   architecture decision on a maintenance owner; it was already recommended as a follow-up in G2.
5. Two not-yet-evaluated mainstream candidates deserve a scan before that decision:
   - **Ubuntu chiselled Python 3.12** (Canonical);
   - **UBI 9 python-312** (Red Hat).

   Both have long vendor support for Python 3.12 itself. Both change the builder stage, because the
   venv must match the distro interpreter.

No recommendation to replace the production base is made here. Production base-image replacement
is not approved.

## 4. What would close B1

- Either: A re-pinned to a digest without fixable HIGH/CRITICAL findings (Trivy **and** grype), with
  the residual `wont-fix` rows taken through the signed, time-limited exception review.
- Or: an approved alternative base (G, or a scanned vendor candidate) meeting the same gate.
- In both cases: rebuild, smoke test, complete gate, complete emulator suite, scans and SBOM; then
  sign the final digest.

## 5. Download request (NOT performed; requires approval)

All pulls are read-only and anonymous, with no credentials and no repository content. Each image
is resolved to its index digest at request time; the digest and the platform manifest are recorded
before use. Each goes into its own empty directory or local store and is scanned offline with the
pinned scanners.

| # | Exact reference | Destinations | Verification mechanism |
|---|---|---|---|
| 1 | `docker.io/library/python:3.12-slim-trixie`, newest digest; linux/amd64 only | `registry-1.docker.io`, `auth.docker.io`, `production.cloudflare.docker.com` (blob CDN) | Index digest pinned; BuildKit provenance and SBOM attestations read from the index (`imagetools inspect`); source commit cross-checked against `docker-library/official-images` `library/python` (read via `github.com`/`raw.githubusercontent.com`, already approved for metadata). Accept only if `libzstd1` is ≥ `1.5.7+dfsg-1+deb13u1`. |
| 2 | `gcr.io/distroless/cc-debian13:nonroot`, newest digest (to refresh G) | `gcr.io`, `storage.googleapis.com` | `cosign verify` keyless: identity `keyless@distroless.iam.gserviceaccount.com`, issuer `https://accounts.google.com`. Needs the pinned cosign plus `rekor.sigstore.dev` and `tuf-repo-cdn.sigstore.dev` (Sigstore TUF root). |
| 3 | `docker.io/ubuntu/python:3.12-24.04_stable`, newest digest | as #1 | Digest pin; Docker Hub verified-publisher namespace. **The signature/attestation mechanism must be confirmed from Canonical's published documentation first.** If none exists, provenance rests on namespace ownership plus digest, and that limitation will be recorded. |
| 4 | `registry.access.redhat.com/ubi9/python-312`, newest digest | `registry.access.redhat.com`, `access.redhat.com` (signature metadata) | Red Hat image signature verified with the Red Hat release key published on `access.redhat.com`. Exact key fingerprint recorded before use. |

Items 1–2 are sufficient to close B1 by either route in §4. Items 3–4 are optional comparisons for
the architecture decision.
