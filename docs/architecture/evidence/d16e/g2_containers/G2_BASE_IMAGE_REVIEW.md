# G2 — Base-image dependency review (Python 3.12)

**Status:** recommendation B and pip removal **IMPLEMENTED** 2026-11-17 (approved items 1-2);
results in `remediated_2026-11-17/` (0 Critical, 61 High, as predicted in §5.2). The gate
policy of §5.1 step 5 is implemented as `panasa_providers_aws.vuln_gate`. The analysis below
is unchanged; no finding was suppressed or filtered.
**Date:** 2026-11-17 (candidate images pulled 2026-11-17 ~09:56 UTC).
**Tools:** syft v1.54.1 and grype v0.120.1 (the pinned review digests in
`D16_DEPENDENCY_REGISTER.md`), offline, vulnerability DB v6.1.10 built 2026-11-16 06:30 UTC
(`grype_db_status.txt`). Evidence: `base_review/` (per-candidate `grype_*.json`,
`sbom_*.spdx.json`, `summary.txt`, `loaded_shared_objects.txt`, `startup_and_function.txt`,
`import_time.txt`, `provenance_inspect.txt`, `variants/`). The G2 baseline is preserved
unchanged in `baseline_80dc887_dirty/` (with `SHA256SUMS.txt` and `image_ids.txt`).

## 1. The baseline finding set is one set, repeated three times

The 15 Critical / 148 High reported for each of the three G2 images are **the same set of
findings repeated across three images**: the three grype result sets are identical
(396 unique (CVE, package, version) matches each — checked programmatically), and they are
identical to a scan of the bare base image `python:3.12-slim@sha256:2c941e86…`
(`base_review/summary.txt`, rows `baseline-runtime-image` and `base-current-slim-trixie`).
De-duplicated by CVE id, that is **10 distinct Critical and 50 distinct High CVEs**, all in the
base layer (Debian packages, the CPython 3.12.14 binary, the base image's `pip 25.0.1`).
**Zero findings in any Panasa package or locked application dependency.**

## 2. What the services actually load

Measured, not assumed (`base_review/loaded_shared_objects.txt`): the shared objects mapped
into PID 1 of the runtime (LangGraph engine, after start-up and a health request) and of the
Factory come from CPython (`/usr/local`), the venv wheels, and only these Debian packages:
`libc6`, `libssl3t64`, `zlib1g`, `libbz2-1.0`, `liblzma5`, `libsqlite3-0`, `libuuid1`,
`libzstd1`, `libgcc-s1`. (`cryptography` uses its **own bundled OpenSSL 4.0.1** from the
wheel; the stdlib `ssl` module, used by asyncpg/uvicorn TLS, uses the system OpenSSL.)
Everything else in the image (perl-base, apt, dpkg, bash, coreutils, util-linux binaries,
login, mount, ncurses, libstdc++6, …) is **present-only**: not reachable through the service's
request path, but available to an attacker who already has code execution, and it counts
in every scanner.

## 3. Candidates

| # | Candidate (digest) | Python / libc / OpenSSL | Usable for us? | Support / licence |
|---|---|---|---|---|
| A | **current** `python:3.12-slim@sha256:2c941e860699f878900b0edc2403613c234d4b32eda3cc9fa7036991a2a63c4a` (Debian 13, created 2026-08-13) | 3.12.14 / glibc 2.41 / 3.5.6 | yes (G2 baseline) | Docker Official Image (docker-library); stale |
| B | **newest** `python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b` (`3.12.16-slim-trixie`, created 2026-11-05; source `docker-library/python@3d7e9559…`; BuildKit attestation manifest present) | 3.12.16 / glibc 2.41 / 3.5.7 | **yes — built, smoke-tested** | Docker Official Image; Python 3.12 security fixes to 2028-10 (PEP 693); Debian 13 security support (regular to ~2028, LTS after). PSF-2.0 for CPython; Debian packages under their own (mostly GPL/LGPL/BSD/MIT) licences — GPL source-offer duty applies to redistribution |
| C | `python:3.12-slim-bookworm@sha256:935c3c5b12357a7e10caa9c1e6ca5692344d97cf229832ef584be2cec9fc03df` (created 2026-11-05, attestation present) | 3.12.16 / glibc 2.36 / 3.0.22 | yes — built, smoke-tested | Debian 12 is past regular security support (June 2026) and now in **LTS** (reduced package coverage, to 2028-06). Not recommended for a new deployment |
| D | `gcr.io/distroless/python3-debian12@sha256:2fdb0540…` | **3.11.2** | **no** — locks require `==3.12.*` | Google distroless, Apache-2.0 tooling, Debian 12 packages |
| E | `gcr.io/distroless/python3-debian13@sha256:60faad2e…` | **3.13.5** | **no** — wrong Python minor | as D, Debian 13 |
| F | `cgr.dev/chainguard/python@sha256:6a467605cd347cb7af8404af3648d01c2b39a967c342b70bbd5ef39dd0b74f5c` (free `latest`, Wolfi, created 2026-11-16) | **3.15.2** / glibc 2.44 / 4.0.3 | **no** as-is — wrong Python minor. Version-pinned `python:3.12` tags are a **paid** Chainguard subscription | Chainguard Images: free tier = `latest` only; signed (Sigstore) with SBOM attestations per Chainguard docs (not verified here: cosign not installed, per instructions) |
| G | **hybrid**: CPython 3.12.16 + 8 runtime libraries copied from B onto `gcr.io/distroless/cc-debian13@sha256:809d04afa1be033c441f76bb0051878c342fb76d0ea236bc6dc94b655fa0fbd6`, with their dpkg `status.d` stanzas so scanners still see them (`variants/Dockerfile.distroless-cc`) | 3.12.16 / glibc 2.41 / 3.5.7 | yes — built, smoke-tested (no shell in image) | distroless (Apache-2.0 tooling, Debian 13 packages). **Self-assembled**: no upstream "python 3.12 distroless" support; we own the library list and its updates |

Throwaway builds of the **runtime** image (the largest; the Factory and DA share the same
base layer) on B, C and G, all with the base image's own `pip`/`ensurepip` removed in the
final stage (`variants/`): every variant starts, becomes healthy, serves `/health` and
`/ready` with both the local and the LangGraph engine, and stops on SIGTERM with exit 0
(`base_review/startup_and_function.txt`). Compatibility checked: glibc everywhere (no musl);
asyncpg, cryptography (bundled OpenSSL 4.0.1), uvicorn, LangGraph, orjson/zstandard/xxhash,
sqlite3/lzma/bz2/zlib/uuid import on G. boto3/Bedrock is not in these locks (no
`providers-aws` dependency in the runtime/Factory/DA locks); its wheels are pure Python and
would be base-independent.

## 4. Scan results (unique package matches; distinct CVE ids in brackets)

| Image | Critical | High | Medium | Low | Neg. | Unknown | C+H in **loaded** packages | C+H with a fix available |
|---|---|---|---|---|---|---|---|---|
| A baseline (each of the 3 G2 images) | 15 [10] | 148 [50] | 126 | 32 | 59 | 16 | 38 | 104 |
| B newest slim (bare base) | 0 | 61 [19] | 76 | 18 | 50 | 16 | 14 | 2 |
| **B + runtime, pip removed** | **0** | **61 [19]** | **71** | **17** | 50 | 16 | 14 | 2 |
| C bookworm + runtime, pip removed | 3 [2] | 86 [30] | 129 | 20 | 86 | 35 | 17 | 0 |
| D distroless py3 debian12 (bare, 3.11) | 7 | 114 | 177 | 34 | 61 | 29 | — | 57 |
| E distroless py3 debian13 (bare, 3.13) | 4 | 71 | 121 | 29 | 57 | 29 | — | 0 |
| F Chainguard python latest (bare, 3.15) | 0 | 0 | 0 | 1 | 0 | 0 | 0 | 0 |
| **G hybrid distroless-cc + runtime** | **0** | **24 [14]** | **40** | **10** | 16 | 5 | 14 | 2 |

Package-level detail with LOADED/present-only tags: `base_review/summary.txt`.

### 4.1 Residual Highs on B (recommended), all 19 distinct CVEs

| CVE | Packages | Loaded? | Debian status |
|---|---|---|---|
| CVE-2026-19499, CVE-2026-5435, CVE-2026-84243 | libc6, libc-bin | **libc6 loaded** | won't fix (no-DSA) |
| CVE-2026-119373, -119374, -119379 | libsqlite3-0 | **loaded** | won't fix |
| CVE-2026-76642, -78408, -78409, -78410 | util-linux family (libuuid1, libblkid1, libmount1, libsmartcols1, liblastlog2-2, bsdutils, login, mount, util-linux) | **libuuid1 loaded**; others present-only | won't fix |
| CVE-2026-102010, CVE-2026-95619 | gcc-14-base, libgcc-s1, libstdc++6 | **libgcc-s1 loaded** | won't fix |
| CVE-2026-76844, CVE-2026-85091 | zlib1g | **loaded** | **fixed in 1:1.3.dfsg+really1.3.1-1+deb13u1** (not yet in the 2026-11-05 image) |
| CVE-2025-69720 | ncurses (libncursesw6, libtinfo6, ncurses-base, ncurses-bin) | present-only | won't fix |
| CVE-2026-54369, CVE-2026-54370 | libacl1 | present-only | won't fix |
| CVE-2026-82560, CVE-2026-9538 | perl-base | present-only | won't fix |

On G the present-only perl-base, ncurses, libacl1, login/mount/util-linux binaries and
bash/apt disappear; the loaded-package residual (libc6, sqlite, libuuid1, libgcc-s1, zlib) is
the same, plus libgomp1/libstdc++6 shipped by distroless `cc`.

### 4.2 Size and start-up

| Runtime image | Content (compressed) | Disk |
|---|---|---|
| A baseline | 74.4 MB | 325 MB |
| B, pip removed | 74.5 MB | 326 MB |
| C, pip removed | 76.5 MB | 334 MB |
| G hybrid | **49.9 MB** | **227 MB** |

Start-up: time-to-healthy and cold-import timings (`startup_and_function.txt`,
`import_time.txt`) were dominated by Docker Desktop/host noise on this Windows machine
(first-run 15–31 s, warm runs 3.5–11 s for every image, overlapping ranges). **No
base-dependent start-up difference is measurable here**; re-measure on Fargate.

## 5. Recommendation

**Safest supported base: B — `python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b`**
(Docker Official Image, Python 3.12.16, Debian 13 trixie, both in full security support),
with `pip`/`ensurepip` removed from the final stage. It removes **all 15 Criticals** and
reduces Highs from 148 to 61 package matches (50 → 19 distinct CVEs), with no compatibility
change and no new maintenance burden. Option G is the stronger hardening (24 High matches,
14 distinct; no shell, perl or apt) but is self-assembled — recommend it as a follow-up
decision once a maintenance owner for the copied-library list is named. C (bookworm) is
worse and in LTS; D/E/F do not provide Python 3.12 (F only under a paid subscription).

### 5.1 Exact remediation plan (for approval; not applied)

1. **Dependency review entry** in `D16_DEPENDENCY_REGISTER.md`: base
   `python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b`
   (index digest; linux/amd64 manifest `sha256:05a994d2344eb364cc186910f4fc8786a38215f39f00d0acc25bff33a08f4177`),
   pulled 2026-11-17, source `docker-library/python@3d7e95597e56a415d9e4abc0f15877e005d2cb2e:3.12/slim-trixie`,
   scan evidence `base_review/grype_base-new-slim-trixie.json`.
2. In all three Dockerfiles: change `ARG PYTHON_IMAGE=` and the
   `org.opencontainers.image.base.digest` label to that digest (builder and final stage use
   the same ARG). Also update `deploy/local/compose.yaml`'s clamd-gateway pin only if the
   compose owner wants one reviewed Python digest (separate change).
3. In each final stage, after `useradd`, add:
   ```dockerfile
   RUN rm -rf /usr/local/lib/python3.12/site-packages/pip \
              /usr/local/lib/python3.12/site-packages/pip-*.dist-info \
              /usr/local/lib/python3.12/ensurepip \
              /usr/local/bin/pip /usr/local/bin/pip3 /usr/local/bin/pip3.12
   ```
   (`pip` is never used at run time; the venv was built by uv.) Verified in
   `variants/Dockerfile.slim-nopip`: removes the 5 Medium + 1 Low pip advisories.
4. Rebuild with `deploy/containers/build.sh`, re-run `deploy/containers/smoke.sh`, syft and
   grype; record new image IDs/digests.
5. **Gate decision needed (W8 says "fail on HIGH/CRITICAL"):** no supported Python 3.12 base
   available to us is free of HIGH findings. Proposed policy: fail on any CRITICAL, and on any
   HIGH **with a fix available**; HIGHs that Debian marks won't-fix/no-DSA are allowed only
   through an explicit, dated, signed VEX/exception list reviewed at each re-pin (the 17
   won't-fix CVEs in §4.1). zlib (2 HIGH, fix available) would block until the next
   `python:3.12-slim` rebuild picks up `deb13u1` — re-pin then, or install the fixed `zlib1g`
   in the final stage (breaks digest-only provenance; not recommended).
6. Re-pin cadence: re-scan weekly; re-pin when a new `python:3.12-slim` digest fixes any
   loaded-package HIGH or any CRITICAL.

### 5.2 Expected residual after remediation (measured on the B + pip-removed variant)

**0 Critical, 61 High (19 distinct CVEs), 71 Medium, 17 Low, 50 Negligible, 16 Unknown** per
image (the same set in all three images). Of the High matches, 14 are in loaded libraries
(libc6, libsqlite3-0, libuuid1, libgcc-s1, zlib1g); 2 (zlib) have a fix available upstream;
the rest are Debian won't-fix. All other residual Highs are in present-only packages.
