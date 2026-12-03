# Release-readiness network approval request: N-1, N-2, N-3/N-4

> **2026-12-03 refresh (AR-20261203-B7-CLOSURE-01):** N-1 to N-4 were authorised (AR-1124-15) and
> executed on 2026-11-27 (`docs/architecture/D16F_RELEASE_SECURITY_VALIDATION_REPORT.md`). The new
> request for the remaining B1–B4 work is **§R** at the end of this document: requested, not
> authorised, nothing downloaded. Sections 0 to N-4 below are kept as the record of the earlier run.

> **Status:** architecturally recommended for approval (AR-1124-9). **Nothing below has been
> performed.** Actual network operations wait for explicit project-owner authorisation.
>
> **Updated 2026-11-26 against the final F7 source tree** (F7 closure, AR-1124-13; the exact
> commit and code-tree digest are in `docs/architecture/D16F_F7_CONSOLIDATED_ACCEPTANCE.md`).
> Changes in this update: the current pins and tool versions are listed exactly (§0); cosign
> signing and verification (N-4b) and signed build provenance (N-1b) are added as explicit
> items; the release build targets the final closure tree, not the F7.1 tree. No network
> operation is authorised by this update.
>
> **Out of scope:** pushing images or code, CI/CD activation, AWS access, vulnerability
> exceptions (Debian `wont-fix` findings included), and promoting the F7 evaluation image
> `panasa/agent-runtime:f7-eval-profile`. That image is local evaluation only and **must never
> be promoted**.
>
> **Gates:** grype stays the container vulnerability gate; Trivy remains an additional
> scanner.

## 0. Current state of the final source tree (read locally, no network)

| Item | Current value in the tree | Source |
|---|---|---|
| Base image (all three release images) | `python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b` (Debian 13) | `runtime/`, `control-plane/`, `decision-authority/Dockerfile` (`ARG PYTHON_IMAGE`, `org.opencontainers.image.base.digest`) |
| uv build image | `ghcr.io/astral-sh/uv:0.12.3@sha256:2d890623d310b57771ce840f0da5eed5fc6d657da05ffaa45d82797b53fa3abc` | same Dockerfiles (`ARG UV_IMAGE`) |
| Local compose Python image (not a release image) | `python:3.12-slim@sha256:2c941e86…` | `deploy/local/compose.yaml` (kept unless the review extends N-1) |
| Release build | `deploy/containers/build.sh`, `--provenance=false` (reproducible image IDs, D16E G2) | build script |
| Action references to pin | `@PIN_REQUIRED` ×19 in `d16e-verify.yml`, ×16 in `d16e-deploy-nonprod.yml` (13 actions + 3 images, unchanged list in N-2) | workflows (inactive) |
| Last local scanner evidence | grype 0.120.1, DB schema v6.1.10 built 2026-11-16 (stale); syft 1.54.1 | `evidence/d16f/f6_container/`, `f7_toolchain/high_findings_review.md` |
| Fixable HIGH findings awaiting N-1 | `zlib1g` (2 CVEs, fixed in `+deb13u1`); 59 further HIGH rows have no Debian fix | `f7_toolchain/high_findings_review.md` |
| Python dependency locks | 11 `uv.lock` files, hash-pinned, consistent (`uv lock --check --offline`) | `evidence/d16f/lock_check_f72.txt` and the closure lock check |

Common rules for every item:

- Run from the operator workstation only.
- Downloads go into a new, empty directory per artefact.
- Every artefact is verified (digest, checksum and signature where the publisher provides
  them) before use.
- Every external destination and verification result is written to
  `docs/architecture/evidence/d16f/release_readiness/`.
- No credentials are sent, except anonymous registry pulls and an optional read-only GitHub
  token for the API rate limit (supplied by the operator, never written to a file or log).

## N-1: base-image refresh and complete release-image rebuild

| Field | Content |
|---|---|
| Purpose | Fix the two fixable HIGH findings (`zlib1g`, fixed in `+deb13u1`), then produce the release images from a clean checkout of the final approved code |
| Destinations | `registry-1.docker.io`, `auth.docker.io` and the Docker Hub content CDN (Docker Official Image `python:3.12-slim`, Debian 13 "trixie"). `ghcr.io` (uv image; the current pin `0.12.3@sha256:2d890623…` is kept unless the review requires a change). `pypi.org` / `files.pythonhosted.org` (wheels already pinned **by hash** in the committed `uv.lock` files; no new package, no version change) |
| Operations | (1) Resolve the current `python:3.12-slim` multi-arch index digest and its `linux/amd64` manifest (`docker buildx imagetools inspect`); record both. (2) Pull by that digest only. (3) Rebuild `runtime`, `control-plane` and `decision-authority` with `deploy/containers/build.sh` from a **clean checkout of the approved commit** (`VCS_REF` without `-dirty`). (4) SBOM (syft) and grype scan on each image; (5) `vuln_gate` |
| Integrity | Digest pinning (the Dockerfile `ARG PYTHON_IMAGE=…@sha256:`). Compare the resolved digest against the Docker Official Images metadata (`docker-library/repo-info`) for the same tag. `uv sync --frozen` refuses any wheel whose hash differs from `uv.lock`. Reproducibility check: two builds of the same tree give the same image ID (as D16E G2) |
| Expected repository changes | `runtime/Dockerfile`, `control-plane/Dockerfile`, `decision-authority/Dockerfile` (`PYTHON_IMAGE` digest and the `org.opencontainers.image.base.digest` label). `deploy/local/compose.yaml` and `deploy/local/c2/compose.yaml` keep their own pin unless the review extends the refresh to them. Evidence files. **No `uv.lock` change** |
| Acceptance | `zlib1g` HIGH findings gone; no new CRITICAL; residual HIGH findings listed individually for separate review. **No exception is drafted or accepted.** `vuln_gate` result recorded as is |

## N-1b: build provenance (signed, separate from the image)

| Field | Content |
|---|---|
| Purpose | Record how each release image was built (source commit, clean tree, builder, base digest, lock digests) without changing the reproducible image itself |
| Destinations | none beyond N-1 and N-4b (provenance is generated locally) |
| Operations | After each N-1 build: generate an in-toto SLSA v1 provenance statement (subject = image digest; materials = source commit, Dockerfile digest, base-image digest, uv image digest, `uv.lock` digests; builder = `deploy/containers/build.sh` with its digest); attach it with `cosign attest --type slsaprovenance1` (N-4b). BuildKit's inline `--provenance` stays off so image IDs remain reproducible |
| Integrity | `cosign verify-attestation` against the same key; the statement's subject digest must equal the scanned and signed image digest |
| Expected repository changes | evidence only (provenance JSON, verification output); optionally a small generator script under `deploy/containers/` if the review prefers it to a manual step |

## N-4b: cosign signing and verification (rehearsal)

| Field | Content |
|---|---|
| Purpose | Prove the sign → verify path of F11 on the rebuilt images and attestations (image signature, SBOM attestation, provenance attestation) |
| Destinations | the cosign release (N-4). **Key-based signing needs no network.** Keyless signing would contact `fulcio.sigstore.dev`, `rekor.sigstore.dev` and `oauth2.sigstore.dev`; it is **not proposed** for this rehearsal |
| Key | A local, rehearsal-only key pair generated for this run (`cosign generate-key-pair`), password from the operator, never committed; destroyed after the run. **Not** the Panasa production signing key (which never leaves Panasa's release system) and **not** a customer key (no customer key enters the Factory or the Harness) |
| Operations | `cosign sign --key` by digest (local registry or OCI layout only; **no push** to any remote registry); `cosign attest` for the syft SBOM (SPDX) and the N-1b provenance; `cosign verify` / `verify-attestation` with the public key; a negative test: a modified image digest and a wrong key must both fail verification |
| Integrity | signatures bound to digests only, never tags; verification output recorded |
| Expected repository changes | evidence only; the public rehearsal key may be recorded in the evidence with a clear "rehearsal, not trusted" label |

## N-2: verified GitHub Action commit-SHA pinning

| Field | Content |
|---|---|
| Purpose | Replace every `@PIN_REQUIRED` in `.github/workflows/d16e-verify.yml` and `d16e-deploy-nonprod.yml` with a reviewed full commit SHA (actions) or image digest (container images). The workflows stay inactive |
| Destinations | `api.github.com` (read-only: tags, releases, commits); `github.com` (release pages and signatures); `registry-1.docker.io` / `ghcr.io` (image digests for `anchore/grype`, `anchore/syft`, `aquasec/trivy`) |
| References (13 actions + 3 images) | `actions/checkout`, `actions/upload-artifact`, `actions/download-artifact`, `astral-sh/setup-uv`, `aws-actions/configure-aws-credentials`, `aws-actions/amazon-ecr-login`, `hashicorp/setup-terraform`, `gitleaks/gitleaks-action`, `google/osv-scanner-action/osv-scanner-action`, `sigstore/cosign-installer`, `aquasecurity/trivy-action`, `trufflesecurity/trufflehog`, `docker/setup-buildx-action`; images `anchore/grype`, `anchore/syft`, `aquasec/trivy` |
| Operations | For each reference: choose a release tag (latest stable at review time, recorded); resolve the tag to its commit SHA through the API; confirm the tag is not lightweight-moved (annotated tag object or release commit, cross-checked on two endpoints); confirm the publisher's signed release where available; record `owner/repo@<sha> # <tag>` |
| Integrity | A full 40-hex SHA only; no tag or branch references. A diff review of each action's `action.yml` at that SHA for unexpected network calls or permissions |
| Expected repository changes | The two workflow files only (each `@PIN_REQUIRED` replaced with `@<sha> # vX.Y.Z`); an evidence table |

## N-3 / N-4: approved security tools and current vulnerability databases

| Item | Destination | Artefact | Integrity |
|---|---|---|---|
| grype DB (N-3) | `grype.anchore.io` | current v6 database (the local one was built 2026-11-16) | checksum in the DB listing; `grype db status` = valid; built date recorded |
| grype tool (N-3) | Docker Hub `anchore/grype` | the pinned digest (the same `0.120.1` unless the review updates it) | image digest |
| Trivy (N-3) | `ghcr.io/aquasecurity/trivy` (image) | image by digest | digest + cosign signature (`aquasecurity` keyless identity) |
| Trivy DBs (N-3) | `ghcr.io/aquasecurity/trivy-db`, `trivy-java-db`, `trivy-checks` | OCI artefacts | OCI digests recorded; Trivy verifies them |
| syft (N-4) | Docker Hub `anchore/syft` | pinned digest (local `v1.54.1` today) | digest |
| cosign (N-4) | `github.com/sigstore/cosign/releases` | release binary | SHA-256 checksum file + signature verification |
| gitleaks (N-4) | `github.com/gitleaks/gitleaks/releases` | release binary | checksum file |
| trufflehog (N-4) | `github.com/trufflesecurity/trufflehog/releases` | release binary | checksum file + signature |
| bandit, semgrep (N-4, **required**, AR-1124-9) | `pypi.org` / `files.pythonhosted.org`; semgrep rule packs from `semgrep.dev` (`p/python`, `p/security-audit`) | an isolated tool venv **outside** the project locks; rule packs saved by version | hashes recorded (`pip download --require-hashes`); rule-pack digests recorded; semgrep run with `--metrics=off` |

**Runtime egress to decide** (it affects later scans, not the downloads):

- trufflehog `--results=verified` contacts credential issuers, so run it with
  `--no-verification` locally;
- cosign keyless verification uses the public Rekor/Fulcio services;
- semgrep metrics must be off.

**Expected repository changes:** evidence files only (tool versions, digests, database
dates, scan outputs). No project dependency or lock change.

## Order and verification after approval

N-3/N-4 (tools and databases) → N-1 (base refresh, clean rebuild of the final closure tree,
SBOM, scan with the current database, Grype gate, Trivy secondary) → N-1b/N-4b (provenance,
signing and verification) → secret and code scans of the final tree (Gitleaks, TruffleHog
`--no-verification`, Bandit, Semgrep `--metrics=off`) → N-2 (pins).

After that: the full project gate, the emulator suite, and a comparison of the final
committed tree with the tested tree. All results are reported, including residual findings,
for the separate exception review.

## Additional conditions (AR-1124-9)

- TruffleHog runs with `--no-verification` locally: no credential verification calls.
- Semgrep telemetry is off (`--metrics=off`, `SEMGREP_SEND_METRICS=off`).
- N-2 reviews transitive action dependencies and every script an action downloads, not only
  `action.yml`.
- Every additional destination (registry mirrors, signature transparency logs, scanner
  database CDNs) is recorded here before it is accessed.
- Locked-wheel hash enforcement is verified by a negative test: a tampered hash in a scratch
  copy of a lock must make `uv sync --frozen` fail.
- Dependency locks and reproducibility checks are never weakened. No vulnerability exception
  is approved.
- **Order once authorised:** tools and databases → base-image refresh → build all three
  images from the clean, final approved F7 closure tree → SBOMs and scans → provenance and
  signatures (rehearsal key) → action SHAs and image digests → CI deployment workflows stay
  inactive.
- The F7 evaluation image `panasa/agent-runtime:f7-eval-profile` is never promoted, signed or
  attested.

## Authorisation and recorded content-delivery destinations (AR-1124-15, 2026-11-27)

N-1 to N-4 were **authorised** by the project owner (AR-1124-15), limited to the destinations,
tools, versions, dependency artefacts, integrity checks and repository changes above. Recorded
here BEFORE access, as the conditions require: the content-delivery hosts that the documented
destinations redirect to (same publishers; no other operation):

| Documented destination | Content delivery it redirects to |
|---|---|
| Docker Hub (`registry-1.docker.io`, `auth.docker.io`) | `production.cloudflare.docker.com` (Docker Hub content CDN) |
| `ghcr.io` | `pkg-containers.githubusercontent.com` (GHCR blob storage) |
| `github.com/<publisher>/releases` | `objects.githubusercontent.com`, `release-assets.githubusercontent.com` (release asset storage) |
| `grype.anchore.io` | the database archive URL named in its own `latest.json` listing (recorded with the download) |
| Trivy image cosign signature (keyless `aquasecurity` identity, documented integrity check) | Sigstore public-good trust root and transparency log: `tuf-repo-cdn.sigstore.dev`, `rekor.sigstore.dev` (verification only; no signing, no upload) |

Trivy's own version check and telemetry are disabled (`--skip-version-check`); its databases are
pulled only from the documented `ghcr.io` repositories (explicit `--db-repository`,
`--java-db-repository`, `--checks-bundle-repository`), never from Trivy's default mirror.
Semgrep rule packs are fetched once from `semgrep.dev` and run from the saved files with
`--metrics=off` and the version check disabled. No repository source code, credential, customer
information or secret is transmitted.

## R. Refreshed request (2026-12-03, AR-20261203-B7-CLOSURE-01): downloads for B1–B4 phases 2–5

> **Status: requested, not authorised. Nothing in this section has been downloaded.** The
> AR-1124-15 authorisation covered the N-1 to N-4 run of 2026-11-27; it is not reused for this
> run. Execution sequence and decisions: `docs/architecture/D16F_AWS_NONPROD_READINESS_PLAN.md`
> §15 (phases 2–5, decisions D-1, D-3, D-5).
>
> **This section covers read-only downloads only.** It does **not** cover CI activation (N-5), AWS
> deployment, or any external publishing: no registry push outside the loopback host, no
> transparency-log upload, no Git push, no package publication.

### R.1 Not requested: cached and already verified (2026-11-27)

Reused from the operator workstation's tool directory after an **offline** re-check of the
recorded checksum or digest (`evidence/d16f/release_readiness/tools.md`):

| Tool | Version | Recorded integrity |
|---|---|---|
| cosign | v3.1.6 | SHA-256 `0a5abb35…3ddf`, keyless bundle verified |
| gitleaks | 8.30.1 | SHA-256 `d29144de…fc4e` (archive) |
| trufflehog | 3.100.1 | SHA-256 `c09bf466…16ea` (archive), signed checksum file |
| grype | 0.120.1 | `anchore/grype@sha256:2b09e745…56d1` (the validated digest; the upstream tag was re-pushed, so the tag is never used) |
| syft | 1.54.1 | `anchore/syft@sha256:3eb5379b…49b1aa` |
| Trivy | 0.76.2 | `aquasecurity/trivy@sha256:8f6bb947…768fb`, keyless signature verified |
| uv build image | 0.12.3 | `ghcr.io/astral-sh/uv@sha256:2d890623…abc` |
| bandit, semgrep | 1.9.4, 1.136.0 | `sast_tools_requirements.lock` (hash-locked wheels) |
| semgrep rule packs | p/python, p/security-audit | `de5bc79d…23f5`, `6d2f9a77…ee1313` (saved; not refreshed, for comparability) |

### R.2 Requested downloads

| ID | Purpose | Destination(s) | Tool / artefact and version | Digest or checksum known now | Verification | Expected repository changes | Evidence |
|---|---|---|---|---|---|---|---|
| R-N3a | Current grype vulnerability database (the cached one dates from 2026-11-27) | `grype.anchore.io` (`/databases/v6/latest.json`, then the archive it names) | grype DB schema v6 (latest at download) | no (published in the listing) | listing checksum matches the archive; `grype db status` valid; build time recorded | none | `tools.md`, `network_log.md` |
| R-N3b | Current Trivy vulnerability and Java databases | `ghcr.io/aquasecurity/trivy-db:2`, `ghcr.io/aquasecurity/trivy-java-db:1` (+ GHCR blob storage) | OCI artefacts, fetched by the cached Trivy 0.76.2 | no (recorded on pull) | OCI digests recorded; Trivy verifies; explicit `--db-repository` and `--java-db-repository`; `--skip-version-check` | none | same |
| R-N3c | Misconfiguration checks for `trivy config` (IaC, Dockerfiles, compose); listed in N-3 but never fetched | `ghcr.io/aquasecurity/trivy-checks` (+ GHCR blob storage) | OCI checks bundle | no | OCI digest recorded; explicit `--checks-bundle-repository` | none | same |
| R-N4a | checkov for IaC scanning (the version in `d16e-verify.yml`) | `pypi.org`, `files.pythonhosted.org` | checkov 3.2.469 and its full dependency closure, in an isolated tool environment **outside** the project locks | no (hashes recorded on download) | `pip download` of the closure; a hash-locked requirements file committed as evidence; offline install with `--require-hashes`; run with no API key (no Bridgecrew/Prisma platform) and `--skip-download` | none (evidence only) | `checkov_requirements.lock`, `tools.md` |
| R-N4b | osv-scanner for dependency analysis | `ghcr.io/google/osv-scanner-action` (+ GHCR blob storage) | the osv-scanner image used by the already-pinned action `google/osv-scanner-action@32d3cd48…` (v2.7.1); tag resolved to a digest once, then used by digest | no (resolved on download) | digest recorded and compared with the image the pinned action references; publisher signature verified where published | none | `tools.md` |
| R-N4c | Offline vulnerability database for osv-scanner, so lockfile contents are never sent to `api.osv.dev` | `osv-vulnerabilities.storage.googleapis.com` (PyPI ecosystem archive) | OSV offline database, PyPI ecosystem | no | archive size and SHA-256 recorded; scan runs with `--offline` (no queries) | none | `tools.md`, `network_log.md` |
| R-N1 | Base image carrying the `libzstd1` fix (B1) | `registry-1.docker.io`, `auth.docker.io` (+ Docker Hub CDN); `github.com` (`docker-library/repo-info`, sparse clone) | `python:3.12-slim` (Debian 13), index and `linux/amd64` manifest resolved, then pulled **by digest** | no (current pin `191083cd…` is the one being replaced) | digest matches `repo-info` for the tag; inside the image, `libzstd1` is at least `1.5.7+dfsg-1+deb13u1` (offline `dpkg-query`). **If the fix is not yet published, stop and report; no `apt` fallback** | the three Dockerfiles: `PYTHON_IMAGE` digest and `org.opencontainers.image.base.digest` label | `base_image_inspect.txt` |
| R-N1b | Release builds of the three images from the approved commit | `pypi.org`, `files.pythonhosted.org` (locked wheels only) | wheels pinned by hash in the 11 product `uv.lock` files; base and uv images by digest | yes (hashes in `uv.lock`) | `uv sync --frozen` refuses any hash mismatch; hash negative test repeated; two builds byte-identical | none beyond R-N1 | build records, SBOMs, scans |
| R-N1h | **Only if D-1 = hybrid:** hybrid base | `gcr.io` (distroless) and the content-delivery hosts it redirects to (recorded **before** access); Sigstore verification hosts already listed below | `gcr.io/distroless/cc-debian13`, resolved to a digest, then pulled by digest | no | keyless cosign signature of the distroless image verified (publisher identity recorded); digest pinned | variant Dockerfiles per service and the library-list file (with a named owner) | `base_image_inspect.txt`, smoke results |
| R-D3 | **Only if D-3 approved:** B3 evaluation lock bump | `pypi.org`, `files.pythonhosted.org` | `uv lock --upgrade-package filelock --upgrade-package setuptools` in `packages/rag-engine/evaluation/semantic` only (`filelock` to at least 4.2.1, `setuptools` to at least 84.1.0) | no | lock diff limited to those packages and their required dependencies; hashes present; 11 product locks unchanged (`uv lock --check --offline`) | `packages/rag-engine/evaluation/semantic/uv.lock` only | lock diff, Trivy fs and osv results |
| R-B4a | **Only if D-5 = yes:** loopback registry for the B4a signing rehearsal | `registry-1.docker.io` (+ Docker Hub CDN) | Docker Official Image `registry` (version 2.x or 3.x, chosen at review), pulled by digest | no | digest matches `repo-info`; bound to `127.0.0.1` only; no authentication to any remote registry; deleted after the rehearsal | none | `signing/verification_results.txt` |

Keyless signature verification (R-N1h, re-checks of cosign and trufflehog material) uses only the
Sigstore hosts already recorded under AR-1124-15: `tuf-repo-cdn.sigstore.dev`,
`rekor.sigstore.dev`. Verification only: no signing, no upload.

### R.3 Network restrictions

- Operator workstation only. Each artefact goes into a new, empty directory.
- Anonymous registry pulls. An optional read-only GitHub token (operator-supplied, never written to
  a file or log) only for the API rate limit.
- No repository source code, credential, customer information, lockfile content or secret is
  transmitted. osv-scanner runs `--offline`; checkov without an API key; Trivy with the version
  check off and databases only from the repositories above; Semgrep `--metrics=off` and version
  check off; TruffleHog `--no-verification --no-update`.
- All scans run **offline** (`--network none` for container-based scanners) against the
  downloaded databases.
- Every external operation is logged with its UTC time in
  `docs/architecture/evidence/d16f/b1b4/network_log.md`. Any additional host (redirects, mirrors,
  CDNs) is recorded here **before** it is accessed; an unlisted destination stops the run.

### R.4 Expected repository changes and evidence outputs

| Change | Condition | Approval class |
|---|---|---|
| Three Dockerfiles (base digest and label) | R-N1 succeeds | [B] base-image refresh |
| Hybrid variant Dockerfiles and the library list | D-1 = hybrid | [B] + architecture decision |
| `packages/rag-engine/evaluation/semantic/uv.lock` | D-3 approved | [D] dependency upgrade |
| Evidence under `docs/architecture/evidence/d16f/b1b4/` | always | covered by the execution approval |

**No** product `uv.lock` change, **no** workflow change (that is phase 7), **no** Terraform change.

Evidence outputs: `network_log.md`; `tools.md` (versions, digests, checksums, database build
times); `base_image_inspect.txt`; per-image build records with two-build reproducibility checks;
SPDX SBOMs; grype, `vuln_gate` and Trivy reports with a comparison against 2026-11-27; a review
of Trivy-only fixable HIGH findings; checkov, `trivy config`, osv-scanner and Trivy fs reports with
triage files; signing and attestation verification results, including the negative tests; the
evaluation-image non-promotion check.

### R.5 Conditions carried forward from AR-1124-9 and AR-1124-15

Grype stays the gate of record and Trivy the cross-check. No vulnerability exception is drafted or
approved. Dependency locks and reproducibility checks are never weakened. The F7 evaluation image
`panasa/agent-runtime:f7-eval-profile` is never promoted, signed or attested. The rehearsal
signing key is disposable and destroyed after use; no Panasa production key and no customer key
are used.

## S. Requests from the B1–B4 remediation round (2026-12-03, AR-20261203-RELEASE-SECURITY-02)

> **Status: requested, not authorised. Nothing in this section has been downloaded.** The details,
> exact references and verification mechanisms are in the linked evidence. Every item is a
> read-only, anonymous download; no repository content and no credentials are sent.

| # | Purpose | Reference / destinations | Verification | Evidence |
|---|---|---|---|---|
| S-1 | **Retroactive approval** of `download-r2.pytorch.org` | 4 GETs of torch 2.14.1 wheel `.metadata` files, linked from the approved `download.pytorch.org/whl/cpu` index during the B3 `uv lock`. Reported as a deviation; no further access | uv hash checking; no artifact from that host is in any image | `b1b4_remediation/b3/network_log.md` |
| S-2 | B1 base refresh | `docker.io/library/python:3.12-slim-trixie`, newest digest, linux/amd64 | index digest; BuildKit provenance and SBOM attestations; docker-library source commit; accept only if `libzstd1 >= 1.5.7+dfsg-1+deb13u1` | `b1b4_remediation/b1/BASE_IMAGE_COMPARISON.md` §5 #1 |
| S-3 | B1 hybrid refresh (option G) | `gcr.io/distroless/cc-debian13:nonroot`, newest digest | cosign keyless (`keyless@distroless.iam.gserviceaccount.com`, `https://accounts.google.com`); Sigstore `rekor.sigstore.dev`, `tuf-repo-cdn.sigstore.dev` | same, #2 |
| S-4 | B1 optional comparisons | `docker.io/ubuntu/python:3.12-24.04_stable`; `registry.access.redhat.com/ubi9/python-312` | Canonical: mechanism to be confirmed first. Red Hat: release-key signature | same, #3–#4 |
| S-5 | B4 disposable local registry | `docker.io/library/registry:3`, newest digest, linux/amd64, loopback-only use | index digest; provenance attestation; docker-library source commit | `b1b4_remediation/b4/LOCAL_REGISTRY_VALIDATION_PLAN.md` §1 |
| S-6 | Verified osv-scanner binary (replaces the unsigned image) | GitHub release `google/osv-scanner` v2.7.1 assets (`github.com`, `objects.githubusercontent.com`); a pinned verifier (`slsa-verifier` or `gh`) as its own hashed item; Sigstore destinations | tag-to-commit check (`02f96a40…`); SLSA or GitHub attestation verification, **if published for that release** (to be confirmed first) | `b1b4_remediation/osv/OSV_SCANNER_IMAGE_ASSESSMENT.md` |
| S-7 | **Retroactive acknowledgement** of TruffleHog network contacts | One self-update check by TruffleHog 3.100.1 in this round (no `--no-update`; replacement failed; binary hash unchanged, `86a0554d…`), and secret **verification** calls in the earlier phase 6 run (one candidate: a public wheel hash). No credential or repository content sent. From now on every invocation uses `--no-update --no-verification` | binary SHA-256 matches the verified release archive member | `b1b4_remediation/final/secret_scan.md` |

Not requested: any production base replacement, Dockerfile change, Terraform security change,
vulnerability exception, scanner ignore rule, registry push outside loopback, CI activation or AWS
access. Each of those needs its own approval (`b1b4_remediation/SUMMARY.md`).
