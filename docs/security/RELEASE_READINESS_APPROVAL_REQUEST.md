# Release-readiness network approval request: N-1, N-2, N-3/N-4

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
