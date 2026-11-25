# Release-readiness network approval request: N-1, N-2, N-3/N-4

> **Status:** architecturally recommended for approval (AR-1124-9). **Nothing below has been
> performed.** Actual network operations wait for explicit project-owner authorisation.
>
> **Out of scope:** pushing images or code, CI/CD activation, AWS access, vulnerability
> exceptions (Debian `wont-fix` findings included), and promoting the F7 evaluation image
> `panasa/agent-runtime:f7-eval-profile`. That image is local evaluation only and **must never
> be promoted**.
>
> **Gates:** grype stays the container vulnerability gate; Trivy remains an additional
> scanner.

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

N-3/N-4 (tools and databases) → N-1 (base refresh, clean rebuild, scan with the current
database) → N-2 (pins).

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
  images from the clean, final approved F7.1 tree → SBOMs and scans → action SHAs and image
  digests → CI deployment workflows stay inactive.
