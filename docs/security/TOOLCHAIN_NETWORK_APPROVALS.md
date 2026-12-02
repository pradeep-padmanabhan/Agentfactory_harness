# Security toolchain - activities that need network access or approval

Status: D16F F7 W6, updated 2026-12-03. Items 1-6 of section 1 and section 2 were performed
under AR-1124-15 on 2026-11-27 (`docs/architecture/D16F_RELEASE_SECURITY_VALIDATION_REPORT.md`;
tool versions there differ from the planned ones below: bandit 1.9.4, semgrep 1.136.0). Item 7
(checkov, osv-scanner) and item 8 (ZAP) were **not** performed. The current request is
`RELEASE_READINESS_APPROVAL_REQUEST.md` section R (requested, not authorised). Each item still needs the approval named in the
last column before it is done. IDs N-x refer to `docs/architecture/D16F_F7_PLAN.md` §9.

## 1. Downloads (network approval; dependency approval where noted)

| # | Activity | Why | Approval |
|---|---|---|---|
| 1 | Pull a refreshed `python:3.12-slim` digest (and the matching `uv` digest), rebuild, rescan | fixes the 2 HIGH `zlib1g` findings with a published fix (`f7_toolchain/high_findings_review.md`) | N-1: network, then base-image review |
| 2 | Fetch a current grype vulnerability DB (local DB built 2026-11-16) | findings may change with a newer DB | N-3: network |
| 3 | Fetch the Trivy binary (or `aquasec/trivy` image by digest) and its vulnerability + misconfiguration (checks bundle) databases | `trivy config` and the secondary image scan | N-3: network |
| 4 | Fetch the trufflehog binary/action | secondary secret scanner | N-4: network and dependency approval |
| 5 | Fetch gitleaks, cosign, syft binaries into the offline cache | secrets, signing, SBOM | N-4: network and dependency approval |
| 6 | Install bandit 1.8.6 and semgrep 1.142.0 and download semgrep rule packs `p/python`, `p/security-audit` | inactive CI SAST jobs; local SAST beyond ruff `S` | N-4: network and dependency approval |
| 7 | Fetch checkov 3.2.469 and osv-scanner | IaC and SCA jobs | N-4: network and dependency approval |
| 8 | Fetch the OWASP ZAP image (pinned by digest) | DAST (`DAST_PLAN.md`) | N-7: network + approved QA environment |
| 9 | Any `uv sync` that would change a lock file | not needed by F7; lock files untouched | dependency approval |

## 2. Commit SHA / digest resolution (network: GitHub API / registries, then pipeline review)

Every `@PIN_REQUIRED` must be replaced with a full commit SHA (actions) or image digest
(container images), verified against the release tag. No value has been guessed.

| Reference | Workflow | Occurrences |
|---|---|---|
| `actions/checkout` | verify, deploy | 8 |
| `actions/upload-artifact` | verify, deploy | 2 |
| `actions/download-artifact` | deploy | 1 |
| `astral-sh/setup-uv` | verify | 2 |
| `gitleaks/gitleaks-action` | verify | 1 |
| `trufflesecurity/trufflehog` (new, F7) | verify | 1 |
| `google/osv-scanner-action/osv-scanner-action` | verify | 1 |
| `hashicorp/setup-terraform` | verify, deploy | 3 |
| `aquasecurity/trivy-action` (new, F7) | verify | 1 |
| `docker/setup-buildx-action` (new, F7) | verify | 1 |
| `aws-actions/configure-aws-credentials` | deploy | 4 |
| `aws-actions/amazon-ecr-login` (new, F7) | deploy | 2 |
| `sigstore/cosign-installer` | deploy | 2 |
| image `anchore/grype` | verify | 1 |
| image `aquasec/trivy` (new, F7) | verify | 1 |
| image `anchore/syft` (new use in deploy, F7) | deploy | 1 |

Also to record at review: the digest of `anchore/syft:v1.54.1` (verify workflow uses a tag),
the buildx/BuildKit versions (multiple `--output` entries need buildx >= 0.13), and the cosign
version. This is N-2.

## 3. Runtime network behaviour of the prepared CI (decide at pipeline review)

- **trufflehog `--results=verified`** contacts each detected credential's provider to verify
  it. This is outbound traffic carrying a candidate secret to its own issuer; approve or
  switch to unverified mode with a separate triage process.
- **cosign sign / attest** with default settings records entries in the public Sigstore
  transparency log (Rekor), which publishes image digests and signature metadata. The existing
  `cosign verify` step relies on the same default. Keep, or move to a private log /
  `--tlog-upload=false` with matching verification flags - a pipeline-review decision.
- Trivy and grype download their databases at run time unless an offline DB is provided.
- semgrep registry rule packs are fetched at run time (`--config p/...`); semgrep metrics
  should be disabled (`--metrics=off`) when the job is activated.

## 4. Activation and execution approvals

| Activity | Approval |
|---|---|
| Activate `d16e-verify.yml` / `d16e-deploy-nonprod.yml` (add triggers, set vars, environments) | N-5: CI/CD activation approval |
| Run the deploy workflow (AWS OIDC roles, KMS signing key, ECR) | D16E approvals A-E and N-6 where applicable |
| DAST against QA | N-7 (`DAST_PLAN.md`) |
| Independent penetration test | N-8 (`PENTEST_SCOPE.md`) |
| Any vulnerability exception for a residual HIGH | N-10: signed, time-limited exception by the approver only |
| Enabling ruff `S` as a gate in agent-harness, providers-aws, runtime | coordination with the package owners (no network) |
