# D16F — Release security validation report (N-1 to N-4)

> **Basis:** AR-1124-15 (2026-11-27): F7 accepted as closed local development milestones; N-1 to
> N-4 authorised as defined in `docs/security/RELEASE_READINESS_APPROVAL_REQUEST.md`.
>
> **Result in one line:** tools, databases, base image, clean reproducible rebuilds, SBOMs,
> scans, pins, rehearsal signing and provenance all completed and verified; **the container
> vulnerability gate FAILS** (82 HIGH rows without an available fix, identical in all three
> images; 0 CRITICAL; no fixable HIGH per grype) and **no exception was drafted or approved**.
> The **full local gate also FAILED** (intermittent standard-recovery process tests, root cause
> open, §10). The emulator, Terraform, lock, database-fingerprint and tree-digest checks passed.
> **Not release-ready, not production-ready.**
>
> **Not done (prohibited):** no Git push or merge, no registry push, no CI/CD activation, no AWS
> access, no Terraform apply, no persistent migration, no customer or Panasa production key, no
> vulnerability exception, no DAST or penetration test, no H-6 activation. The F7 evaluation image
> was not promoted, signed or attested.

## 1. Network operations performed

Every external operation is listed with its UTC time in
`evidence/d16f/release_readiness/network_log.md`. Destinations used — all documented in the
request, the content-delivery hosts recorded there **before** access:

| Destination | Purpose |
|---|---|
| `grype.anchore.io` | grype v6 DB listing and archive |
| `github.com` (+ release asset storage) | cosign, gitleaks, trufflehog releases and checksums; latest-release tags; `git ls-remote` of 13 actions; shallow clones for action review (13 + transitive `aquasecurity/setup-trivy`); `docker-library/repo-info` (sparse) |
| `api.github.com` | read-only commit lookup per action tag (second endpoint) |
| `ghcr.io` (+ GHCR blob storage) | Trivy image (by digest) and its signature; Trivy DB, Java DB |
| `tuf-repo-cdn.sigstore.dev`, `rekor.sigstore.dev` | keyless signature **verification** of cosign, trufflehog checksums and the Trivy image (no signing, no upload) |
| `registry-1.docker.io`, `auth.docker.io` (+ Docker Hub CDN) | `python:3.12-slim` resolution and pull by digest; tool image digests (grype, syft, trivy) |
| `pypi.org`, `files.pythonhosted.org` | locked wheels during the image builds (hash-verified by `uv sync --frozen`); bandit/semgrep wheels for an isolated tool environment |
| `semgrep.dev` | rule packs `p/python`, `p/security-audit` (saved once) |

No repository source code, credential, customer information or secret was transmitted. Scans ran
**offline** (`--network none`) against local databases. Semgrep metrics and version check off;
Trivy version check off and databases only from the documented `ghcr.io` repositories; trufflehog
`--no-verification --no-update`.

## 2. Verified tools

Full table: `evidence/d16f/release_readiness/tools.md`.

| Tool | Version | Integrity |
|---|---|---|
| cosign | v3.1.6 | checksum `0a5abb35…3ddf` + keyless bundle (Sigstore project identity) |
| gitleaks | 8.30.1 | publisher checksum |
| trufflehog | 3.100.1 | publisher checksum + keyless signature of the checksum file |
| grype | 0.120.1 `anchore/grype@sha256:2b09e745…56d1` | pinned digest (published manifest list). **Observation:** the `v0.120.1` tag now resolves to `sha256:e4a44ef4…` (re-pushed upstream); the validated digest is pinned, not the tag |
| grype DB | schema v6.1.10, built 2026-11-27 06:22 UTC | listing checksum `b1f98648…01cf` matched; status valid |
| syft | 1.54.1 `sha256:3eb5379b…49b1aa` | digest equals the Docker Hub tag |
| Trivy | 0.76.2 `sha256:8f6bb947…768fb` | keyless signature (aquasecurity release workflow); identical digest on Docker Hub |
| Trivy DB / Java DB | updated 2026-11-27 07:06 / 00:57 UTC | OCI artefacts, Trivy-verified |
| bandit / semgrep | 1.9.4 / 1.136.0 | isolated venv, installed offline with `--require-hashes` (`sast_tools_requirements.lock`) |
| semgrep rules | p/python 151, p/security-audit 225 | `de5bc79d…23f5`, `6d2f9a77…ee1313` |

## 3. Base image and service images

**Base:** `python:3.12-slim` (Debian 13 trixie) refreshed to index
`sha256:191083cdf6c7bda8c76158983163ead5d5cf7b77cf3033e805bb0f5296f51b4b` (linux/amd64
`sha256:4a68d3169325c47e1bafbb86425220f03fbdff6f079a419e8d39407183288217`, built 2026-11-24);
both digests match `docker-library/repo-info` (commit `cd62551d`). Changed in the three
Dockerfiles (`PYTHON_IMAGE`, base-digest label). uv image pin unchanged; **no `uv.lock` change**.

**Release images** built from a **clean checkout** of commit `f84e427a710ca890e965e1347a8b2e2195c67c81`
(`VCS_REF` without `-dirty`) with `deploy/containers/build.sh`, OCI archives with
`rewrite-timestamp` (`SOURCE_DATE_EPOCH` = commit time):

| Image | OCI manifest digest | OCI archive SHA-256 | Reproducible |
|---|---|---|---|
| `panasa/agent-runtime` | `sha256:094617af2c08c7f28ddd65da8dd429809c703e172673c1e80b93eca578ffa132` | `edd66db9…6a95` | ✓ two builds byte-identical |
| `panasa/factory-control-plane` | `sha256:348e4949ac20fd2280c2cca3e60944ba613406648a88cd9cc51a23d4c2c0c404` | `188c345b…2956` | ✓ |
| `panasa/decision-authority` | `sha256:b773fe1d23cc8f0d2f190831087bd28973b98fe28faf5eb9a74f6322a0028e19` | `906f7401…5f81` | ✓ |

Labels: revision `f84e427…` (clean), base digest `191083cd…`. The images were not pushed anywhere.
The final committed tree differs from `f84e427` only in the two inactive workflow files, one IaC
test, and documentation/evidence — none of which is in an image build context.

**Dependency hash enforcement:** negative test passed — a tampered hash of an installed wheel
(`typing_extensions`) in a scratch copy of a lock made `uv sync --frozen` refuse ("hash
mismatch", computed vs expected). (A first attempt changed the hash of a macOS-only wheel that is
never installed on this platform, so it proved nothing; recorded, then redone correctly.)

## 4. SBOMs

SPDX 2.3 by syft 1.54.1 (offline): `evidence/d16f/release_readiness/sbom/` — runtime 151,
control-plane 118, decision-authority 117 packages. Each SBOM is attested to its image digest
(§8).

## 5. Container vulnerability findings

**Gate of record — grype + `vuln_gate` (unchanged policy, pinned trust file, no exception
register):**

| Image | CRITICAL | HIGH | Medium | Low | Negligible | Unknown | Gate |
|---|---|---|---|---|---|---|---|
| agent-runtime | 0 | 82 | 74 | 12 | 51 | 7 | **FAIL** `high_no_fix_without_valid_exception` |
| factory-control-plane | 0 | 82 | 74 | 12 | 51 | 7 | **FAIL** (same) |
| decision-authority | 0 | 82 | 74 | 12 | 51 | 7 | **FAIL** (same) |

All 82 HIGH rows (24 CVEs) are **Debian OS packages** from the base image, identical in all three
images; **0 Python-package findings**; **0 HIGH with an available fix** (55 `wont-fix`,
27 `not-fixed`).

> **Status update (2026-12-03, AR-20261203-RELEASE-SECURITY-02, §17):** in the B1–B4 rescan
> (grype DB built 2026-12-02, `evidence/d16f/b1b4/phase3/scans/grype_*.json`) the same 82 rows
> (24 CVEs) are **all `wont-fix`**: Debian now marks the 9 OpenSSL CVEs no-DSA. There is still no
> fixable HIGH per grype. `libzstd1` CVE-2026-124851 is **not** one of the 24: grype rates it Low and
> Trivy rates it HIGH, it is fixed in `+deb13u1`, and it is still present
> (`b1b4_remediation/b1/BASE_IMAGE_COMPARISON.md` §1).

**Reassessment of the previous 61 HIGH rows (F6/F7 baseline):**

| Change | Rows | Detail |
|---|---|---|
| Resolved | 6 | `zlib1g` CVE-2026-76844 and CVE-2026-85091 (the two fixable findings, fixed by the base refresh); `libc6`/`libc-bin` CVE-2026-19499 and CVE-2026-5435 |
| Newly reported | 27 | 9 OpenSSL CVEs × `libssl3t64`, `openssl`, `openssl-provider-legacy`, all `not-fixed` (no Debian fix published yet) |
| Unchanged | 55 | the remaining `wont-fix` rows (ncurses, gcc-14, sqlite, acl, util-linux family, perl-base, glibc CVE-2026-84243) |

| CVE | Fix state | Packages (`*` = new since the baseline) |
|---|---|---|
| CVE-2026-107493, -107494, -107496, -121482, -124709, -84786, -88823, -95691, -95692 | not-fixed | libssl3t64*, openssl*, openssl-provider-legacy* |
| CVE-2025-69720 | wont-fix | libncursesw6, libtinfo6, ncurses-base, ncurses-bin |
| CVE-2026-102010, CVE-2026-95619 | wont-fix | gcc-14-base, libgcc-s1, libstdc++6 |
| CVE-2026-119373, -119374, -119379 | wont-fix | libsqlite3-0 |
| CVE-2026-54369, -54370 | wont-fix | libacl1 |
| CVE-2026-76642, -78408, -78409, -78410 | wont-fix | bsdutils, libblkid1, liblastlog2-2, libmount1, libsmartcols1, libuuid1, login, mount, util-linux |
| CVE-2026-82560, CVE-2026-9538 | wont-fix | perl-base |
| CVE-2026-84243 | wont-fix | libc-bin, libc6 |

**Trivy (additional verification), same images:** 0 CRITICAL, 54 HIGH rows (14 CVEs), identical
in all three images. Scanner differences (runtime image; the others identical):

| Difference | Detail |
|---|---|
| **Trivy-only fixable HIGH** | `libzstd1` **CVE-2026-124851**, installed `1.5.7+dfsg-1`, fixed in `1.5.7+dfsg-1+deb13u1` (Debian security update published after the base image was built). grype rates it `Unknown` severity, so the gate of record does not block on it — **it must still be remediated** |
| Trivy-only HIGH | `libsystemd0`, `libudev1` CVE-2026-16742 (grype: Medium) |
| grype-only HIGH | 31 rows (12 CVEs), e.g. CVE-2026-102010, CVE-2026-107493…, CVE-2026-84243 — different severity sources (Debian vs NVD/vendor scoring) |
| Both | 51 rows |
| Trivy `fix_deferred` | `perl-base` CVE-2026-9538 (grype: `wont-fix`) |

**Recommended remediation (nothing applied; each needs its own approval):**

1. **`libzstd1` CVE-2026-124851 (fixable):** take the next `python:3.12-slim` rebuild that carries
   `1.5.7+dfsg-1+deb13u1` (repeat N-1 when docker-library publishes it), or add a reviewed
   `apt-get install --only-upgrade libzstd1` step (new destination `deb.debian.org`, needs
   approval). Then rebuild and rescan.
2. **OpenSSL not-fixed (9 CVEs):** track Debian DSAs; refresh the base as soon as fixes land;
   assess reachability (the services use OpenSSL through Python's `ssl`/`cryptography`).
3. **`wont-fix` rows (55):** do **not** accept automatically. Options for the exception review:
   reachability analysis per package (most are not used by the services: ncurses, util-linux
   tools, perl-base, login/mount); or a smaller runtime base (distroless/chainguard Python,
   evaluated in D16E G2 but not adopted) to remove the packages entirely.
4. The gate stays FAIL until findings are fixed or individually excepted through the signed,
   time-limited process — **no exception is drafted or approved here.**

## 6. Secret scanning

| Scanner | Scope | Result |
|---|---|---|
| gitleaks 8.30.1 (`--redact`) | full git history, 217 commits, 105.6 MB | 73 findings, **0 live credentials** after triage (`gitleaks_triage.json`) |
| trufflehog 3.100.1 (`--no-verification --no-update`) | full git history, 9,598 chunks | **0** findings (verified 0, unverified 0) |

gitleaks triage: 40 public CPython release-signing GPG fingerprints (`GPG_KEY=` in base-image
inspections); 16 model identifiers in evaluation results; 7 code identifiers; 4 KMS key-spec
constants; 1 Terraform test dummy value (proves secrets are refused); 1 legacy test identifier;
**1 test artefact**: an Ed25519 key generated at test time by `decision-authority/tests/test_trust_v2.py`
(the negative test "private key in a trust document is refused") echoed into a committed pytest
log; **3 test-ephemeral credentials**: the random password of a role created, rotated and
deleted by `test_rotation_unbinding_and_deprovisioning` in a disposable test database, echoed in a
committed gate-failure log (`d16c_f3t_identity_k2_floor/gate/attempt1_host_stall_failure_providers-postgres.txt`).
Neither protects anything (the key never had a use; the role no longer exists). **Recommendation:**
redact database parameters and generated keys in captured failure logs going forward; history
rewriting is not proposed (it would need its own approval and push is prohibited).

## 7. Static analysis and dependency scanning

| Tool | Scope | Result |
|---|---|---|
| Bandit 1.9.4 | 11 non-legacy source trees (clean worktree) | 91 findings, **0 HIGH severity**; 63 × B608 (SQL built from fixed clauses; values are bound parameters), 6 × B110, 5 × B112, 4 × B603, 3 × B104, 3 × B105, 3 × B404, 2 × B311, 1 × B607, 1 × B403 |
| Semgrep 1.136.0 (p/python + p/security-audit, `--metrics=off`) | same trees, 309 files | 6 WARNING, 0 ERROR severity — all false positives/informational: 4 `sql-injection-db-cursor-execute` (constant SQL with asyncpg `$n` parameters), 1 `insecure-file-permissions` (`os.chmod(root, 0o700)`, owner-only), 1 `httpsconnection-detected` (HTTPS with an explicit TLS context) |
| Trivy fs (dependencies) | 12 `uv.lock` files | **all 11 product locks: 0 vulnerabilities**; evaluation-only `packages/rag-engine/evaluation/semantic/uv.lock` (not in any image): `filelock` HIGH CVE-2026-112940 (+ 12 Low/Medium, fixed in 4.2.1) and `setuptools` Low (fixed in 84.1.0) — **remediation proposed** (bump that evaluation lock), not applied |
| grype on images | Python packages in all images | 0 findings |

**Coverage notes:** the first Semgrep run scanned 0 files (git-based file selection could not
resolve the worktree's `.git` pointer inside the container) and was discarded; the rerun with
`--no-git-ignore` scanned 309 files. Semgrep cannot parse Python 3.12 generic syntax in two files
(`runtime-core/config/legacy_adapter.py`, `providers-aws/_sdk.py`); Bandit, which uses Python's
own parser, covered them.

## 8. Signing and provenance (rehearsal)

Disposable rehearsal key pair generated for this run (random password, never committed); a second
throwaway key for the negative test; **both private keys destroyed after the run**. Only the public
rehearsal key is kept: `signing/REHEARSAL_ONLY_not_trusted_cosign.pub`. No Panasa or customer key.
No registry and no transparency-log upload (`--use-signing-config=false --tlog-upload=false`).

Because no local registry is approved, each image's **OCI manifest** is signed and attested as a
blob — the signature subject is the image digest. Results (`signing/verification_results.txt`):

| Check (each image) | Result |
|---|---|
| signature verifies | pass |
| SLSA v1 provenance attestation verifies; subject = image manifest digest; commit `f84e427` | pass |
| SPDX SBOM attestation verifies | pass |
| modified manifest refused (signature and provenance) | refused ✓ |
| wrong key refused | refused ✓ |

Provenance predicates (`signing/provenance_predicate_*.json`) record the source commit (clean),
Dockerfile digest, base and uv image digests, every `uv.lock` digest and the build script digest;
BuildKit inline provenance stays off so image IDs remain reproducible. **Limitation:** registry
signatures (`cosign sign` stored as an OCI artefact next to the image) were not exercised; that
needs a local registry image (not approved) or the customer's registry.

## 9. GitHub Action and image pins (N-2)

All 32 `@PIN_REQUIRED` references replaced (29 action uses, 3 images) plus one unmarked tag
reference (`anchore/syft:v1.54.1`); a new test (`test_workflows_pin_every_action_and_scanner_image`)
forbids placeholders and tags. Workflows stay **inactive**. Evidence: `action_pins.tsv`,
`action_review.json`.

| Action | Tag | Commit (ls-remote = API) | Tag type |
|---|---|---|---|
| actions/checkout | v7.0.1 | `3d3c42e5aac5ba805825da76410c181273ba90b1` | lightweight |
| actions/upload-artifact | v7.0.2 | `cf430e030ddbb5b0abf93d22962f4752f3646cd9` | lightweight |
| actions/download-artifact | v8.0.2 | `9000827ccba6bdab643e8b6fd33ac0654aef8333` | lightweight |
| astral-sh/setup-uv | v10.4.0 | `1db35dd8eee11c5894872e0b383ae6c406cf738d` | lightweight |
| aws-actions/configure-aws-credentials | v6.3.1 | `45666896f5d8e0f10ae255413f3a4cdd03bdc8f5` | lightweight |
| aws-actions/amazon-ecr-login | v2.2.0 | `7290e214a610b32bc0eef81748948b6d466a8783` | annotated |
| hashicorp/setup-terraform | v4.0.1 | `dfe3c3f87815947d99a8997f908cb6525fc44e9e` | lightweight |
| gitleaks/gitleaks-action | v3.0.0 | `e0c47f4f8be36e29cdc102c57e68cb5cbf0e8d1e` | lightweight |
| google/osv-scanner-action | v2.7.1 | `32d3cd482bdadfb38b186c0ad1b031902d55d932` | annotated |
| sigstore/cosign-installer | v4.1.4 | `881c63bd87e38389154debd8331404ce7ca8a3ab` | lightweight |
| aquasecurity/trivy-action | v0.36.0 | `ed142fd0673e97e23eac54620cfb913e5ce36c25` | annotated |
| trufflesecurity/trufflehog | v3.100.1 | `4ef51f69ca6347aaa76a5e64a87eac9c0c909f71` | lightweight |
| docker/setup-buildx-action | v4.4.1 | `f87e5991a6d7451dcb8d9637bfbc97413f497069` | lightweight |

Images: `anchore/grype@sha256:2b09e745…56d1`, `anchore/syft@sha256:3eb5379b…49b1aa`,
`aquasec/trivy@sha256:8f6bb947…768fb`.

**Transitive review (cloned at the pinned commits):** all Node actions are self-contained
bundles; `trivy-action` uses SHA-pinned `actions/cache@27d5ce7f…` and `aquasecurity/setup-trivy@3fb12ec1…`
(reviewed: installs Trivy with the upstream `install.sh` at a pinned ref, which verifies release
checksums); `cosign-installer` verifies a bootstrap binary against a SHA in the action and the
requested version's signature. **Findings for the CI review (not changed here, the approved change
is the pin replacement only):** (a) `trivy-action` installs Trivy **v0.70.0** by default — pass
`version: v0.76.2`; (b) the `trufflehog` action runs `ghcr.io/trufflesecurity/trufflehog:latest`
by default (mutable) and our workflow passes `--results=verified`, which contacts credential
issuers — pin `version: 3.100.1` and decide verification egress; (c) `osv-scanner-action` runs
`ghcr.io/google/osv-scanner-action:v2.7.1` by tag; (d) `gitleaks-action` calls `api.github.com`
and needs a `GITLEAKS_LICENSE` for organisation repositories.

## 10. Full verification

**Full gate: FAILED.** Three attempts were made on the same code tree (`b6ddc365…`, 1406 files,
method `evidence/d16f/f72/tree_digest.py`). No assertion, test or timeout was changed.

| Attempt | Outcome | Evidence |
|---|---|---|
| 1 | **INVALID**: the host stalled for 973 s and 8011 s (workstation suspended); the runner declared it invalid | `gate_release_readiness_attempt1_host_stall/` |
| 2 | **FAILED**: runtime 2 failed, 383 passed, 1 skipped; no stall | `gate_release_readiness_attempt2_failed/` |
| 3 | **FAILED**: runtime 2 failed, 383 passed, 1 skipped; no stall; no other workload on the host | `gate_release_readiness_attempt3_failed/` |

- **Passed in every attempt:**
  - runtime-core 1615;
  - rag-engine 65;
  - agent-harness 735 (+3 skipped);
  - model-gateway 109;
  - providers-local 108;
  - providers-aws 735 (+42 skipped), including the 3 new `plan_evidence_buckets` tests and the
    workflow-pin test;
  - langgraph-adapter 42.
- **Not reached:** the runner stops at the first failure, so decision-authority, control-plane,
  providers-postgres and the harness-on-LangGraph runs were **not executed** in this milestone.
- **Failing file:** every failure is in `runtime/tests/test_processes_standard_recovery.py` (F3T-E1
  recovery of crashed standard runs, using real processes). Each attempt failed on a different test,
  and in each case the recovery sweep did not act within the 55 s wait.
- **Diagnosis:**
  - the two attempt-2 tests passed 12/12 when run on their own;
  - the whole file run on its own failed 1 of 27;
  - passing recovery tests take 38–45 s against a 55 s budget;
  - the same file passed in all five earlier gates, with no change on the recovery path.
- **Root cause: not determined.** It is either a product defect (an intermittent sweep delay inside
  the runtime) or an unidentified environmental timing change. Telling them apart needs
  sweep-timing instrumentation, which is a source change outside this instruction.
- **Security assertions not evaluated in the failed runs:** in each failure, the security
  assertions that follow the timing assertion (nothing re-sent, nothing applied twice) were not
  evaluated. Those runs therefore provide **no evidence** for the never-re-sent / applied-once
  properties.
- **Fail-safe direction:** a delayed recovery executes nothing. Details and proposed next steps:
  `gate_release_readiness_attempt3_failed/ROOT_CAUSE.md`.

| Other verification | Result | Evidence |
|---|---|---|
| AWS emulator suite | **753 passed**, 24 skipped; runtime F5 / end-to-end suite **24 passed**, including `test_tenant_s3_signed_pg.py` and `test_run_audit_export_pg.py` | `emulator_release_readiness/`, `emulator_release_readiness_console.txt` |
| Terraform (offline `-plugin-dir`, `-lockfile=readonly`) | 11/11 stacks valid; 12 module suites, **107 tests passed**; `fmt -check` clean; no lockfile changed | `terraform_release_readiness.txt` |
| Dependency locks (`uv lock --check --offline`, 11 projects) | all current | `release_readiness/lock_check.txt` |
| Persistent databases `panasa`, `panasa_devact_0019` | **identical** to the F7 evidence-delivery fingerprint (`5cead44c…`) | `release_readiness/db_fingerprint_after.txt` |
| Tested versus current code tree | `b6ddc365…` before attempt 2, before attempt 3 and after all verification: **unchanged** | `release_readiness/code_tree_digest_*.txt` |
| Secret scan of every changed or new file (gitleaks 8.30.1) | 12 matches: the public Python GPG release-key fingerprint. 3 matches: the **local `panasa_provisioner` password** captured in the attempt-1 pytest traceback, **redacted** before commit; rescan clean | see below |

**Findings from verification:**

- **Pre-existing Terraform lock mismatch:** `security-trust` locks hashicorp/aws **5.100.0**,
  committed in D16E, while every other stack uses 6.73.0. An offline re-init is therefore not
  possible.
  - `validate` passed against the provider already cached in the stack.
  - Earlier evidence did not record the init output.
  - Proposed: align the lock in a reviewed change.
- **Local credential in test output:** asyncpg tracebacks print connection parameters, including
  the password, in pytest failure output.
  - The value is a **local development** cluster credential, never pushed or transmitted.
  - Recommended:
    - rotate it (`deploy/local/rotate_local_secrets.py`);
    - prevent recurrence by masking passwords in the test cluster's connection errors or
      configuring pytest traceback style. This needs approval, because it is a source change.

## 11. Remaining blockers

1. **Container gate FAIL**: 82 HIGH without fix (55 wont-fix, 27 not-fixed) and one Trivy-only
   fixable HIGH (`libzstd1`). Remediation §5; no exception.
2. Evaluation-only lock `filelock` HIGH (not shipped) — bump proposed.
3. CI review items §9 (a)–(d); workflows stay inactive.
4. Registry-based signing not exercised (§8).
5. Real-AWS acceptance (AR-1124-15 §2): cross-account exporter authorisation, cross-tenant
   denial, run-audit vs reset-evidence isolation, KMS context with S3 Bucket Keys, Object Lock
   enforcement, independent custody verification, tenant onboarding/offboarding, evidence delivery
   and reconciliation — **not validated by emulator tests**.
6. Gates K-1, K-2, C-1, PV-K1, O1, DB-A, H-6, TS-1; AC-7/AC-8 baseline-gated; SCP not attached
   and not claimed.
7. **Full gate FAILED** (§10): intermittent failures in the standard-recovery process tests, root
   cause not determined; decision-authority, control-plane and providers-postgres not run in this
   milestone.
8. `security-trust` provider lock mismatch (5.100.0 vs 6.73.0), pre-existing.
9. Local `panasa_provisioner` password exposed in pytest output (redacted from the evidence; rotate;
   mask in tests).

Next milestone (per AR-1124-15): controlled Git and CI verification, then AWS non-production
acceptance. Plan: `D16F_AWS_NONPROD_READINESS_PLAN.md` (planning only).

## 12. Detailed assessments

- **Container findings:** `D16F_CONTAINER_VULNERABILITY_ASSESSMENT.md`. It covers:
  - 24 distinct CVEs, 82 rows per image, identical in all three images, all at the OS level;
  - the comparison with the earlier 61 rows: 6 rows resolved, 27 new (OpenSSL);
  - runtime exposure: 19 rows in libraries the services load, 63 present but never loaded;
  - the fixable `libzstd1` HIGH and its load path;
  - alternative base images. The hybrid distroless image is estimated at about 23 rows.
  Recommendations only.
- **Semgrep:** `evidence/d16f/release_readiness/scans/semgrep_findings_context.md` shows the code context for each of the 6 results.
  - No suppressions in the tree: 0 `nosec`, 0 skipped Bandit tests, no `nosemgrep`, no ignore files.
  - No rule was disabled; the rule packs and their digests are listed in §7.
  - **Limitations:**
    - two files use Python 3.12 generic syntax that Semgrep 1.136 cannot parse; Bandit covered them;
    - Semgrep runs pattern rules only, with no inter-file taint analysis;
    - secret scanning covers the Git history plus the working tree (gitleaks, trufflehog);
    - dependency scanning covers the 12 `uv.lock` files plus the image SBOMs.

## 13. Supply chain: local rehearsal versus production

| Aspect | This run (local rehearsal) | Production (not done) |
|---|---|---|
| Key | disposable key pair, destroyed afterwards; public key marked `REHEARSAL_ONLY` | customer key in KMS (customer account); Panasa release key held by Panasa only |
| Subject | OCI manifest signed as a blob (signature subject = image digest) | `cosign sign` on the registry digest, signature stored in the registry |
| Transparency log | off | customer decision |
| Provenance | SLSA v1 predicate generated locally from a clean commit | generated by the CI builder (once CI is approved) |
| Enforcement at deployment | none | customer pipeline verifies the signature, re-signs, pins the digest; IAM/SCP limits who can register task definitions; scheduled detective verifier (F11 correction) |

Release readiness is proven only as far as reproducibility, SBOMs, the scan results and the
sign/verify mechanics. **It does not prove that production signing or deployment enforcement works.**

## 14. Controls: implemented, prepared, unvalidated

| Control | Status |
|---|---|
| Reproducible builds, digest-pinned base image | **implemented and verified locally** |
| SBOM generation (SPDX) | **implemented and verified locally** |
| Container vulnerability gate (grype + Trivy cross-check) | **implemented; result FAILED** |
| Secret scan, SAST, dependency scan | **implemented and verified locally** |
| Hash-enforced locks | **implemented and verified** (negative test) |
| Actions and scanner images pinned by SHA or digest | **implemented**; workflows inactive, CI not run |
| Image signing and provenance | **rehearsed locally only** |
| Registry signing, verification at deployment, digest-only task definitions | **prepared** (Terraform, guard) — unvalidated |
| Tenant evidence buckets, exporter roles, `plan_evidence_buckets` | **implemented, emulator-tested** — real AWS unvalidated |
| IAM, KMS context, Object Lock, cross-account access | **prepared** — unvalidated in AWS |
| SCP | **output only**; customer attaches it — not claimed |
| Default-deny egress, read-only root filesystem, dropped capabilities | **prepared or design item** — unvalidated |
| H-6 signed orchestrator | **not implemented** (refused in signed mode) — MVP-mandatory, separately approved |

## 15. Milestone status

| Milestone | Status |
|---|---|
| F7 (F7.1, F7.2, closure, evidence delivery) | **closed locally** (AR-1124-15) |
| N-1 to N-4 release security validation | **completed; container gate FAILED** |
| Full local regression gate | **FAILED** (3 attempts; root cause of the recovery-test failures open) |
| Release | **not release-ready and not production-ready** |
| Next milestone | controlled Git push and CI verification, after the container remediation decision |

## 16. Commit record

- **Validation commit:** `d362a70bd0f0b459da07dc95c3a381bc652b866b`, local branch
  `p0/runtime-delegation-slice`; not pushed.
- **Committed code tree:** `tree_digest.py head` on that commit gives `b6ddc365…`, 1406 files. This
  is **identical** to the tested tree.
- **Image build source:** commit `f84e427`. Image digests:
  - runtime `094617af…`;
  - control-plane `348e4949…`;
  - decision-authority `b773fe1d…`.

  The validation commit changes only workflows, one test file
  (`packages/providers-aws/tests/test_iac_nonprod.py`) and docs. The control-plane and
  decision-authority builds copy the whole `packages/providers-aws` directory into their build
  stage, so whether a rebuild at `d362a70` reproduces the same image digests is **not verified**.
  The validated digests belong to `f84e427`.

## 17. B1–B4 remediation round (2026-12-03, AR-20261203-RELEASE-SECURITY-02)

Consolidated record: `evidence/d16f/b1b4_remediation/SUMMARY.md`. **The container gate stays
FAILED.** Nothing here is release-ready or production-ready, and no result validates real AWS.

- **B1:** the 24 HIGH CVEs (82 rows) are all Debian `wont-fix`. `libzstd1` CVE-2026-124851 (Trivy
  HIGH, grype Low) is separate and fixable only by a newer base digest. The base comparison
  recommends re-pinning `python:3.12-slim` trixie, with the hybrid distroless base as an option that
  needs an architecture decision. Downloads were requested, not performed (`b1/`).
- **Reproducibility:** root cause found (uv's parallel bytecode compile; `marshal` reference flags
  depend on compile history). A serial `compileall` correction is proposed; the production
  Dockerfiles are not changed (`repro/FINDINGS.md`).
- **B2:**
  - all 39 Checkov failures and all 6 Semgrep warnings reviewed individually; no exclusions;
  - AWS-0132 assessed as mitigated by design, with positive and negative evidence (`b2/aws0132/`);
  - the WORM audit bucket's Checkov blind spot explained, with a behaviour-preserving refactor
    proposed;
  - the WORM controls independently validated, with three hardening proposals (`b2/worm/`).
- **B3:** remediated in the evaluation lock only (filelock 4.2.1, setuptools 84.1.0). osv-scanner
  and Trivy fs: 14 → 0. One disclosed host deviation (`b3/`).
- **B4:** local-registry validation planned. Registry image download requested (`b4/`).
- **osv-scanner:** the pinned image carries no publisher signature, so its results are
  corroborating only. A verified release binary is proposed (`osv/`).
- **Emulator fixture:** unique, ownership-labelled containers and session-scoped cleanup (`emulator/`).
- **Final validation:**
  - full gate: ALL GATES PASSED;
  - complete emulator suite: 762 passed, 24 skipped, runtime F5 24 passed (attempt 1 failed on an operator environment error and is preserved);
  - Terraform: 120 mocked tests passed;
  - DB fingerprints unchanged; only the evaluation lock changed;
  - secret scans: no new findings, with a disclosed TruffleHog network deviation (`final/`).
