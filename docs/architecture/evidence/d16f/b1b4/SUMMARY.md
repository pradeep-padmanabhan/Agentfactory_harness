# B1–B4 run, phases 0–6 — results (2026-12-03)

Ref `1b87334` (branch `p0/runtime-delegation-slice`). Basis: the user's "proceed" to
`D16F_AWS_NONPROD_READINESS_PLAN.md` §19, applied as the recommended option (`phase0/DECISIONS.md`):
D-1 (a) slim-only refresh, D-2 deferred, D-3 approved, D-4 record only, D-5 no registry; phases 1–6
within `docs/security/RELEASE_READINESS_APPROVAL_REQUEST.md` §R; stop after phase 6.

**The container security gate remains FAILED. This release is not production-ready.**
Nothing here was pushed, merged, deployed, applied or activated. Emulator results are not real-AWS
evidence. No exception, waiver, suppression or baseline was added. No source file changed: code
tree digest `30f9b3ff67ab11a704291a4384d9c9997762a541aea0dbf34517f5882a1640f0` (1,415 files,
excluding `docs/`) before and after; the only new path is this directory.

## Outcome per blocker

| Blocker | Outcome |
|---|---|
| B1 base image (`libzstd1` CVE-2026-124851, the one fixable HIGH) | **Not resolved.** `python:3.12-slim` index moved (`5b5fe805…`) but its linux/amd64 manifest is unchanged (`4a68d316…`); the image still ships `libzstd1 1.5.7+dfsg-1`, fix `+deb13u1` absent. Stopped per D-1; no Dockerfile change, no apt fallback, no hybrid |
| B2 IaC / dependency scanning | **Ran for the first time locally**; findings open for review (below), none waived |
| B3 evaluation lock (`filelock`, `setuptools`) | **Not resolved.** R-D3 stopped: resolving the evaluation lock needs `download.pytorch.org`, not a §R destination (blocked, no request reached it). `uv.lock` unchanged |
| B4 registry signing | **Open** (D-5: no local registry). Signing rehearsed on blobs only |

## Phase results

| Phase | Result | Evidence |
|---|---|---|
| 1 Formal local scans | Gitleaks git 85 / tree 80, all triaged non-secret or test-ephemeral; TruffleHog git 0, tree 1 false positive; bandit HIGH 0 / MEDIUM 66 / LOW 24; semgrep 6 WARNING, 2 parse errors. Pytest temp area holds disposable test PKI keys (outside the repo) | `phase1/SUMMARY.md` |
| 2 Downloads | All in §R; integrity recorded. osv-scanner image has **no publisher cosign signature** (digest-only integrity) | `tools.md`, `network_log.md` |
| 3 Release builds | Two clean builds: control-plane and decision-authority byte-identical; **runtime not byte-identical** (one `.pyc` in the venv layer, marshal `FLAG_REF` serialisation; code objects equal; known G2 residual). grype gate **FAIL** all three images: 82 blocking HIGH = 24 Debian base CVEs, all `high_no_fix_without_valid_exception`, 0 fixable HIGH/CRITICAL, **identical set to 2026-11-27**. Trivy: 54 HIGH, 0 CRITICAL, identical HIGH/CRITICAL set; only fixable item is B1's `libzstd1`. Hash enforcement: tampered wheel hash refused (positive control passed). F7 evaluation image not tagged `rel-`, not in any release blob | `phase3/` |
| 4 IaC / dependency scans | checkov 438 passed / 39 failed / 1 parse error (**`audit_bucket` module not covered**). trivy config: 1 HIGH `AWS-0132` (`artifact_store`, design-explained by per-tenant CMK enforcement; **would fail CI's `exit-code 1`**), Dockerfiles 7×20/20, 0 secrets. osv-scanner: 11 product locks clean; evaluation lock `filelock` 4.0.12 (13 advisories, 1 HIGH, fix 4.2.1) and `setuptools` 84.0.0 (LOW) = B3. Trivy fs identical to 2026-11-27 | `phase4/TRIAGE.md` |
| 5 Signing rehearsal | Disposable keys, no tlog, no registry: 27/27 checks as expected (signature, SLSA provenance, SPDX attestations verify; tampered manifest, wrong key and the F7 evaluation manifest refused). Keys destroyed. Signatures cover **build 1** manifests only | `signing/verification_results.txt` |
| 6 Regression and integrity | Complete gate **ALL GATES PASSED (including tracing-on)**, counts below. Emulator suite exit 1: 752 passed, 24 skipped, **1 setup error** (Docker container-name race); that test passed when rerun alone; runtime F5 24 passed. Terraform: fmt clean; 11 non-prod stacks + k1/k2 validate; mocked tests 114 passed, 0 failed (14 modules). 12 locks consistent. Persistent DBs identical. Final secret scans: pattern 14 matches all non-secret; exact-value CLEAN | `phase6/` |

Gate counts (2026-12-03 05:34–06:45 UTC): runtime-core 1615; rag-engine 65; agent-harness 735
(3 skipped); model-gateway 109; providers-local 108; providers-aws 735 (42 skipped);
langgraph-adapter 42; runtime 399 (1 skipped); decision-authority 312; control-plane 362
(1 skipped); providers-postgres 727; harness-on-LangGraph 737 (1 skipped), outbound attempts 0;
tracing-on 372 failed, all explained by refusal, 0 unexplained. Same counts as B7.

Persistent databases (read-only fingerprints, before = after): `panasa` 0 migrations;
`panasa_devact_0019` 23 migrations, 55 tables, 89 rows, fingerprint `5cead44c…e2052`.

## Issues surfaced (not changed in this run)

1. Gate FAILED: 24 Debian base CVEs with no fix. Needs a refreshed base (B1) and/or decision D-2.
2. B1: upstream `python:3.12-slim` amd64 has not picked up `libzstd1 +deb13u1`; recheck later.
3. B3 needs `download.pytorch.org` approved as a destination (or another resolution path).
4. Runtime image not reproducible bit-for-bit in this run (G2 `.pyc` marshal residual).
5. checkov cannot parse `modules/audit_bucket/main.tf` line 129: WORM audit bucket uncovered.
6. `AWS-0132` would fail CI's Trivy config step once activated; needs a decision, not an ignore.
7. checkov's 39 failures are open for B2 review (rotation, logging, RDS IAM auth, ingress logging).
8. osv-scanner image has no publisher signature.
9. Emulator per-test fixture reuses one container name; back-to-back tests can race.
10. Disposable test PKI keys persist in the pytest temp area `E:\pgt` until cleaned.
11. B4 remains open for the customer registry.
