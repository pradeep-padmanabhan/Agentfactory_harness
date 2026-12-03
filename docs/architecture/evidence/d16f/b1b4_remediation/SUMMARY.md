# B1–B4 release-security remediation — consolidated findings (AR-20261203-RELEASE-SECURITY-02)

Date: 2026-12-03. Branch `p0/runtime-delegation-slice`, based on `6b00212`. Local commit only, not
pushed.

**The container security gate remains FAILED. Nothing here is release-ready or production-ready.**
All validation is local: mocked Terraform, documented-semantics policy evaluation and emulator
tests. No result here validates real AWS.

## 1. Status per item

| AR item | Outcome | Evidence |
|---|---|---|
| 1 B1 base images | Assessed from local evidence only. 24 HIGH CVEs (82 rows): all Debian `wont-fix`, none fixable. `libzstd1` CVE-2026-124851 is **not** one of the 24: grype Low, Trivy HIGH, fixed in `+deb13u1`, still present. Recommendation: keep the current base and **re-pin to a newer `python:3.12-slim` trixie digest**. The hybrid distroless option (G) needs an architecture decision. Downloads requested, not done. | `b1/BASE_IMAGE_COMPARISON.md` |
| 2 B2 Checkov (39) | All 39 reviewed individually: 4 genuine, 18 environment-specific, 17 false positive. 0 High or Critical by this review's own assessment. No exclusions added. | `b2/CHECKOV_REGISTER.md` |
| 2 B2 AWS-0132 | Technically accurate, **mitigated by design**. Positive and negative evidence covers all six AR properties. New mocked test (3 runs): 4 mutation controls caught. Policy evaluation 26/26 as expected; the cross-tenant negative control behaves correctly. No ignore rule; encryption architecture unchanged. Real-AWS confirmation still needed. | `b2/aws0132/` |
| 2 B2 WORM bucket | Parse failure explained: an HCL construct the python-hcl2 grammar rejects, so Checkov silently skipped all 11 resources. Trivy does cover the module (63 PASS, 1 LOW FAIL). Behaviour-preserving refactor **proposed**: Checkov then parses the module with 4 findings. Independent validation: new mocked test (3 runs, 16 assertions), 5 mutations caught that all 8 existing tests missed; policy evaluation 25/25. Three hardening items proposed. | `b2/worm/VALIDATION.md` |
| 2 B2 Semgrep (6) | All 6 false positives, each with code context. Two parse errors leave a partial coverage gap (covered by Bandit). | `b2/SEMGREP_ASSESSMENT.md` |
| 3 B3 evaluation lock | **Done.** filelock 4.0.12 → 4.2.1, setuptools 84.0.0 → 84.1.0, both the minimum fixed versions. osv-scanner 14 → 0, Trivy fs 14 → 0. Evaluation metrics identical to the recorded v1 run. Product locks unchanged; no PyTorch in any product image. **One deviation:** 4 GETs to `download-r2.pytorch.org` (retroactive approval requested, S-1). | `b3/` |
| 4 B4 local registry | Plan only: loopback `registry:3`, push with digest-equality assertion, sign and attest without a transparency log, verify after pull, negative cases N1–N7, trap-based cleanup. Registry image download requested (S-5). | `b4/LOCAL_REGISTRY_VALIDATION_PLAN.md` |
| 5 Reproducibility | Root cause: uv's **parallel** bytecode compile makes `.pyc` bytes depend on each worker's compile history (`marshal` `FLAG_REF`). The code objects are equal; only the bytes differ. Proposal: `UV_COMPILE_BYTECODE=0` plus a serial `compileall -j 1 --invalidation-mode checked-hash`, shown deterministic over 1,854 files. Applies to all three Dockerfiles; needs approval; not applied. Signing then applies to the digest of the final rebuilt image only. | `repro/FINDINGS.md` |
| 6 Emulator fix | **Done.** Unique container names and ownership labels, ownership-checked stale cleanup, and an `atexit` release of the session's own lock and run directory. A negative control shows the old fixture removed another run's container. No product change, no retries, assertions unchanged. | `emulator/`, `hygiene/emulator_session_cleanup.txt` |
| 7 Hygiene | Inventory by names and counts only. Removed only identified disposable sets: pytest temp folders with dead owners, `f71load`, and the session scratch folders in `E:\panasa-b1b4`. `E:\pgt` itself was not deleted. Pytest temp retention set to `none` and `--tb=short` in every package. No credential rotated. | `hygiene/` |
| 8 osv-scanner image | Digest gives integrity, not publisher authenticity. **The image has no publisher signature.** No exception requested. Proposal: a GitHub release binary with verified provenance (S-6). Until then osv-scanner results are corroborating only; Trivy and grype are the scanners of record. | `osv/OSV_SCANNER_IMAGE_ASSESSMENT.md` |
| 9 Final validation | See §2. | `final/` |

## 2. Final validation

| Check | Result |
|---|---|
| Focused tests (emulator backend) | 17 passed, 9 skipped (the 9 run only in emulator mode and are covered by the full suite); ruff clean |
| Complete regression gate | **ALL GATES PASSED (including tracing-on), exit 0.** runtime-core 1615, rag-engine 65, agent-harness 735/3s, model-gateway 109, providers-local 108, providers-aws 741/45s, langgraph-adapter 42, runtime 399/1s, decision-authority 312, control-plane 362/1s, providers-postgres 727, harness-on-langgraph 737/1s, tracing-on 372 failures all explained by refusal (0 unexplained) (`final/gate/`) |
| Complete emulator suite | **762 passed, 24 skipped; runtime F5 24 passed; exit 0** (`emulator/full_suite_final/`, run with the gate environment `PANASA_PG_PORT=55532`, `TMP=E:\pgt`). Session lifecycle: 0 locks, 0 run directories and 0 labelled containers before and after. The new fixture test is included (762 = 761 + 1) |
| Terraform | `fmt -check` exit 0. `validate` exit 0 for 26 of 27 roots and modules. `deployment_guard` standalone gives exit 1 as expected (provider alias supplied by its callers; unchanged from phase 6). Mocked `terraform test`: **120 passed, 0 failed** across 14 modules, including the 6 new runs (`final/terraform/`) |
| Persistent DB fingerprints | Before and after **identical**: `panasa` 0 migrations; `panasa_devact_0019` 23 migrations, 55 tables, 89 rows, `5cead44c…e2052` (`final/db_fingerprint_*.txt`) |
| Lock scope | Only `packages/rag-engine/evaluation/semantic/uv.lock` changed (`final/lock_check.txt`) |
| Formal secret scans | Gitleaks and TruffleHog over the changed files: 0. Git history: no new findings beyond those already triaged. Exact-value scan CLEAN. **Deviation:** TruffleHog's self-updater contacted the network once (binary unchanged); earlier phase-6 runs had verification enabled (`final/secret_scan.md`) |
| Failed-run evidence preserved | `emulator/full_suite_final_attempt1_env_failed/` (operator invocation error, root cause recorded). Earlier failed gates stay under `d16f/gate_release_readiness_attempt*_failed/` |
| Tree digests | tested `8c8446b6…` (gate, Terraform); committed `ec8a21f1…` (emulator run of record); 1418 files. The only difference is one comment line (`final/tree_digest.txt`) |

## 3. Blocker status and acceptance criteria

| Blocker | State after this round | Accepted when |
|---|---|---|
| **B1 container** | **FAILED.** 24 HIGH CVEs, all `wont-fix`. `libzstd1` (Trivy HIGH) is fixable only by a newer base. Image digest not reproducible (root cause found; fix proposed). | Approved base download (S-2, or S-3 for the hybrid); reproducibility fix approved and applied; rebuild twice with identical digests; Trivy and grype show 0 fixable HIGH/CRITICAL; residual `wont-fix` rows through the signed, time-limited, digest-specific exception review; gate, emulator, scans and SBOM; sign the final digest |
| **B2 CI and IaC** | Review complete. 4 genuine Checkov items, 3 WORM hardening items and the WORM scanner refactor await decisions. AWS-0132 is recommended for acceptance as mitigated. | Decisions on §4 items; approved Terraform changes applied and tested; workflows activated only on separate approval |
| **B3 evaluation lock** | **Remediated** (criteria met: no HIGH in Trivy fs or osv; product locks unchanged). Pending: retroactive approval S-1. | S-1 acknowledged |
| **B4 registry signing** | Plan ready; nothing executed | S-5 approved; plan executed with every check passing; then B4b in the customer registry (real AWS, separate) |
| B5 | Tracked separately | — |
| B6, B7 | Closed | — |

## 4. Decisions and approvals requested (none applied)

1. **Downloads** (`docs/security/RELEASE_READINESS_APPROVAL_REQUEST.md` §S): S-1 retroactive
   `download-r2.pytorch.org`; S-2 to S-4 base images; S-5 registry; S-6 osv-scanner binary; S-7
   retroactive acknowledgement of the TruffleHog update check and verification calls.
2. **Production Dockerfiles** (not approved in this AR): the reproducibility correction in all three
   images; the base re-pin after S-2.
3. **Terraform security changes** (not approved in this AR):
   - the WORM scanner-integration refactor;
   - WORM: deny non-COMPLIANCE object lock mode;
   - WORM: restrict audit-key deletion and disabling to retention-admin, plus an alarm;
   - Checkov genuine items C-19/C-23 and C-22 (secret rotation design) and C-29 (Terraform state bucket lifecycle rule);
   - CKV_AWS_18 access logging for the audit bucket.
4. **Architecture decisions:**
   - adopt the hybrid distroless base (G) and assign a maintenance owner;
   - accept AWS-0132 as mitigated, or add a default-sink CMK;
   - evidence residency and replication (C-36);
   - break-glass custody confirmation.
5. **Observation O-9** (no change made): `test_secret_files.py`'s `posix()` helper assumes the
   pytest temp directory is on the working directory's drive. Running without `TMP` on the
   repository drive fails one test. A small, test-only portability fix is possible on request.

## 5. Approval boundaries respected

Not done:
- no unrestricted or unapproved downloads (deviations disclosed: `download-r2.pytorch.org`, the
  TruffleHog update check);
- no production base, Dockerfile or product-lock change;
- no vulnerability exception, scanner ignore rule or Terraform security change;
- no registry publishing, CI activation or AWS access;
- no persistent database migration and no credential rotation;
- no push or merge.

The only Terraform files added are two **test** files (`*.tftest.hcl`); no module configuration
changed.
