# P2-R1 — Implementation and Independent Security Acceptance Report

| Item | Value |
|---|---|
| Request | AR-20261209-P2R1-CONTINUATION-01 |
| Branch | `p2r1/remediation` (local only; not pushed, not merged) |
| Preserved baseline | `0fe9342` (P2 evidence and failed runs unchanged) |
| Tested product commit | `503cb1a` (F25 + F02 product changes) |
| Tested suite commit | `13e8ee4` (P2-R1 grey-box executors) |
| Code-tree digest at `13e8ee4` | `dabd0d9bde32bbc2a746c3d9f73fc64b989f8c336491efd63967582d6e76551c` (1508 files, `deploy/local/code_tree_digest.py`) |
| **Overall platform security acceptance** | **NOT ACCEPTED.** SEC-F01, SEC-F03, SEC-F04, SEC-F05, SEC-F20 and SEC-F26 remain open; B1–B5 and H-6 are tracked separately. |

## 1. Status per finding

| Finding | Status | Basis |
|---|---|---|
| SEC-F25 | **Provisionally remediated, not closed.** Acceptance evidence complete (§3); closure is for the independent acceptance decision. | D-F25-1, D-F25-2 |
| SEC-F02 | **Provisionally remediated, not closed.** Acceptance evidence complete (§4); closure is for the independent acceptance decision. | D-F02-1, D-F02-2 |
| SEC-F01 | **Not started (blocked on approval).** The exact decisions were never approved; only those decisions are submitted (`P2R1_DECISIONS_F01_F03_FOR_APPROVAL.md`, with the compatibility assessment). | §8 |
| SEC-F03 | **Not started (blocked on approval).** Same document: D-F03-1 (keyed MAC under the existing key ring, with the signing-authority protection argument), D-F03-2 optional. | §9 |

## 2. Product changes (commit `503cb1a`, approved decisions only)

F25 and F02 share `composition.py`, `execution.py` and `reference_fakes.py`, so separate buildable commits were not practical; they are one commit.

- **D-F25-1:**
  - A production runtime refuses `POST /operator/reviews/{id}/decision` with `410 decision_authority_required`.
  - Production composition requires a decision-enforcement probe.
  - The deployer refuses production activation unless the tenant is `authority_enforced` and 0019 is applied with its pinned checksum.
  - Extra 410s on the reconciliation routes, which were not in the approved text, were reverted.
- **D-F25-2:**
  - `claim_resume` for an approved review re-verifies the operator-signed evidence inside the claim transaction:
    - row bound to review, subject and decision;
    - signature valid against the current trust;
    - valid at the database `recorded_at`;
    - row `(issuer, key_id, nonce)` equal to the verified claims (a gap found by T10-family testing);
    - key `active`.
  - Any failure raises `decision_evidence_invalid` and the claim is not taken.
- **D-F02-1:** Mandatory events go only through `write_required`. Non-confirmable sinks are refused at start-up (`provider:audit_not_confirmable`). Local JSONL and test fakes implement a confirmed, deduplicated write.
- **D-F02-2:** `require_audit_complete()` runs before each external side effect. The new tests found and fixed two further sites:
  - after `human.approval.requested` (an unaudited approval request never becomes a resumable pause);
  - after `delegation.requested` for DELEGATE (no delegation is dispatched).

## 3. SEC-F25 acceptance evidence

Executors: `test_zz_p2r1_regression.py`, `test_zz_p2r1_f25_extended.py`. At `13e8ee4` every F25 check is secure.

| Requirement | Result at `13e8ee4` | At baseline `0fe9342` |
|---|---|---|
| Revoked key cannot authorise new approvals (T10) | decide 401 | — |
| Signed, unconsumed, then revoked | resume 409 `decision_evidence_invalid`, 0 transfers | **resume 200, 1 transfer** |
| Modified evidence or decision | runtime UPDATE/DELETE refused (InsufficientPrivilege) | refused (held) |
| Unauthorised key | decide 401; as evidence 409 | **evidence: resume 200, 1 transfer** |
| Evidence row key substitution | 409 | **resume 200** |
| Cross-tenant | decide 403 `identity_binding_mismatch`; replayed tenant-b assertion 409 | **evidence: resume 200** |
| Expired | decide 401; expired evidence 409 | **evidence: resume 200** |
| Replay onto another review | nonce primary key violation; review-2 resume 409; transfers = 1 | **review 2 executed** |
| Different arguments (25 → 900) | no 900 transfer | held |
| Different tool | 409 `approval_binding_mismatch` | held |
| 6 concurrent resumes | [200, 409×5], 1 transfer | held |
| Revocation vs consumption race | Both orders observed. Revoked first: 409, 0 transfers. Consumed first: 200, 1 transfer. Re-resume always 409. Total order through advisory lock 72002 (exclusive in revoke, shared in key-status check). | — |
| Runtime identity: self-approval in enforced mode, modify decisions, signing keys, register/revoke key, `set_decision_enforcement`, `decision_enforcement` INSERT/UPDATE/DELETE, `schema_migrations`, `review_grants` | all refused, tested with the real restricted runtime login for tenant-a and tenant-c | — |
| Downgrade of an enforced tenant (also by security administration) to `runtime_recorded` or `authority_enabled` | CheckViolation; the state stays `authority_enforced` | — |
| Production decision route | 410, no verifier call (`runtime/tests/test_p2r1_production_decision_route.py`) | — |
| Development `runtime_recorded` self-approval plus forged evidence (T4) | resume refused, 0 transfers | **resume 200, 1 transfer** |

**Development-mode residual (documented):** in development the runtime login can INSERT `operator_decision_evidence` rows. A forged row never authorises: it fails signature, binding, key or validity checks, as the table shows. Production cannot downgrade from `authority_enforced` and does not start without enforcement. No production bypass switch was added for testing.

## 4. SEC-F02 acceptance evidence

Executors: `test_zz_p2r1_f02_extended.py`, `test_zz_p2r1_s003_v2.py`. At `13e8ee4` every F02 check is secure.

| Requirement | Result at `13e8ee4` | At baseline |
|---|---|---|
| Non-confirmable provider at start-up (v2) | `HarnessStartupError provider:audit_not_confirmable`; no executable runtime, 0 model calls, 0 transfers, nothing persisted | **started; model called; checkpoint and review persisted** |
| A sink claiming confirmation that is not confirmable (v2) | refused at start-up | **started** |
| Failure after a side effect | 503 `run_interrupted`; the second side effect is gated; run `failed/finalized`; no resend | **second lookup executed** |
| Failure before a side effect (approval request) | 503; the orphaned review cannot be resumed (409 `checkpoint_mismatch`); 0 transfers | **pause left resumable** |
| Uncertain commit | 503; 1 lookup; exactly 1 stored `tool.invoked` | — |
| Connection exhaustion (TooManyConnectionsError injected at the sink boundary) | 503; next side effect gated | **second lookup executed** |
| Final release, finalizer fails | 503; reply withheld; `completed/unfinalized` until the terminal sweep settles it as `failed/finalized` with 1 `agent.invoked` | — |
| Recovery once audit is available | no resend; a new request completes | **lookups resent** |
| Orchestrator `delegation.requested` unconfirmed | 0 delegations, 0 specialist lookups | **2 delegations** |
| Specialist `delegation.received` unconfirmed | specialist executes nothing | **specialist executed** |
| `human.approval.granted` commit failure on resume (T6) | no transfer | **transfer executed** |
| Confirmable provider control and orchestration control | pass | pass |

F7.2 and B6 are preserved: the B6 and F7.2 product suites pass in the gate (§6), and there is no unsafe retry or duplicate external side effect in any executed scenario.

**Observation:** when the finalizer reports an uncertain commit, the run finalises as `completed` while the client receives 503. This is a conservative mismatch (success withheld), recorded and not changed.

## 5. S-003 historical vs v2, and count reconciliation

- **Historical reproduction executor** (`tests/greybox/test_audit.py::test_sec_s_003_mandatory_audit_downgrade`, unchanged): at the baseline it records `best_effort_only_sink_mandatory_audit` as insecure. At `13e8ee4` it raises `HarnessStartupError` at composition, so the test **fails and its 3 checks are not executed**. That refusal is the corrected behaviour. The test is kept, not skipped or deleted.
- **Current-version acceptance executor** (`test_zz_p2r1_s003_v2.py`): 4 checks (refusal at start-up for both non-confirmable forms, a confirmable sink working, commit-failure withholding). All pass. The Z-09 criterion (no mandatory audit downgrade; no executable runtime) is unchanged in strength.

| Run | Tests | Checks | Insecure |
|---|---|---|---|
| Baseline `0fe9342`, original suite | 27 passed | 101 | 9 |
| `13e8ee4`, full grey-box suite | 53 passed, **1 failed (historical S-003, refused at start-up)** | 137 | 7 |
| Baseline `0fe9342`, P2-R1 executors (test files only, copied into a throwaway worktree) | 27 passed | 39 | **17** |

Reconciliation of the historical checks (101 at baseline):

- **98 executed at `13e8ee4`.** The 3 S-003 checks were not executed, as explained above; the v2 executor covers them.
- **1 changed from insecure to secure:** S-005 `runtime_login_self_approval_default_runtime_recorded` (SEC-F25).
- **7 remain insecure:** SEC-F01 (S-001), SEC-F03 (S-005 history injection), SEC-F04 (S-008), SEC-F05 (S-010 ×2), SEC-F20 (S-028, preserved per D-F20-1) and SEC-F26 (S-025).
- **9 → 7:** 9 − 1 (F25 fixed) − 1 (the F02 S-003 check, **not executed**, not "fixed") = 7. The drop is therefore not presented as two remediations from the historical executor. F02's evidence is the v2 and extended executors.
- **39 new P2-R1 checks**, all secure at `13e8ee4`. 17 of them detect the defect at the baseline; the other 16 attack checks confirm controls that already held (privileges, downgrade, concurrency, binding).

## 6. Product regression on a disposable PostgreSQL

Setup:
- a git worktree of `13e8ee4` with freshly generated `deploy/local/secrets`;
- a throwaway compose project `p2r1-regress` from the pinned local images (`--pull never`), PostgreSQL on 55642 and clamd on 3312;
- `COMPOSE_PROJECT_NAME=p2r1-regress` (from attempt 4);
- package environments identical to the main repository's (verified, 0 differences);
- `TMP`/`TEMP` on E:.

No persistent credentials were used and port 55532 was never used.

| Suite | Result |
|---|---|
| runtime-core | 1615 passed |
| rag-engine | 65 passed |
| agent-harness | 751 passed, 3 skipped |
| model-gateway | 109 passed |
| providers-local | 108 passed |
| providers-aws (**complete suite**, temp on E:) | 741 passed, 45 skipped |
| langgraph-adapter | 42 passed |
| runtime | 401 passed, 1 skipped |
| decision-authority | 312 passed |
| control-plane | 360 passed, **2 failed**, 1 skipped |
| providers-postgres | 727 passed |
| harness on LangGraph | 753 passed, 1 skipped (655 graph invocations, 0 outbound) |
| tracing-on classification | 379 failed, all explained by refusal, 0 unexplained |
| security-testing self-tests | 61 passed, 1 skipped; ruff clean; mypy clean (grey-box environment) |

**The 2 control-plane failures** (`test_kb_clamav.py`) come from an environment limitation that predates this work. The throwaway ClamAV container's bundled signatures (daily 28184, built 2026-11-15) are 24 days old, beyond the 14-day local ceiling, so the scanner correctly refuses (`malware_signatures_stale`). Refreshing them needs a download, which is not approved. The same failure is documented in `D16F_CLAMAV_SIGNATURE_MAINTENANCE_DESIGN.md`. It is not attributed to P2-R1.

Attempts, all preserved in `evidence/p2r1/product_regression/`:

| Attempt | Result | Cause |
|---|---|---|
| 1 | mypy (runtime) failed | Environment: the postgres extra was missing |
| 2 | providers-local isolation failures | Environment: all extras installed |
| 3 | Runtime restart test failed | **Incident** (§7) |
| 4 | Full run; only the ClamAV failures | — |
| 5 | Run from providers-postgres onward | Completed the gate |

## 7. Environment incidents

1. **09:26 container restart** (`INCIDENT_2026-12-09_persistent_container_restart.md`). The persistent fingerprint was verified unchanged afterwards (`panasa` 0 migrations; `panasa_devact_0019` 23 migrations, 55 tables, 89 rows).
2. **Persistent container recreated by a product test** (`INCIDENT_2026-12-09_persistent_container_recreated_by_runtime_test.md`).
   - **What happened:** in attempt 3, `runtime/tests/test_processes_pg_stores.py::_restart_database` ran `docker compose -f <worktree compose.yaml> restart/up postgres` without `-p`. The compose file's `name: panasa-local` therefore targeted the persistent project, and the container was recreated with the worktree's mounts and port 55642. It is stuck in `Created`.
   - **State:** the data volume `panasa-local_pgdata` is present and untouched.
   - **Cause:** I had not set `COMPOSE_PROJECT_NAME`. That was corrected for attempts 4 and 5, and the persistent container's ID, creation time and state were verified unchanged across them.
   - **Not done, needs approval:** restoration (recreate from the original directory with `PANASA_PG_PORT=55532`) and the post-restoration fingerprint. The worktree `E:\p2r1-regress` is kept because the container references it.
   - The same `restart` is the probable (unconfirmed) cause of incident 1.
   - The same uncontained compose calls exist in providers-postgres `test_operations.py` and control-plane `test_bridge_production.py` and `test_kb_clamav.py`. All honour `COMPOSE_PROJECT_NAME`.
3. **Leftover temp directory:** `E:\sectest-tmp` is not empty (`pytest-of-panasa156user/`, `uv-…lock`) and is left untouched. Role passwords were not verified (that needs `pg_authid`).

## 8. Pre-commit review and scans

- **Diff review:** only the approved D-F25-1/2 and D-F02-1/2 changes are present.
- **Lint:** ruff, ruff format and mypy are clean for every changed package.
- **gitleaks 8.30.1 and TruffleHog 3.100.1** (`--no-update --no-verification`): 0 findings, both on the 43 product and suite files before commit and on the 50 evidence and inventory files before the evidence commit (`evidence/p2r1/secret_scan/`).
- No secrets, signing keys or sensitive test data are in the evidence.

## 9. Not done (approval boundaries)

The following were not done: F01 and F03 implementation (decisions pending), persistent container restoration, persistent migrations or privilege changes, downloads (including ClamAV signatures), external model calls, AWS, CI, push or merge, P2-R2, P2-R3, P3.

The P2-R1 scope stops here pending:
1. approval of the F01/F03 decisions;
2. authorisation to restore the persistent container;
3. the independent acceptance decision for SEC-F25 and SEC-F02.
