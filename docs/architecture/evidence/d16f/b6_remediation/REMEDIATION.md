# B6: recovery race remediation

Approved by the B6 remediation approval (2026-11-29), which classified the defect as a P0 runtime
execution-reliability defect. This is a local validation only. It is not AWS acceptance and does
not claim production readiness; the container gate stays FAILED (B1).

## 1. Root cause (summary)

Full diagnosis: `../b6_recovery_diagnosis/ROOT_CAUSE.md`.

Each background sweep pass ran three stages in order: recovery, reconciliation, terminal-state
settlement. Each stage read `runtime.now()` on its own. The terminal cutoff was therefore later
than the recovery cutoff by however long the first two stages took (about 50–200 ms).

A crashed run whose last checkpoint was written inside that gap was:
- not yet stale for the recovery stage, so recovery skipped it;
- already stale for the terminal stage of the same pass, so it was settled `failed` /
  `run_abandoned`.

The run was finalised and never recovered. The failure direction was fail-safe: nothing was
executed twice, and the mandatory final audit record was written. But a recoverable run (case A
or C) was abandoned, or a refusable run (case B or D) lost its refusal audit.

## 2. Correction

No grace period was added. The approval explicitly refused one. No timeout or margin changed.

| Change | File |
|---|---|
| New `sweep_pass()`. It reads `now` once and passes the same instant to recovery, reconciliation and terminal settlement. The terminal margin is `max(RECOVERY_MARGIN, STANDARD_RECOVERY_MARGIN)`, so its cutoff is never later than the recovery cutoff. Every run the terminal stage sees was offered to recovery first, in the same pass, at the same instant. | `runtime/src/panasa_runtime_api/composition.py` |
| Some runs the recovery stage cannot **decide** this pass: an unreadable recovery identity, or a store `OSError`. These go into a `deferred` set and are excluded from that pass's terminal stage; the next pass offers them to recovery again. Recoverable runs are thereby kept distinct from genuinely abandoned ones. | `composition.py` |
| If the recovery stage fails as a whole, the terminal stage does not run in that pass. Reconciliation still runs; it never executes anything. | `composition.py` |
| `recover(..., stale_before=)` takes the caller's pass cutoff for the Harness claim, so the claim and the candidate query use the same instant. The default (omitted) keeps the previous behaviour. | `packages/agent-harness/src/agent_harness/execution.py`, `orchestration.py` |
| The background loop calls `sweep_pass()` instead of three separate sweeps. | `runtime/src/panasa_runtime_api/app.py` |

**Ownership and fencing are unchanged.** A recovery claim and a terminal settlement are both
compare-and-set writes on the run's checkpoint sequence. Across runtime instances exactly one
wins (`CheckpointConflictError` for the loser), and a finalised run is never recovered. No new
service, dependency, migration or table was added.

## 3. Regression tests

`runtime/tests/test_b6_sweep_pass.py`, 14 tests. All use a real disposable PostgreSQL database
and a controlled clock (`HarnessRuntime.now` patched per instance).

| Requirement in the approval | Test |
|---|---|
| Checkpoint just before, at and just after the cutoff | `test_a_save_just_before_at_or_after_the_cutoff_is_recovered_never_abandoned[-1,0,1]` |
| Artificial delays between stages | `test_slow_stages_never_let_the_terminal_stage_overtake_recovery[local,langgraph]` (clock +400 ms per read) |
| Transient failure: run deferred, never settled | `test_a_transient_identity_read_failure_defers_the_run_never_settles_it` |
| Recovery-stage failure | `test_a_failed_recovery_stage_skips_the_terminal_stage_of_that_pass` |
| Concurrent sweeps from two runtimes | `test_concurrent_passes_of_two_runtimes_have_exactly_one_outcome[local,langgraph]` |
| Lease expiry / ownership change during recovery | `test_ownership_moves_to_another_runtime_during_a_slow_recovery` |
| Genuinely abandoned runs still terminalised | `test_a_run_without_a_recovery_identity_is_still_terminalised` |
| Recovery and terminal audit consistency | `test_a_refused_recovery_is_audited_before_the_run_is_terminalised` |
| Uncertain tool operations | `test_an_uncertain_tool_outcome_is_never_resent_and_goes_to_reconciliation` |
| The background loop uses single-instant passes | `test_the_background_loop_runs_single_instant_passes` |
| Recovery-worker failure after claiming a run | Existing real-process test `test_a_crash_during_recovery_is_recovered_again_and_applied_once` (`test_processes_standard_recovery.py`), part of every repeat below |

**Negative control.** With the correction reverted (old per-stage clock reads), 4 of the 14 tests
fail: slow stages ×2, transient identity, failed recovery stage. So the tests detect the defect.
Output: `negative_control_old_semantics.txt`.

## 4. Repeat runs of the original recovery file

`runtime/tests/test_processes_standard_recovery.py` (27 tests, real processes, real PostgreSQL),
unchanged: no timeout, assertion or expectation modified.

| Run | UTC | Result |
|---|---|---|
| 1 | 2026-11-29 15:53–16:10 | 27 passed |
| 3 | 17:49–18:05 | 27 passed |
| 4 | 18:05–18:22 | 27 passed |
| 5 | 18:22–18:40 | 27 passed |
| 6 | 18:40–18:57 | 27 passed |
| 8 | 2026-11-30 08:16–08:33 | 27 passed |
| 9 | 08:33–08:50 | 27 passed |
| 10 | 08:50–09:08 | 27 passed |
| 11 | 09:08–09:26 | 27 passed |
| 12 | 09:26–09:44 | 27 passed |

**10 valid runs, 270 of 270 tests passed, zero failures.** Before the correction, the same file
failed 2.8–11 % of tests per run (diagnosis §2).

**Excluded: runs 2 and 7.** Both are host-standby affected, supported by the Windows System event
log (IDs 42/107/506/507, Kernel-General 1). They are kept separately with their evidence in
`repeats/excluded_standby/EXCLUSIONS.md`. Run 2 had 2 failures, both in tests that spanned the
standby gaps. Run 7 was interrupted by a 12.8-hour sleep and has no result. For runs 8–12 the
event log shows no power events (checked for 13:46–15:15 IST).

## 5. Wider validation

| Check | Result | Evidence |
|---|---|---|
| Harness unit suite | 735 passed, 3 skipped | (part of the gate below) |
| Runtime F7.2 integrity + idempotency tests | 22 passed | — |
| AWS emulator suite (LocalStack + local PostgreSQL) | 753 passed, 24 skipped; runtime F5 suite 24 passed; exit 0. Same counts as the release-readiness baseline. Emulator only, **not** a real-AWS result. | `emulator/` |
| Full repository gate | **FAILED at control-plane** (see below). Every package before it passed. | `gate/` |
| Gate resumed after control-plane (`--from packages/providers-postgres`, PARTIAL run) | PASSED: providers-postgres 711; Harness on LangGraph 737 passed, 1 skipped (643 graph invocations, 0 outbound); tracing-on classification 372 failures, all 372 explained by the expected refusal, 0 unexplained. Every gate stage has now been run; only the 2 ClamAV tests failed. | `gate_partial_from_providers_postgres/` |
| Persistent database fingerprint | Identical before and after: `panasa` `e3b0c442…` (empty); `panasa_devact_0019` `5cead44c…` (23 migrations, 55 tables, 89 rows). | `db_fingerprint_before.txt`, `db_fingerprint_after.txt` |

**Full gate, 2026-11-30 10:08–11:13 UTC.** Passed:
- runtime-core 1615;
- rag-engine 65;
- agent-harness 735 (3 skipped);
- model-gateway 109;
- providers-local 108;
- providers-aws 735 (42 skipped);
- langgraph-adapter 42;
- **runtime 399 passed, 1 skipped**: this package holds the B6 code and the B6 tests;
- decision-authority 312.

**control-plane: 2 failed, 360 passed, 1 skipped.** Both failures are in `tests/test_kb_clamav.py`:
- `test_a_clean_document_is_scanned_by_clamd_then_indexed`
- `test_malware_is_refused_never_indexed_and_never_stored`

Both were refused with `malware_signatures_stale`.

**Cause: environmental, not a B6 regression and not a product defect.**
- The local ClamAV image's bundled `daily.cvd` (version 28184) was built 2026-11-15 06:27 UTC.
- The local signature-age ceiling is 336 h (14 days, the code's own maximum), which expired 2026-11-29 06:27 UTC.
- The scanner is correctly failing closed (finding F-C2-1). This is the same pattern already recorded in `../../d16c_aws_emulator/failed_attempts/gate_attempt3_clamav_signatures_expired/`.
- B6 did not touch control-plane, the RAG engine or ClamAV.

The cause cannot be removed offline. Newer signatures need an external download (on hold), and raising the ceiling or changing the test is forbidden. **The full-gate exit criterion for B6 is therefore not met.** It needs a gate re-run after a signature refresh is authorised.

## 6. Limitations

- **Local only.** Single host, Docker PostgreSQL, real processes. Multi-host clock skew between
  runtime instances is not exercised. Clocks are compared only within one pass of one process,
  and cross-instance safety rests on the checkpoint compare-and-set, not on clock agreement.
- **Multiple runtimes.** Each runtime's pass is recovery-first at one instant, so whichever runtime
  first sees a run as stale offers it to its own recovery stage before its own terminal stage.
  Interleaving between runtimes is resolved by the checkpoint compare-and-set: exactly one
  outcome, never two. Exercised locally with two runtime processes, not across hosts.
- **Recovery-worker crash after claim** is covered by the existing real-process test, not by a new
  dedicated test in the B6 file.
- **Not addressed (separately gated):** B7 (including the `panasa_ops` password seen in diagnosis
  output, redacted), dependency upgrades, CI activation, AWS.

## 7. Commit

- Code, tests, evidence and documentation: local commit `b4c63ea` on `p0/runtime-delegation-slice`.
  **Not pushed.**
- Committed-tree digest (`../f72/tree_digest.py`, excludes `docs/`):
  `849c4392d17bd2df827445aa1da7051e2fbb1ab7badd2e668c1c90d3d7314f43`, 1407 files. Identical
  for `head` and `work`.
- The temporary diagnostics from the B6 diagnosis (`_diag_timing.py`, the sweep instrumentation,
  `PANASA_DIAG_SWEEP_TIMING`) are not in the commit.

## 8. Closure (2026-11-30)

The open full-gate criterion in §5 is now met. After the approved, restricted ClamAV signature
refresh (daily v28197, verified with `sigtool`), the two ClamAV tests passed. The **complete
repository gate then passed from the beginning** on the same code tree (digest `849c4392…`),
with persistent databases unchanged. See `../b6_closure/B6_CLOSURE.md`.
