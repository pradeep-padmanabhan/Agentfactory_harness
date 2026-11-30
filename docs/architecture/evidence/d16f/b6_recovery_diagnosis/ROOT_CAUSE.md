# B6: intermittent standard-run recovery failures: root cause

Diagnosis only (2026-11-28/29). **No permanent fix applied.** No timeout, assertion or test
expectation changed. The temporary diagnostics (below) are uncommitted.

## 1. Root cause

**There is a race between the recovery sweep and the terminal-state sweep inside one sweep pass. Each sweep reads the clock separately.**

Each sweep pass (`app.py`) runs `recovery_sweep`, then `reconciliation_sweep`, then `terminal_sweep`, then sleeps 1 s.

- **Same lease, separate clock reads.** Both sweeps use the same lease (run timeout 5 s + 30 s margin = 35 s). Each computes its own cutoff from its own `self.runtime.now()` call:
  - recovery: `cutoff = now₁ − 35 s` (`composition.py`, `_standard_recovery_sweep`);
  - terminal: `stale_before = now₂ − 35 s` (`composition.py`, `terminal_sweep`), where `now₂` is later than `now₁` by the duration of the recovery and reconciliation phases (about 50–200 ms).
- **The race window.** If a crashed run's last checkpoint `created_at` falls in `(now₁ − 35 s, now₂ − 35 s]`:
  - the recovery sweep in that pass does not see it, because it is not yet past the lease;
  - the terminal sweep in the same pass does see it.
- **The result.** `settle_run` commits `failed` / `run_abandoned` as a new checkpoint (sequence + 1, fresh `created_at`, finalised). From then on the run is terminal and is never a recovery candidate.

The terminal sweep's docstring says it "runs after the recovery sweep in each pass, so a recoverable run is recovered first". Because the two clock reads differ, that ordering guarantee does not hold.

**Expected rate.** The probability per crashed run is about the length of the window divided by the sweep period, roughly 50–200 ms out of 1.1 s, or 5–15 %. Anything that lengthens the recovery and reconciliation phases widens the window:
- host load (attempts 2 and 3);
- the diagnostic `run_states` query added in runs 5–7, which runs inside the recovery phase exactly when there are no candidates.

**This is a product defect, not only a test defect.** A recoverable crash (case A or C) is intermittently abandoned instead of recovered.

## 2. Evidence

### Reproducibility

`tests/test_processes_standard_recovery.py`, run repeatedly (27 tests each), on an otherwise idle host:

| Runs | Diagnostics | Valid tests | Failed |
|---|---|---|---|
| 1–4 | sweep timing | 108 | 3 (2.8 %) |
| 5 | + all-checkpoint listing | 26 | 0 (1 more failure **excluded**: a 30-min host sleep, 17:07–17:38 UTC, `sweep.sleep took=1840266ms`) |
| 6–7 | + all-checkpoint listing | 54 | 6 (11 %) |

The failing tests vary between runs, across both engines, and include cases A, B, C, revocation, missing principal status, two runtimes, and crash during recovery. This matches attempts 2 and 3 and the earlier "file alone" run.

### Direct measurement (runs 6–7, `recovery.all_checkpoints` rows)

| Failing test | Checkpoint `created_at` (crash) | Recovery cutoff, same pass | `created_at` − cutoff | Then |
|---|---|---|---|---|
| revoked_principal[langgraph] | 18:00:34.824 | 18:00:34.781 | 43 ms | 18:01:10.88: seq 3 `failed`, new `created_at` |
| revocation_after_check[local] | 18:01:48.846 | 18:01:48.705 | 141 ms | 18:02:25.45: seq 3 `failed` |
| confirmed_success[langgraph] | 18:16:23.204 | 18:16:23.071 | 133 ms | 18:16:59.43: seq 3 `failed` |
| confirmed_failure[langgraph] | 18:18:36.998 | 18:18:36.978 | 20 ms | 18:19:13.34: seq 3 `failed` |
| missing_principal_status[local] | 18:21:31.826 | 18:21:31.746 | 80 ms | 18:22:08.10: seq 3 `failed` |
| two_runtimes[local] | 18:07:57.407 | (two processes interleave one log) | — | 18:08:37.79: seq 3 `failed` |

In every passing test, the run appears in `recovery.candidates` in the first pass after the lease and is recovered or refused normally. In runs 1–4 (no checkpoint listing), the failing runs never appear as candidates, even 23 s past the lease, through about 55 sweeps. That fits this mechanism; it is inferred, not directly measured.

Logs: `run{1..7}/<test>/agent-local.log` (DIAG lines); pytest output in `run{1..7}.txt`; timeline in `runs.txt`.

## 3. Verification of the checks requested

| Check | Finding |
|---|---|
| Recovery-worker scheduling | Healthy:<br>- passes every ~1.0 s (`sweep.sleep` 985–1016 ms);<br>- each pass takes 15–360 ms;<br>- no phase raised (`error=-` throughout);<br>- only exception: the host sleep in run 5. |
| Database connection availability | No connection errors, no `OSError` and no `sweep_errors` in any sweep. Candidate and listing queries take 0–170 ms. |
| Lease expiry | Computed correctly (35 s) by both sweeps. The defect is that the two cutoffs differ within a pass, not that the lease is wrong. |
| Concurrency | The race is within one process (one pass, two clock reads). In the two-runtime test, another process's terminal sweep can settle the run with its own clock. Checkpoint writes stay serialised by compare-and-set, so there are never two winners. |
| Duplicate tool execution | None. `settle_run` executes nothing ("open tool attempts stay with reconciliation"); a settled run cannot be recovered afterwards. The failure direction is fail-safe. |
| Missing audit records | None. The abandoned run gets its mandatory final audit event (`run_abandoned`), committed in the same transaction as its final checkpoint. What is missing is the expected `run.recovered` event, because recovery never ran. |
| Incorrect run-state transitions | **Yes, this is the defect.** `RUNNING → FAILED (run_abandoned)` for a run that recovery should have continued (A, C) or refused with its case (B, D). |
| Earlier "concurrent load" explanation | Load only widens the window; it is not the cause. |

## 4. Proposed permanent fix (for approval, not applied)

> **Superseded by the approved correction (B6 remediation approval, 2026-11-29):** item 1 (one
> instant per pass) was approved; item 2's **grace period was explicitly not approved** ("do not
> introduce an additional arbitrary grace period as a substitute for correcting the race"). The
> implemented correction instead enforces recovery-before-terminal through the pass's single
> instant, exclusion of runs recovery could not decide, and the existing checkpoint
> compare-and-set — see `../b6_remediation/REMEDIATION.md`.

1. **One clock reading per pass.** Read `now` once at the start of each pass and pass it to all three sweeps, so each sweep's cutoff is derived from the same instant. Then any run the terminal sweep sees in a pass was already a recovery candidate earlier in that pass, so the documented ordering holds by construction.
2. **A terminal grace beyond the recovery lease.** The terminal sweep settles only runs older than the lease **plus** a grace of at least two sweep intervals plus the maximum pass duration. This makes sure every run is offered to recovery in at least one complete earlier pass. It covers:
   - runs that recovery skipped for a transient reason in that pass (an unreadable recovery identity, or an `OSError`; both documented as "the next sweep tries again");
   - other runtime processes, whose clocks and pass phases differ (two runtimes, crash during recovery).

   This is a product timing constant, not a test timeout. Any F7.2 terminal-state tests that wait for settling must be checked against it before the fix is applied.
3. **A deterministic regression test.** Use an injected clock and step through one pass with `created_at` placed between the recovery cutoff and the terminal cutoff. Assert that the run is recovered (A) and not abandoned. No real-process timing involved.
4. **Remove the temporary diagnostics** in the same change.

**Validation:** rerun the recovery file at least 7 times (0 failures expected), then the full gate (B6 exit criterion).

## 5. Temporary diagnostics (uncommitted; to be removed)

- `runtime/src/panasa_runtime_api/_diag_timing.py` (new);
- instrumentation in `app.py` (sweep loop) and `composition.py`: candidates, identity, recover, reconciliation detect, and the all-checkpoint listing;
- `PANASA_DIAG_SWEEP_TIMING` in `runtime/tests/cluster.py` `_KEEP`.

Output is IDs, counts, sequence numbers, timestamps, status codes, durations and exception class names only. They are active only with `PANASA_DIAG_SWEEP_TIMING=1`.

## 6. Credential exposure found during this diagnosis (B7 scope)

The pytest traceback of run 5's stall-invalidated failure printed the local `panasa_ops`
database password (asyncpg `ConnectionParameters`). It is redacted in `run5.txt` here; no
other evidence file contains it. This is the same exposure pattern as B7 (`panasa_provisioner`),
so B7's rotation and test-output masking must also cover `panasa_ops`. Not acted on (B7 not
approved).
