# Gate attempt 3 (release readiness): FAILED, root cause not determined

- **Start:** 2026-11-27T16:49:07Z.
- **Code tree:** unchanged, `b6ddc365…`, 1406 files (`code_tree_digest_before_gate_attempt3.txt`).
- **Host:** **no other workload** on the host for the whole gate.
- **Runner:** no host stall recorded.

## Results

| Suite | Result |
|---|---|
| runtime-core | 1615 passed |
| rag-engine | 65 passed |
| agent-harness | 735 passed, 3 skipped |
| model-gateway | 109 passed |
| providers-local | 108 passed |
| providers-aws | 735 passed, 42 skipped |
| langgraph-adapter | 42 passed |
| runtime | **2 failed**, 383 passed, 1 skipped (2214 s) |
| decision-authority, control-plane, providers-postgres, harness-on-LangGraph | **not run** (the runner stops at the first failure) |

Failed tests (`failure_runtime.txt`):

1. `test_processes_standard_recovery.py::test_a_missing_principal_status_service_refuses_and_sends_nothing[local]`
   - No `run.recovered` `refused` event within `LEASE_WAIT` (55 s).
2. `test_processes_standard_recovery.py::test_a_crash_during_recovery_is_recovered_again_and_applied_once[local]`
   - The recovering process did not reach its injected exit within 85 s.

## Pattern across all three attempts

Every failure is in **`runtime/tests/test_processes_standard_recovery.py`**. These tests check
F3T-E1 automatic recovery of crashed standard runs using real processes. The failing test is
**different each time**, and each failure has the same shape: the recovery sweep does not act on
the crashed run within the time-bounded wait.

| Attempt | Failures in this file |
|---|---|
| 1 (INVALID, host stall) | `two_runtimes…one_winner[local]` |
| 2 (FAILED) | `unknown_outcome…reconciliation[langgraph]`, `revocation_after_the_recovery_check…[local]` |
| 3 (FAILED) | `missing_principal_status…[local]`, `crash_during_recovery…[local]` |
| File alone, 2026-11-27 17:34–17:53Z (`diagnosis_file_alone/`) | `confirmed_failure_is_replayed_never_resent[langgraph]`: **1 of 27** |
| Two tests alone, 3 runs (attempt 2 diagnosis) | 0 of 12 |

## Measurements

- **Wait budget:**
  - the lease is 35 s: run timeout 5 s plus margin 30 s;
  - the sweep interval in the tests is 1 s;
  - `LEASE_WAIT` is 55 s.
- **Passing recovery tests in the file-alone run** take 38–45 s from deployment to the end of the
  test. That leaves about 10–17 s of slack, so a failure means one sweep cycle was delayed by more
  than that.
- **Not load from the operator:** attempt 3 ran with the host otherwise idle. The attempt 2 note
  ("concurrent Docker load, likely") is therefore **not confirmed as the cause**.
- **Database restart:** the PostgreSQL container restarted at 17:01:49Z. This was
  `test_processes_pg_stores.py::_restart_database`, a planned part of the suite, which recovered
  healthy.
- **Clock:** the host and container clocks agreed within the measurement error (≈ 0.3 s, including
  `docker exec` latency).
- **Persistent session login:** a deleted test-role login kept failing authentication until about
  17:32Z, which is noise in the logs.
- **Process logs:** the runtime process logs only its start-up line
  (`pin-only definition loading outside production`), so the sweep timing cannot be reconstructed
  from them.
- **History:** the same file passed in all five earlier full gates (F7.1 through F7 evidence
  delivery), with no code change on the recovery path since. The changes since commit `423d294`
  are `plan_evidence_buckets`, a Terraform output, the base-image pin, and the workflows and their
  test.

## Assessment

- **Cause:** not determined.
- **Candidates:**
  - an intermittent sweep delay of more than 10–17 s inside the runtime process. The sweep is
    sequential (recovery → reconciliation → terminal) and has blocking store, identity or lookup
    calls; this would be a **product defect** in recovery latency;
  - a host-level scheduling or timing change since the earlier gates, environmental and not yet
    identified.
- **Why it can't be settled here:** distinguishing the two needs sweep-timing instrumentation in
  the runtime. That is a source change, which this instruction prohibits.
- **Security assertions:** in each failure the test stopped at its first, timing-bound assertion.
  The security assertions that follow (nothing re-sent, nothing applied twice) were **not
  evaluated** in the failed runs. They passed in every run where the recovery happened.
- **Fail-safe direction:** a delayed recovery leaves the run unrecovered. It does not execute
  anything.
- **No test or timeout was changed. The gate stays FAILED.**

## Proposed next steps (for approval)

1. Add sweep-timing diagnostics, as structured logs of sweep start and end per phase, with IDs only.
2. Run the file repeatedly, for example 10 times, to measure the failure rate and the sweep latency
   distribution.
3. Then fix the latency cause, or, if the measured latency is legitimate, review the test budget
   **with justification** through the normal review. No timeout may be raised without the
   measurement.
