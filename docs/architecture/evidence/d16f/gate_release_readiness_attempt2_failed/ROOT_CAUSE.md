# Gate attempt 2 (release readiness): FAILED (not invalidated)

Started 2026-11-27T15:52:49Z with an unchanged code tree (`b6ddc365…`, 1406 files, method
`f72/tree_digest.py`). The runner recorded **no host stall**, so this is a FAILED gate, not an
INVALID one.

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
| runtime | **2 failed**, 383 passed, 1 skipped (2178 s; within the range of earlier gates, 1958–2188 s) |

The runner stops at the first failing package, so decision-authority, control-plane,
providers-postgres and the harness-on-LangGraph runs were not executed in this attempt.

## Failed tests

Both failures are in the same file. Both are real-process recovery tests with time-bounded waits
(`LEASE_WAIT` = 55 s). See `failure_runtime.txt`.

1. **`test_processes_standard_recovery.py::test_an_unknown_outcome_is_never_resent_and_goes_to_reconciliation[langgraph]`**
   - The reconciliation item appeared, but the `run.recovered` `refused` event with
     `recovery_case = D` was not yet present when the test asserted it.
   - The security outcome was not reached by this assertion: the following assertion (the tool
     was never re-sent) was not evaluated.
2. **`test_processes_standard_recovery.py::test_a_revocation_after_the_recovery_check_stops_the_tool_call[local]`**
   - The `recovery_principal_inactive` audit event did not appear within 55 s.
   - The runtime log contained only its start-up line.

## Diagnosis (no code changed)

- **Isolated reruns:** both tests on both engines, 3 times. Result: **12/12 passed**, about 166 s
  per run (`diagnosis/isolated_reruns.txt`; full runtime logs in `diagnosis/run*`).
- **Concurrent load on the host:** while the runtime suite ran, the operator (Claude) ran
  CPU-heavy work on the same workstation:
  - Docker `syft` SBOM regeneration for three images, 21:36:25–21:36:53 IST;
  - the Semgrep code-context script;
  - a gitleaks scan of the evidence directory.

  The runtime suite ran from about 21:29 to 22:05 IST. Docker Desktop's VM competes for CPU with
  PostgreSQL and the runtime processes the tests start. The exact time of the two failing tests is
  not recorded, so the overlap is **likely but not proven**. This was an operator error: the gate
  should have had the host to itself.
- **Case D, test-side observation:** each sweep pass runs recovery and then reconciliation
  (`app.py` sweep loop). If a pass skips the run transiently (an unreadable recovery identity is
  retried on the next pass), the reconciliation item can be committed before the case-D refusal
  is audited on the next pass. The test waits only for the reconciliation item and then asserts the
  refusal immediately. Under load this ordering can fail even though the product behaves
  correctly. This is recorded for review only. **No test was weakened or changed.**
- **No product regression indicated:** the changes since the last passing gate (`423d294`) touch:
  - `plan_evidence_buckets` (providers-aws);
  - the Terraform output;
  - the Dockerfile base pin;
  - the workflows and their test.

  None of these is on the runtime recovery path.

## Action

Rerun as attempt 3 on the unchanged tree, with **no other workload on the host** during the gate.

## Update after attempt 3

Attempt 3 ran on an otherwise idle host and failed in the same file with two different tests, and
the file run alone failed 1 of 27. The concurrent-load explanation above is therefore **not
confirmed**; the root cause is open — see `../gate_release_readiness_attempt3_failed/ROOT_CAUSE.md`.
