# Post-rotation gate, attempt 2 (2026-12-02 08:36 UTC, under keep-awake): FAILED, the same timing-sensitive test as before

This was a valid run: no host sleep, cleanup ran before and after, and the cluster was on the new credentials.

## Results by suite

All suites passed except providers-postgres.

| Suite | Passed | Skipped | Failed |
|---|---|---|---|
| runtime-core | 1,615 | | |
| rag-engine | 65 | | |
| agent-harness | 735 | 3 | |
| model-gateway | 109 | | |
| providers-local | 108 | | |
| providers-aws | 735 | 42 | |
| langgraph-adapter | 42 | | |
| runtime | 399 | 1 | |
| decision-authority | 312 | | |
| control-plane | 362 | 1 | |
| providers-postgres | 726 | | 1 |

## The failing test

`tests/test_f72_reserve_and_finalize.py::test_mandatory_audit_raises_when_it_cannot_be_committed`
failed in its **setup** line, `pool.acquire(critical=True)`, with a critical wait of 0.1 s:
`PoolExhaustedError: critical_connections_exhausted`.

This is the same test, the same line and the same error as pre-rotation gate attempt 2 on
2026-12-01 (`../../gate_attempt2_failed_timing_test/ANALYSIS.md`). The cause is the 100 ms
budget the test's own setup allows for opening a new connection, which is unrelated to what
the test checks.

## Checks after the failure

| Check | Result |
|---|---|
| Did the rotation make logins more expensive? | No. All 1,211 SCRAM verifiers in `pg_authid` use 4,096 iterations, the PostgreSQL default and unchanged by the rotation (counted by iteration value only; no verifier was read out). |
| Does it reproduce in isolation on the new credentials? | No. It passed 5 of 5 runs (1.8–2.0 s each). No databases were left behind afterwards: only `panasa_devact_0019` and `panasa` remain. |
| Recurrence | This is the second failure in two full valid gate runs that reached this suite. It happens about 75 minutes into the run, under sustained host load. |

## What was not done

The test, its timeouts and its assertions were not modified, as instructed. Nothing else was
changed in response to this failure.

The acceptance criterion "complete gate on the new credentials" is **not met** by this
attempt. The decision on whether to rerun the gate, or to have the test owners approve a fix
to the test setup, is left with the reviewer.
