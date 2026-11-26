# Gate attempt 2 (F7.2) — runtime: 1 failed, 381 passed — PRODUCT DEFECT found and fixed

Failed: `runtime/tests/test_runtime_connections_pg.py::test_exhausting_the_tenant_budget_fails_fast_and_recovers`
(`assert clock() - started < 10`: the refusal took 16.3 s).

Root cause (F7.2 code): with a one-connection budget there is no reserve. A refusal BEFORE the
side-effect boundary still wrote its interruption event through the MANDATORY path, whose
critical acquire waited the 5 s critical timeout, and `retry_exhausted` retried that timeout
twice more (3 x 5 s). A refusal must stay fast.

Fix (the assertion is unchanged):
1. `retry_exhausted` retries only an immediate cluster refusal (`cluster_connections_exhausted`),
   never a budget or reserve timeout that already waited its full acquire timeout.
2. An interruption event BEFORE the boundary (nothing executed) is written best effort; after the
   boundary it stays mandatory.

New tests: `PP/test_f72_reserve_and_finalize.py::test_retry_exhausted_retries_only_a_refusal_before_the_transaction`
(a timed-out acquire is never retried), `AH/test_f72_run_integrity.py::test_a_refusal_before_the_boundary_is_recorded_best_effort`.
The failing test then passed (with the other F7.2 runtime tests: 34 passed). Suites completed
before the stop all passed: runtime-core 1615, rag-engine 65, agent-harness 723 + 3 skipped,
model-gateway 109, providers-local 108, providers-aws 715 + 42 skipped, langgraph-adapter 42.
The full gate was rerun on the corrected tree (attempt 3).
