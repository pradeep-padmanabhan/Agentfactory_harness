# Gate attempt 1 (F2 review follow-up) — FAILED: runtime 9 failed, 233 passed — CODE regression, preserved

Failed: `runtime/tests/test_standard_recovery_setting.py::test_enabled_outside_development_or_test_is_refused`
(all 9 parametrisations), `KeyError: 'TENANT_ID'` instead of the refusal
`standard_run_recovery_not_approved`.

Root cause (in this change, R4): `compose_runtime` opened the composition's tenant pool set
(`tenant_pools(env)`, which reads `TENANT_ID` and the database settings) BEFORE the runner's
start-up precondition (`_standard_recovery_preconditions`), reversing the established refusal
order: a configuration the Harness must refuse with a reason code crashed while building the pool.

Fix: the owned pool is created inside `LocalRunner.start` (after its preconditions, where the
earlier code first opened a pool) and inside the orchestrator composition at the point it
first built stores; the runner/composition owns it and closes it on any later failure. The
test was not changed. The gate is rerun on the corrected tree.

Packages before the failure passed (runtime-core, rag-engine, agent-harness, model-gateway,
providers-local, providers-aws, langgraph-adapter); decision-authority, control-plane,
providers-postgres and harness-on-langgraph did not run (the gate stops at the first failure).
