# B7 test-setup remediation (AR-20261202-B7-TEST-01)

Test: `packages/providers-postgres/tests/test_f72_reserve_and_finalize.py::test_mandatory_audit_raises_when_it_cannot_be_committed`.

The failed gate evidence is preserved, unchanged:
- `../gate_attempt2_failed_timing_test/` (pre-rotation, 2026-12-01);
- `../rotation_execution/gate_attempt2/` (post-rotation, 2026-12-02).

## 1. Root cause

| Required confirmation | Evidence | Result |
|---|---|---|
| The failure occurs in setup, before the mandatory audit behaviour is exercised | Both gate tracebacks point to line 253, `held = [await pool.acquire(), await pool.acquire(critical=True)]`, which comes before `write_required` is called. A `PoolExhaustedError` raised *inside* `write_required` is wrapped as `AuditUnavailableError` (the expected exception), so a raw `critical_connections_exhausted` can only come from the setup line. | confirmed |
| The 0.1 s timeout is consumed by connection establishment under load | The pool is created with `min_size=1`, so only one connection is opened when the pool is created (not timed). The second (reserve) connection is opened **lazily** inside `acquire(critical=True)`. That has to finish within the 0.1 s `critical_wait`, the same timeout that governs the behaviour under test. An open is TCP plus SCRAM-SHA-256 plus session settings, about 38 ms when the host is idle (`../gate_attempt2_failed_timing_test/ANALYSIS.md`). Under controlled CPU load the original test failed at that line **3/3** (16 host + 16 container workers, `original_test_under_load.txt`) and **6/6** (8 + 4, `moderate_load_original_vs_corrected.txt`). | confirmed |
| Independent of credential rotation | The same failure occurred before the rotation (2026-12-01). All 1,211 SCRAM verifiers use 4,096 iterations, the PostgreSQL default and unchanged by the rotation (so a login costs the same as before). The test passed 5/5 when run alone on the new credentials. | confirmed |
| Production pool and mandatory audit implementations are not defective | The pool behaves as designed: a critical acquire that cannot get a connection within its timeout fails closed with `critical_connections_exhausted`. `write_required` turns any failure into `AuditUnavailableError`, which the negative controls (§4) show the test checks. No production file was changed. Production timeouts default to 2 s (normal) and 5 s (critical) (`runtime/src/panasa_runtime_api/tenant_host.py`). | confirmed, no product defect |

**Original intent of the test** (module docstring and test name): with the budget full and the
reserve full, a mandatory audit write must raise the typed `AuditUnavailableError` (a code
only), count the failure, and claim no persistence. The correction keeps exactly that.

## 2. Second timing sensitivity found during validation (test cleanup)

The first correction applied only to setup. With it, the test never failed at setup under load,
but it failed 3/12 (extreme load) and 1/12 (moderate load) **after every assertion had passed**,
at the cleanup `pool.release(connection)`, with a `TimeoutError`
(`corrected_test_failure_traceback.txt`).

asyncpg's `Pool.release()` resets the connection
(`SELECT pg_advisory_unlock_all(); CLOSE ALL; UNLISTEN *; RESET ALL;`). The reset is bounded by
a timeout that defaults to the timeout of the acquire that obtained the connection, here the
test's 0.3 s normal budget. The final "nothing claimed" read (`_audit_count`) has the same
exposure.

Production releases get 2 s or 5 s, so this is an artefact of the test's very small budgets,
not a product defect. It is recorded here as an observation for architecture review. The test
owner confirmed the extension of the correction to cleanup (second confirmation, same
approval).

## 3. The exact change (test code only; `test_change.diff`)

1. `_reserved_pools` gains an optional `min_size` (default 1, so every other test is unchanged).
2. This test creates its pool with `min_size=2`. Both budget connections are opened when the
   pool is created (not timed), so the 0.1 s critical wait governs only the refused audit write.
3. The asserted section is wrapped in `try`/`finally`, so the held connections are always
   released, including when an assertion fails.
4. Those releases pass `timeout=_CLEANUP_TIMEOUT` (10 s). This constant is used only for
   cleanup and verification reads; it is never the timeout of the behaviour under test.
5. "Nothing claimed" (`_audit_count(...) == 0`) is read after the budget pool is closed, on a
   separate one-connection verification pool whose budget is `_CLEANUP_TIMEOUT`.

**Not changed:**
- budget `max_size=2` and `reserved=1`;
- `critical_wait=0.1` (the timeout of the behaviour under test);
- the normal acquire timeout of 0.3 s;
- the exception type and its code;
- every assertion;
- no retries, skips or xfail markers;
- no exception suppression;
- no production file.

## 4. Validation

| Step | Result | Evidence |
|---|---|---|
| Original setup failure reproduced under controlled load | 3/3 failed (16 + 16 workers); 6/6 failed (8 + 4) | `original_test_under_load.txt`, `moderate_load_original_vs_corrected.txt` |
| Corrected test reaches the intended behaviour | yes: the assertions on `AuditUnavailableError`, `"audit_unavailable"` and `failed_required == 1` execute and pass; the mutations below fail exactly there | `negative_control_final.txt` |
| Negative control: failure swallowed (silent success) | detected: `DID NOT RAISE AuditUnavailableError` | `negative_control_final.txt` |
| Negative control: raw pool error leaks instead of the typed error | detected: `PoolExhaustedError` escapes | same |
| Negative control: failure not counted | detected: `assert 0 == 1` on `failed_required` | same |
| Release on failure | each mutated run ends in under 2 s with no hang, because the `finally` releases the held connections | same |
| Final test, moderate load (8 host + 4 container busy workers, 8 CPUs) | **12/12 passed** | `final_test_moderate_load.txt` |
| Final test, extreme load (16 + 16, about 4× oversubscribed) | **12/12 passed** | `final_test_extreme_load.txt` |
| Focused F7.2 tests (mandatory audit, journal settlement, ambiguous commit, recovery, run interruption, tool journal and idempotency, resume) | **73 passed** (providers-postgres) and **187 passed** (agent-harness) | `f72_focused_tests.txt` |
| Complete providers-postgres suite | **727 passed**, 0 failed | `providers_postgres_full_suite.txt` |
| Complete repository gate, from the beginning (2026-12-02 17:15 UTC) | **ALL GATES PASSED (including tracing-on)**; providers-postgres 727, 0 failed; full figures in `../../../../D16F_B7_IMPLEMENTATION_REPORT.md` §4.8 | `gate/` |

The load generator is `cpu_load.py`: busy loops only, no credentials, no database connection.
The negative-control plugin is `b7_negative_control.py`, an in-memory replacement loaded only
from the command line. Earlier intermediate runs are kept for completeness:
- `corrected_test_under_load.txt`: the setup-only correction, 9/12 at extreme load;
- `moderate_load_original_vs_corrected.txt`: the setup-only correction, 11/12 at moderate load;
- `negative_control.txt`: the setup-only correction, all three detected.

Some of those logs have one garbled header line, because the load generator and the runner
appended to the same file at once. The run lines are intact.
