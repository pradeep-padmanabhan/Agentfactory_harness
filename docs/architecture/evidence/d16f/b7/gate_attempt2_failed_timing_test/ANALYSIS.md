# Gate attempt 2 (2026-12-01 08:36-10:06 UTC): FAILED, one timing-sensitive test

A valid run (no host stall, cluster lock held).

- Every stage passed except providers-postgres, which had 726 passed and 1 failed:
  - runtime-core 1615; rag-engine 65; agent-harness 735 (3 skipped);
  - model-gateway 109; providers-local 108; providers-aws 735 (42 skipped);
  - langgraph-adapter 42;
  - runtime 399 (1 skipped); decision-authority 312; control-plane 362 (1 skipped).
- `tests/test_f72_reserve_and_finalize.py::test_mandatory_audit_raises_when_it_cannot_be_committed`
  failed in its SETUP line:
  `held = [await pool.acquire(), await pool.acquire(critical=True)]`.
  The pool (max 2, 1 reserved, critical wait **0.1 s**) has to OPEN a second connection within
  100 ms for that critical acquire. It did not, so `PoolExhaustedError:
  critical_connections_exhausted` was raised before the assertion under test was reached.
  The test's subject (a mandatory audit write refused when the reserve is full) was never
  exercised.

## Investigation

| Question | Finding |
|---|---|
| Did B7 slow down opening a connection? | No. 40 interleaved opens each against the local cluster: B7 central `connect` median 37.8 ms (p90 44.1, max 54.3); pre-B7 raw `asyncpg.connect` with a plaintext argument median 37.8 ms (p90 41.3, max 48.8). |
| Does the pool's lazy connection (asyncpg `connect=` hook) cost more? | No. A pool's second, lazy connection: 39.7 ms median (max 62.2) plain; 38.5 ms median (max 62.7) with the process-wide log redaction installed and 2,000 registered secrets (the state the B7 test file leaves in the suite process). |
| Is it reproducible? | It passed 5 of 5 times in isolation; see `../providers_postgres_suite_rerun.txt` for the whole suite run on its own. |
| History | First recorded failure of this test (no earlier evidence mentions it). |
| Server-side log | Inconclusive. `docker logs` on the restarted container returns no lines for the failure window, although `--tail` shows lines from the same day. |

**Cause.** The test allows 100 ms for a complete connection open: TCP, SCRAM-SHA-256 login and
session settings, normally about 38 ms. A latency spike above 100 ms on a shared host, about 75
minutes into a gate run, makes the setup fail. Neither B7 nor any product behaviour changed
this.

The test, its timeouts and its assertions were **not** modified (standing instruction). The
providers-postgres suite was run again on its own, and then the complete gate from the
beginning.

**Observation for test owners (no change made):** the setup's own 100 ms budget for opening a
connection makes this test sensitive to host load in a way that is unrelated to what it tests.
Opening the reserve connection before the measured section, for example, would remove that.
This is a test-design note only; any change needs its own approval.

## Standalone providers-postgres run afterwards (2026-12-01, `../providers_postgres_suite_rerun.txt`)

- 726 passed and 1 failed: a **different** test. The f72 test above passed this time.
- `test_security_admin_identity.py::test_the_database_refuses_stale_or_assertion_less_registrations`
  expected `assertion reference` but got `MFA verification evidence required`.
- **Cause:** the test sends `datetime.now(UTC)` from the Windows host as `p_mfa_verified_at`.
  The SQL function (migration 0025) refuses `p_mfa_verified_at > clock_timestamp()`, using the
  database CONTAINER's clock. The measured offset was server minus host = -1.1 ms median
  (-1.3 to +0.8 ms over 10 samples), while the query round trip is under a millisecond. When
  the Docker VM clock sits slightly behind the host, a timestamp taken "now" on the host is
  "in the future" for the server.
- It is a zero-margin, cross-clock assertion. B7 changes nothing about clocks or this function.
- In isolation at the same offset it passed 20 of 20 times.
- Not modified (standing instruction). **Observation for test owners:** take the timestamp
  from the database (`SELECT clock_timestamp()`) or allow a small skew margin in the test.
