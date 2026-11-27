# Gate attempt 1 (release readiness): INVALID — host stalled

The gate runner recorded two host stalls (973 s from 12:53:06Z and 8011 s from 13:09:31Z, the workstation suspended) while the runtime suite ran; the runtime result (1 failed, 1 error) occurred during a recorded stall, so the runner declared the gate INVALID and required a rerun. Suites completed before: runtime-core 1615, rag-engine 65, agent-harness 735+3s, model-gateway 109, providers-local 108, providers-aws 735+42s, langgraph-adapter 42 — all passed. The code tree was unchanged (digest b6ddc365...). Rerun as attempt 2.

Affected during the stall: FAILED test_processes_standard_recovery.py::test_two_runtimes_recovering_the_same_run_have_exactly_one_winner[local]; ERROR test_processes_postgres_rag.py::test_a_runtime_refuses_a_database_with_the_wrong_schema[local] (both process/timing tests). The runner dropped one leftover disposable database (panasa_rt_eb40c2e2beaf) at cleanup.
