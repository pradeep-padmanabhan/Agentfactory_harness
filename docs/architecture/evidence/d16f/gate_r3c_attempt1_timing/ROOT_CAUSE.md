# Gate attempt 1 (R3 completion) — providers-postgres 1 failed, 656 passed — ENVIRONMENTAL (timing), preserved

Failed: `packages/providers-postgres/tests/test_tool_idempotency.py::test_takeover_transfers_ownership_only_after_expiry_and_never_increments`
(`assert takeover(...) is None` right after `begin_operation(..., lease 0.3 s)`).

Root cause: the test grants the first owner a 0.3-second lease and expects an immediate takeover to
be refused. Under full-gate load more than 0.3 s elapsed between the two calls, so the lease had
legitimately expired and the takeover (correctly) succeeded. Not caused by this change: no file in
packages/providers-postgres differs from 7d423b4, and the test and the tool journal were last
changed in commit 19c5c80. In isolation it passed 6/6 runs immediately afterwards.

Action: no code or test change (the test is not weakened). Gate rerun unchanged on the same tree.
All other packages before it passed: runtime-core 1615, rag-engine 65, agent-harness 638,
model-gateway 109, providers-local 107, providers-aws 511, langgraph-adapter 42, runtime 258,
decision-authority 312, control-plane 362.
