# Gate attempt 1 (2026-11-30 16:50-18:12 UTC): INVALID, environment

Docker Desktop shut down while the control-plane stage was running, so the local PostgreSQL
(port 55532) disappeared under the tests. This is not a product result.

- Stages before control-plane passed with the usual counts:
  - runtime-core 1615; rag-engine 65; agent-harness 735 (3 skipped);
  - model-gateway 109; providers-local 108; providers-aws 735 (42 skipped);
  - langgraph-adapter 42;
  - runtime 399 (1 skipped); decision-authority 312.
- control-plane: 330 passed, 1 skipped, then 1 failed and 32 errors. All 33 are
  `ConnectionRefusedError` to 127.0.0.1:55532, the last test files in collection order
  (`test_oidc_auth`, `test_operator_assertion`, `test_review_grants`, `test_tool_capabilities`).
  The runner's own clean-up then also got `ConnectionRefusedError`.
- Docker Desktop's logs (`%LOCALAPPDATA%\Docker\log\host`): a new Docker Desktop UI instance
  started at 18:10:45 UTC. Windows closed in an orderly way at 18:10:55-18:11:16, and the
  engine pipe was gone from 18:11:11.
- No reboot (last boot 2026-11-30 16:09 UTC) and no sleep/standby event in the System log. The
  gate runner recorded no host stall.
- The shutdown was not initiated by the validation session.
- After a restart of Docker Desktop on 2026-12-01: all containers healthy, persistent database
  fingerprints identical, ClamAV daily v28197 still installed.
- The complete gate was rerun from the beginning (`../gate/`).
