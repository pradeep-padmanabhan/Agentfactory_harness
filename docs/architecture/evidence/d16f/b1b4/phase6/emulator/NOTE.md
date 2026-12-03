# Emulator suite, B1–B4 phase 6 (2026-12-03) — emulator only, NOT real-AWS evidence

- providers-aws suite (`AWS_TEST_BACKEND=emulator`): **752 passed, 24 skipped, 1 error**; runner exit **1**
  (`pytest.txt`, `junit.xml`, `console.txt`).
- The error is at **setup** of
  `tests/test_activation_runtime.py::test_revocation_during_execution_blocks_the_next_tool_call`:
  `docker run` refused because the previous test's per-test container
  `panasa-aws-emulator-test-9311` still existed (name conflict while it was being removed). No test
  assertion ran or failed.
- Rerun of that single test, alone, same backend: **1 passed**, exit 0 (`rerun_setup_error_test.txt`).
  Combined, the counts match the B7 / B6 baseline (753 passed, 24 skipped), but the recorded full-suite
  run is exit 1 and is not rewritten.
- runtime F5 suite: **24 passed** (`runtime_pytest.txt`).
- Observation (not changed): the per-test fixture reuses one fixed container name, so back-to-back
  tests can race the Docker removal. It is reported here, not fixed (no code change in this run).
- The emulator does not show real IAM, KMS key-policy, S3 Object Lock, cross-account or VPC behaviour.
