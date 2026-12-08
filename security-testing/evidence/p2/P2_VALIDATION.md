# P2 Validation Record (AR §6)

Raw evidence is under `E:\panasa-sectest\raw\p2\` (outside the repository). Failed and
superseded runs are preserved in `runs\`.

| Check | Result | Evidence |
|---|---|---|
| P1 self-tests, black-box venv | 61 passed | `selftest_blackbox.log` |
| P1 + P2 self-tests, grey-box venv | 61 passed | `selftest_greybox_venv.log` |
| P2 grey-box executors | 27 passed (pytest = executor validity); 101 security checks recorded | `greybox_pytest.log`, `greybox_checks.jsonl` |
| Security scenarios | 12 PASS / 7 FAIL / 6 PARTIALLY / 1 BLOCKED / 10 NOT EXECUTED / 2 NOT IMPLEMENTED | `report/` |
| Lint and types | ruff check clean; ruff format clean (44 files); mypy strict clean (grey-box 30 files, black-box 19 files) | — |
| Offline execution | `UV_PYTHON_DOWNLOADS=never`; `--offline --frozen` installs; the root `offline_guard` (loopback only) applied to every test, grey-box included; no external model calls | `tests/conftest.py` |
| Production source unchanged | 0 working-tree changes outside `security-testing/`. Trees runtime, control-plane, decision-authority, packages and deploy are identical to the baseline at `28d6f90`. | `baseline.txt` |
| Production locks unchanged | 12/12 product `uv.lock` SHA-256 match the baseline. The suite's own `uv.lock` changed only for the approved `greybox` group (R1). | `baseline.txt`, `lock_crosscheck_p2.txt` |
| Persistent database unchanged | Read-only fingerprint identical to the P1 final (`panasa` and `panasa_devact_0019`). Port 55532 never used. | `db_final.txt`, `db_final_p2.txt` |
| Release artifacts unchanged | `panasa/agent-runtime:rel-1b87334` image ID `37d02fc1982c` unchanged | `docker images` |
| Black-box dependency isolation | `.venv` contains only `panasa-security-testing` and dev tools. `test_isolation.py` passes (no product imports outside `greybox`). | self-tests |
| Disposable container and volume cleanup | Container `panasa-sectest-pg-25ffb73b9bdf` removed. No `panasa.sectest` labelled containers or volumes remain. Pre-existing unrelated containers were untouched. | `greybox_cleanup.json` |
| Temporary credential cleanup | Secrets directory and tenant secret files removed | `greybox_cleanup.json` |
| Secret scans | gitleaks clean. TruffleHog `--no-update --no-verification`: 0 verified, 0 unverified. S-031 exact-value scan: 0 hits. | `gitleaks_p2*.json`, `trufflehog_p2.json` |

**Boundaries.** All of the following were observed: no production remediation, no packaging
change, no external downloads or model calls, no AWS, no persistent migrations, no CI, no
credential rotation, and no push or merge.
