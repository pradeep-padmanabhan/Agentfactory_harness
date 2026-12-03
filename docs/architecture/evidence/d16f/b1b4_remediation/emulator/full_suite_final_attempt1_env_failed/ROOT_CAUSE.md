# Final emulator run, attempt 1 — failed because of the invocation environment (preserved)

Result: emulator suite 1 failed, 761 passed, 24 skipped; runtime F5 suite 24 errors. Exit 1.

The run was started **without** the environment the gate uses on this machine (`PANASA_PG_PORT=55532`,
`TMP=TEMP=E:\pgt`). This was an operator error in the invocation. No code, test or fixture caused it.

1. **Runtime F5, 24 errors:** `ConnectionRefusedError` on `127.0.0.1:55432`, the default port. The
   local PostgreSQL publishes `127.0.0.1:55532` (`docker ps`).
2. **`test_secret_files.py::test_main_with_moto_never_prints_the_value`:** the test turns `tmp_path`
   into a drive-less POSIX path, and its `posix()` helper says "on Windows the drive is the current
   one". With the default `TMP` on `C:` and the working directory on `E:`, the root resolves to a
   non-existent `E:\Users\...`, so the product correctly refuses with
   `secret_root_not_creatable`.
   - It **reproduces in isolation** with the default `TMP` (fail).
   - It **passes** with `TMP=E:\pgt`.
   - The test and the source have not changed since `ea88c5c`.

   This is a pre-existing test-portability limitation, not a product defect. It is recorded as
   observation O-9 in `b1b4_remediation/SUMMARY.md`.

Session lifecycle in this run: 0 session locks and 0 run directories before and after; 0 labelled
emulator containers left. This confirms the `_Session._release` fix under a full run.

Attempt 2 (`../full_suite_final/`) is the run of record.
