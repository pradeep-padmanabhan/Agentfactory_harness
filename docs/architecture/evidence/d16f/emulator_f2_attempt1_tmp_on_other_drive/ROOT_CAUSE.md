# Emulator attempt 1 (F2) — 1 failed, 516 passed, 12 skipped — environmental, preserved

Failed: `packages/providers-aws/tests/test_secret_files.py::test_main_with_moto_never_prints_the_value`
(F1 test, unrelated to F2 changes), stderr `secret_delivery_refused:secret_root_not_creatable`.

Root cause: the suite was started without `TMP`/`TEMP`, so pytest's `tmp_path` was on `C:`
while the working directory was on `E:`. The test helper `posix()` writes the manifest root
as a drive-less POSIX path ("on Windows the drive is the current one"), so `/Users/...`
resolved to `E:\Users\...`, which is not creatable. The gate runs with `TMP=E:\pgt` (same
drive), where this test passed (providers-aws 498 passed, 31 skipped).

Action: no code or test change. Rerun on the same code tree with `TMP=TEMP=E:\pgt`.
