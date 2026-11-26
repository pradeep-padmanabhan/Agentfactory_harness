# Gate attempt 1 (F7.2) — stopped at providers-aws: 1 failed — environmental, preserved

Failed: `packages/providers-aws/tests/test_secret_files.py::test_main_with_moto_never_prints_the_value`
(unchanged since F1), stderr `secret_delivery_refused:secret_root_not_creatable`.

Root cause (same as `emulator_f2_attempt1_tmp_on_other_drive/ROOT_CAUSE.md`): the gate was
started without `TMP`/`TEMP`, so pytest's `tmp_path` was on `C:` while the working directory was
on `E:`; the test's drive-less manifest root resolved to `E:\Users\...`, which is not creatable.
Gates run with `TMP=TEMP=E:\pgt`. Suites completed before the stop all passed (runtime-core
1615, rag-engine 65, agent-harness 723 + 3 skipped, model-gateway 109, providers-local 108).

Action: no code or test change. Rerun on the same code tree with `TMP=TEMP=E:\pgt`.
