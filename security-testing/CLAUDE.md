# security-testing — Claude Code instructions

This is the independent AI security testing suite (AR-20261207-AI-SECURITY-SUITE-01). These
rules are binding:

1. **Independence.**
   - No product package may depend on this project, and nothing here may be copied into a
     product image.
   - Do not edit product packaging, product locks or product source to make a test here pass.
     Report the issue instead.
2. **Tier 1 (black-box)** code must not import any Panasa product package
   (`tests/test_isolation.py` enforces this). Grey-box code, which starts in P2, lives only in a
   `greybox` subpackage behind an optional dependency group.
3. **Offline by default.**
   - No package downloads.
   - Run every command with `UV_PYTHON_DOWNLOADS=never` and `--offline --frozen`.
   - Self-tests run under the offline guard.
4. **Never target production, external services or real customer systems.** Never use the
   persistent local databases (`panasa`, `panasa_devact_0019`) or their credentials.
5. **Inventory is the source of truth.** After changing anything in `inventory/`, run
   `panasa-security-test docs` and regenerate the sample report. The self-tests fail on drift.
6. **Honesty rules.** A finding is a `confirmed_defect` only once a scenario reproduces it. In
   addition:
   - Emulator results always carry the EMULATOR label and are never AWS validation.
   - Development regex guardrail results always carry NO PRODUCTION GUARDRAIL VALIDATED.
   - Simulated tools never validate network security.
   - Positive signed multi-agent validation is `BLOCKED — ARCHITECTURE DEPENDENCY` until H-6 is
     accepted.
7. **Phase boundary.**
   - P1 is the foundation.
   - P2 (AR-20261208-AI-SECURITY-P2-01) approved the grey-box executors in `greybox`/`tests/greybox`
     against a disposable PostgreSQL container only.
   - P3 is planned (`evidence/p2/P3_IMPLEMENTATION_PLAN.md`) but not approved: add no P3 executors,
     AWS or CI activation, real-model calls or production remediation without its approval.
   - Confirmed product defects are reported to their owners, never fixed from this suite.
