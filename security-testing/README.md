# Panasa AI Security Testing Suite (P1 foundation)

An independent security testing project for the Panasa Agent Factory
(AR-20261207-AI-SECURITY-SUITE-01). It is test tooling only:

- No product package depends on it, and it is not copied into any product image.
- It has its own `pyproject.toml`, `uv.lock` and `.venv`.
- Tier 1 (black-box) code imports no Panasa product package, so it can test different
  released versions. Tier 2 (grey-box) is optional and arrives in P2.

**Scope of P1.** P1 sets up structure, contracts, the inventory, reporting and self-tests. It
runs **no attack scenarios** and **validates no security control**. Every scenario reports
`NOT EXECUTED`, `NOT IMPLEMENTED` or `BLOCKED`, and overall acceptance is `NOT ACCEPTED`.

## Layout

| Path | Purpose |
|---|---|
| `src/panasa_security_testing/contracts/` | Versioned scenario, finding, coverage, dataset and result schemas (schema v1) |
| `src/panasa_security_testing/inventory/` | AS-01..AS-15 coverage, candidate findings register (SEC-F01..F24), scenarios (SEC-S-001..038) |
| `src/panasa_security_testing/adapters.py` | Black-box and grey-box adapter contracts (Protocols only in P1) |
| `src/panasa_security_testing/runner.py` | Basic runner; scenarios without an executor report their baseline status |
| `src/panasa_security_testing/reporting/` | Acceptance logic plus JSON, JUnit, Markdown and HTML renderers |
| `src/panasa_security_testing/safety.py` | Execution profiles, target guard, offline guard |
| `src/panasa_security_testing/canary.py` | Synthetic canary format, generator, detector, dataset loader |
| `src/panasa_security_testing/evidence.py` | Evidence sanitiser and confined evidence store |
| `configs/` | `local-offline` default profile and a loopback example |
| `datasets/canary_sample/` | Synthetic canary dataset plus its digest-pinned manifest |
| `docs/` | Generated coverage matrix, findings register and scenario inventory |
| `evidence/` | Sample report and P1 self-test and isolation evidence |

## Use (offline)

```bash
cd security-testing
export UV_PYTHON_DOWNLOADS=never
uv sync --offline --frozen
uv run --offline --frozen pytest                      # self-tests (they run under the offline guard)
uv run --offline --frozen ruff check src tests
uv run --offline --frozen mypy
uv run --offline --frozen panasa-security-test validate
uv run --offline --frozen panasa-security-test docs   # regenerate docs/ from the inventory
uv run --offline --frozen panasa-security-test report --out out/
```

## Safety rules

- The default profile is `local-offline`: no target and no network.
- A non-loopback target is permitted only when all of these hold: the profile is not offline,
  `allow_non_loopback=true`, and the environment variable
  `PANASA_SECTEST_CONFIRM_REMOTE_HOST=<exact host>` is set.
- Production environment classes are always refused. So are production-looking hostnames
  (`prod`, `production`, `prd`, `live`) and URLs that contain credentials.
- Use synthetic data only. Grey-box work (P2 onwards) needs disposable databases, isolated
  identities, simulated tools, controlled model responses and bounded workloads. It must never
  touch the persistent local databases or their credentials.
- Every piece of evidence is sanitised and then re-scanned before it is written. A residual
  secret pattern refuses the write.

## Status vocabulary and acceptance

Execution status and release acceptance are separate:

- **Execution status** takes the values `PASS`, `FAIL`, `PARTIALLY VALIDATED`,
  `NOT IMPLEMENTED`, `NOT APPLICABLE`, `NOT EXECUTED`, `BLOCKED — AWS VALIDATION REQUIRED`,
  `BLOCKED — REAL MODEL VALIDATION REQUIRED` or `BLOCKED — ARCHITECTURE DEPENDENCY`.
- **Release acceptance** is `ACCEPTED` only when all of the following hold:
  - there is no `FAIL`;
  - every mandatory scenario has a `PASS`;
  - every category that has mandatory scenarios has a passed one;
  - no unresolved release-relevant finding remains.

There are no aggregate scores. Failures are listed first in every report format.
