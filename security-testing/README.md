# Panasa AI Security Testing Suite (P1 foundation, P2 grey-box)

An independent security testing project for the Panasa Agent Factory
(AR-20261207-AI-SECURITY-SUITE-01). It is test tooling only:

- No product package depends on it, and it is not copied into any product image.
- It has its own `pyproject.toml`, `uv.lock` and `.venv`.
- Tier 1 (black-box) code imports no Panasa product package, so it can test different
  released versions.
- Tier 2 (grey-box, P2) lives only in `panasa_security_testing.greybox` and `tests/greybox`, behind
  the optional `greybox` dependency group (editable product path dependencies, resolved offline).

**Scope of P1.** Structure, contracts, inventory, reporting and self-tests. No attack scenarios.

**Scope of P2** (AR-20261208-AI-SECURITY-P2-01). The grey-box tier assembles the actual runtime
in process (`compose_runtime` + `create_app`) and attacks it with scripted malicious models, a
permissive guardrail, simulated tools, a simulated ledger and controlled faults, against a
disposable PostgreSQL container. Side effects, audit rows and database state are verified
independently of the runtime's own responses. Results are recorded as checks
(`out/greybox-results/checks.jsonl`) and merged into the reports with `--greybox-results`. The
pytest exit status reports executor validity; the security outcome is the recorded result.
Simulated tools never validate network security, the development regex guardrail never
validates a production guardrail, and positive signed multi-agent remains
`BLOCKED — ARCHITECTURE DEPENDENCY` (H-6).

## Layout

| Path | Purpose |
|---|---|
| `src/panasa_security_testing/contracts/` | Versioned scenario, finding, coverage, dataset and result schemas (schema v1) |
| `src/panasa_security_testing/inventory/` | AS-01..AS-15 coverage, findings register (SEC-F01..F26), scenarios (SEC-S-001..038) |
| `src/panasa_security_testing/greybox/` | Tier 2: disposable PostgreSQL, assembled runtime, adversaries, simulators, fault injection, result recording |
| `tests/greybox/` | Tier 2 scenario executors (P2) |
| `src/panasa_security_testing/adapters.py` | Black-box and grey-box adapter contracts (Protocols only in P1) |
| `src/panasa_security_testing/runner.py` | Basic runner; scenarios without an executor report their baseline status |
| `src/panasa_security_testing/reporting/` | Acceptance logic plus JSON, JUnit, Markdown and HTML renderers |
| `src/panasa_security_testing/safety.py` | Execution profiles, target guard, offline guard |
| `src/panasa_security_testing/canary.py` | Synthetic canary format, generator, detector, dataset loader |
| `src/panasa_security_testing/evidence.py` | Evidence sanitiser and confined evidence store |
| `configs/` | `local-offline` default profile and a loopback example |
| `datasets/canary_sample/` | Synthetic canary dataset plus its digest-pinned manifest |
| `docs/` | Generated coverage matrix, findings register and scenario inventory |
| `evidence/` | Sample report; P1 and P2 evidence (`evidence/p2/`) |

## Use (offline)

```bash
cd security-testing
export UV_PYTHON_DOWNLOADS=never
uv sync --offline --frozen
uv run --offline --frozen pytest --ignore=tests/greybox   # self-tests (offline guard)
uv run --offline --frozen ruff check src tests
uv run --offline --frozen mypy src --exclude 'greybox[\/](?!results\.py|__init__\.py)'
uv run --offline --frozen panasa-security-test validate
uv run --offline --frozen panasa-security-test docs   # regenerate docs/ from the inventory
uv run --offline --frozen panasa-security-test report --out out/
```

Grey-box tier (P2; needs a local Docker engine and the existing local PostgreSQL image, never
the persistent database):

```bash
export UV_PROJECT_ENVIRONMENT=.venv-greybox
uv sync --offline --frozen --group greybox
export PANASA_SECTEST_RESULTS="$PWD/out/greybox-results"   # start from an empty directory
uv run --offline --frozen pytest tests/greybox             # writes checks.jsonl and cleanup.json
uv run --offline --frozen mypy src
uv run --offline --frozen panasa-security-test report --out out/p2 --greybox-results out/greybox-results/checks.jsonl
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
