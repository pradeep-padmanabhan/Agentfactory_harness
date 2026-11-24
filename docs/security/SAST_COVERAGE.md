# Static analysis (SAST) coverage

Status: D16F F7 W6, local work only. Nothing here activates CI or downloads a tool.

## 1. What runs today (locally, gated)

**ruff `S` rules** (flake8-bandit port, built into the pinned ruff in every project venv; no
new dependency). They are part of `ruff check src tests`, which the local gate
(`deploy/local/run_gate.py`) and the inactive CI matrix run for every project.

| Project | `S` in `select` (gate) | Notes |
|---|---|---|
| control-plane | yes (before F7) | tests ignore S101, S105, S106 |
| decision-authority | yes (F7) | |
| packages/langgraph-adapter | yes (F7) | |
| packages/model-gateway | yes (F7) | |
| packages/providers-local | yes (F7) | |
| packages/providers-postgres | yes (F7) | |
| packages/rag-engine | yes (F7) | `evaluation/` is outside the gate scope (src, tests) |
| packages/runtime-core | yes (F7) | |
| packages/agent-harness | **no, report only** | package was being edited concurrently |
| packages/providers-aws | **no, report only** | package was being edited concurrently |
| runtime | **no, report only** | package was being edited concurrently |

Raw before/after outputs: `docs/architecture/evidence/d16f/f7_toolchain/ruff_s/`.

### Suppression policy
- `src/`: no file-level ignores. Every remaining suppression is a line `noqa` naming the rule
  and the reason (`# noqa: S608 - _COLUMNS is a module constant; values bound`).
- `tests/**`: a per-project `per-file-ignores` lists only the rules actually found in that
  project's tests, each justified in a comment (assertions, fake fixture credentials, fixed
  `[sys.executable, ...]` argvs, test-owned verification SQL, undersized keys used to prove
  rejection).
- `assert` used for invariants in `src/` was replaced by an explicit
  `if ...: raise AssertionError(...)`, which keeps the same exception type and survives
  `python -O`.
- No existing rule was relaxed and no existing check removed.

### What ruff `S` covers
Pattern (AST) checks for: `assert` in production code (S101), bind-all interfaces (S104),
hard-coded password-like literals (S105-S107), insecure temp paths (S108), swallowed
exceptions (S110, S112), insecure deserialisation (pickle, marshal, yaml.load), `eval`/`exec`,
weak hashes and ciphers, small keys (S505), TLS verification disabled, `subprocess` with
`shell=True` or partial paths (S602-S607), string-built SQL (S608), URL open with arbitrary
schemes (S310), non-cryptographic random (S311), XML parsers vulnerable to XXE, Jinja2
autoescape off, `requests` without timeout, permissive `chmod` (S103).

## 2. What it does NOT cover (it is not complete SAST)

- **No taint / data-flow analysis.** S608 flags every f-string SQL, including constant column
  lists, and cannot tell whether a value really reaches the query from untrusted input. Every
  S608 `noqa` therefore records the human reasoning; a reviewer must re-check it when the code
  changes.
- **No inter-procedural or framework-aware rules** (FastAPI dependency/auth bypass, missing
  tenant scoping, IDOR, SSRF through helper functions, authorisation logic). These are covered
  only by the projects' own security tests and the planned DAST / penetration test
  (`DAST_PLAN.md`, `PENTEST_SCOPE.md`).
- **No semgrep rule packs** (`p/python`, `p/security-audit`) - prepared in the inactive CI
  only.
- **No bandit run** - prepared in the inactive CI only; ruff `S` is a port of most, not all,
  bandit checks, with different severity handling.
- **Python only.** No TypeScript/React (frontend), shell, SQL migration or YAML analysis.
- **No Terraform / IaC** (checkov and `trivy config` are in the inactive CI), **no Dockerfile
  / compose** checks (`trivy config` in the inactive CI), **no container image** content
  (grype gate and a secondary Trivy scan in the inactive CI; local grype with an offline DB).
- **No secrets scanning of history** (gitleaks and trufflehog in the inactive CI).
- **No dependency (SCA)** analysis (osv-scanner in the inactive CI; lock files unchanged).
- Three projects (agent-harness, providers-aws, runtime) are not yet gated on `S`.

## 3. Tools present only in the inactive CI

`.github/workflows/d16e-verify.yml` (manual trigger, every action `@PIN_REQUIRED`):

| Area | Tool | Status |
|---|---|---|
| SAST | semgrep 1.142.0 (`p/python`, `p/security-audit`), bandit 1.8.6 (`-ll`) | inactive |
| Secrets | gitleaks; trufflehog verified-only (F7) | inactive |
| SCA | osv-scanner (lock files) | inactive |
| IaC | checkov 3.2.469; `trivy config` with `trivy.yaml` (F7) | inactive |
| Image | grype + signed-exception gate (gate of record); Trivy secondary scan (F7) | inactive |
| Supply chain | syft SPDX SBOM; buildx `--provenance=mode=max --sbom=true` (F7); cosign sign, attest, verify, verify-attestation in the deploy workflow (F7) | inactive |

## 4. Still needs network or approval

See `TOOLCHAIN_NETWORK_APPROVALS.md`: semgrep/bandit packages and rule packs, trivy and
trufflehog binaries and databases, a current grype DB, action commit SHAs, scanner image
digests, base-image refresh, and CI activation. Enabling `S` on agent-harness, providers-aws
and runtime needs coordination with the owners of those packages (recommendations in the F7
report).
