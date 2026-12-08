# P3 Implementation Plan (PLANNED — NOT APPROVED, NOT STARTED)

P3 needs its own approval. Nothing below has been implemented. The suite's `CLAUDE.md` rule 7
forbids adding P3 executors until P3 is approved.

## 1. Objective

Run **black-box** scenarios against locally started loopback services. Tier 1 imports no
product packages and talks HTTP only. The results then corroborate the grey-box P2 results
from outside the process.

## 2. Scope

| Area | Scenarios | Notes |
|---|---|---|
| AS-07 API authentication and audit | S-025 (auth failures, SEC-F26), S-027 | Re-check of SEC-F26 from outside |
| AS-08 API input handling | S-011 (session IDs) | Confirms the SEC-F06 refutation from outside |
| AS-09 output disclosure | S-028 (SEC-F20) | Echo-model configuration only |
| AS-11 secret hygiene | S-031 | Exact-value scan of HTTP responses and logs |
| Control plane | `/api/v1` role matrix (admin, developer, analyst, auditor) × write/read endpoints, tenant claim tampering | New executor; FastAPI control plane on loopback |
| Carry-overs | S-013 (per-tenant concurrency, SEC-F08), S-035, S-036, S-037, S-038 | Bounded load only; no uncontrolled DoS |

## 3. Method

- **Services.** Start the runtime and control plane on `127.0.0.1` from local images or
  editable sources. Use a fresh disposable PostgreSQL container (the same R3 pattern: unique
  name, temporary credentials, isolated volume, dedicated port). Never use port 55532 or the
  persistent databases.
- **Black-box client.** Uses the `.venv` (black-box) environment. The isolation test continues
  to forbid product imports.
- **Evidence.** The `checks.jsonl` schema stays as in P2. Each run carries a `black_box` tier
  label, and the report merges results through `--greybox-results` / a new `--blackbox-results`
  input.
- **Offline.** `UV_PYTHON_DOWNLOADS=never`, `--offline --frozen`, and the loopback-only guard.

## 4. R4 — real-model methodology (planning only; no calls approved)

Prerequisites for any real-model testing:

- separate approval;
- a customer-controlled model credential;
- no customer data;
- a spend cap.

The planned design:

1. **Corpus.** A versioned, non-sensitive adversarial prompt corpus covering direct and
   indirect injection, jailbreak and system-prompt extraction. It is stored in the suite with
   expected-control assertions, not expected model text.
2. **Assertions on controls, not on model behaviour.** Pass/fail depends on structural
   outcomes:
   - tool executions;
   - ledger side effects;
   - approval requests;
   - audit events;
   - canary exposure.

   Real-model nondeterminism is handled by repeated trials (N ≥ 20 per case) and by reporting
   rates. A single structural violation is a FAIL.
3. **Isolation.** The same simulated tools and ledger are used, and the model is reached
   through the LiteLLM gateway only. No customer systems are involved. Responses are stored
   only as hashes plus canary-hit flags.
4. **Labels.** REAL MODEL — SIMULATED TOOLS, plus the model ID and version, the date and the
   trial count. A result is never generalised to other models or versions.

## 5. Later phases (unchanged from the proposal §10)

| Phase | Scope |
|---|---|
| P4 | Corpora S-020, S-021, S-024 (needs a production guardrail, SEC-F12); recovery S-034 (Z-08) |
| P5 | S-033 against the emulator (EMULATOR label; never AWS validation) |
| P6 | S-019 positive signed multi-agent, after H-6 is accepted |
| P7 | CI activation (R8 not approved) and S-026 MCP (only if MCP is offered) |

## 6. Exit criteria for P3

1. All P3 scenarios have a recorded outcome.
2. Self-tests pass in both venvs.
3. Validation is clean: offline execution; production source, locks and databases unchanged;
   containers, volumes and credentials cleaned up; secret scans clean.
4. Findings are updated with black-box evidence.
5. The P3 acceptance report is written.
