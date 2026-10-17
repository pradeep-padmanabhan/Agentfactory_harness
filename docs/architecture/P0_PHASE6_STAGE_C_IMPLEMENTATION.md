# Phase 6: Runtime HTTP, Factory API and recovery integration — implementation report

**Status:** implemented and verified locally; **stopped for review**.

- H-6 is still the default refusal: orchestrators activate only under the controlled test activation.
- Phase 1 is **not** declared complete: O1 is open.
- Branch `p0/runtime-delegation-slice` has not been pushed or merged.
- Neither the old project nor the UI repository was modified.
  - Old project: `dc1c9b4`, 17 uncommitted entries.
  - UI repository: `0f4a3c8`, 6 uncommitted entries. This was verified after every UI walkthrough run.

Evidence:
- `evidence/phase6_stage_c/gate_runs.txt`;
- `evidence/phase6_stage_c/ui/` (local engine) and `ui-langgraph/` (LangGraph): 8 browser screenshots each.

Contract extraction and design (reviewed and approved): `P0_PHASE6_STAGE_C_FACTORY_API.md`.

## 1. Commits and package versions

| Commit | Content |
|---|---|
| `8a08354` / `c9011c3` | Core draft.13 (D12-4 durable deadline accounting, D12-6 crash-safe parent model attempts) — code / tests |
| `c05d102` / `dd88889` | Runtime HTTP API, specialist recovery, real-process delegation — code / tests |
| `218b29e` | Stage C contract extraction and design (docs) |
| `dc72a06` / `ac23976` | Factory local authentication (Stage C step 2) — code / tests |
| `78a09bc` / `5791911` | Factory API (both agent types) — code / tests |
| `5a1fa37` | Factory version string fix |
| `61805ec` | Playwright walkthrough of the unchanged UI (tests) |
| *(this commit)* | Documentation and evidence |

| Package | Version |
|---|---|
| panasa-agent-runtime-core | **0.7.0** (contract `1.0.0-draft.13`) |
| panasa-agent-harness | **0.11.0** |
| panasa-model-gateway | 0.2.4 |
| panasa-providers-local | **0.6.1** |
| panasa-providers-aws | 0.3.5 |
| panasa-langgraph-adapter | 0.3.0 |
| panasa-runtime-api (`runtime/`) | **0.2.0** (new) |
| panasa-factory-api (`control-plane/`) | **0.1.0** (new) |

## 2. Test results (full gate, `evidence/phase6_stage_c/gate_runs.txt`)

| Suite | Result |
|---|---|
| runtime-core (incl. contract kits, legacy parity) | 1496 passed |
| agent-harness (reference engine) | 495 passed |
| agent-harness on **LangGraph** (`panasa_lg_guard`, tracing off) | 495 passed, 0 outbound attempts |
| model-gateway | 90 passed |
| providers-local | 77 passed |
| providers-aws | 170 passed, 3 skipped (live AWS, DT-50) |
| langgraph-adapter | 42 passed |
| runtime (real processes, both engines) | 22 passed |
| control-plane / Factory (incl. real processes, both engines) | 81 passed |
| Playwright walkthrough of the existing UI | passed on the local engine and on LangGraph |

- **Tracing switched on (hostile environment):** 229 failed, 266 passed, 0 outbound attempts. This matches the recorded baseline.
  - Production runs refuse because LangSmith tracing is enabled.
  - The specialist fixtures run in production, so every delegated run is refused at the specialist, and the parent reports a typed `specialist_failed`.
  - Not a regression. The only change from the previous baseline is +4 new specialist tests that follow the same pattern.
- **Environment drift caught by the gate:** the first final-gate attempt failed 2 providers-local isolation tests.
  - An earlier command had installed the `bedrock` extra (providers-aws, boto3) into the providers-local venv.
  - The tests correctly refused it.
  - An exact `uv sync --offline` restored the default environment, and the full gate was rerun green.
  - No code changed.

## 3. Budget and deadline reconciliation (D12-4, D12-6)

- **D12-4 (draft.13):**
  - Deadlines count active time only.
  - The root tree clock is suspended in the ledger while the parent waits on specialists, and each run records its own paused time in its checkpointed data.
  - The effective deadline is `min(deadline + paused time, hard_deadline)`, where `hard_deadline = tree_timeout + max_specialist_wait_seconds` (default 24 h, maximum 7 days, omitted from the canonical hash at its default).
- **D12-4 evidence:**
  - A 4-hour review under a 1-hour tree completes on both engines. The paused time is visible in the parent checkpoint, the deadline is extended, and the extension is bounded by the hard deadline.
  - Expiry happens only past the hard deadline.
  - Golden hash: a definition with explicit limits keeps its draft.12 hash.
- **D12-6:**
  - Every parent model attempt gets its own write-ahead slice, capped at one step and at that call's worst case.
  - An attempt that was reserved but not reconciled after a crash is charged **in full** and audited (`agent.orchestration.model_attempt_charged`). The call then retries under a new attempt key, at most 4 attempts per call.
- **D12-6 evidence:**
  - A crash inside the LLM-routing call charges the interrupted attempt exactly at its slice. The retry routes correctly, and the specialist runs once.
  - A completed attempt is never charged twice.
- **Specialist recovery (new, draft.13):**
  - A delegation whose specialist died mid-run is settled **once**, after its lease, as FAILED `specialist_interrupted`, using `DelegationLedger.abandon_stale`. It is never re-executed, and it is audited.
  - Evidence:
    - in process (Harness);
    - with real processes, where a specialist hard-exits mid-run and the parent reports `specialist_unavailable` instead of hanging;
    - kit checks pass on both ledgers.

## 4. Actual process restarts (real `os._exit` / hard kills)

| Scenario | Engines | Result |
|---|---|---|
| Single-agent HITL pause, runtime hard-killed, restarted, approved, resumed | both | resumed once; tool executed exactly once; second resume → 409 |
| Parent hard-exits right after a delegation; restarted runtime's own sweep recovers it after the lease | both | specialists executed exactly once each; run completed |
| Specialist hard-exits mid-run | both | parent reports `specialist_unavailable`; never re-run |
| Specialist HITL; **both** runtimes killed while waiting; restarted; one approval; parent resumed | both | completed; resumed exactly once; tool once (closes the O8 LOCAL_MOCK gap) |
| Factory restart | both | interrupted deployments end FAILED; live runtimes adopted (pin and hash verified) or restarted |
| Runtime crash, then Factory restore | both | runtime restarted; playground answers |

## 5. Security evidence

| Requirement | Evidence (tests) |
|---|---|
| Tenant isolation on every endpoint | A foreign agent, version, run, deploy, validate or delete gives the same 404 as an unknown id; HITL decisions on another tenant's review → 404; X-Tenant-Id ignored |
| Cross-tenant agent, specialist, connector and KB references refused | 422 with the same code and message as for an unknown reference |
| No caller-supplied tenant or deployment identifiers trusted | No callback endpoint (`/internal/deployment-complete` → 404); deployment state is written only from the deployer's own observations |
| Playground never bypasses the Harness | It proxies to the live runtime's `/chat`; overrides are never applied (audited); the Factory imports no Harness, gateway, provider or LangGraph code (AST test) |
| No silent delegation acceptance | Missing acceptance is reported at save and refuses validation and deployment; the Factory never writes `delegation_acceptance`; clone drops it |
| No silent "latest" specialist | Pins are exact (version and hash); a specialist's new live version makes the old orchestrator version fail validation until it is explicitly re-saved |
| Local auth disabled in production | The Factory, codec and account store all refuse outside development/test with local deployment |
| Runtime nonce, idempotency, lineage, budget and deadline controls preserved | Every Core, Harness and runtime suite is green on both engines; new real-process HTTP delegation tests |
| UI HITL settings never silently ignored | `hitl.trigger_conditions`, `threshold`, `reviewer_emails`, `human_review` triggers and notifications → 422 `hitl_setting_not_enforced`; `hitl.enabled` without a HIGH/DESTRUCTIVE tool → 422 |
| Explicit refusals for unsupported configuration | Unknown fields, skills, MCP, legacy `tools[]`, persona and trigger settings, KBs, unknown models and connectors → 422 field errors |
| Deployment races | 6 concurrent deploys → exactly 1 claim, 5 × 409 `deployment_in_progress` |
| Stale validation | A save after validation → 409 `validation_required`; registry drift fails validation (hash mismatch) |
| Rollback safety | Creates a DRAFT; never deploys; identical target → 409 |
| Previous version stays live | A failed v2 rollout keeps v1 ACTIVE and serving; superseded runtimes are retained |
| Auth | One login answer for unknown, wrong and inactive accounts; throttling; single-use refresh tokens; tampering, expiry, audience, tenant and escalation negatives (25 tests) |
| CORS | Exact local UI origins only; `*` and non-local origins refused at startup |
| No egress | Every runtime process runs under the development egress guard: 0 attempts; Harness on LangGraph: 0 outbound attempts |
| Audit | Control-plane events carry ids and codes only (a test checks that a prompt never appears) |

## 6. UI/API compatibility (existing UI, unchanged, driven by Playwright)

Exercised and working on both engines:
- login;
- dashboard (health shape);
- agents list;
- agent detail (complete readback);
- playground (answer, real token and cost metrics);
- a HIGH-risk tool pausing for review;
- HITL list, then approval in the browser. The paused run then resumed to SUCCESS, verified through the API.
- the edit wizard's bootstrap (connectors, knowledge bases, guardrail policies, skills).

No API call returned a 5xx.

**Compatibility findings for the UI owner** (the UI repository is read-only):
1. **O1 / OB-2:** the wizard never sends `orchestration` and never reads it back, so orchestrators remain API-only.
2. The Step 7 HITL settings are never sent; the Factory would refuse them anyway (not enforced; HITL comes from tool risk).
3. The HITL page shows an empty Pending list with a stale count until it refetches. Reject sends `reason` (the Factory accepts it).
4. Every 422 still shows "Failed to save draft." in places that use the old error path. The Factory returns displayable `{detail:[{field,message,code}]}`.
5. The Playground ignores `run_status` / `HITL_PENDING`; the Factory therefore also puts the pause text in `message`.
6. The validation-mode cards claim "Generates the Terraform package and runs fmt/init/validate". Locally nothing is generated; the report says so (`environment_note`).
7. The remaining A11 items from the design document (only the first KB is sent; tokens in localStorage; no single-flight refresh; and others).

## 7. O1–O10 gate status

| Gate | Status | Notes |
|---|---|---|
| **O1** | **OPEN** | Decision 1: API-only orchestrators are acceptable for backend development, but O1 stays open until the existing UI supports orchestrator creation, configuration, persistence and execution (UI owner, protected branch) |
| O2 | **MET (local)** | Exact version and hash pins in the same tenant, checked at save, validation and deploy. Self-reference, unknown, foreign, deprecated, inactive and nested specialists are refused. Depth is 1..5. Cycles are impossible because Phase 1 has no nested orchestrators |
| O3 | **MET (local)** | Each specialist is its own runtime process and Harness. Delegation goes over loopback HTTP `POST /delegations`, authenticated by the signed, audience-pinned, single-use assertion (D11-3/4) |
| O4 | MET | Harness, both engines. The Factory maps `execution_mode` sequential/parallel; rules, LLM and round-robin through the API `strategy` |
| O5 | MET | |
| O6 | MET | Includes D12-4 and D12-6 |
| O7 | **MET (local)** | Audit lineage. Factory runs carry `lineage{root_run_id, parent_run_id}`; parent runs list delegation steps. The Runs UI shows them. `spans` stays empty |
| O8 | **MET (local)** | Specialist HITL across hard restarts of both runtimes. Limitation: a HIGH-risk delegation needs initiator scopes the Factory cannot yet configure (§8) |
| O9 | **MET (local)** | Pinned and superseded versions keep serving; deprecating a pinned specialist → 409. Idle runtimes are never reclaimed (§8) |
| O10 | MET | |

**H-6 stays enabled.** Lifting it requires O1, and it is your decision.

## 8. Remaining blockers and open issues

**Blockers:**
1. **O1 / UI owner:** an orchestrator UI on a protected branch.
2. **Manual browser walkthrough by a person** (decision 4). The Playwright screenshots are supporting evidence, not a substitute.
3. **LangGraph distribution:** MPL-2.0 legal confirmation and production image scanning.

**Dependency issues:**

4. **PyJWT** is not used: the only obtainable version (2.13.0) has 28 advisories. Local tokens use the stdlib codec. Production authentication (customer OIDC) is not built.
5. **PyPI is unreachable from this machine.**
   - Every Python dependency was resolved offline from the local cache: FastAPI 0.141.1, Starlette 1.6.0, uvicorn 0.52.4, OSV-checked clean.
   - bcrypt / argon2 could not be installed, so local passwords use stdlib scrypt.

**Open design questions:**

6. **HIGH-risk delegation through Factory-created orchestrators.** The orchestrator runtime's initiator authority comes from scopes the Factory has no way to configure (`high_risk_initiator_scopes`, user scopes). The decision needed: how Factory roles map to runtime initiator scopes.
7. **Runtime retention.**
   - Superseded runtimes are retained indefinitely. There is no reclaim when nothing pins them and no paused runs remain.
   - A specialist runtime is restarted (a hard stop, durable state) when a new orchestrator version that pins it is deployed.
8. **Recovery principal.** The local recovery sweep authenticates as the local developer. Production needs a customer recovery principal.
9. **Single-agent crash recovery.** A single-agent run that crashes mid-step (not paused) stays RUNNING; there is no single-agent `recover`, by design for tool steps. A specialist in the same state is settled as interrupted.
10. **Supporting stores.** The Factory's SQLite stores and in-process supervisor are local-only. Production control-plane persistence and HA are not designed here.
11. **Live AWS verification:** DT-50..DT-53 remain open.
