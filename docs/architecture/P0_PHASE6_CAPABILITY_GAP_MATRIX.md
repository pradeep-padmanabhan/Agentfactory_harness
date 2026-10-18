# Phase 6: capability gap matrix (Phase 1 local MVP)

**Date:** 2026-10-18. **Baseline:** branch `p0/runtime-delegation-slice` at `357fcd1`
(Stage C accepted provisionally).

**Method.** Each capability was checked against:
- the requirement documents (`00_AGENT_RUNTIME_CORE.md`, `packages/*/0N_*.md`, `P0_PHASE6_LOCAL_PRODUCT_PLAN.md`, `FEATURE_PRESERVATION_MATRIX.md`);
- the code;
- the tests.

A capability is **not** treated as missing just because its dedicated package is empty. In this repository the engines are expressed in four places:
- as Core contracts (`panasa_runtime_core.contracts.*`);
- as Harness controls that call the bound provider and fail closed when an enabled capability is unbound (`agent_harness/controls.py`);
- as local providers (`panasa_providers_local`);
- as AWS providers (`panasa_providers_aws`).

The eleven empty packages are placeholders:
- context-engine, memory-engine, rag-engine, planning-engine, evaluation-engine, guardrail-engine, hitl, tool-runtime, state-engine, recovery-engine, observability.
- Each holds only its specification document.

**Status key:**

| Status | Meaning |
|---|---|
| FULL | Phase 1 behaviour implemented and tested locally |
| PARTIAL | Implemented, but part of the required behaviour is missing |
| MISSING | Only a contract or nothing |
| DEFERRED | Explicitly out of Phase 1 by an approved decision |

**Priority key:**

| Priority | Meaning |
|---|---|
| P0 | Blocks the Phase 1 local MVP |
| P1 | Needed before customer pilot |
| P2 | Later |

## Summary

| # | Capability | Status | Separate module needed? | Priority |
|---|---|---|---|---|
| 1 | Factory configuration and versions | FULL (local) | No (control-plane) | — |
| 2 | Harness and execution loops | FULL | No | — |
| 3 | Single-agent and orchestrator execution | FULL locally; orchestrator behind H-6 | No | P0 (O1 UI) |
| 4 | Model Gateway and routing | PARTIAL → G-O1 closed in this milestone | No | P0 |
| 5 | RAG, retrieval, reranking | **MISSING** (contract + fail-closed hook only) | Provider yes; package optional | **P0 for the RAG chatbot** |
| 6 | Memory (none/session/long-term) | PARTIAL | No | P1 |
| 7 | Context management and token optimisation | PARTIAL | No | P1 |
| 8 | Guardrails (input, output, tool results) | PARTIAL (local rules only) | Production provider yes | P1 |
| 9 | Tool registry, approved operations, execution | PARTIAL | No | P1 |
| 10 | HITL pause/approve/resume | FULL (local) | No | — |
| 11 | Planning and orchestration | Orchestration FULL; planning MISSING | Planning provider only if required | P2 |
| 12 | Checkpointing, state, crash recovery | FULL (local); recovery identity → Step 4 | No | P0 (identity contract) |
| 13 | Observability, audit, tracing | PARTIAL | Exporter yes, later | P1 |
| 14 | Evaluation and quality testing | **MISSING** (product) | Yes, when built | P1 |
| 15 | Authentication, authorisation, tenancy | PARTIAL (local only) | No | P1 (production IdP) |
| 16 | Supervision, deployment, rollback | PARTIAL → Step 4 | No | P0 (retention) |
| 17 | Run-tree budgets and cost | PARTIAL → G-O1 closed in this milestone | No | P0 |
| 18 | Existing React UI integration | PARTIAL (single agent works; orchestrators API-only) | No (UI owner) | **P0 (O1)** |

## 1. Agent Factory configuration and version management

- **Required:**
  - tenant-scoped CRUD for both agent types;
  - immutable versions;
  - diff and rollback;
  - explicit specialist pins;
  - validation tied to version and hash;
  - complete readback;
  - UI-compatible errors.
- **Where:**
  - `control-plane/src/panasa_factory_api/` — `agents.py` (versions, pins, validate, rollback, clone), `legacy_config.py` (legacy shape, refusals), `registry.py` (connector registry), `app.py` (routes).
  - Versions are translated into a Core `AgentDefinition` through `panasa_runtime_core.config.legacy_adapter`.
- **Status:** FULL (local SQLite).
- **Tests:**
  - `control-plane/tests/test_api_agents.py`: versions, no-op saves, pins, stale validation, rollback, races, refusals.
  - `test_boundaries.py`.
  - `runtime-core/tests/legacy_parity/`.
- **Production limits:**
  - SQLite single node;
  - no HA;
  - no production store adapter.
- **Separate module:** no.
- **Next:**
  - production persistence design (P1);
  - D13-11 acceptance changes in this milestone.

## 2. Agent Harness and execution loops

- **Required:**
  - one governed loop;
  - guardrails, quota, HITL, tool policy, audit and checkpoints at every step;
  - two engines (reference, LangGraph);
  - LangGraph is subordinate.
- **Where:**
  - `packages/agent-harness/src/agent_harness/` — `execution.py`, `loop.py`, `controls.py`, `runtime.py`, `boundaries.py`, `isolation.py`;
  - `packages/langgraph-adapter`;
  - `panasa_providers_local/engine.py`.
- **Status:** FULL.
- **Tests:**
  - agent-harness 495 tests on both engines (`tests/security/test_execution_loop.py`, `test_resume.py`, `test_isolation.py`, `test_boundaries.py`, and others);
  - the Core engine kit (`testing/engine_kit.py`).
- **Production limits:**
  - LangGraph needs an MPL-2.0 legal decision and an image scan;
  - tracing must stay off.
- **Separate module:** no.
- **Next:** none for Phase 1.

## 3. Single-agent and orchestrator execution

- **Required:**
  - SINGLE_AGENT and ORCHESTRATOR_AGENT are both mandatory;
  - specialists run as separate runtimes;
  - delegation over a signed, single-use assertion;
  - H-6 refuses orchestrators by default until O1–O10 pass.
- **Where:**
  - `agent_harness/orchestration.py`, `delegation_issuer.py`, `delegation_receiver.py`, `delegated_run.py`;
  - `runtime/` (`POST /delegations`);
  - `panasa_providers_local/http_delegation.py`;
  - `control-plane` supervisor.
- **Status:** FULL locally. Orchestrators run only under the controlled test activation.
- **Tests:**
  - `agent-harness/tests/security/test_orchestrator_graph.py`, `test_delegation_slice.py`, `test_h6_orchestrator_refusal.py`;
  - `providers-local/tests/test_orchestrator_local_mock.py`;
  - `runtime/tests` (real processes);
  - `control-plane/tests/test_e2e_processes.py`.
- **Production limits:**
  - H-6;
  - nested orchestrators are refused in Phase 1.
- **Separate module:** no.
- **Next:**
  - O1 (UI);
  - D13-11 high-risk delegation (this milestone).

## 4. Model Gateway and model routing

- **Required:**
  - a single model boundary;
  - a catalog of explicit routes;
  - an explicit fallback (R38);
  - pinning;
  - worst-case pricing;
  - local spend ledger;
  - **whole-tree cap by `root_run_ref` (G-O1)**.
- **Where:**
  - `packages/model-gateway/src/panasa_model_gateway/` — `service.py`, `catalog.py`, `ledger.py`, `mock.py`;
  - Bedrock adapter in `providers-aws`.
- **Status:** PARTIAL at baseline. G-O1 was missing (D12-10); closed in this milestone (§17).
- **Tests:** `model-gateway/tests` (90); `providers-aws` Bedrock adapter (offline).
- **Production limits:**
  - the spend ledger is local only by design (the gateway refuses it in production);
  - live Bedrock is unverified (DT-50..53).
- **Separate module:** no.
- **Next:**
  - G-O1 (done here);
  - a production tree-ledger store adapter (P1).

## 5. RAG, knowledge-base retrieval and reranking

- **Required (06_RAG_KNOWLEDGE_ENGINE.md, R65, R69):**
  - tenant-scoped retrieval;
  - chunks enter the context as untrusted;
  - context guardrail;
  - ingestion-time scanning (R69);
  - citations.
- **Where:**
  - Core contract `contracts/rag.py` (`RAGQuery`, `RetrievedChunk`, `RetrievalResult` with a bounded total, `RAGProvider`);
  - the Harness `RunControls.retrieve` adds chunks as `UNTRUSTED_RETRIEVED` and fails closed when RAG is enabled but unbound.
- **What is missing:**
  - no RAG provider, local or AWS;
  - no ingestion, chunking, embedding, index, hybrid retrieval or reranker;
  - no citation surface.
  - The Factory refuses any KB reference with 422 `unknown_knowledge_base`.
- **Status:** **MISSING** (contract and hook only).
- **Tests:**
  - Harness fail-closed behaviour and trust labelling (`test_draft9_integration.py`, `test_capabilities.py`);
  - no retrieval behaviour tests.
- **Production limits:** everything.
- **Separate module:** a provider is needed.
  - A local provider can live in `providers-local`, with the AWS one in `providers-aws`.
  - The `rag-engine` package is justified only if shared chunking/ranking logic is reused by both.
- **Next:** **P0 for the RAG chatbot use case (Step 6).**
  - Design a local deterministic RAG provider (ingestion with the R69 checks, chunking, local embeddings, hybrid lexical+vector retrieval, a reranker, citations).
  - Get it approved before implementation, because it introduces new behaviour and possibly dependencies.

## 6. Memory management

- **Required (03_MEMORY_MANAGER.md, A43-2):**
  - none / session / persistent memory;
  - scope from the `SecurityContext` only;
  - session memory bound to its session;
  - persistent memory needs a subject;
  - untrusted history.
- **Where:**
  - Core `contracts/memory.py` (`MemoryScope` from the security context only);
  - Harness `controls.py` `recall`/`remember` (fails closed, re-checks the session);
  - local `panasa_providers_local/memory.py` (`SqliteMemoryProvider`);
  - the Factory accepts `memory.memory_type`.
- **Status:** PARTIAL.
  - Session and persistent memory work at Harness/provider level.
  - Not exercised end to end through the Factory and runtime HTTP.
  - No summarisation or compaction.
  - No TTL expiry job.
  - No memory for delegated subjects unless delegation mode allows it.
- **Tests:**
  - `agent-harness/tests/security/test_a43_decisions.py`, `test_draft9_integration.py`;
  - Core memory kit (`testing/kits.py`).
- **Production limits:** no DynamoDB memory adapter verified.
- **Separate module:** no.
- **Next:** a Factory→runtime session-memory e2e test as part of Step 6 (P1).

## 7. Context management and token optimisation

- **Required (02_CONTEXT_MANAGER.md):**
  - a trust-labelled assembly;
  - bounded untrusted context;
  - drop-and-report;
  - token limits against the model window.
- **Where:**
  - Core `contracts/context.py` (`assemble_model_context`, `ContextOverflowError`, `validate_prepared_context`);
  - local `LocalContextProvider` (character budget, rank order, drop report);
  - gateway `_prepare` (refuses beyond the context window, exact or over-counted tokens).
- **Status:** PARTIAL.
  - Character-based budgeting, not token-based.
  - No summarisation of history.
  - No relevance-based selection.
- **Tests:**
  - Core context tests;
  - Harness `test_draft9_integration.py`;
  - gateway context-window tests.
- **Production limits:** char budgets are approximate.
- **Separate module:** no.
- **Next:** token-aware selection together with RAG (Step 6) (P1).

## 8. Guardrails: input, output, tool results

- **Required (08_GUARDRAIL_POLICY_ENGINE.md, R65):**
  - input, context and output checks;
  - tool results and retrieved content are checked as untrusted;
  - fail closed.
- **Where:**
  - Core `contracts/guardrails.py`;
  - Harness `controls.guard_input`, `guard_context` (applied to tool results with `UNTRUSTED_TOOL`, `execution.py:1004`) and `guard_output`;
  - local `RulesGuardrailProvider` (injection phrases → BLOCK; credentials → BLOCK; e-mail → masked; failure → BLOCK).
- **Status:** PARTIAL.
  - All stages are wired and fail closed.
  - The only provider is a deterministic rule set, explicitly not production quality.
  - No Bedrock Guardrails or BERT/ONNX provider in this repository.
- **Tests:** Harness guardrail tests; the Core fail-closed kit; providers-local e2e.
- **Production limits:** rule set only.
- **Separate module:** a production guardrail provider is needed (P1).
- **Next:**
  - add RAG chunks to the context-check tests (Step 6);
  - production provider (P1).

## 9. Tool registry, approved operations, execution

- **Required (05_TOOL_RUNTIME.md, R64, R66):**
  - admin-approved registry;
  - default deny;
  - risk levels;
  - argument validation;
  - HIGH/DESTRUCTIVE → HITL;
  - SSRF-safe execution.
- **Where:**
  - Core `config/catalog.py` (risk);
  - `config/agent_definition.py` (`ExposedOperation`);
  - Harness permission checks and argument validation;
  - local `panasa_providers_local/tools.py` (synthetic executors);
  - Factory `registry.py` (global seed `lookup` LOW, `wire_transfer` HIGH; grants only from APPROVED operations).
- **Status:** PARTIAL.
  - Policy is complete.
  - Executors are synthetic only.
  - No HTTP/Lambda/MCP executor.
  - No SSRF guard in this repository.
  - Skills/MCP are refused.
- **Tests:**
  - `test_tool_permission_regressions.py`;
  - `control-plane/tests/test_api_agents.py` (registry);
  - providers-local e2e.
- **Production limits:** no real executor.
- **Separate module:** no (executors belong in providers).
- **Next:** HTTP executor with connection-time SSRF validation (P1).

## 10. HITL approval, pause and resume

- **Required:**
  - HIGH/DESTRUCTIVE tools pause;
  - one decision;
  - resume exactly once;
  - restarts survive;
  - specialist HITL aggregated by the parent;
  - unenforced UI settings refused.
- **Where:**
  - Harness `execution.py` (interrupts);
  - Core `contracts/hitl.py`, `specialist_wait.py`;
  - local `hitl.py`;
  - runtime `/approvals/{id}/resume`, `/operator/reviews`;
  - Factory HITL proxies (`proxies.py`).
- **Status:** FULL (local).
- **Tests:**
  - `test_resume.py`, `test_resume_refusal.py`;
  - runtime real-process restart tests;
  - `control-plane/tests/test_e2e_processes.py`;
  - Playwright approval flow.
- **Production limits:**
  - no notification channel;
  - the UI sends wrong field names (UI owner).
- **Separate module:** no.
- **Next:** D13-11 adds the specialist HIGH-risk path through the Factory (this milestone).

## 11. Planning and orchestration

- **Required:**
  - routing (rules, LLM, round robin), sequential and bounded-parallel execution, aggregation (concatenate/synthesize);
  - depth ≤ 5;
  - an optional planning provider (04_PLANNING_ENGINE.md).
- **Where:**
  - Harness `orchestration.py`;
  - local `orchestration.py` (tree ledger, waits, cursor);
  - Core `contracts/planning.py` (`PlanningProvider`) used by `controls.py:446` only when bound.
- **Status:**
  - Orchestration: FULL.
  - Planning provider: MISSING (no local or AWS provider; the Factory exposes no planning setting).
  - Pipeline routing: not supported (refused).
- **Tests:** `test_orchestrator_graph.py`; Core delegation kit; providers-local orchestration tests.
- **Production limits:** see §3.
- **Separate module:** only if a planning feature is approved.
- **Next:** decide whether Phase 1 needs single-agent planning (P2 recommended).

## 12. Checkpointing, state, crash recovery

- **Required:**
  - checkpoint every step;
  - compare-and-set claims;
  - engine `recover` with leases;
  - durable tree ledger;
  - specialist interruption settled once;
  - restarts are safe.
- **Where:**
  - Core `contracts/state.py`, `recovery.py`, `run_tree.py`, `framework/engine.py`;
  - Harness `lifetimes.py`, `resume_refusal.py`;
  - local `state.py`, `orchestration.py`, `delegation.py`;
  - runtime recovery sweep (`runtime/src/panasa_runtime_api/composition.py`).
- **Status:** FULL (local).
  - Gap: the sweep authenticates as the local developer.
  - Gap: no recovery for single-agent runs crashed mid-step (by design).
- **Tests:** engine kit (both engines); `test_resume.py`; runtime and Factory real-process restart tests.
- **Production limits:** no production recovery principal (D13-13).
- **Separate module:** no.
- **Next:** recovery service identity contract and checks (Step 4).

## 13. Observability, audit and tracing

- **Required:**
  - audit of every security decision, with ids and codes only (R30, R61);
  - lineage;
  - Runs API;
  - optional, sanitised OTel export (R45);
  - opt-in telemetry.
- **Where:**
  - Core `contracts/audit.py`, `lineage.py`, `telemetry/redaction.py`, `telemetry/basic.py`;
  - local JSONL audit and telemetry;
  - runtime `/operator/runs`;
  - Factory `audit.py` and runs proxies.
- **Status:** PARTIAL.
  - Audit and lineage are complete locally.
  - Spans are recorded but not exported (`spans` empty in the Runs API).
  - No OTel exporter, Langfuse, CloudWatch or hash-chained audit store in this repository.
- **Tests:** Core redaction and audit kits; Harness audit assertions; Factory audit no-content test.
- **Production limits:** no exporter, no WORM store.
- **Separate module:** an exporter later (P1).
- **Next:** none for the local MVP.

## 14. Evaluation and quality testing

- **Required:**
  - product evaluation (RAGAS for RAG agents, R13/R14);
  - an `EVALUATING` stage that skips when not applicable.
- **Where:**
  - Core `contracts/evaluation.py` (contract only);
  - the Factory deployment reports `EVALUATING` as SKIPPED.
  - Our **engineering** test suites (contract kits, legacy parity, security regression) are extensive, but they are not product evaluation.
- **Status:** **MISSING** (product).
- **Tests:** none for product evaluation.
- **Production limits:** n/a.
- **Separate module:** yes when built (dependencies such as RAGAS need review).
- **Next:** RAG chatbot evaluation fixtures with deterministic metrics, together with Step 6 (P1).

## 15. Authentication, authorisation and tenant isolation

- **Required:**
  - the tenant always comes from the verified principal;
  - roles;
  - per-request tenant checks (R67);
  - service principals for delegation;
  - local auth refused in production.
- **Where:**
  - Factory `local_auth.py` and `accounts.py` (HMAC codec + scrypt, LOCAL_MOCK only; roles admin/developer/analyst/auditor);
  - local runtime authenticator (`auth_context.py`, developer token);
  - Harness `SecurityContext`, delegation assertions (Ed25519, audience-pinned, single use).
- **Status:** PARTIAL.
  - Local auth and isolation are complete and tested.
  - No production IdP (OIDC), PyJWT, or recovery principal.
- **Tests:**
  - `control-plane/tests/test_local_auth.py` (25), `test_boundaries.py`;
  - Harness `test_isolation.py`, `test_signing.py`, `test_key_ring.py`.
- **Production limits:** local only.
- **Separate module:** no.
- **Next:**
  - D13-11 principal scopes (this milestone);
  - recovery principal (Step 4);
  - OIDC (P1).

## 16. Runtime supervision, deployment and rollback

- **Required:**
  - one runtime per (agent, version);
  - deploy only validated hashes;
  - previous version live until the new one is healthy;
  - rollback creates a draft;
  - adopt on restart;
  - reference-aware retention.
- **Where:** Factory `supervisor.py`, `deployer.py`.
- **Status:** PARTIAL.
  - Deployment is complete.
  - Superseded runtimes are retained forever.
  - A pinned specialist is restarted when a new orchestrator version pins it (D13-12).
- **Tests:** `control-plane/tests/test_api_agents.py`, `test_e2e_processes.py`.
- **Production limits:** local process supervisor only.
- **Separate module:** no.
- **Next:** reference-aware retention (Step 4).

## 17. Run-tree budgets and cost management

- **Required:**
  - per-agent quota is authoritative per agent;
  - the run-tree envelope is a limit;
  - the gateway caps the whole tree by `root_run_ref` (G-O1);
  - no double charge;
  - durable across crashes.
- **Where:**
  - Core `contracts/run_tree.py` (`TreeBudget`, `EnvelopeSlice`, `TreeBudgetLedger`);
  - Harness slices, plus per-attempt parent slices (D12-6);
  - local quota and tree ledger;
  - gateway `SpendLedger` (allocation + per run).
- **Status:** PARTIAL at baseline.
  - The gateway enforced per-run and allocation caps only.
  - Parent and specialist calls were limited only by Harness envelopes, never by one shared gateway store (D12-10).
  - **Closed in this milestone (Step 2).**
- **Tests:** Core run-tree kit; `test_orchestrator_graph.py` budget tests; gateway ledger tests.
- **Production limits:** the local store only; a production tree-ledger adapter is needed.
- **Separate module:** no.

## 18. Existing React UI integration

- **Required:**
  - the existing UI drives both agent types end to end (O1);
  - structured errors;
  - HITL states;
  - no silent dropping of settings.
- **Where:** the external UI repository (read-only); `e2e/ui` Playwright walkthrough.
- **Status:** PARTIAL.
  - The single-agent flow works unchanged.
  - Orchestrators are API-only.
  - Several defects are listed in `P0_PHASE6_STAGE_C_IMPLEMENTATION.md` §6.
- **Tests:** Playwright walkthrough on both engines.
- **Production limits:** n/a.
- **Separate module:** no.
- **Next:** UI-owner authorisation (Step 5); minimal changes documented in `P0_PHASE6_UI_CHANGE_REQUEST.md`.

## Recommended order

1. **G-O1** (§17) and **D13-11** (§3, §15). Both are P0 and are implemented in this milestone.
2. **Runtime retention and recovery identity** (§12, §16). P0.
3. **UI change request** (§18). P0, blocked on the UI owner.
4. **RAG provider design** (§5), then the RAG chatbot validation (Step 6), together with memory (§6), context (§7), guardrails (§8) and evaluation fixtures (§14). Needs design approval before implementation.
5. P1 items: production guardrail provider, HTTP tool executor with SSRF guard, OTel exporter, OIDC, production stores.
