# Open decisions — status and recommendations (rev. 2, 2026-10-09)

**Status:** PROPOSED. This document tracks recommendations; approved items are recorded authoritatively in `DECISIONS_AND_CONFLICTS.md`. Nothing here is implemented.
**Builds on:** `PHASE3_1_AND_POLICY_DECISIONS.md` and `CONTRACT_DRAFT4_PROPOSAL.md` rev. 3.

## 1. Decisions approved 2026-10-09 (draft.4 direction)

| ID | Decision | Where specified |
|---|---|---|
| Phase 3.1 | Approved: 956 passing tests, package 0.3.1, contract draft.3 | `070ac11` |
| D4-Q1a | **Option B:** registry entries per operation, linked to their connector by `connector_id`; permissions and risk per operation | draft.4 §2.2–§2.3, §4 |
| D4-Q1b | Unregistered legacy tool operations **blocked by default**. Migration exceptions need explicit customer approval, limited scope, an expiry (at most 90 days) and audit | draft.4 §2.4 |
| D4-Q2 | Checkpoint `sequence` + compare-and-set `StateProvider.save` for safe resume | draft.4 §6 |
| D4-Q3 | `subject_binding` so that another user can't resume a paused run | draft.4 §6 |
| Risk | `effective_risk = max(declared, registry)` per operation; all controls use it | draft.4 §4 |
| Signing | Customer-controlled activation signature verification; production start-up fails closed | draft.4 §5 |
| P4-D2 | LangGraph **stays conditional** on the dependency, licence, vulnerability and network checks in §2 | §2 below |

Approved 2026-10-09 with conditions: the complete draft.4 contract (rev. 3) and `P0_DRAFT4_PLAN.md`, including D4-Q5 (validate provider tool-name rules; reject, never truncate) and D4-Q6 (exceptions of at most 90 days, HIGH minimum risk, mandatory HITL, audit on every use).

## 2. Decisions still open

| ID | Recommendation | Blocks |
|---|---|---|
| **P3-F7 / LD-4** | Approve as intentional change: `requires_human_approval: true` adds approval; per draft.4 it sits on each operation and never removes approval | Legacy cut-over |
| **P3-F9** (LF-2) | BLOCKED in the migration report; remediation is to attach sub-agents, or a Factory "convert to standard" new version with evaluation and mandatory approval. No automatic downgrade | Legacy cut-over |
| **V3-D5** (packaging) | One code base, one signed, digest-pinned OCI image; Lambda as a container-image variant for bounded runs only. A target counts as supported only with an adapter, an integration test and a rollback test | Production deployment |
| **LD-3** (delegated identity) | Approve with refinements: `LEGACY_COMPAT` decided by the control plane from deployment records; customer-held, versioned HMAC key shared with `subject_binding`; optional sunset; new agents and clones `DISABLED` | Cut-over; persistent memory |
| **V3-D4** (production evaluation) | Planned Evaluation capability (§3), customer-local and asynchronous | Production operations |
| **P4-D2** (LangGraph) | Conditional approval of `langgraph==1.2.14` + `langgraph-checkpoint==4.2.0` (PyPI metadata 2026-10-09; MIT). Before Phase 4: (1) a lockfile-based licence report for all transitive packages; (2) a vulnerability scan of the locked set; (3) network controls, because `langsmith` and `langgraph-sdk` come in transitively: tracing forced off and asserted at start-up, an architecture test that neither is used, and a no-outbound-connection test; (4) never use the default checkpoint serializer (its documentation says it "allows any Python type"); JSON-only saver (P4-D3). If any check fails, stop and report | Phase 4 development |

## 3. Planned Evaluation and Observability capabilities (not draft.4, not Phase 4)

Specified in `packages/evaluation-engine/11_EVALUATION_ENGINE.md` §15, `packages/observability/12_OBSERVABILITY.md` §15, `packages/hitl/10_HITL.md` §14 and `packages/guardrail-engine/08_GUARDRAIL_POLICY_ENGINE.md` §15.

All of them are **modular and optional per customer deployment**, sit behind framework-independent contracts, and keep data in customer infrastructure.

| Capability | Owner | Integration form |
|---|---|---|
| RAGAS (legacy F4 metrics preserved exactly) | Evaluation | Optional adapter, run in customer evaluation jobs; telemetry must be disabled |
| LLM-as-a-Judge | Evaluation | Optional adapter; judge model through LiteLLM and approved providers |
| Confidence probing and calibration | Evaluation (calibration); HITL/Guardrails consume | Core signal contract; offline calibration |
| Agent trajectory / workflow evaluation | Evaluation, using Observability traces | Built-in metrics |
| Golden datasets and regression testing | Evaluation | Versioned customer datasets |
| Human feedback | Evaluation (+ runtime API endpoint, which needs EV-D2) | Optional |
| Groundedness (RAG and non-RAG) | Evaluation (offline); Guardrails (runtime check) | Built-in + optional adapter |
| Langfuse | Observability | Optional, customer-hosted only, default **off** |

Open evaluation decisions EV-D1..EV-D4 and conflicts EV-C1..EV-C3 are recorded in `DECISIONS_AND_CONFLICTS.md`.
