# Feature preservation and migration inventory

Every legacy section below must be reviewed. `Owner / Status / Parity test` are implementation tracking fields, not assertions that migration is done. Nested headings and code remain available in the full original.

| Original line | Legacy section | Owner | Status | Parity test |
|---:|---|---|---|---|
| 19 | 0. What Are We Building? | TBD | NOT REVIEWED | TBD |
| 36 | 1. Three Things That Must Never Be Confused | TBD | NOT REVIEWED | TBD |
| 52 | 2. Repository Structure | TBD | NOT REVIEWED | TBD |
| 208 | 3. Environment Configuration | TBD | NOT REVIEWED | TBD |
| 297 | 4. DynamoDB Table Schemas | TBD | NOT REVIEWED | TBD |
| 845 | 5. API Contracts (FastAPI — `panasa-agent-builder-runtime`) | TBD | NOT REVIEWED | TBD |
| 1180 | 6. Deployment Pipeline — Step Functions | TBD | NOT REVIEWED | TBD |
| 1264 | 7. Change Impact Analysis Engine | TBD | NOT REVIEWED | TBD |
| 1314 | 8. IaC Generator | TBD | NOT REVIEWED | TBD |
| 1371 | 9. Bootstrap Terraform — Two-Stage Process | TBD | NOT REVIEWED | TBD |
| 1429 | 10. Git Provider Abstraction | TBD | NOT REVIEWED | TBD |
| 1460 | 11. Secrets — Rules | TBD | NOT REVIEWED | TBD |
| 1482 | 12. Telemetry Sanitiser | TBD | NOT REVIEWED | TBD |
| 1517 | 13. Structured Logging Rules | TBD | NOT REVIEWED | TBD |
| 1538 | 14. Phase Implementation Order | TBD | NOT REVIEWED | TBD |
| 1753 | 15. Coding Rules — Non-Negotiable | TBD | NOT REVIEWED | TBD |
| 1773 | 16. Local Development Quick Start | TBD | NOT REVIEWED | TBD |
| 1805 | 17. What to Tell Claude Code for Phase 1 | TBD | NOT REVIEWED | TBD |
| 1831 | 18. A2A — Agent-to-Agent Orchestration | TBD | NOT REVIEWED | TBD |
| 1880 | 19. Automation — Schedule + Trigger | TBD | NOT REVIEWED | TBD |
| 1928 | 20. MCP (Model Context Protocol) Support | TBD | NOT REVIEWED | TBD |
| 1997 | 21. OAuth Connections Manager | TBD | NOT REVIEWED | TBD |
| 2040 | 22. AI Prompt Generation (Generate + Improve) | TBD | NOT REVIEWED | TBD |
| 2089 | 23. Memory Configuration | TBD | NOT REVIEWED | TBD |
| 2136 | 24. Output Format Configuration | TBD | NOT REVIEWED | TBD |
| 2187 | 25. Updated Phase Plan (incorporating all critical features) | TBD | NOT REVIEWED | TBD |
| 2212 | 26. Orchestrator Agent — Full Design (Multiple Orchestrators) | TBD | NOT REVIEWED | TBD |
| 2313 | 27. Monitoring — Trace, Transcript, Report, Log | observability; evaluation (reports) | SPECIFIED — `12_OBSERVABILITY.md` §15, `11_EVALUATION_ENGINE.md` §15 (2026-10-09); not implemented | TBD |
| 2552 | 28. RAGAS — RAG Evaluation Framework | evaluation | SPECIFIED — superseded by F4; `answer_correctness` advisory only (`11` §15.3); not implemented | TBD |
| 2690 | 29. Skills — Built-in Platform Capabilities | TBD | NOT REVIEWED | TBD |
| 2882 | 30. Output Schema — Enhanced Spec | TBD | NOT REVIEWED | TBD |
| 2952 | 31. Updated Phase Plan (final — all features) | TBD | NOT REVIEWED | TBD |
| 2985 | A1. Agent Capability Contract (Mandatory) | TBD | NOT REVIEWED | TBD |
| 3133 | A2. Orchestrator Execution Contract | TBD | NOT REVIEWED | TBD |
| 3206 | A3. Multi-Orchestrator Support (Confirmed) | TBD | NOT REVIEWED | TBD |
| 3222 | A4. Nested Orchestrator Support (Updated) | TBD | NOT REVIEWED | TBD |
| 3256 | A5. Circular Dependency Prevention (Confirmed) | TBD | NOT REVIEWED | TBD |
| 3297 | A6. Enhanced RAG Evaluation — Extended RAGAS Metrics | evaluation | SPECIFIED — superseded by F4 (`11` §15.3); not implemented | TBD |
| 3359 | A7. Transcript vs Operational Telemetry — Formal Separation | TBD | NOT REVIEWED | TBD |
| 3432 | A8. Enterprise Security Boundary (Formal Statement) | TBD | NOT REVIEWED | TBD |
| 3464 | A9. Existing Configuration Import | TBD | NOT REVIEWED | TBD |
| 3532 | A10. Configuration Drift Validation | TBD | NOT REVIEWED | TBD |
| 3595 | A11. Deployment Status Synchronisation (Confirmed — Option C) | TBD | NOT REVIEWED | TBD |
| 3658 | A12. Deployment Lifecycle (Confirmed — with PLAN_REVIEW) | TBD | NOT REVIEWED | TBD |
| 3692 | A13. Bootstrap Architecture (Confirmed) | TBD | NOT REVIEWED | TBD |
| 3754 | Amendment Summary — What v1.1 Adds / Changes | TBD | NOT REVIEWED | TBD |
| 3792 | F0. THE SINGLE MOST IMPORTANT ARCHITECTURAL RULE | TBD | NOT REVIEWED | TBD |
| 3826 | F1. REMOVE PLAN_REVIEW — FULLY AUTOMATED PIPELINE (SUPERSEDES A11, A12, Section 6) | TBD | NOT REVIEWED | TBD |
| 3910 | F2. TERRAFORM RECONCILIATION MODEL (SUPERSEDES A10, Section 5.8 import, any reference to "Runtime reads Terraform state") | TBD | NOT REVIEWED | TBD |
| 4045 | F3. CONFIGURATION IMPORT — CORRECTED SOURCES (SUPERSEDES A9) | TBD | NOT REVIEWED | TBD |
| 4090 | F4. RAGAS METRICS — NORMALIZED DEFINITION (SUPERSEDES Section 28, A6) | evaluation | SPECIFIED — metrics, thresholds, blocking/advisory and SKIPPED rule preserved exactly (`11` §15.3); open conflicts EV-C2, EV-C3; not implemented | TBD (F4 parity test planned) |
| 4132 | F5. AUTO GIT → CI/CD FLOW — NO MANUAL PR APPROVAL (SUPERSEDES any git flow reference) | TBD | NOT REVIEWED | TBD |
| 4198 | F6. DEFAULT-DENY EGRESS POLICY | TBD | NOT REVIEWED | TBD |
| 4279 | F7. ENTERPRISE BOUNDARY — CANONICAL DIAGRAM | TBD | NOT REVIEWED | TBD |
| 4332 | F8. BUILDER vs GENERATED RUNTIME — PERMANENT DISTINCTION | TBD | NOT REVIEWED | TBD |
| 4363 | F9. COMPLETE RULE SET — IMPLEMENTATION REFERENCE | TBD | NOT REVIEWED | TBD |
| 4397 | F10. FINAL PHASE PLAN (FROZEN) | TBD | NOT REVIEWED | TBD |
| 4431 | F11. IMAGE SIGNING + LICENSE VALIDATION (Commercial Protection) | TBD | NOT REVIEWED | TBD |
| 4694 | 32. Stack Additions — LiteLLM · Redis · UV | TBD | NOT REVIEWED | TBD |
| 5234 | 33–38. ⚠ SECTIONS MISSING — retrieve from prior session transcript | TBD | NOT REVIEWED | TBD |
| 5238 | R44 — No Composio in Enterprise Runtime | TBD | NOT REVIEWED | TBD |
| 5261 | R45 — Observability OTel Hierarchy and Langfuse Rule | observability | SPECIFIED — Langfuse optional, customer-hosted, default off (`12` §15); conflict EV-C1; not implemented | TBD |
| 5289 | 39. UI Wizard Redesign — Agent Factory (2026-08-19) | TBD | NOT REVIEWED | TBD |
| 5486 | 40. Runs & Observability Feature (2026-08-19) | TBD | NOT REVIEWED | TBD |
| 5620 | R46 — Observability Principle (Master Rule) | observability | SPECIFIED — optional customer-controlled integrations (`12` §15); not implemented | TBD |
| 5640 | 41. Observability — Definitive Specification (2026-08-19) | observability | PARTIAL — evaluation export and Langfuse specified (`12` §15); Trace Viewer and remaining items not yet reviewed | TBD |
| 5904 | 42. Task Planner — Resource Resolution Design (2026-08-19) | TBD | NOT REVIEWED | TBD |
| 6248 | 43. Knowledge Base — Model and S3 Structure Fix (2026-08-19) | TBD | NOT REVIEWED | TBD |
| 6316 | Section 44 — Agent System Prompt Standards | TBD | NOT REVIEWED | TBD |
| 6354 | Section 45 — IaC Git Repository + Pipeline Design | TBD | NOT REVIEWED | TBD |
| 6561 | Section 46 — TS-02 Test Plan: KYC Orchestrator Setup | TBD | NOT REVIEWED | TBD |
| 6841 | Section 47 — KB Data Source Design (Option C — Customer S3, Independent of Agent) | TBD | NOT REVIEWED | TBD |
| 6925 | Section 48 — Missing UI Features: Settings, Navigation, Admin Pages | TBD | NOT REVIEWED | TBD |
| 6986 | Section 49 — Agent Edit, Quick Edit, and Clone | TBD | NOT REVIEWED | TBD |
| 7042 | Section 50 — Bugs Found During TS-01 Testing | TBD | NOT REVIEWED | TBD |
| 7058 | Section 51 — Generic Agent Runtime Architecture | runtime-core (config) | CONTRACT DEFINED — pinned Definition Artifact replaces runtime registry reads (D3); legacy registry adapter pending (DT-20). Per-agent ECS task topology (§51.5) superseded for Panasa non-production only by AR-1118-8; implemented locally by F2, AR-1118-17: one shared runtime per tenant, `modules/tenant_runtime`, the per-agent path kept as the `per-agent` topology (shared Harness runtime); enterprise topology unchanged | `packages/runtime-core/tests/unit/config/`, `tests/contract/test_definition_sources.py` |
| 7129 | Section 52 — Deployment Package Generator | TBD | NOT REVIEWED | TBD |
| 7168 | Section 53 — Real Pipeline & Deployment Status Fixes | TBD | NOT REVIEWED | TBD |
| 7220 | Section 54 — Model Provider Architecture | runtime-core (config); LiteLLM adapter (Phase 5) | PARTIAL — the three legacy providers (`bedrock`, `azure_openai`, `self_hosted`) preserved in `ModelProvider`; OpenAI and Google listed in §54 are not supported by legacy code and are candidates requiring a decision (`00` §10) | `packages/runtime-core/tests/unit/config/` (provider validation) |
| 7264 | Section 55 — UI Fixes Pending (Sprint 2 Batch) | TBD | NOT REVIEWED | TBD |
| 7281 | Section 56 — Agent API Integration Panel (DEP-UI-03) | TBD | NOT REVIEWED | TBD |
| 7480 | Section 57 — API Key Security Rules (R60–R63) | TBD | NOT REVIEWED | TBD |
| 7512 | Section 58 — Terraform File Structure (Current — v5) | TBD | NOT REVIEWED — per-agent compute files superseded for Panasa non-production only (AR-1118-8; implemented locally by F2, AR-1118-17: one shared runtime per tenant, `modules/tenant_runtime`, the per-agent path kept as the `per-agent` topology); legacy behaviour retained and documented, not deleted | TBD |
| 7536 | Section 59 — Production Deployment Gaps (To Fix Before Real AWS Deploy) | TBD | NOT REVIEWED | TBD |
| 7591 | Section 60 — Pending UI Fixes — Full Consolidated List | TBD | NOT REVIEWED | TBD |
| 7611 | Section 61 — Full Audit Trail | runtime-core (contract) | CONTRACT DEFINED — runtime event types only; writer/storage pending (Observability) | `packages/runtime-core/tests/legacy_parity/test_audit_event_types.py` |
| 7736 | Section 62 — Agent Supply-Chain Security | runtime-core (config) | PARTIAL — R68 config hash preserved byte-for-byte (R-MAP-10); definition hash + pinned verification added; signing pending | `packages/runtime-core/tests/legacy_parity/test_legacy_config_hash.py` |
| 7918 | Section 63 — Security Sprint 3 Implementation Plan | TBD | NOT REVIEWED | TBD |
| 7993 | Section 64 — Agent Runtime API — Code Patterns | runtime-core (contract) | CONTRACT DEFINED — AuthContext→SecurityContext, trust boundary, tool policy outcomes; implementation pending (runtime/Harness/Tools) | `packages/runtime-core/tests/legacy_parity/`, `tests/regression/` |
| 8413 | Section 65 — Pending Security Items (Sprint 3) | TBD | NOT REVIEWED | TBD |
| 8438 | Section 66 — KB Ingestion-Time Security (S-14) | TBD | NOT REVIEWED | TBD |
| 8557 | Section 67 — Rate Limiting & Quota Enforcement (S-03 update) | runtime-core (contract) | CONTRACT DEFINED — rate limit may fail open, budget fails closed; implementation pending (runtime) | `packages/runtime-core/tests/unit/test_quota.py`, `tests/contract/` |
| 8702 | Section 68 — Known Test Flakiness: `tests/test_iac_validator.py` (environmental, not code) | TBD | NOT REVIEWED | TBD |

## Ver3 architecture-alignment traceability (2026-10-09)

Status values describe evidence in this repository, not intent. "Contract" means framework-neutral types and validation exist; behaviour is not implemented until a provider or the Harness exists.

| Alignment requirement | Documentation owner | Implementation evidence | Tests | Status |
|---|---|---|---|---|
| Factory / Harness boundary | CLAUDE_COMMON §13, `00` §29, `01_AGENT_HARNESS` | `config/runtime_config.py` reads 6 env vars only; no Factory table names in `config/` | `tests/unit/config/test_runtime_config.py`, `tests/security/test_definition_security.py` (static table check) | CONTRACT — Harness package not yet implemented |
| No runtime dependency on Factory registry tables | `00` §29, D3 | `RuntimeConfig.from_env`, `load_pinned_definition` | `tests/unit/config/test_runtime_config.py`, `tests/contract/test_definition_sources.py` | IMPLEMENTED (Core) |
| Approved, pinned definitions; no fallback version | `00` §8, §29 | `config/sources.py`, `config/artifact.py` | `tests/unit/config/`, `tests/security/` | IMPLEMENTED (Core); approval reference unverified (P3-F6); raw `source.load()` bypass to be closed (P3-F4, DT-22) |
| Legacy `AGENT_CONFIG_HASH` parity | `00` §8, R68 | `config/integrity.py` `legacy_config_hash` | `tests/legacy_parity/test_legacy_config_hash.py` | IMPLEMENTED on legacy-generated fixtures; real deployed agents pending (DT-15, DT-20) |
| LiteLLM routing boundary, three providers | CLAUDE_COMMON §13, `00` §10 | `ModelProvider` enum, `ModelSettings.fallback_model` (explicit only) | `tests/unit/config/` | CONTRACT — LiteLLM adapter is runtime-core Phase 5 |
| LangGraph boundary | `00` §9 | `framework/` is an empty package | — | NOT STARTED — Phase 4 (`P0_PHASE4_PLAN.md`, PROPOSED) |
| Tool policy default-deny | `05_TOOL_RUNTIME`, `08_GUARDRAIL` | `ToolPolicy`, `ToolSettings`, `validation.py` (`tool_without_policy_denied`) | `tests/unit/config/`, `tests/legacy_parity/` (R-MAP) | CONTRACT; runtime enforcement pending (DT-03, DT-04, DT-10); wizard policy authoring open (V3-D1, DT-23) |
| High-risk tools require HITL + State | `05_TOOL_RUNTIME`, `10_HITL` | `to_requirements`; registry refuses NoOp security providers in production | `tests/unit/config/test_validation_and_requirements.py`, `tests/unit/registry/` | IMPLEMENTED (Core resolution); runtime pause/resume pending (DT-05, DT-18) |
| Delegation disabled by default | LD-3 | `ProjectionOptions.delegation_for_legacy` has no default; `IdentitySettings` | `tests/unit/config/` | CONTRACT — LD-3 policy pending approval (DT-06, DT-07) |
| Pre-deployment evaluation | `11_EVALUATION` | `contracts/evaluation.py` (per-run contract) | `tests/unit/test_misc_contracts.py` | CONTRACT only |
| Production (sampled, asynchronous) evaluation | `11_EVALUATION`, `12_OBSERVABILITY` | None | — | GAP (V3-D4) |
| Customer-local telemetry, no Panasa egress | `12_OBSERVABILITY`, R30 | `telemetry/basic.py`, `telemetry/redaction.py` (allowlist) | `tests/unit/telemetry/` | PARTIAL — basic provider only |
| Signed artifacts / approval verification | `proposals/AGENT_FACTORY_SECURITY_DEPLOYMENT.md` | Definition hash only; not signed | — | GAP (P3-F6, DT-24) |
| Config-only vs IaC activation with mandatory approval | CLAUDE_COMMON §5, §13; `00` §27 | Control plane (outside this workspace) | — | DOCUMENTED; control-plane alignment pending (DT-19) |
| Customer-owned data and artifacts | CLAUDE_COMMON §1, §6 | Import-boundary test (no cloud SDK in Core) | `tests/security/test_import_boundary.py` | PARTIAL — deployment evidence pending |

## P2-R1 intentional compatibility changes (2026-12-10)

| Feature | Previous behaviour | New behaviour | Migration required | Evidence |
|---|---|---|---|---|
| Tool `input_schema` absent or `{}` (SEC-F01, D-F01-1) | `{}` accepted any arguments; legacy adapter turned a missing schema into `{}` | Definition refused (`schema_not_configured` / `schema_empty_ambiguous`); run-time validator treats `None`/`{}` as INVALID | Declare the tool's properties, or `{"type":"object","properties":{},"additionalProperties":false}` for a no-argument tool | `packages/runtime-core/tests/security/test_p2r1_f01_schema_semantics.py`, `packages/agent-harness/tests/security/test_p2r1_f01_runtime_arguments.py`, `security-testing/tests/greybox/test_zz_p2r1_f01.py` |
| Object schema without `additionalProperties` (D-F01-2) | Undeclared properties accepted | Closed (`false`) at every nesting level; malformed schemas fail closed | Declare every property the tool accepts | same |
| Implicitly or explicitly open tools (D-F01-4) | Any open schema accepted | `additionalProperties: true` only with a signed `unrestricted_arguments` policy (approver ≠ author) on an all-LOW binding | Add the reviewed policy, or close the schema | same |
| Stored pre-P2R1 definitions | — | Canonical bytes and hash unchanged; affected definitions are refused on load, never reinterpreted | Re-author and re-sign; a read-only scan of persistent tenant definitions needs separate approval | `packages/runtime-core/tests/legacy_parity/test_draft11_compatibility.py::test_draft10_tools_definition_bytes_unchanged_but_now_refused` |
| Paused runs across the D-F03-1 upgrade | Unsealed checkpoints resumed | Refused `checkpoint_integrity_unverified_legacy` (never silently trusted) | Drain paused/unfinished runs first; `panasa-db checkpoint-readiness --tenant <id>` (read-only; exit 6 = drain required) | `packages/providers-postgres/tests/test_p2r1_f03_commitment_db.py` |
| Reviews pending when 0030 is activated (gated, disposable DBs only) | Claimable | No commitment, so never claimable or decidable | Drain pending reviews before activation | same |
| Postgres payload reference format | `payloads/{run}/{seq}` | `payloads/{run}/{seq}/{sha256[:32]}` (content-addressed; old refs still readable) | None | same |
| Operator / Decision-Authority decide routes | 200 / existing errors | Additional 409 `checkpoint_commitment_mismatch` when the stored checkpoint no longer matches the review commitment | None (fail closed) | `packages/agent-harness/tests/security/test_p2r1_f03_gap2_commitment.py` |
