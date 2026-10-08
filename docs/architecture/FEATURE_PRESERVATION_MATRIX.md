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
| 2313 | 27. Monitoring — Trace, Transcript, Report, Log | TBD | NOT REVIEWED | TBD |
| 2552 | 28. RAGAS — RAG Evaluation Framework | TBD | NOT REVIEWED | TBD |
| 2690 | 29. Skills — Built-in Platform Capabilities | TBD | NOT REVIEWED | TBD |
| 2882 | 30. Output Schema — Enhanced Spec | TBD | NOT REVIEWED | TBD |
| 2952 | 31. Updated Phase Plan (final — all features) | TBD | NOT REVIEWED | TBD |
| 2985 | A1. Agent Capability Contract (Mandatory) | TBD | NOT REVIEWED | TBD |
| 3133 | A2. Orchestrator Execution Contract | TBD | NOT REVIEWED | TBD |
| 3206 | A3. Multi-Orchestrator Support (Confirmed) | TBD | NOT REVIEWED | TBD |
| 3222 | A4. Nested Orchestrator Support (Updated) | TBD | NOT REVIEWED | TBD |
| 3256 | A5. Circular Dependency Prevention (Confirmed) | TBD | NOT REVIEWED | TBD |
| 3297 | A6. Enhanced RAG Evaluation — Extended RAGAS Metrics | TBD | NOT REVIEWED | TBD |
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
| 4090 | F4. RAGAS METRICS — NORMALIZED DEFINITION (SUPERSEDES Section 28, A6) | TBD | NOT REVIEWED | TBD |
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
| 5261 | R45 — Observability OTel Hierarchy and Langfuse Rule | TBD | NOT REVIEWED | TBD |
| 5289 | 39. UI Wizard Redesign — Agent Factory (2026-08-19) | TBD | NOT REVIEWED | TBD |
| 5486 | 40. Runs & Observability Feature (2026-08-19) | TBD | NOT REVIEWED | TBD |
| 5620 | R46 — Observability Principle (Master Rule) | TBD | NOT REVIEWED | TBD |
| 5640 | 41. Observability — Definitive Specification (2026-08-19) | TBD | NOT REVIEWED | TBD |
| 5904 | 42. Task Planner — Resource Resolution Design (2026-08-19) | TBD | NOT REVIEWED | TBD |
| 6248 | 43. Knowledge Base — Model and S3 Structure Fix (2026-08-19) | TBD | NOT REVIEWED | TBD |
| 6316 | Section 44 — Agent System Prompt Standards | TBD | NOT REVIEWED | TBD |
| 6354 | Section 45 — IaC Git Repository + Pipeline Design | TBD | NOT REVIEWED | TBD |
| 6561 | Section 46 — TS-02 Test Plan: KYC Orchestrator Setup | TBD | NOT REVIEWED | TBD |
| 6841 | Section 47 — KB Data Source Design (Option C — Customer S3, Independent of Agent) | TBD | NOT REVIEWED | TBD |
| 6925 | Section 48 — Missing UI Features: Settings, Navigation, Admin Pages | TBD | NOT REVIEWED | TBD |
| 6986 | Section 49 — Agent Edit, Quick Edit, and Clone | TBD | NOT REVIEWED | TBD |
| 7042 | Section 50 — Bugs Found During TS-01 Testing | TBD | NOT REVIEWED | TBD |
| 7058 | Section 51 — Generic Agent Runtime Architecture | runtime-core (config) | CONTRACT DEFINED — pinned Definition Artifact replaces runtime registry reads (D3); legacy registry adapter pending (DT-20) | `packages/runtime-core/tests/unit/config/`, `tests/contract/test_definition_sources.py` |
| 7129 | Section 52 — Deployment Package Generator | TBD | NOT REVIEWED | TBD |
| 7168 | Section 53 — Real Pipeline & Deployment Status Fixes | TBD | NOT REVIEWED | TBD |
| 7220 | Section 54 — Model Provider Architecture | TBD | NOT REVIEWED | TBD |
| 7264 | Section 55 — UI Fixes Pending (Sprint 2 Batch) | TBD | NOT REVIEWED | TBD |
| 7281 | Section 56 — Agent API Integration Panel (DEP-UI-03) | TBD | NOT REVIEWED | TBD |
| 7480 | Section 57 — API Key Security Rules (R60–R63) | TBD | NOT REVIEWED | TBD |
| 7512 | Section 58 — Terraform File Structure (Current — v5) | TBD | NOT REVIEWED | TBD |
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
