# Deferred test register

Mandatory tests that cannot run until a later phase or module exists. An item is closed only when its test exists, runs in CI, and is linked here. Removing an item requires an approved decision in `DECISIONS_AND_CONFLICTS.md`.

| ID | Test | Source obligation | Owner / phase | Status |
|---|---|---|---|---|
| DT-01 | 1 and N tool calls → provider-valid assistant + tool messages with matching ids (Bedrock, OpenAI shapes) | LD-1 | runtime-core Phase 5 (LiteLLM adapter) | OPEN |
| DT-02 | Opt-in live-provider contract test for tool message shapes | LD-1 | runtime-core Phase 5 | OPEN |
| DT-03 | Harness never calls `ToolProvider.execute` unless decision is `APPROVED`; second resume never re-executes | LD-2 | agent-harness P1 | OPEN |
| DT-04 | Harness/executor runs an approved call only via `approved_call_matches(decision, call)`; changed or replaced call refused end-to-end | LD-2 / F-6 | agent-harness P1 + tool-runtime | OPEN (contract gate + regression tests done in Phase 1.1) |
| DT-05 | HITL contract kits (single-use, concurrent, unknown, cross-tenant, tool-call binding) against the real HITL provider (durable store, conditional claim) | LD-2 / F-6 / F-7 | hitl module | OPEN |
| DT-06 | JWT caller with a mismatching body `user_id` → 403 | LD-3 | runtime API (walking skeleton) | OPEN |
| DT-07 | Delegation-DISABLED agent rejects body `user_id`; ENABLED agent accepts it and audits `subject.delegated` with a keyed hash | LD-3 | runtime API, after the LD-3 delegation policy is approved | BLOCKED (policy pending) |
| DT-08 | Memory isolation kit against the real Memory provider | LD-3 | memory-engine | OPEN |
| DT-09 | Legacy `{agent_id}#{user_id}` memory migration to tenant-aware keys | LD-3 migration step 5 | memory-engine | BLOCKED (policy pending) |
| DT-10 | Tool kits against the real Tool Runtime (call_id echo, unknown tool is an outcome, R64 default deny) | LD-1, R64 | tool-runtime | OPEN |
| DT-11 | Quota kits against the real quota store (rate limit may fail open; budget fails closed) | R29/R39/R70 | runtime integration | OPEN |
| DT-12 | State cross-tenant refusal kit against the real State provider | F-7 | state-engine | OPEN |
| DT-13 | End-to-end parity with legacy `/chat` and `/approvals/{id}/resume` wire formats, status codes and fixed strings | Legacy compatibility | runtime/ walking skeleton | OPEN |
| DT-14 | R-MAP-01..13 configuration-mapping regressions (incl. LF-1) | D4, LF-1 | runtime-core Phase 3 | BLOCKED (D2/D3/D4) |
| DT-15 | Existing deployed agent's stored configuration still verifies against `AGENT_CONFIG_HASH` | R68, R-MAP-10 | runtime-core Phase 3 | BLOCKED (D3) |
| DT-16 | Required-capability-missing → readiness fails; NoOp never satisfies a security-critical capability in production | 00 §7, §18, §19 | runtime-core Phase 2 (registry), Phase 6 (`/ready`) | OPEN (Phase 2: registry resolution and no-NoOp-in-production rules implemented and unit-tested; readiness endpoint and real runtime integration pending) |
| DT-17 | Architecture test: only the runtime API's authentication step calls `SecurityContext.issue`; capability packages, Harness and Registry never construct a `SecurityContext` | Phase 1 review boundary; Phase 1.1 approval condition 6 | runtime/ walking skeleton + each package's CI | OPEN (contract side done in Phase 1.1: `issue` is the only construction path; deserialization, copy-with-update, `model_construct` and pickling rejected) |
| DT-18 | Resume path: checkpoint tenant/agent must match the re-issued `SecurityContext`; memory scopes rebuilt, never restored | F-5 | agent-harness P1 + state-engine | OPEN |
| DT-19 | LF-1 end to end: control-plane IaC/tfvars generation uses the same projection, so wizard/Task Planner agents get RAG/tool IAM and tool Lambdas | D3 risk 5, LF-1 | control plane (future, outside current workspace scope) | OPEN |
| DT-20 | Legacy registry adapter builds a `DefinitionArtifact` from existing tables and verifies the deployed `AGENT_CONFIG_HASH` for real deployed agents | D3 compatibility 3, R68 | cloud adapters (AWS) | OPEN |
| DT-21 | Real `OperationalStateSource`: key revocation effective per request; legacy spend write-back to `panasa-agents` preserved | D3 compatibility 1-2 | runtime integration + cloud adapters | OPEN |
