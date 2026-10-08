# D4 — Legacy `AgentConfiguration` overlapping fields: current behaviour and proposed mapping

> Status: **PROPOSAL — pending review. Not implemented.**
> Date: 2026-10-08
> Scope: how the new runtime's Agent Definition will be derived from the legacy control-plane `AgentConfiguration`. The legacy model, UI and Factory API remain unchanged; this is a one-way projection inside the new workspace.
> Paths: legacy code under `legacy-reference/agent-factory-api/`; UI at `Agent  builder factory UI/panasa-agent-builder-ui/src/` (read only).

## 1. Current behaviour (evidence)

Key facts:

- `AgentConfiguration` has **no** cross-field validators. `config_validator.py` checks tools/policies/credentials only.
- The Section 37/38 fields were added as "additive, not replacing" (`models.py:264-270, 446-447`). None is marked superseded.
- **The UI wizard and Task Planner mostly write the newer field; the deployed runtime and the IaC generator mostly read the older one.** No code merges or falls back between them.

| # | Pair | Written by UI / Task Planner | Read by control plane | Read by deployed runtime | Merge logic |
|---|---|---|---|---|---|
| 1 | flat `temperature/top_p/max_tokens/fallback_model_string/context_window_k` vs `model_advanced.*` | flat only (`AgentWizard.tsx:160-164`); `model_advanced` never written | flat (`model_router.py:80-87`, playground, change-impact) | flat (`orchestrator.py:55-57`) | none |
| 2 | `memory` vs `memory_config` | `memory` only (`AgentWizard.tsx:176`) | `memory.memory_type` (playground, IaC) | `memory.*` (`orchestrator.py:67-73`) | none |
| 3 | `output_format` vs `output_schema` | `output_schema` only (`AgentWizard.tsx:173`) | contract generator reads `output_format.json_schema`; playground reads `output_schema` | neither | none |
| 4 | `human_review` vs `hitl` vs `orchestration.hitl_enabled` | none on create; edit toggles `human_review.enabled` and `hitl.enabled` independently (`AgentDetail.tsx:620-665`) | `human_review` → IaC human_loop, change-impact; `hitl` → playground, HITL API; `hitl_enabled` → nothing | `human_review` only (`orchestrator.py:79-99`) | none |
| 5 | `knowledge_base` vs top-level `kb_id` | `kb_id` only (`AgentWizard.tsx:170`; `executor.py:182`) | `kb_id` → playground stub, KB delete guard; `knowledge_base` → IaC rag module, contract, change-impact | `knowledge_base` only (`orchestrator.py:59`, `rag_client.py:35`) | none |
| 6 | `skills` vs `skill_ids` | neither from UI; Task Planner writes catalog ids into `skills` (`executor.py:172-185`) | `skills` → IaC egress, contract; `skill_ids` → skill delete guard | neither | none |
| 7 | `guardrails` vs `guardrail_policy_id` vs `policies` | `guardrail_policy_id` (`AgentWizard.tsx:171`; `executor.py:183`) | `guardrails` booleans → IaC module + catalog-read IAM, change-impact (HIGH); `guardrail_policy_id` → playground, delete guard; `policies` → nothing | `guardrail_policy_id` only (`orchestrator.py:75-77`) | none |
| 8 | `tools` vs `tool_instances` | `tool_instances` only (`AgentWizard.tsx:172`; `executor.py:184`) | `tools` → validator, IaC tools module, tfvars, contract, change-impact; `tool_instances` → nothing | `tools` + `tool_policies` only (`orchestrator.py:60-65`) | none |
| 9 | `token_budget_daily` / `monthly_budget_usd` / `model_advanced.cost_budget_usd` | `monthly_budget_usd` | `token_budget_daily` → change-impact only | `monthly_budget_usd` only (`main.py:150-152`) | none |
| 10 | `max_turns` / `memory.max_session_turns` / `model_advanced.conversation_history_turns` | `memory.max_session_turns` (hard-coded 50); `max_turns` collected in UI but not sent | none | `memory.max_session_turns` (`memory.py:72-73`) | none |

**Live defect (LF-1).** Pairs 5 and 8: wizard/Task Planner agents deploy with no RAG and no tools, because the runtime and IaC read fields the UI never writes. Recorded in `DECISIONS_AND_CONFLICTS.md`.

**Change-impact blind spot.** Editing any newer field (`kb_id`, `tool_instances`, `guardrail_policy_id`, `hitl`, `model_advanced`, `memory_config`, `output_schema`, `skill_ids`, `monthly_budget_usd`) matches no impact rule → LOW, no validations. Their older counterparts are MEDIUM/HIGH. Relevant to the approval/evaluation gates, not to P0.

## 2. Proposed canonical mapping (for review)

**Principle.** Map from the field that the current Factory UI / Task Planner actually populates — that is what the user configured. Where only one side has a writer, that side is canonical. Where both sides can carry different values, **validation fails** with a named error rather than silently picking one. Unused fields are carried into an `unmapped` section of the projection report, never dropped silently.

| # | Proposed canonical source → Agent Definition | Both-set conflict | Status |
|---|---|---|---|
| 1 | flat fields → `model.*`. `model_advanced` fields with no flat equivalent (`request_timeout_ms`, `retry_count`, `streaming`, `max_context_tokens`, `stop_sequences`, penalties) → `model.*` only when present. | `model_advanced` present AND differs from flat on the same parameter → validation error. Note: defaults differ (temperature 0.3 flat vs 0.7 advanced) — compare only explicitly set values. | Proposed |
| 2 | `memory` → `capabilities.memory`. | `memory_config` set (no known writer) → reported as unmapped; error if it contradicts `memory`. | Proposed |
| 3 | `output_schema` → `output`; fall back to `output_format` only when `output_schema` absent. | Both set with different schemas → validation error. | Proposed |
| 4 | **Not mapped automatically.** `human_review` (what the runtime enforces today) and `hitl` (documented as the in-app review queue) are described as different concepts but the runtime enforces only `human_review`. | — | **Needs product decision**: which field governs runtime conversation pause in the new Harness. |
| 5 | `kb_id` → `capabilities.rag.knowledge_base_ids[0]` (enabled iff set); fall back to `knowledge_base.kb_id` when `kb_id` absent. Other `KBConfig` settings (`top_k`, reranking, hybrid) carried from `knowledge_base` when present. | Both set to different ids → validation error. | Proposed — **changes runtime behaviour vs legacy** (RAG starts working for wizard agents); needs decision row before activation. |
| 6 | `skills` (built-in, Section 29) and `skill_ids` (catalog, Section 38.3) mapped to **separate** fields; Task-Planner catalog ids found in `skills` flagged. | Same id in both with different config → validation error. | Proposed |
| 7 | `guardrail_policy_id` → `capabilities.guardrails.policy_id` (runtime enforcement). `guardrails` booleans carried as infrastructure hints only. `policies` → unmapped (no consumer). | `guardrail_policy_id` set while all `guardrails` booleans false → validation warning (legacy IAM would not render catalog-read permission). | Proposed |
| 8 | `tool_instances` → resolved to full tool definitions **at definition-build time** by the control plane (connector catalog lookup by `connector_id`); fall back to `tools` when `tool_instances` empty. Runtime never resolves connectors itself. | Both non-empty and not equivalent → validation error. | Proposed — needs the connector→tool resolution rule (no mapping exists today); **changes runtime behaviour vs legacy** (tools start working). |
| 9 | `monthly_budget_usd` → `limits.monthly_budget_usd` (enforced). `token_budget_daily`, `cost_budget_usd` carried as declared-but-unenforced, flagged. | — | Proposed |
| 10 | `memory.max_session_turns` → `capabilities.memory.max_session_turns`. `max_turns`, `conversation_history_turns` → unmapped/flagged. | — | Proposed |

## 3. Required configuration-mapping regression scenarios (future Phase 3)

These are mandatory for the legacy-mapping implementation (`config/legacy_adapter.py`, Phase 3). They are listed now so the scenarios are fixed before the mapping is built. Fixtures use real legacy-shaped configurations (wizard, Task Planner and pre-wizard API shapes), stored as JSON strings exactly as the legacy versioner writes them.

| ID | Scenario | Expected |
|---|---|---|
| R-MAP-01 | Wizard-shaped config with `kb_id` only (LF-1) | RAG enabled with that KB in the Agent Definition |
| R-MAP-02 | Wizard/Task Planner config with `tool_instances` only (LF-1) | Tools resolved to full definitions via the connector catalog; an unresolvable `connector_id` is a validation error, never a silent drop |
| R-MAP-03 | `kb_id` and `knowledge_base.kb_id` set to different ids | Validation error naming both fields |
| R-MAP-04 | `tools` and `tool_instances` both non-empty and not equivalent | Validation error |
| R-MAP-05 | Pre-wizard config using only `knowledge_base` / `tools` | Same effective RAG/tool behaviour as the legacy runtime (parity) |
| R-MAP-06 | `output_schema` only; `output_format` only; both set and different | Mapped from `output_schema`; fallback to `output_format`; validation error |
| R-MAP-07 | `model_advanced` explicitly sets a value different from the flat field; `model_advanced` absent | Validation error; flat fields used, defaults never compared |
| R-MAP-08 | `guardrail_policy_id` set while all `guardrails` booleans are false | Warning surfaced in projection report |
| R-MAP-09 | Fields with no consumer (`memory_config`, `policies`, `max_turns`, `token_budget_daily`, `orchestration.hitl_enabled`, `model_advanced.cost_budget_usd`) | Listed in the projection report's `unmapped` section; never silently dropped |
| R-MAP-10 | Existing deployed agent's stored configuration | Still verifies against its existing `AGENT_CONFIG_HASH` (hash is computed over the stored legacy configuration, not the projection) |
| R-MAP-11 | `hitl.enabled=true` with `human_review.enabled=false`, and the reverse | Flagged; not auto-mapped until pair 4 is decided |
| R-MAP-12 | Task Planner config with catalog skill ids inside `skills` | Flagged and mapped to the catalog-skill field |
| R-MAP-13 | Every field pair round-trip | Projection is deterministic: the same input always gives the same Agent Definition and hash |

## 4. What is needed to close D4

1. Review/approve the principle (UI-written field canonical; conflicts fail validation).
2. Decide pair 4 (HITL semantics).
3. Approve the behaviour changes for pairs 5 and 8 (and the connector→tool resolution rule).
4. Decide whether the legacy product owner fixes LF-1 in the existing system independently.

Implementation (Phase 3, `config/legacy_adapter.py`) waits for 1–3.
