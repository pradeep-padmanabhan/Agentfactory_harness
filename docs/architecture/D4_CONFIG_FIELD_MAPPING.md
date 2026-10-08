# D4 — Legacy `AgentConfiguration` overlapping fields: current behaviour and proposed mapping

> Status: **PROPOSAL rev. 2 — pending approval. Not implemented.** Rev. 2 (2026-10-08) finalises per-pair rules, including pair 4 (HITL) and pair 8 (tools), and adds R-MAP-14..18.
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

## 2. Proposed canonical mapping — rev. 2 (2026-10-08, pending approval)

**Principles**
1. **Backward compatible:** map from the field the current Factory UI or Task Planner writes, falling back to the older field when the newer one is absent. Pre-wizard agents therefore project exactly as the legacy runtime behaves (R-MAP-05).
2. **Conflicts are rejected, never resolved:**
   - If both fields of a pair carry *effective* values that differ, projection fails with `conflict:<pair>` naming both fields.
   - All conflicts in one configuration are reported together.
3. **Explicit vs default:** the legacy versioner stores `model_dump(mode="json")`, so stored configurations always contain every field's default. A value counts as **set** when it is present and differs from that field's declared legacy default; values still at their default never cause a conflict.
4. **Nothing is silently dropped:** fields without a consumer go to `report.unmapped`; fields declared but not enforced go to `report.warnings`.
5. **Catalog references are resolved at artifact-build time** (D3) through a `CatalogResolver` Protocol (knowledge bases, guardrail policies, connectors). An unresolvable reference is an error.

| # | Pair | Mapping into `AgentDefinition` | Rejected as conflict |
|---|---|---|---|
| 1 | flat `temperature/top_p/max_tokens/fallback_model_string` vs `model_advanced.*` | Flat fields → `model.*` (legacy behaviour). `model_advanced` values that are *set* and have no flat equivalent (`request_timeout_ms`, `retry_count`, `streaming`, `stop_sequences`, penalties, `max_context_tokens`) → `model.*` | A *set* `model_advanced` value differs from the flat value (`temperature`; `top_p`; `max_output_tokens` vs `max_tokens`; `fallback_model_string`) |
| 2 | `memory` vs `memory_config` | `memory` → `capabilities.memory`. A set `memory_config` (no known writer) is reported as unmapped | `memory_config` contradicts `memory`: `long_term_enabled=true` without `memory_type=persistent`, or `session_enabled=false` with `memory_type=session` |
| 3 | `output_format` vs `output_schema` | `output_schema` → `output` (vocabulary `none→text`, `json`, `markdown`, `xml`); fall back to `output_format` (`text`, `json`, `markdown`, `structured`) | Both set and the effective format or JSON schema differs |
| 4 | `human_review` vs `hitl` vs `orchestration.hitl_enabled` | **Runtime pause enabled = `human_review.enabled`** (legacy runtime behaviour), trigger conditions, timeout and SNS reference from `human_review`. `hitl` adds reviewer emails and threshold. If only `hitl` is present, it supplies `enabled`/timeout. `orchestration.hitl_enabled` is reported as unmapped (no consumer) | Both present and `enabled` differs; or both timeouts *set* and different |
| 5 | `kb_id` vs `knowledge_base` | `kb_id` → `capabilities.rag.knowledge_base` (enabled iff set), resolved to the provider KB reference. Falls back to `knowledge_base.kb_id` when `enabled=true`. Tuning (`top_k`, rerank, hybrid, filters) comes from `knowledge_base` when present | `kb_id` set and `knowledge_base` present with a different id or `enabled=false` |
| 6 | `skills` vs `skill_ids` | Built-in ids from legacy §29 (`code_execution`, `web_search`, `image_gen`, `document_reader`, `email_send`, `data_query`, `calculator`, `url_reader`, `chart_gen`) in `skills` → `builtin_skills`. Other ids in `skills` (Task Planner catalog ids) → `catalog_skills` with a warning. `skill_ids` → `catalog_skills` | The same catalog id appears in both with different configuration |
| 7 | `guardrails` vs `guardrail_policy_id` vs `policies` | `guardrail_policy_id` → `capabilities.guardrails.policy`, resolved to the provider guardrail id and version. `guardrails` booleans → `guardrails.flags` (infrastructure hints). `policies` → unmapped | None (different concepts). Warning: `guardrail_policy_id` set while all `guardrails` flags are false (legacy IAM would not render catalog read) |
| 8 | `tools` vs `tool_instances` | `tool_instances` → resolved via `CatalogResolver.resolve_connector` (name, description, input schema, executor type, endpoint template) plus runtime settings (timeout, retries, error handling). Falls back to `tools` when `tool_instances` is empty. `tool_policies` → tool policies. Each tool needs an **executor reference** (legacy per-agent tool Lambda naming) | Both non-empty with different id sets. Also rejected: an unresolvable connector, or a missing executor reference |
| 9 | `token_budget_daily` / `monthly_budget_usd` / `model_advanced.cost_budget_usd` | `monthly_budget_usd` → `limits.monthly_budget_usd` (enforced). The others → `limits` as declared-not-enforced, with a warning | None |
| 10 | `max_turns` / `memory.max_session_turns` / `model_advanced.conversation_history_turns` | `memory.max_session_turns` → `capabilities.memory.max_session_turns`. The others → unmapped | None |

**Role (D2).** `agent_type` is normalised with the legacy table (`multi-step → orchestrator`; `conversational`/`task`/`rag`/`tool_executor` → `standard`). It must agree with `orchestration.is_manager` and the sub-agent list, otherwise `role_orchestration_mismatch`.

**Hash (R68).**
- `source_config_hash` is the legacy hex SHA-256 over `json.dumps(stored_configuration, sort_keys=True, default=str)`, computed on the stored legacy dict **before** projection.
- Existing `AGENT_CONFIG_HASH` values therefore keep verifying (R-MAP-10).
- `definition_hash` is a separate canonical hash over the projected definition.

## 3. Required configuration-mapping regression scenarios (Phase 3)

Fixtures are literal legacy-shaped configurations: a wizard payload (`AgentWizard.tsx` create shape), Task Planner output, and the pre-wizard KYC request from legacy spec §5.1. Each is stored as a JSON string with defaults filled in, exactly as the legacy versioner writes it.

| ID | Scenario | Expected |
|---|---|---|
| R-MAP-01 | **LF-1:** wizard config with `kb_id` only | RAG enabled with the resolved KB reference |
| R-MAP-02 | **LF-1:** wizard/Task Planner config with `tool_instances` only | Tools resolved to bindings with executor references; an unresolvable connector or missing executor reference is an error, never a silent drop |
| R-MAP-03 | `kb_id` and `knowledge_base.kb_id` differ; or `knowledge_base.enabled=false` with `kb_id` set | `conflict:knowledge_base` |
| R-MAP-04 | `tools` and `tool_instances` both non-empty, different ids | `conflict:tools` |
| R-MAP-05 | Pre-wizard config with only `knowledge_base` / `tools` | Same effective RAG/tool behaviour as the legacy runtime |
| R-MAP-06 | `output_schema` only; `output_format` only; both, differing | Mapped; mapped; `conflict:output` |
| R-MAP-07 | `model_advanced` set value ≠ flat; `model_advanced` at defaults; absent | `conflict:model`; flat used; flat used |
| R-MAP-08 | `guardrail_policy_id` with all `guardrails` flags false | Warning in report |
| R-MAP-09 | No-consumer fields (`memory_config` non-contradicting, `policies`, `max_turns`, `orchestration.hitl_enabled`, `conversation_history_turns`) | Listed in `report.unmapped` |
| R-MAP-10 | Stored legacy configuration and its `AGENT_CONFIG_HASH` | `source_config_hash` equals the legacy hash (byte-compatible canonicalisation) |
| R-MAP-11 | `hitl.enabled ≠ human_review.enabled`; both set timeouts differ; only `hitl` present | `conflict:hitl`; `conflict:hitl`; mapped from `hitl` |
| R-MAP-12 | Task Planner catalog ids inside `skills` | Mapped to `catalog_skills`, with a warning |
| R-MAP-13 | Same input twice | Identical definition and `definition_hash` |
| R-MAP-14 | Legacy `agent_type` values (all 5 retired + 2 current + unknown) | Normalised per legacy table; unknown rejected |
| R-MAP-15 | `orchestrator` role without `is_manager`/sub-agents; `standard` with `is_manager=true` | `role_orchestration_mismatch` |
| R-MAP-16 | `memory_config` contradicts `memory` | `conflict:memory` |
| R-MAP-17 | Several conflicts in one configuration | All reported in one error |
| R-MAP-18 | Configuration supplied as JSON string vs dict (legacy loader parity) | Same projection; non-object JSON rejected |

## 4. What is needed to close D4

1. Approve principles 1–5.
2. Approve pair 4 (HITL: `human_review` governs the runtime pause; `hitl` adds reviewer metadata; conflicts rejected).
3. Approve pair 8: connector resolution, the executor-reference requirement, and treating unresolvable references as errors.
4. Accept the behaviour change for pairs 5 and 8: RAG and tools start working for wizard/Task Planner agents in the new runtime (LF-1). The end-to-end fix also needs control-plane IaC to use the projection (DT-19).
