# P0 Phase 3 — Agent Definition, configuration and legacy mapping: implementation plan

> Status: **PLAN — awaiting approval. Not implemented.**
> Date: 2026-10-08
> Package: `packages/runtime-core` → `panasa_runtime_core.config`
> Branch (proposed): `p0/phase3-agent-definition` from `p0/phase2-capability-registry` (@ `f5fd3cb`)
> Depends on approval of: D2, D3, D4 proposed resolutions (`DECISIONS_AND_CONFLICTS.md`, `D4_CONFIG_FIELD_MAPPING.md` rev. 2).
> Stays open: LD-3 delegation default (handled as an explicit projection option, §2.4), DT-01..DT-21.

## 1. Scope

**In scope**
1. **`AgentDefinition` v1:** immutable, versioned, framework-neutral, with role `STANDARD | ORCHESTRATOR` (D2).
2. **Definition Artifact (D3):** artifact envelope, active-version pointer, deployment pin, integrity hashes, an `AgentDefinitionSource` Protocol with file and in-memory sources, and an `OperationalStateSource` Protocol (contract only).
3. **Legacy projection (D4):** `AgentConfiguration` (stored JSON string or dict) → `AgentDefinition` + `ProjectionReport`, with:
   - conflict rejection;
   - catalog resolution through a `CatalogResolver` Protocol;
   - legacy role normalisation;
   - byte-compatible legacy `AGENT_CONFIG_HASH`.
4. **Validation and bridging:** cross-field validation of a definition, and derivation of Phase 2 `CapabilityRequirements` from the definition.
5. **`RuntimeConfig`:** parsed from an environment mapping; holds no secrets.
6. **LF-1 regression tests** and all R-MAP scenarios.

**Out of scope**
- Loading from S3 or any cloud store (cloud adapters).
- The legacy registry adapter reading DynamoDB (DT-20).
- A real `OperationalStateSource` (DT-21).
- Control-plane IaC changes (DT-19).
- Harness, LangGraph, LiteLLM, `/ready`.
- Any change to the old project, frontend or FastAPI routes.

## 2. Design

### 2.1 `AgentDefinition` (contract `1.0.0-draft.3`, additive)

```
AgentDefinition (CoreModel, frozen, deep-frozen containers)
  definition_schema_version: Literal["1"]
  tenant_id, agent_id, version: PositiveInt, name
  role: AgentRole                         # STANDARD | ORCHESTRATOR  (D2)
  model: ModelSettings                    # provider (bedrock|azure_openai|self_hosted), model_id,
                                          # temperature, top_p, max_tokens, fallback_model (explicit only, R38),
                                          # request_timeout_ms, retry_count, streaming, stop_sequences, penalties
  prompt: PromptSettings                  # system_prompt (TRUSTED, non-empty), variables, prompt_version
  output: OutputSettings                  # format (text|json|markdown|xml|structured), json_schema,
                                          # instructions, strict, max_retries
  capabilities: CapabilitySettings
      memory: MemorySettings | None       # memory_type, ttl_days, max_session_turns
      rag: RAGSettings | None             # knowledge_base: KnowledgeBaseRef (resolved), top_k, rerank, hybrid, filters
      tools: ToolSettings | None          # bindings: tuple[ToolBinding], policies: tuple[ToolPolicy]
      guardrails: GuardrailSettings | None# policy: GuardrailRef (resolved), flags
      hitl: HITLSettings | None           # enabled, trigger_conditions, timeout_hours, reviewers, threshold, notification_ref
      orchestration: OrchestrationSettings | None  # sub_agents, routing_strategy, fallback, max_delegation_depth ≤ 5
      builtin_skills, catalog_skills, mcp_servers
  limits: LimitSettings                   # rate_limit_rpm/rpd, monthly_budget_usd (enforced);
                                          # token_budget_daily, cost_budget_usd (declared, not enforced)
  identity: IdentitySettings              # delegated_subjects: DelegationMode, delegation_origin
  audit_enabled, observability_enabled
```

**Validators**
- `role=ORCHESTRATOR` ⇔ `orchestration` is present with at least one sub-agent.
- `max_delegation_depth` must be 1–5.
- Tool bindings must have unique names; every tool policy must refer to a bound tool.
- A JSON `output` format requires a valid JSON-Schema object when `strict`.
- Persistent memory with `delegated_subjects=DISABLED` and no JWT-subject source is reported as a validation problem (LD-3 rule, §2.4).

**Secrets.** No secret values anywhere in the definition. Credentials appear only as references, e.g. `credential_ref` (a secret ARN or connection id), and the field names pass the existing secret-leakage test.

### 2.2 Integrity

| Function | Definition | Purpose |
|---|---|---|
| `legacy_config_hash(stored: Mapping)` | Hex SHA-256 of `json.dumps(stored, sort_keys=True, default=str)` | Byte-compatible with legacy `AGENT_CONFIG_HASH` (R68, R-MAP-10) |
| `definition_hash(definition)` | `sha256:` + hex of canonical JSON (`model_dump(mode="json")`, sorted keys, compact separators) | Integrity of the new artifact |
| `verify_artifact(artifact, pin)` | Checks tenant, agent, version, `definition_hash` and (if pinned) `source_config_hash` | Raises `DefinitionIntegrityError`; uses a constant-time compare |

### 2.3 Artifact, pointer, sources (D3)

- `DefinitionArtifact`: `artifact_schema_version`, `tenant_id`, `agent_id`, `version`, `definition`, `definition_hash`, `source_config_hash | None`, `projection_report`, `created_at`. A validator recomputes `definition_hash` and rejects a mismatch, so a tampered artifact fails to parse.
- `DefinitionPin` (deployment-supplied): `tenant_id`, `agent_id`, `version`, `definition_hash`, optional `legacy_config_hash`.
- `ActiveVersionPointer`: `tenant_id`, `agent_id`, `version`, `definition_hash`, `activated_at`, `approved_by_ref` (config-only activation).
- `AgentDefinitionSource` Protocol: `async load(identity: AgentIdentity, version: int) -> DefinitionArtifact`.
  - `FileDefinitionSource(root: Path)`: reads `<root>/<tenant>/<agent>/<version>.json`. Uses `asyncio.to_thread`. Ids are validated so path traversal is impossible.
  - `InMemoryDefinitionSource`.
- `load_pinned_definition(source, pin) -> AgentDefinition`: load, verify, return. It **refuses to start** on any mismatch or missing artifact. There is no `current_version` fallback.
- `OperationalStateSource` Protocol (contract only, DT-21): `async get(identity) -> OperationalState` (key reference, rotation window, revoked flag, JWT trust references; no secret values) and `async record_spend(identity, cost_usd: float | None)`.

### 2.4 Legacy projection (D4 rev. 2)

`project_legacy_configuration(agent: LegacyAgentFields, configuration: str | Mapping, resolver: CatalogResolver, options: ProjectionOptions) -> ProjectionResult`

| Input / output | Contents |
|---|---|
| `LegacyAgentFields` | `tenant_id`, `agent_id`, `version`, `name`, `agent_type` (raw legacy value) |
| `configuration` | Accepted as a JSON string (legacy storage) or a dict; non-object JSON is rejected (R-MAP-18) |
| `CatalogResolver` Protocol (sync, pure lookups supplied by the control plane at build time) | `resolve_knowledge_base(tenant, kb_id) -> KnowledgeBaseRef \| None`; `resolve_guardrail_policy(tenant, policy_id) -> GuardrailRef \| None`; `resolve_connector(tenant, connector_id) -> ConnectorSpec \| None`; `tool_executor_ref(agent_id, tool_id) -> str \| None` |
| `ProjectionOptions` | `delegation_for_legacy: DelegationMode` — **required, no default**. LD-3 stays open: the caller (Factory) chooses. Origin is recorded as `LEGACY_COMPAT` when `ENABLED` |
| `ProjectionResult` | `definition`, `report` (`warnings`, `unmapped`, content-free), `source_config_hash` |
| Errors | `ProjectionError(ConfigurationError)` with **all** problems (`conflict:<pair>`, `unresolved:<ref>`, `role_orchestration_mismatch`, `invalid_configuration`) |

Rules: exactly `D4_CONFIG_FIELD_MAPPING.md` §2 rev. 2. Legacy defaults are a single in-module table, used for the "set vs default" test.

### 2.5 Definition → registry requirements (bridge to Phase 2)

`to_requirements(definition) -> CapabilityRequirements` (proposed derivation, needs approval, P3-Q1):

| Capability | Requirement |
|---|---|
| context, authentication | REQUIRED |
| telemetry, planning, recovery, evaluation | OPTIONAL (basic/NoOp allowed) |
| memory | REQUIRED if `memory_type ≠ none`, else DISABLED |
| rag | REQUIRED if a knowledge base is set, else DISABLED |
| tools | REQUIRED if any tool binding, else DISABLED |
| guardrails | REQUIRED if a policy is set, else DISABLED (legacy: no policy ⇒ pass-through) |
| quota | REQUIRED if any enforced limit is set, else DISABLED |
| audit | REQUIRED if `audit_enabled`, else DISABLED |
| hitl | REQUIRED if `hitl.enabled` **or** any tool policy is HIGH/DESTRUCTIVE (tool approvals need it), else DISABLED |
| state | REQUIRED if `hitl` is REQUIRED (durable resume), else DISABLED |

`validate_definition(definition, environment) -> tuple[problem, ...]` collects all cross-field problems.

### 2.6 `RuntimeConfig`

- `RuntimeConfig.from_env(env: Mapping[str, str])` reads `AGENT_ID`, `TENANT_ID`, `AGENT_DEFINITION_VERSION`, `AGENT_DEFINITION_HASH`, optional `AGENT_CONFIG_HASH` (legacy) and `RUNTIME_ENVIRONMENT`.
- It produces a `DefinitionPin` and a `RuntimeEnvironment`, never reads secrets, and reports missing or invalid variables together.
- Legacy-only deployments (no `AGENT_DEFINITION_*`) are reported as `legacy_registry_adapter_required` (DT-20), not silently handled.

## 3. Files

**Create, source (10)**
```
packages/runtime-core/src/panasa_runtime_core/config/
    agent_definition.py   AgentDefinition, AgentRole, settings models, role normalisation table
    catalog.py            CatalogResolver Protocol, KnowledgeBaseRef, GuardrailRef, ConnectorSpec
    integrity.py          legacy_config_hash, definition_hash, verify helpers
    artifact.py           DefinitionArtifact, DefinitionPin, ActiveVersionPointer
    sources.py            AgentDefinitionSource Protocol, FileDefinitionSource, InMemoryDefinitionSource,
                          load_pinned_definition
    operational_state.py  OperationalState, OperationalStateSource Protocol (contract only)
    legacy_adapter.py     project_legacy_configuration, ProjectionOptions/Result/Report, LegacyAgentFields
    validation.py         validate_definition, to_requirements
    runtime_config.py     RuntimeConfig.from_env
    errors.py             ProjectionError, DefinitionIntegrityError, DefinitionNotFoundError
```

**Create, tests (15) and fixtures**
```
packages/runtime-core/tests/unit/config/__init__.py
packages/runtime-core/tests/unit/config/test_agent_definition.py
packages/runtime-core/tests/unit/config/test_roles.py
packages/runtime-core/tests/unit/config/test_integrity.py
packages/runtime-core/tests/unit/config/test_artifact_and_sources.py
packages/runtime-core/tests/unit/config/test_validation_and_requirements.py
packages/runtime-core/tests/unit/config/test_runtime_config.py
packages/runtime-core/tests/unit/config/test_operational_state_contract.py
packages/runtime-core/tests/regression/test_lf1_kb_tools_mapping.py
packages/runtime-core/tests/legacy_parity/test_legacy_projection.py       R-MAP-03..18
packages/runtime-core/tests/legacy_parity/test_legacy_config_hash.py      R-MAP-10
packages/runtime-core/tests/legacy_parity/fake_catalog.py                 test CatalogResolver
packages/runtime-core/tests/security/test_definition_security.py
packages/runtime-core/tests/contract/test_definition_sources.py           source contract kit
packages/runtime-core/tests/fixtures/legacy_configurations/
    wizard_kb_tools.json  task_planner.json  pre_wizard_kyc.json  README.md (provenance + generator)
```

**Fixture provenance.** The fixtures are generated **once**, during implementation:
- by instantiating the legacy `AgentConfiguration` model from the read-only snapshot;
- using the old project's existing virtual environment, with `PYTHONDONTWRITEBYTECODE=1`, so nothing is written into the snapshot or the old project;
- dumped exactly as the legacy versioner stores them (`model_dump(mode="json")` → JSON string);
- with the legacy `AGENT_CONFIG_HASH` recorded for each.

The generator script is kept in the fixtures README, not executed by tests. Tests never import legacy code.

**Modify**
```
packages/runtime-core/src/panasa_runtime_core/config/__init__.py    exports
packages/runtime-core/src/panasa_runtime_core/__init__.py            0.3.0, CONTRACT_VERSION 1.0.0-draft.3
packages/runtime-core/pyproject.toml, CHANGELOG.md, README.md, uv.lock
packages/runtime-core/tests/unit/test_misc_contracts.py              version assertions
docs/architecture/DEFERRED_TEST_REGISTER.md                          DT-14 → OPEN/covered at unit level; DT-15 partially (hash parity)
docs/architecture/FEATURE_PRESERVATION_MATRIX.md                     Section 51/62 rows: contract defined
```

**Untouched:** `contracts/`, `errors/`, `registry/`, `telemetry/` (except imports where needed); `framework/`, `model/`, `health/`; all other packages; `runtime/`, `control-plane/`, `frontend/`, `legacy-reference/`; the old project.

**Dependencies:** none added (standard library: `json`, `hashlib`, `hmac`, `pathlib`, `asyncio`).

## 4. Tests

| File | Cases |
|---|---|
| `test_agent_definition.py` | Valid definition; frozen and deep-frozen; system prompt required; model bounds; explicit fallback only; output schema rules; tool name uniqueness; policies refer to bound tools; no secret-valued fields |
| `test_roles.py` | `AgentRole` closed; legacy normalisation table (5 retired, 2 current, unknown rejected) mirrors legacy `normalise_agent_type`; role ⇔ orchestration rule both ways; delegation depth 1–5 |
| `test_integrity.py` | `legacy_config_hash` equals an independent re-implementation over a JSON-string-loaded dict; key order independent; `definition_hash` stable; any field change → different hash; constant-time verify |
| `test_artifact_and_sources.py` | Artifact rejects a wrong `definition_hash` (tamper); pin mismatches (tenant, agent, version, hash, legacy hash) → `DefinitionIntegrityError`; file source reads the right path; path traversal ids rejected; missing artifact → `DefinitionNotFoundError`; no fallback version; in-memory source |
| `test_validation_and_requirements.py` | Every row of the §2.5 derivation table; HIGH/DESTRUCTIVE tool policy ⇒ hitl + state REQUIRED; derived requirements resolve against a Phase 2 registry in PRODUCTION when providers are present, and fail when security providers are missing; all problems collected |
| `test_runtime_config.py` | Valid env → pin and environment; missing/invalid variables reported together; legacy-only env → `legacy_registry_adapter_required`; secret-looking variables ignored and never echoed |
| `test_operational_state_contract.py` | Protocol shape; `OperationalState` has no secret-valued fields; `record_spend(None)` accepted by a reference fake; **revoked ⇒ refused** helper contract |
| **`test_lf1_kb_tools_mapping.py`** | **LF-1:** wizard config with `kb_id` only → RAG with resolved KB ref and `rag` REQUIRED (R-MAP-01); `tool_instances` only → resolved tool bindings with executor refs and `tools` REQUIRED (R-MAP-02); unresolvable KB/connector/executor → error, never silent drop; contrast: the same configuration under legacy field semantics yields no RAG/tools (documents the defect) |
| `test_legacy_projection.py` | R-MAP-03..09, 11..18 (conflicts, fallbacks, warnings, unmapped, determinism, role normalisation and mismatch, multiple conflicts in one error, string/dict input parity); pre-wizard KYC parity (R-MAP-05) |
| `test_legacy_config_hash.py` | R-MAP-10: every fixture's recorded legacy `AGENT_CONFIG_HASH` equals `legacy_config_hash`; projection never alters `source_config_hash` |
| `test_definition_security.py` | Definition and artifact contain no secret values; projection report content-free (no prompt or tool payload text); import boundary for `config`; config never constructs a `SecurityContext` (static check) |
| `test_definition_sources.py` | Reusable source contract kit (load correct version, refuse wrong tenant or agent, never return an unverified artifact) run against file and in-memory sources |

Existing 686 tests must stay green. The structural frozen-container and secret-leakage tests automatically cover the new models.

## 5. Acceptance criteria

1. All tests pass; `mypy --strict` and Ruff clean; no new runtime dependency (`uv tree --no-dev` → pydantic only).
2. LF-1 has dedicated regression tests (R-MAP-01/02), plus every R-MAP-03..18 scenario.
3. Legacy `AGENT_CONFIG_HASH` parity proven on generated fixtures (R-MAP-10).
4. Conflicting legacy values are always rejected with all problems reported; nothing is silently selected or dropped (unmapped fields reported).
5. The runtime path (`RuntimeConfig` → pin → source → verify) never consults Factory registry tables and never falls back to an unpinned version.
6. `AgentDefinition` → `CapabilityRequirements` works with the Phase 2 registry, and security-critical requirements fail closed in PRODUCTION.
7. LD-3 remains open: projection requires an explicit delegation option.
8. Contract version `1.0.0-draft.3` (additive). Branch diff limited to §3 files. Old project unchanged. Not pushed or merged.
9. DT-01..DT-21 remain open, except DT-14, which is marked "covered at unit level; real-data verification pending (DT-20)".

## 6. Questions for approval

| ID | Question | Proposal |
|---|---|---|
| P3-Q1 | Requirement derivation table (§2.5) | As proposed |
| P3-Q2 | Contract bump for `AgentDefinition` | `1.0.0-draft.3` (additive; registry exact-match applies) |
| P3-Q3 | Fixture generation using the old project's existing venv, read-only, `PYTHONDONTWRITEBYTECODE=1` | Yes, generated once, outputs committed with provenance; nothing written into the old project or snapshot |
| P3-Q4 | Model providers | Keep the legacy three (`bedrock`, `azure_openai`, `self_hosted`); adding OpenAI/Gemini (00 §10) is a later additive change |
| P3-Q5 | LD-3 default | Stays open; projection requires an explicit option |
