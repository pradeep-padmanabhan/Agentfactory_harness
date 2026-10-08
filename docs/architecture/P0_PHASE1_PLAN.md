# P0 Phase 1 — Runtime Core contracts: final implementation checklist

> Status: **FINAL CHECKLIST — awaiting explicit approval. No implementation code written.**
> Date: 2026-10-08
> Package: `packages/runtime-core` (`panasa-agent-runtime-core`)
> Branch: `p0/phase1-core-contracts` (from `main`)
> Inputs: `00_AGENT_RUNTIME_CORE.md` (rev. 2026-10-08), `DECISIONS_AND_CONFLICTS.md`, `P0_RUNTIME_CORE_ANALYSIS.md`, `D4_CONFIG_FIELD_MAPPING.md`
> Open and untouched by Phase 1: D2, D3, D4, LD-3 delegation default.

---

## A. Guardrails for the work itself

- [ ] A1. All changes inside `Panasa Agent Factory/`. Nothing in `legacy-reference/`, the original legacy project, the React UI, FastAPI routes, Playground or deployed runtime.
- [ ] A2. Work on branch `p0/phase1-core-contracts`; `main` untouched until review.
- [ ] A3. No credentials, secrets, `.env*`, `.venv/`, caches or build outputs committed (already in `.gitignore`; verified before each commit with `git status --ignored` and a secret-pattern scan).
- [ ] A4. D2, D3, D4 stay open: Phase 1 adds no `AgentDefinition`, no agent-role enum, no config loader, no legacy mapping.
- [ ] A5. Phase 1 scope only. No Harness orchestration, no LangGraph, no LiteLLM, no Capability Registry, no capability business logic, no cloud SDK.

## B. Prerequisites (need approval — machine-level, outside the workspace)

- [ ] B1. **Install uv.** uv is not currently on this machine (uv-managed CPython 3.12.13 is present under `%APPDATA%\uv\python\`). Proposed: the official standalone installer for a pinned version, `powershell -ExecutionPolicy Bypass -c "irm https://astral.sh/uv/0.12.3/install.ps1 | iex"`, which installs `uv.exe` to `%USERPROFILE%\.local\bin`. 0.12.3 is the uv version that created the legacy project's environment. Alternative: `py -3.11 -m pip install --user uv==0.12.3`.
- [ ] B2. Network access to PyPI for dependency resolution.

## C. Environment (inside the workspace)

- [ ] C1. `packages/runtime-core/.python-version` = `3.12`.
- [ ] C2. `uv sync --python 3.12` in `packages/runtime-core` → creates `packages/runtime-core/.venv` (git-ignored) and `packages/runtime-core/uv.lock` (**committed**, for reproducibility; contains hashes, no secrets).
- [ ] C3. Commands: `uv run pytest`, `uv run mypy src`, `uv run ruff check src tests`, `uv run ruff format --check src tests`.
- [ ] C4. A root-level uv workspace spanning all packages is **deferred** (decided when `agent-harness` starts) to avoid touching other packages now.

## D. Dependencies

| Kind | Package | Constraint | Why |
|---|---|---|---|
| Build backend | `hatchling` | `>=1.25` | src-layout wheel build |
| Runtime | `pydantic` | `>=2.10,<3` | contracts; the **only** runtime dependency |
| Dev group | `pytest` | `>=8.3` | tests |
| Dev group | `pytest-asyncio` | `>=0.24` | async Protocol contract kits |
| Dev group | `mypy` | `>=1.13` | `--strict` type check |
| Dev group | `ruff` | `>=0.8` | lint + format |

Exact versions are pinned by `uv.lock`. `requires-python = ">=3.12,<3.13"`. No LangGraph, LiteLLM, boto3 or FastAPI.

## E. Conventions (enforced by tests)

- Models subclass `CoreModel`: `ConfigDict(frozen=True, extra="forbid", str_strip_whitespace=True)`.
- Enums are `StrEnum`. Datetimes are timezone-aware UTC.
- Protocols are `@runtime_checkable`; every I/O method is `async def`.
- Only `Credentials.token` may hold secret material, as `SecretStr`. It is never in `repr`, `str` or `model_dump`.
- Audit, error, quota and telemetry models are content-free: ids, enums, codes and bounded scalar attributes only.
- `CONTRACT_VERSION = "1.0.0-draft.1"`; `__version__ = "0.1.0"`.

## F. Contract interfaces

Signatures to implement. Field lists are normative for Phase 1; adding fields later is a minor contract change, while removing or renaming fields is major.

**`contracts/common.py`**
- `CoreModel`; `JsonValue` type alias (JSON-serialisable values).
- Id aliases: `TenantId`, `AgentId`, `RunId`, `SessionId`, `ReviewId`, `RequestId`. Each is a constrained non-empty `str`, 1–256 chars, no control characters.
- `utc_now() -> datetime`.

**`contracts/security.py`**
- `PrincipalType(StrEnum)`: `API_KEY`, `JWT`, `SERVICE`.
- `SubjectSource(StrEnum)`: `AUTHENTICATED`, `DELEGATED`, `NONE`.
- `DelegationMode(StrEnum)`: `DISABLED`, `ENABLED`. This is a type only; per-agent policy is pending under LD-3.
- `Subject`: `subject_id: str | None`, `source: SubjectSource`, `asserted_by: str | None`.
- `SecurityContext`: `tenant_id`, `agent_id`, `principal_id`, `principal_type`, `scopes: frozenset[str]`, `subject: Subject`, `authenticated_at: datetime`.
- Validators:
  - `source=NONE` ⇔ `subject_id is None`.
  - `DELEGATED` requires `asserted_by == principal_id` and `principal_type ∈ {API_KEY, SERVICE}`.
  - `AUTHENTICATED` is not allowed with `principal_type=API_KEY`, because an API key carries no end-user identity.

**`contracts/auth.py`**
- `Credentials`: `scheme: Literal["bearer"]`, `token: SecretStr`.
- `AgentIdentity`: `tenant_id`, `agent_id`.
- `Authenticator(Protocol)`: `async def authenticate(self, credentials: Credentials, agent: AgentIdentity) -> SecurityContext | None` — `None` on any failure.

**`contracts/requests.py`**
- `AgentRequest`: `request_id`, `session_id`, `message: str` (1..100 000 chars), `asserted_subject_id: str | None`, `metadata: dict[str, str]` (bounded).

**`contracts/responses.py`**
- `RunStatus`: `COMPLETED`, `PENDING`, `BLOCKED`, `FAILED`.
- `PendingKind`: `TOOL_APPROVAL`, `CONVERSATION_REVIEW`.
- `PendingRun`: `kind`, `review_id`, `status: ReviewStatus`.
- `Usage`: `input_tokens`, `output_tokens` (≥0), `cost_usd: float | None`, `latency_ms`.
- `ErrorInfo`: `code: ErrorCode`, `safe_message`, `retryable`.
- `AgentResponse`: `run_id`, `session_id`, `status`, `output_text: str | None`, `structured_output: JsonValue | None`, `pending: PendingRun | None`, `usage: Usage`, `error: ErrorInfo | None`.
- Validators:
  - `PENDING` ⇔ `pending` set.
  - `FAILED` ⇔ `error` set.
  - `COMPLETED` requires an output.

**`contracts/execution.py`**
- `ExecutionSettings`: `max_iterations` (1..50, default 10), `timeout_seconds` (default 30), `streaming` (bool).
- `ExecutionStatus`: `RUNNING`, `PAUSED`, `COMPLETED`, `FAILED`, `CANCELLED`.
- `ExecutionState`: `run_id`, `tenant_id`, `agent_id`, `agent_version`, `session_id`, `iteration` (≤ max), `status`, `started_at`, `updated_at`.

**`contracts/context.py`**
- `ContentTrust`: `TRUSTED_SYSTEM`, `UNTRUSTED_USER`, `UNTRUSTED_RETRIEVED`, `UNTRUSTED_TOOL`, `UNTRUSTED_HISTORY`.
- `ContextSegment`: `trust`, `content`, `source_ref: str | None`.
- `ContextRequest`: `security_context`, `request: AgentRequest`, `system_prompt_ref`, `token_budget`.
- `ModelContext`: `system: ContextSegment`, `segments: tuple[ContextSegment, ...]`, `estimated_tokens`.
- Validators: `system.trust` must be `TRUSTED_SYSTEM`; no `TRUSTED_SYSTEM` is allowed in `segments` (R65).
- `ContextProvider`: `async def build_context(self, request: ContextRequest) -> ModelContext`.

**`contracts/tools.py`**
- `ToolDefinition`: `name`, `description`, `input_schema: dict[str, JsonValue]`.
- `ToolCall`: `call_id` (required, non-empty), `tool_name`, `arguments: dict[str, JsonValue]` (a parsed JSON object, not a string).
- `ToolOutcome`: `SUCCESS`, `ERROR`, `DENIED`, `APPROVAL_REQUIRED`.
- `ToolResult`: `call_id`, `outcome`, `content: JsonValue | None`, `reason_code: str | None`, `approval_review_id: ReviewId | None`.
- Validators:
  - `DENIED` and `ERROR` require `reason_code`.
  - `APPROVAL_REQUIRED` requires `approval_review_id`.
  - `SUCCESS` forbids both.
- `validate_tool_result_pairing(calls, results) -> None`: raises if a call has no result, a result has no call, or call ids are duplicated. Order is independent.
- `ToolProvider`:
  - `async def list_tools(self, security_context) -> list[ToolDefinition]`
  - `async def execute(self, call: ToolCall, security_context) -> ToolResult`

**`contracts/guardrails.py`**
- `GuardrailStage`: `INPUT`, `OUTPUT`.
- `GuardrailAction`: `ALLOW`, `BLOCK`, `TRANSFORM`.
- `GuardrailRequest`: `security_context`, `text`. `GuardrailResponse`: `security_context`, `text`.
- `GuardrailDecision`: `stage`, `action`, `transformed_text: str | None`, `reason_code: str | None`.
- Validators: `TRANSFORM` requires `transformed_text`; `ALLOW`/`BLOCK` forbid it; `BLOCK` requires `reason_code`.
- `GuardrailProvider`: `check_input`, `check_output`.

**`contracts/hitl.py`**
- `ReviewStatus` (closed): `PENDING`, `APPROVED`, `REJECTED`, `TIMED_OUT`.
- `ReviewKind`: `TOOL_APPROVAL`, `CONVERSATION_REVIEW`.
- `HITLRequest`: `security_context`, `run_id`, `kind`, `trigger_code`, `tool_call: ToolCall | None`, `timeout_hours`.
- `PendingReview`: `review_id`, `kind`, `status=PENDING`, `requested_at`, `expires_at`.
- `ReviewDecision`: `review_id`, `status`, `decided_at: datetime | None` (required unless `PENDING`).
- `permits_execution(status) -> bool`: true only for `APPROVED`.
- `ResumeOutcome`: `RESUMED`, `STILL_PENDING`, `NOT_FOUND`, `ALREADY_PROCESSED`, `DENIED`. This is the result of a resume attempt. It is kept separate from `ReviewStatus` so the legacy `not_found` / `already_processed` responses are representable without widening the closed decision enum (LD-2).
- `ResumeResult`: `review_id`, `outcome`, `decision: ReviewDecision | None`. Validator: `RESUMED` requires an APPROVED decision.
- `HITLProvider`:
  - `request_review`
  - `async def get_decision(self, review_id, security_context) -> ReviewDecision`
  - `async def claim_resume(self, review_id, security_context) -> bool`

**`contracts/memory.py`**
- `MemoryScope`: `tenant_id`, `agent_id`, `subject_id`. The only constructor is `MemoryScope.from_security_context(ctx)`, which raises if the subject source is `NONE`. Direct construction requires a private construction token, so no public `user_id`-style field exists.
- `MemoryKind`: `SESSION`, `PERSISTENT`.
- `MemoryQuery`: `scope`, `session_id`, `kind`, `query: str | None`, `limit`.
- `MemoryWrite`: `scope`, `session_id`, `kind`, `content`, `ttl_days`.
- `MemoryItem`, `MemoryResult`.
- `MemoryProvider`: `async search(query) -> MemoryResult`, `async save(item) -> None`.

**`contracts/rag.py`**
- `RAGQuery`: `query`, `top_k` (1..50), `filters: dict[str, str]`.
- `RetrievedChunk`: `content`, `source_ref`, `score: float | None`.
- `RetrievalResult`: `chunks: tuple[RetrievedChunk, ...]`, bounded.
- `RAGProvider`: `async retrieve(query, security_context) -> RetrievalResult`.

**`contracts/quota.py`**
- `QuotaLimits`: `rpm`, `rpd`, `monthly_budget_usd` (all optional, >0).
- `QuotaOutcome`: `ALLOWED`, `RATE_LIMITED`, `BUDGET_EXCEEDED`.
- `QuotaDecision`: `outcome`, `reason_code`, `failed_open: bool`.
- Validators: `failed_open=True` only with `ALLOWED` and `reason_code="rate_limit_unavailable"`. The budget check cannot fail open (R29/R39).
- `QuotaProvider`: `async check(security_context, limits) -> QuotaDecision`, `async record_cost(security_context, cost_usd: float | None) -> None`.

**`contracts/audit.py`**
- `AuditEventType` (all 15 legacy runtime types plus `subject.delegated`):
  - `auth.failed`, `auth.tenant_mismatch`
  - `rate_limit.exceeded`, `budget.exceeded`
  - `agent.invoked`, `agent.config_integrity_failed`
  - `guardrail.input_blocked`, `guardrail.output_blocked`
  - `tool.invoked`, `tool.failed`, `tool.denied`
  - `human.approval.requested`, `human.approval.granted`, `human.approval.rejected`, `human.approval.timeout`
  - `subject.delegated`
- `AuditResult`: `success`, `error`, `denied`, `allowed`, `pending` (the legacy values).
- `AuditEvent`:
  - `event_id`, `timestamp`, `tenant_id`, `agent_id`, `event_type`, `principal_id`, `action`, `resource`, `result`, `request_id`, `source_ip: str | None`.
  - `attributes: dict[str, str | int | float | bool]`: keys must match `^[a-z][a-z0-9_]{0,63}$` and must not be in the content denylist (`prompt`, `response`, `message`, `content`, `arguments`, `payload`, `secret`, `token`, `api_key`, `password`). Maximum 32 keys; string values maximum 256 chars.
- `AuditSink`: `async write(event) -> None`.

**`contracts/state.py`**
- `Checkpoint`: `run_id`, `tenant_id`, `agent_id`, `agent_version`, `schema_version`, `created_at`, `payload_ref`. The payload is held by reference only, never inline (L9).
- `StateProvider`: `async save(checkpoint)`, `async load(run_id, security_context) -> Checkpoint`.

**`contracts/recovery.py`**
- `FailureContext`: `error_code`, `stage`, `attempt`.
- `RecoveryAction`: `RETRY`, `FALLBACK`, `ABORT`, `ESCALATE`.
- `RecoveryDecision`: `action`, `delay_ms`.
- `RecoveryProvider`: `async handle(failure, state: ExecutionState) -> RecoveryDecision`.

**`contracts/planning.py`, `contracts/evaluation.py`**
- Planning: `PlanningRequest`, `PlanStep`, `ExecutionPlan`; `PlanningProvider.plan`.
- Evaluation: `EvaluationRequest`, `EvaluationResult` (`scores: dict[str, float]`, `passed`); `EvaluationProvider.evaluate`.

**`contracts/telemetry.py`**
- `CorrelationContext`: `trace_id`, `run_id`, `agent_id`, `agent_version`, `tenant_id`, `session_id`, `runtime_version`.
- `SpanName` constants: `agent.run`, `context.build`, `memory.search`, `planning.plan`, `rag.retrieve`, `model.call`, `tool.execute`, `guardrail.check`, `recovery.handle`, `state.checkpoint`, `hitl.wait`, `evaluation.run`.
- `TelemetryProvider`: `start_span(name, attributes)`, `record_metric(name, value, attributes)`. These are synchronous, per 00 §6. Conventions only; the implementation comes in Phase 6.

**`errors/codes.py`**
- `ErrorCode`: `VALIDATION_ERROR`, `CONFIGURATION_ERROR`, `AUTHENTICATION_ERROR`, `AUTHORIZATION_ERROR`, `POLICY_BLOCKED`, `BUDGET_EXCEEDED`, `MODEL_ERROR`, `TOOL_ERROR`, `RAG_ERROR`, `MEMORY_ERROR`, `PLANNING_ERROR`, `CHECKPOINT_ERROR`, `HITL_PENDING`, `TIMEOUT`, `RATE_LIMIT`, `DEPENDENCY_UNAVAILABLE`, `INTERNAL_ERROR`.

**`errors/exceptions.py`**
- `PanasaRuntimeError(code, safe_message, retryable=False)`, plus one subclass per code (e.g. `AuthenticationError`, `BudgetExceededError`).
- `safe_message` defaults to a fixed per-code string. Causes are chained via `raise … from`; their text never enters `safe_message`.

**`errors/http_mapping.py`**
- `default_http_status(code) -> int`:

| Status | Codes |
|---|---|
| 401 | `AUTHENTICATION_ERROR` |
| 402 | `BUDGET_EXCEEDED` |
| 403 | `AUTHORIZATION_ERROR`, `POLICY_BLOCKED` |
| 422 | `VALIDATION_ERROR` |
| 429 | `RATE_LIMIT` |
| 202 | `HITL_PENDING` |
| 504 | `TIMEOUT` |
| 503 | `DEPENDENCY_UNAVAILABLE` |
| 500 | everything else |

- `ErrorInfo.from_exception(exc)` helper.

## G. Exact files

**Modify (5)**
```
packages/runtime-core/pyproject.toml
packages/runtime-core/README.md
packages/runtime-core/src/panasa_runtime_core/__init__.py
packages/runtime-core/src/panasa_runtime_core/contracts/__init__.py
packages/runtime-core/src/panasa_runtime_core/errors/__init__.py
```

**Create — source and package metadata (26)**
```
packages/runtime-core/.python-version
packages/runtime-core/CHANGELOG.md
packages/runtime-core/uv.lock                                   (generated by uv, committed)
packages/runtime-core/src/panasa_runtime_core/py.typed
packages/runtime-core/src/panasa_runtime_core/contracts/{common,security,auth,requests,responses,execution,context,tools,guardrails,hitl,memory,rag,quota,audit,state,recovery,planning,evaluation,telemetry}.py
packages/runtime-core/src/panasa_runtime_core/errors/{codes,exceptions,http_mapping}.py
```

**Create — tests (see §H)**
```
packages/runtime-core/tests/__init__.py
packages/runtime-core/tests/conftest.py                         shared SecurityContext/ToolCall factories
packages/runtime-core/tests/unit/test_*.py                      (15 files)
packages/runtime-core/tests/contract/kits.py                    reusable provider contract kits
packages/runtime-core/tests/contract/reference_fakes.py         in-memory reference providers (test-only)
packages/runtime-core/tests/contract/test_kits_against_reference.py
packages/runtime-core/tests/regression/test_ld1_tool_call_pairing.py
packages/runtime-core/tests/regression/test_ld2_review_status.py
packages/runtime-core/tests/regression/test_ld3_identity_and_memory_scope.py
packages/runtime-core/tests/legacy_parity/test_response_states.py
packages/runtime-core/tests/legacy_parity/test_error_http_mapping.py
packages/runtime-core/tests/legacy_parity/test_audit_event_types.py
packages/runtime-core/tests/security/test_import_boundary.py
packages/runtime-core/tests/security/test_no_secret_leakage.py
```

**Docs (after implementation)**
```
docs/architecture/FEATURE_PRESERVATION_MATRIX.md   owner/status for rows covered by contracts
packages/runtime-core/CHANGELOG.md                 0.1.0 / contract 1.0.0-draft.1
```

**Explicitly untouched:** `src/panasa_runtime_core/{config,framework,health,model,registry,telemetry}/` (remain empty), all other packages, `runtime/`, `control-plane/`, `frontend/`, `legacy-reference/`, `docs/legacy/`.

## H. Test cases

### H1. Unit (`tests/unit/`)

| File | Cases |
|---|---|
| `test_common.py` | id rejects empty / >256 chars / control chars; `utc_now` is tz-aware; `CoreModel` frozen and `extra="forbid"` |
| `test_security.py` | valid AUTHENTICATED (JWT); valid DELEGATED (API key, `asserted_by == principal_id`); DELEGATED with JWT principal rejected; DELEGATED with mismatched `asserted_by` rejected; AUTHENTICATED with API_KEY rejected; NONE with a subject_id rejected; scopes immutable |
| `test_auth.py` | `Credentials` repr/str/dump never contain token; `Authenticator` runtime-checkable |
| `test_requests.py` | message length bounds; metadata bounded; unknown field rejected |
| `test_responses.py` | PENDING without `pending` rejected; FAILED without `error` rejected; COMPLETED without output rejected; `cost_usd=None` allowed; negative tokens rejected |
| `test_execution.py` | `max_iterations` bounds; `iteration > max_iterations` rejected |
| `test_context.py` | system segment must be TRUSTED_SYSTEM; TRUSTED_SYSTEM in segments rejected; untrusted kinds accepted in segments |
| `test_tools.py` | outcome/field rules (DENIED, ERROR, APPROVAL_REQUIRED, SUCCESS); arguments must be an object (string rejected) |
| `test_guardrails.py` | TRANSFORM requires text; ALLOW/BLOCK forbid text; BLOCK requires reason |
| `test_hitl.py` | `decided_at` required unless PENDING; `PendingReview.status` fixed to PENDING |
| `test_memory.py` | `from_security_context` builds the scope; NONE subject raises; `MemoryQuery` limit bounds |
| `test_rag.py` | `top_k` bounds; result size bounded |
| `test_quota.py` | `failed_open` only with ALLOWED + rate_limit_unavailable; BUDGET_EXCEEDED with `failed_open` rejected; `record_cost(None)` accepted by reference fake |
| `test_audit.py` | attribute key pattern; denylisted keys rejected; >32 keys rejected; long values rejected; nested values rejected |
| `test_errors.py` | every `ErrorCode` has an exception subclass, a default safe message and an HTTP status; safe_message never includes cause text; `ErrorInfo.from_exception` |

### H2. Contract kits (`tests/contract/`)

Reusable kits that capability packages will import later. Phase 1 runs them against in-memory reference fakes (test-only code, not shipped).

- `ProtocolShapeKit`: every Protocol method exists, is async (except telemetry), and the signature matches.
- `HITLProviderKit`:
  - `claim_resume` returns True once, then False for the same review.
  - Concurrent claims (asyncio.gather, 20 tasks) give exactly one True.
  - Unknown review → PENDING is never returned as APPROVED.
- `MemoryProviderKit`: data saved under scope A is not returned for:
  - a different tenant;
  - a different agent;
  - a different subject;
  - a different kind.
- `ToolProviderKit`:
  - `execute` returns a result with the same `call_id`.
  - Unknown tool → `DENIED` or `ERROR` with reason, never an exception leaking content.
- `QuotaProviderKit`: budget exhaustion → `BUDGET_EXCEEDED` with `failed_open=False`.

### H3. Dedicated security / regression tests (`tests/regression/`)

**LD-1 — `test_ld1_tool_call_pairing.py`**
1. `ToolCall` without `call_id` → ValidationError.
2. `ToolCall` with empty `call_id` → ValidationError.
3. `ToolResult` without `call_id` → ValidationError.
4. `ToolCall.arguments` given as a JSON string (legacy shape) → ValidationError.
5. Pairing: 1 call/1 result passes; 3 calls/3 results shuffled passes.
6. Pairing: missing result raises; extra result raises; duplicate call ids raise; result for unknown call_id raises.
7. `ToolResult.content` round-trips through `json.dumps`, so it is JSON, not a Python `str()` repr.

Carried forward as mandatory, not in Phase 1: Phase 5 adapter test that 1 and N tool calls produce provider-valid assistant/tool messages with matching ids for Bedrock and OpenAI shapes.

**LD-2 — `test_ld2_review_status.py`**
1. Parsing `"cancelled"`, `"escalated"`, `"approve"`, `"APPROVED "`, `""` and `None` → ValidationError (closed enum; parametrised).
2. `permits_execution` is True only for APPROVED; False for PENDING, REJECTED and TIMED_OUT (parametrised).
3. `PendingRun.status` accepts only `ReviewStatus` values.
3a. `ResumeResult(outcome=RESUMED)` with a REJECTED, TIMED_OUT, PENDING or missing decision → ValidationError.
4. `HITLProviderKit` single-use claim and concurrent claim cases (from H2), invoked here explicitly as the LD-2 idempotency guarantee.

Carried forward: Harness test that a non-APPROVED decision never invokes `ToolProvider.execute`, and a second resume never re-executes.

**LD-3 — `test_ld3_identity_and_memory_scope.py`**
1. `MemoryQuery`/`MemoryWrite` expose no `user_id`/`subject_id` input field; passing one → ValidationError.
2. `MemoryScope` cannot be constructed directly from strings (raises); it can only be built via `from_security_context`.
3. `from_security_context` with a NONE subject raises.
4. A DELEGATED subject requires an API_KEY/SERVICE principal and `asserted_by`.
5. AUTHENTICATED with API_KEY is rejected, so an API key cannot claim end-user identity.
6. `MemoryProviderKit` cross-tenant, cross-agent and cross-subject isolation (from H2), invoked here explicitly.
7. `subject.delegated` exists in `AuditEventType`, and an `AuditEvent` with a raw `user_id` attribute key is rejected (the key is denylisted; a hash attribute such as `subject_hash` is accepted).

Carried forward: runtime test that a JWT caller with a mismatching body `user_id` gets 403, and a delegation-DISABLED agent rejects body `user_id` (once LD-3 policy is approved).

### H4. Legacy parity (`tests/legacy_parity/`)

- `test_response_states.py`: each legacy `ChatResponse` state is representable by `AgentResponse`, using fixtures copied as literal dicts from legacy `main.py`/`orchestrator.py` behaviour, not imported. States: 200 normal; 202 tool approval; conversation pause; guardrail block text. Legacy resume `approval_status` values `pending/not_found/approved/rejected/timeout/already_processed` map one-to-one onto `ResumeOutcome`/`ReviewStatus`; the explicit mapping table lives in the test.
- `test_error_http_mapping.py`: legacy 401/402/403 (tenant mismatch, tool denied)/429/500 equal `default_http_status` for the corresponding codes.
- `test_audit_event_types.py`: the 15 legacy event-type strings are each present in `AuditEventType` with identical spelling.

### H5. Security (`tests/security/`)

- `test_import_boundary.py`: in a fresh subprocess, `import panasa_runtime_core` (all submodules) leaves `langgraph`, `litellm`, `boto3`, `botocore`, `fastapi`, `starlette` and `redis` absent from `sys.modules`.
- `test_no_secret_leakage.py`:
  - Walk every model; no field name matches the secret denylist except `Credentials.token`.
  - `SecretStr` is never exposed by `model_dump(mode="json")`.
  - Exception `str()` never includes a provided secret.

## I. Acceptance criteria

- [ ] I1. `uv run pytest` passes on CPython 3.12 (all §H tests), with 0 skipped tests except explicitly marked carried-forward placeholders (none planned).
- [ ] I2. `uv run mypy --strict src` clean; `uv run ruff check` and `ruff format --check` clean.
- [ ] I3. LD-1, LD-2 and LD-3 each have their dedicated regression file and pass.
- [ ] I4. Legacy parity tests pass: every legacy response state, HTTP status and audit event type is represented.
- [ ] I5. Import boundary: pydantic is the only runtime dependency (`uv tree --no-dev` shows only pydantic and its own deps).
- [ ] I6. `git diff --name-only main...p0/phase1-core-contracts` lists only paths under `packages/runtime-core/` plus `docs/architecture/FEATURE_PRESERVATION_MATRIX.md`.
- [ ] I7. No `.venv`, `.env*`, caches or credentials tracked; secret-pattern scan of the branch is clean; `uv.lock` committed.
- [ ] I8. D2, D3, D4 and the LD-3 delegation default remain open in `DECISIONS_AND_CONFLICTS.md`. No `AgentDefinition`, role enum, loader or legacy mapping exists in code.
- [ ] I9. Branch `p0/phase1-core-contracts` is pushed nowhere and not merged; it is presented for review with a test report.

## J. Carried forward (recorded, not Phase 1)

| Item | Phase | Source |
|---|---|---|
| Provider-valid tool message formatting tests (LD-1) | 5 (LiteLLM adapter) | `DECISIONS_AND_CONFLICTS.md` LD-1 |
| Harness never executes on non-APPROVED; single resume (LD-2) | P1 Harness | LD-2 |
| Runtime body `user_id` rules per delegation mode (LD-3) | Runtime/walking skeleton, after LD-3 policy approval | LD-3 |
| Legacy memory key migration | Memory module | LD-3 migration step 5 |
| Configuration-mapping regression scenarios R-MAP-01..13 (incl. LF-1) | 3 | `D4_CONFIG_FIELD_MAPPING.md` §3 |
| Capability Registry, NoOp providers | 2 | 00 §7, §18 |
| `AgentDefinition`, roles, loader, hash verification | 3 (after D2/D3/D4) | 00 §8 |
