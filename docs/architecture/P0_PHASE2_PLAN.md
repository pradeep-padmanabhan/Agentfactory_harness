# P0 Phase 2 — Capability Registry + Basic Telemetry: implementation plan

> Status: **PLAN rev. 2 — awaiting approval. Not implemented.**
> Date: 2026-10-08
> Package: `packages/runtime-core` → `panasa_runtime_core.registry`, `panasa_runtime_core.telemetry`
> Baseline: Phase 1.1 hardened contracts (`p0/phase1.1-contract-hardening`, contract `1.0.0-draft.2`).
> Approved: Q1–Q6 (with conditions), BasicTelemetryProvider on standard-library logging.
> Open and untouched: D2, D3, D4, LD-3 delegation default, all deferred tests (DT-01..DT-18).
> No `AgentDefinition` in Phase 2: requirements are supplied explicitly; deriving them from an
> Agent Definition is Phase 3.

## 1. Scope

**In scope**

1. Capability Registry:
   - registration with Protocol-conformance and exact draft-version checks;
   - optional allowlisted discovery (off by default);
   - resolution against explicit requirements and environment;
   - start/stop/health lifecycle;
   - fail-safe NoOp/development providers.
2. `BasicTelemetryProvider`:
   - minimal, standard-library `logging`;
   - always bound when no full telemetry provider is registered;
   - replaceable through the Registry;
   - records execution ids, timing and errors, never content.

**Out of scope**
- Agent Definition parsing and per-agent policy (Phase 3).
- Provider configuration, credentials and endpoints.
- `/ready` endpoint (Phase 6).
- Full observability: OpenTelemetry, Langfuse, exporters, metrics backends. These stay in the separate Observability module.
- LangGraph, LiteLLM, any cloud SDK, any concrete capability logic.

## 2. Registry design

### 2.1 Capabilities (approved Q1)

| `CapabilityName` | Protocol | Security-critical |
|---|---|---|
| `context` | `ContextProvider` | |
| `memory` | `MemoryProvider` | |
| `planning` | `PlanningProvider` | |
| `tools` | `ToolProvider` | |
| `rag` | `RAGProvider` | |
| `guardrails` | `GuardrailProvider` | ✓ |
| `recovery` | `RecoveryProvider` | |
| `state` | `StateProvider` | |
| `hitl` | `HITLProvider` | ✓ |
| `evaluation` | `EvaluationProvider` | |
| `telemetry` | `TelemetryProvider` | |
| `authentication` | `Authenticator` | ✓ |
| `quota` | `QuotaProvider` | ✓ |
| `audit` | `AuditSink` | ✓ |

`CAPABILITY_PROTOCOLS` and `SECURITY_CRITICAL` are fixed, read-only tables.

### 2.2 Registration

- `ProviderDescriptor` (CoreModel):
  - `capability`, `provider_id`, `provider_version`
  - `contract_version`
  - `production_ready: bool`
  - `origin`: `REGISTERED | DISCOVERED | BUILTIN`
  - `description`
- `register(descriptor, provider)` checks, in order:
  1. **Conformance:** the Protocol shape matches (methods, async-ness, parameter names). This uses `registry/conformance.py`, which becomes production code; the test kits delegate to it.
  2. **Version:** `descriptor.contract_version` must equal `panasa_runtime_core.CONTRACT_VERSION` exactly while the contract is a draft (approved Q3).
  3. **Uniqueness:** one provider per capability (approved Q5). The single exception is the **built-in basic telemetry default**, which an explicit telemetry registration replaces (§3.4). A second explicit telemetry registration is a duplicate.
  4. **Not frozen:** registration after `freeze()`/`start()` raises `RegistryFrozenError`.
- Providers are registered as instances. The Registry never sees configuration, credentials or secrets.

### 2.3 Discovery (approved Q2: allowlisted, disabled by default)

- `discover(allowlist)` uses entry-point group `panasa.capabilities`. It is never called implicitly.
- An entry point is imported **only if** its distribution name and exact version are on the allowlist. Others are reported, never imported.
- A loaded entry point must return `(ProviderDescriptor, provider)` with `origin=DISCOVERED`, and goes through `register()`.

### 2.4 Version compatibility

- In-house parser for the SemVer subset `MAJOR.MINOR.PATCH[-pre]`, with no new dependency.
- **Draft (pre-release):** exact match required.
- **Released contracts:** same major, and provider minor ≤ core minor.
- Tests compare against the `CONTRACT_VERSION` constant, never a literal, so the next contract bump cannot silently pass.

### 2.5 Resolution

- Inputs:
  - `CapabilityRequirements`: per-capability `RequirementLevel` = `REQUIRED | OPTIONAL | DISABLED`, plus an optional pinned `provider_id`.
  - `RuntimeEnvironment` = `PRODUCTION | DEVELOPMENT | TEST`.

| Requirement | Provider state | Environment | Result |
|---|---|---|---|
| REQUIRED | production-ready | any | bound |
| REQUIRED | non-production (NoOp/dev) | DEVELOPMENT/TEST | bound, reported `degraded` |
| REQUIRED | non-production | PRODUCTION | **error** |
| REQUIRED | missing | any | **error** |
| OPTIONAL | registered | any | bound; non-production not allowed for security-critical in PRODUCTION |
| OPTIONAL | missing, non-security-critical | any | built-in NoOp, reported `noop` (telemetry: BasicTelemetry, reported `basic`) |
| OPTIONAL | missing, security-critical | PRODUCTION | **error** (never silently NoOp) |
| OPTIONAL | missing, security-critical | DEVELOPMENT/TEST | **error** (no NoOp exists for these) |
| DISABLED | — | any | not bound; `disabled`; access raises `CapabilityDisabledError`. **Telemetry cannot be DISABLED** (§3.1) |
| any | pinned `provider_id` ≠ registered | any | **error** |

- **Security rule (approved Q1 condition):** a security-critical capability that is REQUIRED or OPTIONAL **never** resolves to a NoOp or non-production provider in PRODUCTION. No NoOp exists for authentication, guardrails, quota or audit in any environment. Turning one off is only possible as an explicit, reported `DISABLED`; whether an agent may do so is a Phase 3 policy question.
- **Output:**
  - `ResolvedCapabilities`: a plain immutable object, **not** a CoreModel because it holds provider instances. It has typed read-only accessors returning Protocol types only.
  - `ResolutionReport` (CoreModel): content-free, one entry per capability with status `bound/degraded/noop/basic/disabled`, `provider_id`, `provider_version` and `production_ready`.
- All resolution errors are collected and raised together as one `CapabilityResolutionError`.

### 2.6 Lifecycle

- Optional `LifecycleAware` Protocol: `async start()`, `async stop()`, `async health() -> ProviderHealth`.
- `start(timeout_seconds)`:
  - Starts providers sequentially in a fixed order: **telemetry first** (so lifecycle errors are always logged), then security-critical, then the rest.
  - Each start has a per-provider timeout.
  - If a REQUIRED provider fails, already-started providers are stopped in reverse order and `ProviderLifecycleError` is raised.
  - If an OPTIONAL provider fails, it is marked `UNAVAILABLE` and the start continues.
- `stop()`:
  - Runs in reverse order, is idempotent, and has a timeout per provider.
  - Every provider is attempted; errors are collected and raised together.
  - Telemetry is stopped last.
- `health()` aggregates `ProviderHealth` (`OK | DEGRADED | UNAVAILABLE`, `reason_code`).
- `start()` freezes the registry, and a registry can only be started once.
- Every lifecycle step is wrapped in a telemetry span (`registry.start`, `provider.start`, `provider.stop`), so failures are logged even with only basic telemetry.

### 2.7 NoOp / development providers

All are `production_ready=False` and fail safe:

| Provider | Behaviour |
|---|---|
| NoOpMemoryProvider | search → empty; save → no-op |
| NoOpPlanningProvider | empty plan |
| NoOpRAGProvider | empty result |
| NoOpToolProvider | `list_tools` → []; `execute` → `DENIED`, `no_tool_provider` |
| NoOpHITLProvider | `request_review` raises `ConfigurationError` (fails closed); `get_decision` raises; `claim_resume` → False |
| NoOpEvaluationProvider | `passed=False`, `failed_metrics=("not_evaluated",)` (never a false pass) |
| NoOpRecoveryProvider | `ABORT` |
| InMemoryStateProvider | development/test only; refuses other tenants/agents |

`NoOpTelemetryProvider` is **removed** from rev. 1. BasicTelemetryProvider replaces it (§3). There are deliberately no NoOps for authentication, guardrails, quota or audit.

### 2.8 Errors

These map onto **existing** `ErrorCode`s, so there is no error-contract change.

| Exception | Base / code |
|---|---|
| `CapabilityRegistrationError`, `RegistryFrozenError`, `IncompatibleProviderError`, `CapabilityResolutionError`, `CapabilityDisabledError` | `ConfigurationError` / `CONFIGURATION_ERROR` |
| `ProviderLifecycleError` | `DependencyUnavailableError` / `DEPENDENCY_UNAVAILABLE` |

Messages carry only capability names, provider ids and versions. Underlying causes are chained, never echoed.

### 2.9 Security boundaries

1. No configuration, credentials or secrets in the Registry; no provider internals logged.
2. Closed to registration after `freeze()`/`start()`.
3. Discovery imports allowlisted distributions only; it is off by default.
4. Security-critical capabilities never silently use NoOp or non-production providers in PRODUCTION.
5. Providers never receive the Registry or `ResolvedCapabilities`; only the Harness holds them.
6. **The Registry never constructs a `SecurityContext` and never calls Protocol methods that take one.** It only calls lifecycle methods (`start`/`stop`/`health`). This is the Registry's share of DT-17, enforced by a static test.
7. Import boundary: only `contracts`, `errors`, pydantic and the standard library.

## 3. BasicTelemetryProvider (approved)

### 3.1 Rules (from the Phase 1.1 approval)

| # | Rule | How it is met |
|---|---|---|
| 1 | Always available when no full provider is configured | Registry binds it as the built-in telemetry default; telemetry cannot be DISABLED |
| 2 | Records execution ids, timing and errors | Correlation ids from span attributes; `duration_ms` via `time.perf_counter`; exceptions on span exit (§3.3) |
| 3 | Never logs prompts, customer content, credentials or sensitive data | Attribute **allowlist** plus value-shape validation (§3.2); exception *messages* are never logged |
| 4 | No AWS, LangGraph, LiteLLM or OpenTelemetry dependencies | Standard library only (`logging`, `json`, `time`, `contextlib`); import-boundary test extended to `opentelemetry` |
| 5 | Full observability stays a separate module | Basic provider implements only the existing `TelemetryProvider` Protocol; no exporters, no OTel |
| 6 | Registry supports replacement with a real provider | Built-in default replaced by explicit telemetry registration before freeze (§3.4) |
| 7 | Tests for redaction, error logging, replacement | §5 |
| 8 | Deferred tests stay open | DT-01..DT-18 unchanged; Phase 2 only partially addresses DT-16 (registry half), still OPEN until runtime integration |

### 3.2 Redaction: allowlist, not denylist

A denylist cannot catch content smuggled under an innocent key (e.g. `note="<customer text>"`). The basic provider therefore logs only the following.

- **Allowed attribute keys:**
  - correlation: `trace_id`, `run_id`, `agent_id`, `agent_version`, `tenant_id`, `session_id`, `runtime_version`, `request_id`
  - operational: `capability`, `provider_id`, `provider_version`, `tool_name`, `model_id`, `model_provider`, `iteration`, `attempt`, `outcome`, `status`, `reason_code`, `error_code`, `latency_ms`, `input_tokens`, `output_tokens`, `total_tokens`, `cost_usd`
- **Allowed values:**
  - bool, int and finite float;
  - strings only if they match a safe token shape `^[A-Za-z0-9][A-Za-z0-9_.:@/+-]{0,255}$`, with no spaces and no free text.
- **Redaction:** any other key or value is dropped and counted (`redacted_attributes=N`). A dropped value is never echoed, even partially.
- **Span names and metric names** must match `^[a-z][a-z0-9_.]{0,63}$`; otherwise they are logged as `redacted`.
- The allowlist is a module constant. Extending it is a reviewed code change.

### 3.3 Error recording (no contract change)

The existing `TelemetryProvider` Protocol has no `record_error` method. Errors are recorded when a span exits with an exception:

- logged at ERROR level as `{"event": "span.error", "span": ..., "error_type": <class name>, "error_code": <ErrorCode if PanasaRuntimeError>, "duration_ms": ..., <allowed attrs>}`;
- the exception **message, args and traceback text are never logged**;
- the exception is always re-raised, because telemetry never swallows errors.

Failures inside telemetry itself (e.g. a broken log handler) are swallowed, so telemetry never breaks agent execution.

### 3.4 Logging format and replacement

- Logger `panasa.runtime.telemetry` (name configurable via the constructor). Each record's message is one JSON object, e.g. `{"event": "span.end", "span": "agent.run", "duration_ms": 412, "status": "ok", ...}`.
- Levels: `span.start` DEBUG, `span.end` INFO, `span.error` ERROR, `metric` DEBUG.
- The provider attaches no handlers (standard library best practice). The runtime decides where logs go, e.g. stdout into customer CloudWatch.
- **Replacement:** at construction the Registry pre-binds `BasicTelemetryProvider` with `origin=BUILTIN` and `production_ready=True`. An explicit `register(telemetry descriptor, provider)` before freeze replaces it, and the report shows `bound` instead of `basic`. After freeze, replacement is rejected like any other registration.

## 4. Conflict review against the hardened Phase 1.1 contracts

| ID | Potential conflict | Resolution in this plan |
|---|---|---|
| C-1 | `ResolvedCapabilities` holds provider instances; CoreModel validation and deep-freeze do not fit arbitrary objects | Plain immutable class (`__slots__`, no setters), not a CoreModel (§2.5) |
| C-2 | New Registry models with dict/list fields must follow F-3 (frozen containers) | Use the `Frozen` annotation. **Add a structural test** walking every `CoreModel` in `panasa_runtime_core` (contracts *and* registry) that asserts every dict/list field is frozen, replacing the field-by-field list in Phase 1.1's F-3 test |
| C-3 | DT-17: only authentication may call `SecurityContext.issue`; several Protocol methods need a `SecurityContext` | The Registry calls only lifecycle methods and never issues or accepts a context. Static test (§5) |
| C-4 | Draft versions must match exactly; Phase 1.1 bumped to `1.0.0-draft.2` | Version checks compare against `CONTRACT_VERSION`; built-ins declare it; tests never hard-code the literal |
| C-5 | NoOp/dev providers must satisfy the hardened HITL and State contracts (F-6, F-7) | NoOp HITL passes `unknown_never_approved` and cross-tenant kits (it never creates or approves reviews); InMemoryState passes `check_state_cross_tenant_refused`. `check_hitl_binds_tool_call` is not applicable to NoOp HITL (no reviews exist), which is documented in its test |
| C-6 | `model_copy`/`__copy__` return the same object; `model_construct` is disabled | Registry code uses validated construction only; descriptors are immutable values |
| C-7 | Error logging needs an error hook the Protocol lacks | Record errors on span exit (§3.3); no contract change |
| C-8 | F-5: SecurityContext/MemoryScope never serialized | Telemetry never logs these objects; only allowlisted scalar attributes |
| C-9 | Behavioural contract kits live under `tests/` and are not shipped | Phase 2 moves only the shape-conformance check into `src`. Publishing the behavioural kits to capability teams remains open (R-3) |

No conflict requires a contract change. Contract version stays `1.0.0-draft.2`; package version becomes `0.2.0`.

## 5. Tests

| File | Cases |
|---|---|
| `tests/unit/registry/test_capabilities.py` | 14 capabilities ↔ 14 Protocols one-to-one; security-critical set; tables read-only |
| `tests/unit/registry/test_versioning.py` | parse valid/invalid; draft exact-match; released same-major/minor rule; comparisons use `CONTRACT_VERSION` |
| `tests/unit/registry/test_conformance.py` | missing method; sync-for-async; wrong parameter names; non-callable attribute; extra methods allowed |
| `tests/unit/registry/test_registration.py` | valid; duplicate; wrong Protocol; incompatible version; after freeze; after start |
| `tests/unit/registry/test_resolution.py` | every row of the §2.5 matrix; pinned provider id; collected errors; DISABLED access raises; telemetry cannot be DISABLED; report contents |
| `tests/unit/registry/test_lifecycle.py` | telemetry-first start order; reverse stop; REQUIRED failure rollback; OPTIONAL failure continues; start/stop timeouts; idempotent stop; collected stop errors; health aggregation; single start; lifecycle failure logged via telemetry span |
| `tests/unit/registry/test_discovery.py` | disabled unless called; allowlisted loaded; non-allowlisted not imported, only reported; version mismatch rejected; broken entry point → registration error (fake entry-point source) |
| `tests/unit/registry/test_telemetry_default.py` | **replacement:** default is BasicTelemetry (`basic`); explicit registration replaces it (`bound`); second explicit registration is a duplicate; replacement after freeze rejected; replaced provider receives the lifecycle spans |
| `tests/unit/telemetry/test_basic_provider.py` | **execution ids and timing:** correlation ids and `duration_ms` present on `span.end`; levels per §3.4; metric records; no handlers attached; telemetry failure (broken handler) never raises; implements the `TelemetryProvider` shape |
| `tests/unit/telemetry/test_basic_error_logging.py` | **error logging:** span exiting with an exception logs `span.error` with `error_type` and `error_code`; exception re-raised unchanged; message, args and traceback text never logged (seeded with a secret-like message); `PanasaRuntimeError` codes recorded |
| `tests/unit/telemetry/test_redaction.py` | **redaction:** non-allowlisted keys dropped and counted; free-text values under allowlisted keys dropped; prompt/credential/email/PII-shaped values never appear; nested and non-scalar values dropped; NaN/inf dropped; bad span/metric names → `redacted`; output is valid JSON |
| `tests/contract/test_noop_providers.py` | NoOps and BasicTelemetry pass the shape check; NoOp tools pass the unknown-tool kit; NoOp HITL passes unknown-never-approved and cross-tenant kits; NoOp evaluation never passes; InMemoryState passes the cross-tenant kit |
| `tests/security/test_registry_boundaries.py` | NoOp never satisfies a security-critical capability in PRODUCTION; no NoOp exists for authentication/guardrails/quota/audit; no registration after freeze; `ResolvedCapabilities` immutable and Protocol-typed; error messages carry no provider internals; **static check: `registry/` and `telemetry/` never reference `SecurityContext.issue`** |
| `tests/security/test_frozen_containers.py` | **(C-2)** every dict/list field on every `CoreModel` in the package is frozen |
| `tests/security/test_import_boundary.py` (modify) | add `opentelemetry` to the forbidden list; assert `registry` and `telemetry` modules load nothing forbidden |
| `tests/contract/kits.py` (modify) | `assert_protocol_shape` delegates to `registry.conformance` |

Target: all 414 existing tests stay green, plus the new tests. `mypy --strict` and ruff clean.

## 6. Exact files

**Create, source (12)**
```
packages/runtime-core/src/panasa_runtime_core/registry/
    capabilities.py  descriptors.py  versioning.py  conformance.py  lifecycle.py
    resolution.py    capability_registry.py  noop.py  discovery.py  errors.py
packages/runtime-core/src/panasa_runtime_core/telemetry/
    basic.py         redaction.py
```
(`registry/__init__.py` and `telemetry/__init__.py` already exist and are modified below.)

**Create, tests (16)**
```
packages/runtime-core/tests/unit/registry/__init__.py
packages/runtime-core/tests/unit/registry/test_capabilities.py
packages/runtime-core/tests/unit/registry/test_versioning.py
packages/runtime-core/tests/unit/registry/test_conformance.py
packages/runtime-core/tests/unit/registry/test_registration.py
packages/runtime-core/tests/unit/registry/test_resolution.py
packages/runtime-core/tests/unit/registry/test_lifecycle.py
packages/runtime-core/tests/unit/registry/test_discovery.py
packages/runtime-core/tests/unit/registry/test_telemetry_default.py
packages/runtime-core/tests/unit/telemetry/__init__.py
packages/runtime-core/tests/unit/telemetry/test_basic_provider.py
packages/runtime-core/tests/unit/telemetry/test_basic_error_logging.py
packages/runtime-core/tests/unit/telemetry/test_redaction.py
packages/runtime-core/tests/contract/test_noop_providers.py
packages/runtime-core/tests/security/test_registry_boundaries.py
packages/runtime-core/tests/security/test_frozen_containers.py
```

**Modify**
```
packages/runtime-core/src/panasa_runtime_core/registry/__init__.py    public exports
packages/runtime-core/src/panasa_runtime_core/telemetry/__init__.py   public exports
packages/runtime-core/tests/contract/kits.py                          reuse registry.conformance
packages/runtime-core/tests/security/test_import_boundary.py          + opentelemetry; explicit registry/telemetry check
packages/runtime-core/tests/regression/test_f3_deep_immutability.py   keep; generic check moves to test_frozen_containers.py
packages/runtime-core/pyproject.toml, CHANGELOG.md, README.md         0.2.0
docs/architecture/DEFERRED_TEST_REGISTER.md                           DT-16 note: registry half covered, still OPEN
```

**Untouched:** `contracts/` and `errors/` (no contract change); `config/`, `framework/`, `model/`, `health/` scaffolds; all other packages; `runtime/`, `control-plane/`, `frontend/`, `legacy-reference/`, `docs/legacy/`; the original legacy project.

**Dependencies:** none added (standard library only).

## 7. Acceptance criteria

1. All tests pass (414 existing + new); `mypy --strict` and ruff clean.
2. Every §2.5 resolution row and every §3.1 rule has at least one test.
3. Security-critical capabilities never resolve to NoOp or non-production providers in PRODUCTION; telemetry is always bound (basic or real).
4. Redaction tests prove that no prompt, customer content, credential or PII-shaped value is logged, and that exception messages are never logged.
5. The import boundary holds: no AWS, LangGraph, LiteLLM or OpenTelemetry. `uv tree --no-dev` still shows only pydantic.
6. Static check: `registry/` and `telemetry/` never call `SecurityContext.issue`.
7. Contract version unchanged (`1.0.0-draft.2`).
8. Branch `p0/phase2-capability-registry` from `p0/phase1.1-contract-hardening`. Diff limited to the files in §6. Not pushed or merged.
9. D2, D3, D4 open; DT-01..DT-18 remain OPEN/BLOCKED.

## 8. Remaining decisions

| ID | Decision | Recommendation |
|---|---|---|
| R-1 | Telemetry redaction model | **Allowlist** of keys plus safe-token string values (§3.2), rather than a denylist |
| R-2 | Basic telemetry log levels and logger name | `span.start`/`metric` DEBUG, `span.end` INFO, `span.error` ERROR; logger `panasa.runtime.telemetry`; no handlers attached by the library |
| R-3 | When to publish the behavioural contract kits for capability teams | Before the first capability package starts (not in Phase 2), as a test-support module or package |
| R-4 | Should `tenant_id`/`session_id` appear in basic telemetry logs | Yes. They are operational correlation ids inside the customer environment (R46 allows them). Confirm, given logs may be routed to customer backends |
