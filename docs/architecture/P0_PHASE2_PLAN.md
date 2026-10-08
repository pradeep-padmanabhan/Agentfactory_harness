# P0 Phase 2 — Capability Registry: implementation plan

> Status: **PLAN — awaiting approval. Not implemented.**
> Date: 2026-10-08
> Package: `packages/runtime-core` → `panasa_runtime_core.registry`
> Prerequisite: Phase 1.1 contract hardening (`P0_PHASE1_REVIEW.md` §3), if approved.
> Open and untouched: D2, D3, D4, LD-3 delegation default. No `AgentDefinition` in Phase 2:
> requirements are supplied explicitly; deriving them from an Agent Definition is Phase 3.

## 1. Purpose and scope

The Registry lets the Harness obtain capability providers **only through Core Protocols**, never by importing concrete modules (00 §7). It covers:

- registration;
- optional allowlisted discovery;
- Protocol-conformance and version checks;
- resolution against explicit requirements;
- NoOp/development providers;
- start/stop/health lifecycle.

Not in scope: Agent Definition parsing, configuration of individual providers (credentials, endpoints), the `/ready` endpoint (Phase 6), LangGraph/LiteLLM, and any concrete capability logic.

## 2. Design

### 2.1 Capabilities

`CapabilityName` (StrEnum) covers the 10 capabilities in 00 §7 plus the four from D6:

| Capability | Protocol |
|---|---|
| `context` | `ContextProvider` |
| `memory` | `MemoryProvider` |
| `planning` | `PlanningProvider` |
| `tools` | `ToolProvider` |
| `rag` | `RAGProvider` |
| `guardrails` | `GuardrailProvider` |
| `recovery` | `RecoveryProvider` |
| `state` | `StateProvider` |
| `hitl` | `HITLProvider` |
| `evaluation` | `EvaluationProvider` |
| `telemetry` | `TelemetryProvider` |
| `authentication` | `Authenticator` |
| `quota` | `QuotaProvider` |
| `audit` | `AuditSink` |

- `CAPABILITY_PROTOCOLS: Mapping[CapabilityName, type]` is a fixed, read-only table.
- `SECURITY_CRITICAL = {authentication, guardrails, quota, audit, hitl}` (**Q1**).

### 2.2 Registration

- `ProviderDescriptor` (CoreModel):
  - `capability`, `provider_id` (Identifier), `provider_version` (VersionLabel)
  - `contract_version` (the Core contract version the provider was built against)
  - `production_ready: bool`
  - `description`
- `CapabilityRegistry.register(descriptor, provider)`:
  1. **Conformance:** `provider` must satisfy the Protocol shape (methods present, async-ness, parameter names). The check lives in `registry/conformance.py`, which becomes production code; the test kits import it.
  2. **Version:** `descriptor.contract_version` must be compatible with Core's (§2.4).
  3. **Uniqueness:** one provider per capability per registry (**Q5**). A duplicate raises `CapabilityRegistrationError`.
  4. **Frozen:** registration after `freeze()` or `start()` raises `RegistryFrozenError`.
- Providers are registered as **instances**. Provider configuration (credentials, endpoints) is created by the runtime bootstrap from the deployment configuration, outside the Registry. The Registry never sees configuration or secrets.

### 2.3 Discovery (optional, allowlisted)

- `discover(allowlist)` loads entry points in group `panasa.capabilities`.
- An entry point is loaded **only if** its distribution name and version appear in an explicit allowlist. The allowlist is passed in, sourced in the future from `runtime/capability-lock.yaml`.
- Entry points that are not allowlisted are **not imported**, only reported. A loaded entry point must return `(ProviderDescriptor, provider)` and go through `register()`.
- Discovery is off unless called (**Q2**). Explicit registration is the default path.

### 2.4 Version compatibility

- `ContractVersion` is parsed with an in-house SemVer subset (`MAJOR.MINOR.PATCH[-prerelease]`), with no new dependency.
- **Released contracts:** compatible iff `provider.major == core.major` and `provider.minor <= core.minor`, so a provider never relies on Core features newer than the runtime has.
- **Pre-release (draft) contracts:** an exact match is required (**Q3**).
- Incompatible → `IncompatibleProviderError`, with both versions in the error, never content.

### 2.5 Resolution

- Inputs:
  - `CapabilityRequirements`: per-capability `RequirementLevel` = `REQUIRED | OPTIONAL | DISABLED`, plus an optional pinned `provider_id`.
  - `RuntimeEnvironment` = `PRODUCTION | DEVELOPMENT | TEST`.

| Requirement | Registered provider | Environment | Result |
|---|---|---|---|
| REQUIRED | production-ready | any | bound |
| REQUIRED | non-production (NoOp/dev) | DEVELOPMENT/TEST | bound, reported as `degraded` |
| REQUIRED | non-production | PRODUCTION | **error** |
| REQUIRED | missing | any | **error** |
| OPTIONAL | any registered | any | bound (non-production allowed unless security-critical in PRODUCTION) |
| OPTIONAL | missing | any | bound to the built-in NoOp, reported as `noop` |
| DISABLED | — | any | not bound; reported as `disabled`; access raises `CapabilityDisabledError` |
| any | pinned `provider_id` ≠ registered | any | **error** |

- **Security rule:** in PRODUCTION, a security-critical capability that is REQUIRED or OPTIONAL must resolve to a production-ready provider. A NoOp never satisfies it. Turning one off is an explicit DISABLED, which is auditable. Whether an agent may disable it is a Phase 3 policy question.
- Output:
  - `ResolvedCapabilities`: read-only, with typed accessors returning **Protocol types only** (e.g. `.tools -> ToolProvider`).
  - `ResolutionReport`: per capability, `bound/degraded/noop/disabled`, `provider_id`, `provider_version` and `production_ready`. Content-free; this feeds readiness in Phase 6.
- Resolution is fail-fast and collects **all** errors before raising one `CapabilityResolutionError` that lists every failing capability.

### 2.6 Lifecycle

- `LifecycleAware` Protocol, optional on providers:
  - `async start() -> None`
  - `async stop() -> None`
  - `async health() -> ProviderHealth`
- `ProviderHealth`: `status` (`OK | DEGRADED | UNAVAILABLE`) and `reason_code`.
- `start(timeout_seconds)`:
  - Starts bound providers sequentially in a fixed, documented order: security-critical first, then the rest in `CapabilityName` order.
  - Each start has a per-provider timeout.
  - If a REQUIRED provider fails or times out, already-started providers are stopped in reverse order and `ProviderLifecycleError` is raised.
  - If an OPTIONAL provider fails, it is marked `UNAVAILABLE` and the start continues.
- `stop()`: reverse order, idempotent. Every provider is attempted even if one fails; errors are collected and raised together at the end. Each stop also has a timeout.
- `health()`: aggregates provider health. A provider without `health()` counts as `OK` once started.
- `start()` freezes the registry. The registry can be started once; restarting needs a new registry, which keeps bootstrap deterministic.

### 2.7 NoOp / development providers (00 §18)

All are `production_ready=False` and designed to fail safe:

| Provider | Behaviour |
|---|---|
| NoOpMemoryProvider | search → empty; save → no-op |
| NoOpPlanningProvider | empty plan |
| NoOpRAGProvider | empty result |
| NoOpToolProvider | `list_tools` → []; `execute` → `DENIED`, `no_tool_provider` |
| NoOpHITLProvider | `request_review` raises `ConfigurationError` (an action needing approval cannot proceed, so it fails closed); `get_decision` raises; `claim_resume` → False (never approves) |
| NoOpEvaluationProvider | `passed=False`, `failed_metrics=("not_evaluated",)` (never a false pass) |
| NoOpRecoveryProvider | `ABORT` |
| NoOpTelemetryProvider | no-op spans/metrics |
| InMemoryStateProvider | development/test only, tenant-checked `load` |

There are deliberately **no** NoOp providers for authentication, guardrails, quota or audit. 00 §18's "BasicGuardrailProvider" and "BasicTelemetryProvider" contain capability logic and stay with the Guardrail and Observability modules.

### 2.8 Error handling

New exceptions in `registry/errors.py`, mapped onto the **existing** `ErrorCode`s (no new codes, so no error-contract change):

| Exception | Base | Code |
|---|---|---|
| `CapabilityRegistrationError`, `RegistryFrozenError`, `IncompatibleProviderError`, `CapabilityResolutionError` | `ConfigurationError` | `CONFIGURATION_ERROR` |
| `CapabilityDisabledError` | `ConfigurationError` | `CONFIGURATION_ERROR` |
| `ProviderLifecycleError` | `DependencyUnavailableError` | `DEPENDENCY_UNAVAILABLE` |

Messages contain only capability names, provider ids and versions. Underlying exceptions are chained, never echoed.

### 2.9 Security boundaries

1. The Registry holds no configuration, credentials or secrets, and never logs provider internals.
2. Registration is closed after `freeze()`/`start()`, so nothing can be added to a running agent.
3. Discovery imports only allowlisted distributions.
4. NoOp providers never satisfy security-critical capabilities in PRODUCTION, and are designed to fail safe (deny, never approve, never pass evaluation).
5. Capability providers never receive the Registry or `ResolvedCapabilities`. Only the Harness holds them, so modules cannot reach each other's concrete implementations.
6. `ResolvedCapabilities` exposes Protocol-typed handles only, and cannot be modified after resolution.
7. Import boundary: `panasa_runtime_core.registry` imports nothing beyond `contracts`, `errors`, pydantic and the standard library (existing security test extended).

## 3. Tests

| Folder / file | Cases |
|---|---|
| `tests/unit/registry/test_capabilities.py` | 14 capabilities ↔ 14 Protocols, one-to-one; security-critical set; table immutable |
| `tests/unit/registry/test_versioning.py` | parse valid/invalid; released-version matrix (same major, minor ≤, major mismatch); pre-release exact-match; ordering |
| `tests/unit/registry/test_conformance.py` | missing method, sync-for-async, wrong parameter names, extra methods allowed, non-callable attribute rejected |
| `tests/unit/registry/test_registration.py` | valid registration; duplicate; wrong Protocol for capability; incompatible version; registration after freeze and after start |
| `tests/unit/registry/test_resolution.py` | full §2.5 matrix (requirement × provider kind × environment); pinned provider id; all errors collected; DISABLED access raises; report contents |
| `tests/unit/registry/test_lifecycle.py` | start order; REQUIRED failure rolls back in reverse; OPTIONAL failure continues; start/stop timeouts; idempotent stop; stop errors collected; health aggregation; single start |
| `tests/unit/registry/test_discovery.py` | allowlisted entry point loaded; non-allowlisted not imported but reported; version mismatch in allowlist rejected; broken entry point → registration error; uses a fake entry-point source (no real packages installed) |
| `tests/contract/test_noop_providers.py` | every NoOp passes the shape check; NoOp tools pass `check_unknown_tool_is_an_outcome`; NoOp HITL passes `check_hitl_unknown_review_never_approved`; NoOp evaluation never reports a pass; InMemoryState passes the cross-tenant kit |
| `tests/contract/kits.py` (modify) | `assert_protocol_shape` delegates to `registry.conformance` (one implementation) |
| `tests/security/test_registry_boundaries.py` | NoOp never satisfies a security-critical capability in PRODUCTION; no registration after freeze; `ResolvedCapabilities` read-only and Protocol-typed; error messages contain no provider internals; registry import boundary |

Target: all existing 296 tests stay green, plus the new tests; `mypy --strict` and ruff clean.

## 4. Exact files

**Create (10 source, 10 test)**
```
packages/runtime-core/src/panasa_runtime_core/registry/
    capabilities.py  descriptors.py  versioning.py  conformance.py  lifecycle.py
    resolution.py    capability_registry.py  noop.py  discovery.py  errors.py
packages/runtime-core/tests/unit/registry/
    __init__.py  test_capabilities.py  test_versioning.py  test_conformance.py
    test_registration.py  test_resolution.py  test_lifecycle.py  test_discovery.py
packages/runtime-core/tests/contract/test_noop_providers.py
packages/runtime-core/tests/security/test_registry_boundaries.py
```
**Modify**
```
packages/runtime-core/src/panasa_runtime_core/registry/__init__.py   public exports
packages/runtime-core/tests/contract/kits.py                         reuse registry.conformance
packages/runtime-core/tests/security/test_import_boundary.py         include registry modules (already walks all subpackages; assert explicitly)
packages/runtime-core/CHANGELOG.md, README.md                        0.2.0
docs/architecture/DEFERRED_TEST_REGISTER.md                          DT-16 → partially closed (registry half)
```

**Untouched:** `contracts/` and `errors/` (unless Phase 1.1 is approved separately); `config/`, `framework/`, `model/`, `health/`, `telemetry/` scaffolds; all other packages; `runtime/`, `control-plane/`, `frontend/`, `legacy-reference/`.

**Dependencies:** none added. Standard library only (`importlib.metadata`, `asyncio`, `inspect`).

## 5. Acceptance criteria

1. All tests pass (existing 296 + new). `mypy --strict` and ruff clean.
2. Every row of the §2.5 resolution matrix has a test.
3. A NoOp provider can never satisfy a security-critical capability in PRODUCTION (security test).
4. The Registry imports no framework, model router, cloud SDK or concrete provider (import-boundary test). `uv tree --no-dev` still shows only pydantic.
5. Lifecycle rollback, timeouts and idempotent stop verified.
6. Discovery never imports a non-allowlisted distribution.
7. Branch diff limited to `packages/runtime-core/` and the docs listed in §4. Committed on branch `p0/phase2-capability-registry` (from the Phase 1 branch, or from `main` after Phase 1 is merged), not pushed or merged.
8. D2, D3, D4 still open; no Agent Definition code.

## 6. Questions for approval

| ID | Question | Proposal |
|---|---|---|
| Q1 | Security-critical capabilities | `authentication, guardrails, quota, audit, hitl` |
| Q2 | Include allowlisted entry-point discovery in Phase 2? | Yes, off by default; explicit registration is the primary path |
| Q3 | Pre-release contract compatibility | Exact match until Core Contract v1 is frozen |
| Q4 | `telemetry`/`evaluation` may be NoOp in PRODUCTION when OPTIONAL | Yes (not security-critical; NoOp evaluation can never pass a gate) |
| Q5 | One provider per capability per runtime | Yes; multiple adapters (e.g. MCP + HTTP tools) live inside the Tool Runtime provider |
| Q6 | Phase 1.1 hardening first? | Yes. The Registry and every later phase build on these contracts |
| Q7 | Branching | Phase 1.1 on `p0/phase1-core-contracts`; Phase 2 on `p0/phase2-capability-registry` branched from it |
