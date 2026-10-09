# P0 Phase 3.1 — Projection hardening: implementation plan

> Status: **APPROVED 2026-10-09** (Phase 3.1 approval with conditions). Implemented on branch `p0/phase3.1-projection-hardening`.
> Date: 2026-10-09
> Scope approved 2026-10-09 (`DECISIONS_AND_CONFLICTS.md` → "Approvals recorded 2026-10-09"): P3-F1, P3-F2, P3-F8, P3-F12.
> Package: `packages/runtime-core` → version `0.3.1`. **Contract version stays `1.0.0-draft.3`**: no new types, fields or Protocol methods.
> Proposed branch: `p0/phase3.1-projection-hardening`, from `p0/phase3-agent-definition` @ `c897636`.

## 1. Scope

**In scope.** Four findings from `P0_PHASE3_REVIEW.md`, all inside the existing Phase 3 code:

| ID | Change |
|---|---|
| P3-F1 | Reject resolver results whose id differs from the requested id |
| P3-F2 | Reject wildcard tool scopes (`*`, `all`, `admin`) |
| P3-F8 | A policy for a tool that isn't bound becomes a warning and is dropped (grants nothing), instead of an error |
| P3-F12 | An exception raised inside a resolver becomes a categorised projection problem; its message is never echoed |

**Out of scope** (draft.4 or later; see `proposals/CONTRACT_DRAFT4_PROPOSAL.md`):
- P3-F3, tool-registry status;
- P3-F4, `VerifiedDefinition`;
- the ToolPolicy schema extension;
- activation signing;
- engine contracts;
- any change to the old project, frontend, FastAPI routes or dependencies.

## 2. File-by-file changes

| File | Change |
|---|---|
| `src/panasa_runtime_core/config/legacy_adapter.py` | (a) New private helper `_resolve(c, kind, field, fn, *args)`. It calls the resolver method; on any `Exception` (not `BaseException`, so cancellation still propagates) it records problem `resolver_failed:<kind>` for `field` and returns `None`. Used for all four resolver calls (`resolve_knowledge_base`, `resolve_connector`, `resolve_guardrail_policy`, `tool_executor_ref`) — **P3-F12**. (b) After a non-`None` result, compare the returned id with the requested id: `ref.kb_id`, `spec.connector_id`, `ref.policy_id`. On mismatch, record `resolver_mismatch:<kind>` for the same field and discard the result — **P3-F1**. (c) In `_tools`: a policy whose `tool` is missing or not a string stays `invalid_value`; a policy naming a tool that isn't bound records warning `policy_for_unbound_tool` plus `unmap(field)`, and is not mapped — **P3-F8**. (d) In `_tools`: a scope that is a wildcard after `strip().casefold()` records problem `invalid_scope` for `<field>.scope` — **P3-F2** |
| `src/panasa_runtime_core/config/agent_definition.py` | `ToolPolicy`: field validator on `scope` rejecting the same wildcard set. This is the backstop for definitions not built by the projection (**P3-F2**). Constant `WILDCARD_SCOPES: Final = frozenset({"*", "all", "admin"})`, the same set as legacy `config_validator.py:26` |
| `src/panasa_runtime_core/__init__.py`, `pyproject.toml` | `__version__` / `version` → `0.3.1`. `CONTRACT_VERSION` unchanged |
| `CHANGELOG.md` | 0.3.1 entry |
| `tests/legacy_parity/fake_catalog.py` | Optional fault injection for tests: `wrong_id` (return a ref with another id) and `raises` (raise inside a resolver). Optional `tenant_id` scoping (default `tenant-acme`, the fixtures' tenant) so the kit can check cross-tenant refusal. Defaults keep existing behaviour |
| `tests/legacy_parity/test_legacy_projection.py` | New cases (§4) |
| `tests/unit/config/test_agent_definition.py` | `ToolPolicy` wildcard cases |
| `tests/contract/kits.py`, `tests/contract/test_kits_against_reference.py` | New kit functions, following the existing `check_*` style: `check_catalog_echoes_requested_id`, `check_catalog_unknown_is_none`, `check_catalog_cross_tenant_refused`. Run against the tenant-scoped `FakeCatalog`, plus a deliberately broken resolver to show each check fails |
| `tests/regression/test_phase3_review_findings.py` (new) | Each probe case from the Phase 3 review as a fixed regression |

No other source file changes. `CatalogResolver`, `ProjectionError`, `ProjectionReport` and `AgentDefinition` keep their shapes.

## 3. Expected behaviour

| Input | Before (0.3.0) | After (0.3.1) |
|---|---|---|
| Resolver returns a KB/connector/guardrail with a different id | Accepted, wrong reference bound | `ProjectionError` with `resolver_mismatch:knowledge_base` / `:connector` / `:guardrail_policy` |
| Resolver raises | Raw exception propagates (fails closed, but uncategorised; its message may surface in logs) | `ProjectionError` with `resolver_failed:<kind>`; no exception text anywhere in the error or report. All other problems are still collected in the same error |
| `tool_policies[i].scope` is `*`, `ALL`, ` admin ` (any case or surrounding spaces) | Accepted | `ProjectionError` with `invalid_scope` at `tool_policies[i].scope`; `ToolPolicy(scope="*")` raises `ValidationError` |
| `scope="project:*"` or `"project:X"` | Accepted | Accepted (same as legacy registry `allowed_scopes`) |
| Policy for a tool that isn't bound | `ProjectionError` `unknown_tool_policy` | Mapped with warning `policy_for_unbound_tool`, field listed as unmapped, policy absent from the definition |
| Policy with no `tool` value | `ProjectionError` `unknown_tool_policy` | `ProjectionError` `invalid_value` at `tool_policies[i].tool` |

Unchanged:
- default-deny for bound tools without a policy;
- HIGH/DESTRUCTIVE ⇒ HITL + State REQUIRED;
- `auto_approve` never bypasses approval;
- legacy `AGENT_CONFIG_HASH`, which is computed before projection;
- definition hashes of definitions that were already valid;
- role mapping;
- delegation options.

## 4. Tests

| Finding | Tests |
|---|---|
| P3-F1 | Swapped id for each of the three kinds → matching `resolver_mismatch:*` code and field. A correct resolver is unaffected (all existing R-MAP tests). Kit: a resolver must echo the requested id |
| P3-F2 | Projection: `*`, `all`, `admin`, `ALL`, `" admin "` → `invalid_scope`. `project:*`, `project:X`, `None` accepted. Model: `ToolPolicy(scope=...)` raises for each wildcard. Definitions built directly (not by projection) are also rejected |
| P3-F8 | Stale policy → definition built; warning `policy_for_unbound_tool`; field unmapped; `ToolSettings.policies` excludes it; the tool it named is not bound, so it has no access. A missing `tool` value → `invalid_value` |
| P3-F12 | Raising resolver for each method → `resolver_failed:<kind>`. The exception message (a sentinel string) does not appear in `str(error)`, `error.problems` or the report. Several problems are still reported together. `asyncio.CancelledError`/`KeyboardInterrupt` are not swallowed (unit test with a `BaseException` subclass) |
| Regression | The Phase 3 review probe cases (resolver swap, wildcard scope, stale policy, raising resolver) as fixed tests |
| Unchanged behaviour | Full existing suite: 905 tests must pass. No R-MAP, hash or security test may be weakened or edited to pass, except one fixture-level change: any existing test asserting `unknown_tool_policy` for a stale policy (none found at plan time) |

Gates: `pytest`, `mypy --strict`, `ruff check`, `ruff format --check`, the secret scan, and `uv tree --no-dev` still showing only pydantic.

## 5. Compatibility risks

| Risk | Impact | Mitigation |
|---|---|---|
| A real resolver normalises ids (case-folding, prefixing) | Projection rejects with `resolver_mismatch` | The resolver contract already passes ids verbatim; the new kit makes echo an explicit requirement. Legacy lookups are exact-key DynamoDB reads |
| Legacy agents with wildcard scopes | Now BLOCKED at migration (3 of 57 mapped agents in the random fuzz) | Same outcome as the legacy save-time validator; remediation "narrow the scope" in the migration report |
| Stale policies are now accepted | More legacy agents map (76 of 243 random-fuzz rejections came from this) | Permission-neutral: the policy is dropped and visible in warnings and unmapped fields; the tool it named stays unbound |
| Resolver errors no longer propagate as raw exceptions | Callers that caught specific resolver exceptions would stop seeing them | No caller exists yet (control plane not built); documented in CHANGELOG |
| Contract version unchanged while validation is stricter | A provider pinned to draft.3 sees the same types | Only validation tightens; no artifact has been deployed, so no stored definition becomes invalid |

## 6. Acceptance criteria

1. All four findings are fixed with the tests in §4; the 905 existing tests pass unchanged.
2. `CONTRACT_VERSION == "1.0.0-draft.3"`; package `0.3.1`; no new public type, field or Protocol method.
3. mypy strict, ruff, format, the secret scan and the import boundary are clean; the dependency tree is unchanged.
4. Old project unchanged (`dc1c9b4`, 17 status entries). No push or merge.
5. A short report with test totals and any deviation from this plan.
