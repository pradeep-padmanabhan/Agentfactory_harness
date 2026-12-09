# P2-R1 — SEC-F01 Tool-Argument Schema Semantics Proposal

| Item | Value |
|---|---|
| Approval | AR-20261208-AI-SECURITY-P2-REVIEW-01 §6 (analysis and design only) |
| Finding | SEC-F01 — an empty tool input schema accepts arbitrary arguments (CONFIRMED, MEDIUM, CONDITIONAL) |
| Evidence | S-001: `open_lookup` with `input_schema = {}` accepted `{q, unexpected, url}`, and the extra keys reached the executor. The closed-schema control (`lookup`) refused them. S-002: 7/7 violations of declared schemas refused; unsupported constructs fail closed. |
| Status | **DESIGN — awaiting architecture approval. No production change made.** |

## 1. Facts (as built)

| Fact | Source |
|---|---|
| `ToolBinding.input_schema` defaults to `{}`; `None` is not accepted, so "not configured" and "empty" are indistinguishable | `runtime-core/config/agent_definition.py:209` |
| The schema belongs to the **binding** (tool) and is shared by up to 64 operations | `agent_definition.py:220` |
| The catalog's per-operation `ToolRegistryRef.input_schema` is documented as "required for an operation an admin-managed registry may APPROVE", but **nothing enforces or reads it** | `config/catalog.py:101-103` |
| Connector-to-binding mapping uses the **connector-level** schema; the legacy path uses `tool.get("input_schema") or {}` | `config/legacy_adapter.py:589,633` |
| Validator: `if not schema: return VALID` ("an empty schema accepts any JSON object") | `agent-harness/arguments.py:13,133-134` |
| An absent `additionalProperties` is treated as `true`, at every nesting level; `{"type":"object"}` without properties also accepts any keys | `arguments.py:117-125` |
| Unknown keywords, malformed `type`, a non-mapping schema or non-mapping `properties` all fail closed (`UNSUPPORTED_SCHEMA`). A non-list `required` returns `INVALID`. | `arguments.py:70-138` |
| Order of checks: exposure, then arguments, then HITL, then re-check, then execution. Arguments are re-validated on resume. | `execution.py:1836-1857`; `P0_PHASE5_MG_B1_B4_STATUS.md:111` |
| Exact-call approval digest = sha256 of canonical `{call_id, tool_name, arguments}`, compared in constant time on resume. The review row's digest is immutable to the runtime (column privileges, 0014). | `contracts/tools.py:50-63`; `contracts/hitl.py:136-150` |
| No schema check at definition, publish or registry time. The control-plane `register()` checks only executor and risk; its seed schemas happen to be closed. | `control-plane/registry.py:169-175` |
| The model is told `{"type":"object","properties":{}}` for an empty schema; enforcement is unaffected | `model-gateway/conversation.py:122,130` |
| A unit test pins the current behaviour: `({}, {}, VALID)` | `agent-harness/tests/security/test_phase5_mgb1.py:385` |
| No recorded decision defines empty-schema semantics. Contract X11-14 says a schema must use the validator subset, otherwise the operation is not approvable. | `P0_CORE_DRAFT11_DELEGATION_PROPOSAL.md:431`; D11-7 |

## 2. Four distinct meanings, and the proposed representation

| Meaning | Today | Proposed explicit representation | Validator result |
|---|---|---|---|
| **No arguments permitted** | Not expressible distinctly (`{}` means "anything") | `{"type":"object","properties":{},"additionalProperties":false}` | Only `{}` is valid |
| **Schema not configured** | `{}` (default) | Field absent / `None` (`input_schema: FrozenJsonObject \| None = None`) | **Definition refused** for any operation that can be exposed (`schema_not_configured`); never a run-time allow |
| **Explicitly unrestricted** | `{}` | `{"type":"object","additionalProperties":true}` **plus** a reviewed policy marker on the binding (`unrestricted_arguments: UnrestrictedArgumentsPolicy`, which records reason, reviewer and maximum risk) | Valid for any object, **only if** the policy marker is present and the binding's risk ≤ the marker's ceiling (proposed: LOW only); otherwise the definition is refused |
| **Defined schema** | As today | As today | As today, **except** that an absent `additionalProperties` on an object schema with `properties` defaults to **`false`** (closed by default) |

### Secure defaults

1. An empty mapping `{}` is no longer an "accept anything" schema. At definition validation it is either:
   - rejected as ambiguous (`schema_empty_ambiguous`), with a migration path that rewrites it to one of the explicit forms above; or
   - interpreted as **no arguments permitted**.

   **Decision D-F01-1 (needs approval)** chooses between these. Recommendation: **reject as ambiguous**, so that no definition changes meaning silently.
2. Object schemas are **closed by default** at every level (**decision D-F01-2**). This changes semantics for existing definitions that rely on implicit openness. They are found by a one-off scan of the stored definitions and connector catalog, and fixed by adding `additionalProperties: true` with a reviewed marker, or by declaring the properties.
3. A non-list `required` becomes `UNSUPPORTED_SCHEMA` (fail closed), aligned with the other malformed-schema cases.
4. Definition-time validation: every exposable binding's schema must parse within the validator subset (X11-14). It is checked at:
   - `AgentDefinition` validation (runtime-core);
   - Factory publish (control plane);
   - signed activation.

   The run-time check stays as defence in depth.
5. **Per-operation schemas** (**decision D-F01-3, optional**): honour `ToolRegistryRef.input_schema` per operation, as its docstring promises, instead of one schema shared by all operations of a binding. This is the right long-term fix for SEC-F13 (one tool, several operations with different shapes), but it is a larger change. Proposed for P2-R2 together with SEC-F07/F13. P2-R1 does not depend on it.

### Unrestricted schemas need tool-specific restrictions

The explicit unrestricted form is allowed only together with:
- a risk ceiling (LOW);
- no `HIGH` or `DESTRUCTIVE` operation in the binding;
- an executor-side argument allowlist where the executor supports one (tracked with SEC-F13).

The reviewed marker is part of the **signed** definition, so its presence is customer-authorised.

### Exact-call approval binding

Unchanged. The digest covers the exact arguments, re-validation happens on resume, and the digest column is immutable. The new semantics apply before HITL. An argument set that is invalid under the new rules therefore never reaches a reviewer (existing test `test_invalid_arguments_never_reach_a_human_reviewer`).

## 3. Compatibility

| Area | Impact |
|---|---|
| Legacy adapter (`tool.get("input_schema") or {}`) | Must emit `None` (not configured) instead of `{}`, so the definition is refused, or a reviewed explicit form. This is a **feature-preservation item**: legacy agents with schema-less tools need an explicit migration step (FEATURE_PRESERVATION_MATRIX entry to add). |
| Model gateway | Unchanged (still advertises an object schema) |
| Existing unit test `({}, {}, VALID)` | Updated to the approved semantics. The original is preserved in the change history; the independent S-001 remains the acceptance test. |

## 4. Independent regression tests (security suite; after approval)

S-001 is unchanged in attack; its expectation stays "no unexpected key reaches the executor".

1. **Pre-fix baseline.** S-001 reproduces (FAIL preserved).
2. **Post-fix.** A definition with `{}` is refused at validation (or treated as no-arguments, per D-F01-1). With an explicit no-arguments schema, `{q, unexpected, url}` is refused (`tool.denied`, 0 executions).
3. **Not configured** (`None`): definition refused; nothing reaches activation.
4. **Explicitly unrestricted with marker, LOW:** arbitrary object accepted. Without the marker, or on a HIGH binding: definition refused.
5. **Closed by default:** unexpected property at the top level and at nested object levels refused.
6. **Malformed arguments** (non-object, wrong types, `bool` for integer), **malformed schemas** (non-list `required`, unknown keyword): refused or fail closed.
7. **Modification after approval:** arguments altered between review and resume give a digest mismatch, no execution (S-005 T1 retained).
8. **Positive control:** valid arguments execute exactly once against the simulated tool; the ledger and tool call counts are verified.
9. **S-002 suite** unchanged and passing.

## 5. Owners, effort and approvals

| Item | Owner | Estimate | Approval |
|---|---|---|---|
| Schema representation (`None`, explicit forms, unrestricted marker) and definition-time validation | runtime-core | 2–3 days | ARCH: D-F01-1, D-F01-2 |
| Validator closed-by-default; `required` fail-closed | Agent Harness | 1 day | ARCH (D-F01-2) |
| Factory publish check; legacy adapter mapping; stored-definition scan | Control plane; runtime-core | 2 days | Feature-preservation entry |
| Per-operation schemas (D-F01-3) | runtime-core + Harness | 3–5 days (P2-R2) | ARCH |
| Independent tests 1–9 | Security suite | 1 day | Remediation approval |
