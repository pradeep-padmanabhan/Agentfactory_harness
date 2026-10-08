# Phase 3.1 and policy decisions — recommendations

**Status:** PROPOSED — recommendations only. Nothing here is implemented, and no contract or dependency has changed.
**Date:** 2026-10-09 · Baseline `p0/phase3-agent-definition` @ `8b63efc`.
**Inputs:** `P0_PHASE3_REVIEW.md` (findings P3-F1..F12), `DECISIONS_AND_CONFLICTS.md` (LD-3, "Ver3 architecture alignment"), Ver3 alignment (`CLAUDE_COMMON.md` §13).

Each item states:
- the recommendation;
- the contract and compatibility impact;
- the tests;
- what it blocks:
  - **P4-dev**: Phase 4 development;
  - **Harness**: Harness tool execution;
  - **Prod**: production deployment;
  - **Cut-over**: legacy cut-over.

## Contract versioning proposal

| Bundle | Content | Version effect |
|---|---|---|
| **Phase 3.1** | P3-F1, P3-F2, P3-F8, P3-F12 | Package `0.3.1`. Contract stays `1.0.0-draft.3`: no new types or fields, only stricter validation and better error codes. Stricter validation can reject a definition that was previously accepted; no definition has been deployed, so the impact is nil |
| **draft.4** | P3-F3 (`ConnectorSpec.approval_status`), P3-F4 (`VerifiedDefinition`), ToolPolicy extension (§3), activation record and verifier Protocol (§4), Phase 4 framework-neutral engine contracts (`P0_PHASE4_PLAN.md`) | Contract `1.0.0-draft.4`, one reviewed change set. Definition hash values change for newly built artifacts; legacy `AGENT_CONFIG_HASH` is unaffected (it hashes the stored legacy configuration) |

Combining all type additions into one draft keeps the number of contract revisions small before the Core v1 freeze.

## 1. Phase 3.1 findings

| ID | Recommendation | Compatibility | Tests | Blocks |
|---|---|---|---|---|
| **P3-F1** resolver id mismatch | After each `CatalogResolver` call, the projection requires the returned id to equal the requested one (`KnowledgeBaseRef.kb_id`, `ConnectorSpec.connector_id`, `GuardrailRef.policy_id`). A mismatch raises `ProjectionError(("resolver_mismatch", "<kind>"))`. Add a `CatalogResolver` contract kit (id echo, tenant isolation, `None` for unknown) to `tests/contract/kits.py` for real resolvers to run | None for correct resolvers | Unit test per kind; kit run against `FakeCatalog`; probe case "swapped KB" becomes a regression test | Cut-over, Prod |
| **P3-F2** wildcard scope | The `ToolPolicy` validator rejects a scope that, case-folded, equals `*`, `all` or `admin`, exactly like the legacy validator (`config_validator.py:26,96-99`, `.lower()`). The only stricter element is that surrounding whitespace is trimmed first. Partial patterns such as `project:*` stay allowed, as in the legacy tool registry | Legacy agents with a wildcard scope become BLOCKED (`invalid_scope`) in the migration report. Legacy rejected them at save, so only agents saved before that check (or via paths that bypass it) are affected | Validator cases; projection reports `invalid_scope`; fuzz cases with `*` now rejected | Cut-over, Prod |
| **P3-F3** registry approval | `ConnectorSpec` gains `approval_status: APPROVED \| PENDING \| DEPRECATED \| REVOKED`. New versions require `APPROVED`, matching the legacy save-time check (`config_validator.py` check 1). A `DEPRECATED` tool is accepted, with warning `deprecated_tool`, **only** for an explicitly grandfathered legacy agent: one saved and deployed under the legacy system before cut-over, projected through the legacy compatibility path, whose tool was deprecated after the agent was saved. The legacy runtime kept executing such a tool, and legacy §62.2 asks for a warning. New agents and new versions must meet the current registry and policy requirements. `PENDING`, `REVOKED` and unknown statuses are `unapproved_tool` | Additive field (draft.4). Resolvers must supply it | Unit test per status; kit asserts resolvers report the status | Harness, Prod |
| **P3-F4** unpinned load path | New `VerifiedDefinition` type, token-guarded like `ResolvedCapabilities` (Phase 2). Only `load_pinned_definition` / `load_active_definition` create it. Harness and runtime APIs accept only `VerifiedDefinition`. `AgentDefinitionSource.load()` stays for the loaders | Additive (draft.4) | Construction outside the loaders fails; DT-22 architecture test (Harness never calls `source.load`) | Harness |
| **P3-F8** stale policies | A policy for a tool that is not bound becomes `unmapped` with warning `policy_for_unbound_tool`; it is dropped from the definition and grants nothing. This restores legacy tolerance; 76 of 243 fuzz rejections came from this | Fewer legacy agents blocked; no permission change | Projection test; `validate_definition` warning | Cut-over |
| **P3-F12** resolver exceptions | Wrap any exception raised inside a resolver as `ProjectionError(("resolver_failed", "<kind>"))`, raised `from None`. The underlying message is not echoed (it could contain endpoints or ids from another system) | Error type changes from arbitrary to `ProjectionError` | Raising resolver → categorised error, no message text in it | Cut-over |

P3-F5 (environment from an env var) and P3-F6 (unverified approval reference) are solved by the signed activation record (§4), not by Phase 3.1 patches.

## 2. Decisions P3-F6, P3-F7, P3-F9

**P3-F6: how approval is verified.**
- **Options:** (a) rely on access control of the pointer store; (b) HMAC by a shared key; (c) asymmetric signature by a customer-controlled key.
- **Recommendation: (c), detailed in §4.**
- Why not (a): it can't be tested by the runtime.
- Why not (b): any party able to verify could also forge, because the runtime would need the shared secret.
- Blocks Prod.

**P3-F7: meaning of `requires_human_approval: true`.**
- **Recommendation: keep the stricter Phase 3 behaviour** (the flag adds an approval requirement). Record it as intentional change **LD-4**.
- Reason: an author who set the flag expected approval; the legacy runtime ignoring it is the riskier reading. HIGH/DESTRUCTIVE always need approval regardless.
- Legacy agents affected get `hitl_pause_newly_active` in the migration report and require HITL + State at resolution.
- Tests already exist (needs-approval cases); add an LD-4 regression row.
- Blocks Cut-over.

**P3-F9: wizard orchestrators without sub-agents (LF-2).**
- **Options:** (a) BLOCKED until sub-agents are attached; (b) automatic downgrade to `standard` during projection.
- **Recommendation: (a)**, plus a Factory remediation action "convert to standard". That action creates a new definition version with `role: standard`, which goes through the normal evaluation and mandatory customer approval.
- Reason: no silent role change, consistent with approved D2. Only reported agents are affected, and each can stay on the legacy runtime until remediated, because cut-over is per agent.
- Tests: migration-report fixture "wizard orchestrator" → BLOCKED with remediation code `attach_sub_agents_or_convert`.
- Blocks Cut-over.

## 3. ToolPolicy schema extension (proposed draft.4)

Current (`config/agent_definition.py`):
```python
ToolPolicy(tool_name, allowed=True, risk=LOW, requires_human_approval=False, scope=None)
```
A policy that names only the tool is "allowed, LOW", and the policy carries no review evidence.

Proposed:
```python
class PolicyOrigin(StrEnum):
    FACTORY_PROPOSED_CONFIRMED = "factory_proposed_confirmed"  # proposed by Factory, confirmed by a person
    CUSTOMER_AUTHORED = "customer_authored"
    LEGACY_PROJECTED = "legacy_projected"  # only the legacy projection may set this

class PolicyReview(CoreModel):
    origin: PolicyOrigin
    reviewed_by_ref: Identifier | None      # required unless LEGACY_PROJECTED
    reviewed_at: AwareDatetime | None       # required unless LEGACY_PROJECTED

class ToolPolicy(CoreModel):
    tool_name: ToolName
    effect: Literal["allow", "deny"]         # required — no default
    risk: ToolRisk                           # required — no default
    operations: tuple[OperationName, ...]    # min 1; "*" rejected; single-endpoint tools use ("invoke",)
    data_scope: tuple[ScopeEntry, ...] = ()  # non-wildcard (P3-F2 rule)
    requires_human_approval: bool = False    # can only add approval (LD-4)
    review: PolicyReview
```

Rules:
1. **No implicit allow.** `effect` and `risk` have no defaults.
2. **Risk floor.** `risk` must not be lower than the tool registry's `risk_level`, which the resolver supplies with `ConnectorSpec` (draft.4). Raising it is allowed.
3. **Review required for new versions.** `LEGACY_PROJECTED` is accepted only from `project_legacy_configuration`.
4. **Runtime enforcement unchanged in principle.** Default deny for unbound or unlisted tools; approval for HIGH/DESTRUCTIVE or flagged policies; exact-call binding (`approved_call_matches`).
5. **Audit.** Every decision records `definition_version` and `operation` in the audit event (allowlisted attributes only).

**Legacy mapping:**

| Legacy field | New field |
|---|---|
| `allowed` | `effect` |
| `risk` (legacy default `LOW` kept explicit) | `risk` |
| `scope` | `data_scope` (one entry) |
| — | `operations=("invoke",)` |
| — | `review.origin=LEGACY_PROJECTED` |

Tools without a legacy policy stay without a policy and are therefore denied, as today. Nothing is auto-generated.

**Wizard integration (control plane; outside this workspace; DT-23):**
- Step 3 shows a policy row per selected tool, pre-filled from the tool registry and requiring explicit confirmation.
- Step 7 lists the policies.
- `toCreateAgentRequest` sends `tool_policies`.
- The backend validator also checks `tool_instances`.
- Change impact rates policy edits HIGH.

**Tests:**
- Model: no defaults; wildcard rejection; review required.
- Projection: legacy mapping; risk floor.
- Tool-runtime kit (DT-10).
- Wizard end to end (DT-23).

**Blocks:** this hardening is **mandatory before any Harness tool execution** and before the Core v1 freeze. It does not block Phase 4 (LangGraph adapter) development.

## 4. Signed artifacts and approval-reference verification

**Two separate trust chains:**

1. **Images and packages.** Panasa signs releases; the customer pipeline verifies signature and digest before deploy, and the deployment pins the image digest. This is customer CI/CD tooling plus IaC; the runtime does not verify its own image.
2. **Definition activation (P3-F6, P3-F5).** The customer approval system signs an `ActivationRecord` with a **customer-controlled asymmetric key**.

   Record fields:
   - `tenant_id`, `agent_id`, `version`;
   - `definition_hash`;
   - `environment` (production/development/test);
   - `approved_by_ref`, `approved_at`;
   - optional `not_after`.

   **Signing:** the private key never enters the runtime. It sits in the customer KMS/HSM and is used only by the customer's approval workflow.

   **Runtime verification at start-up, before loading:**
   - signature;
   - tenant/agent/version/hash against `RuntimeConfig`;
   - environment;
   - expiry.

   **Effect on P3-F5:** `RUNTIME_ENVIRONMENT` must equal the signed `environment`, so an environment variable can no longer relax registry strictness.

**Core stays dependency-free.**
- The Python standard library has no asymmetric signature verification.
- Core therefore defines only the canonical record, its canonical JSON form, and a `SignatureVerifier` Protocol (draft.4).
- Implementations live in adapter packages: e.g. AWS KMS `Verify`, or a package using an approved crypto library. They require a separate dependency approval.

**Development mode:** a test verifier for unit tests only. The registry rule "no NoOp for security-critical capabilities in production" applies to the verifier as well.

**Tests (DT-24):**
- unsigned, tampered, wrong-tenant, wrong-environment and expired records → refused;
- valid signature but hash mismatch → refused;
- the key id must be on the customer-configured allowlist.

**Blocks:** verification of the customer-signed activation record is **mandatory before production activation**; image signature verification is mandatory before production deployment. Neither blocks Phase 4 development.

## 5. Packaging strategy (V3-D5)

**Recommendation: one code base and one OCI image built once per release**, signed and digest-pinned. This keeps CLAUDE_COMMON §1.

| Target | Packaging | Status |
|---|---|---|
| AWS ECS Fargate | Same image | Legacy-supported path (current IaC); new runtime: planned |
| Kubernetes (EKS / on-prem) | Same image | Planned |
| AWS Lambda | Same image as a Lambda container image with a Lambda entrypoint; only for bounded runs; HITL waits outside the invocation (CLAUDE_COMMON §6) | Planned |
| Azure / GCP equivalents | Same image | Planned |

Rules:
- No per-target code forks.
- A target becomes "supported" only with its deployment adapter, an integration test and a rollback test.
- No new image for config-only changes.

**Blocks:** Prod. Not Phase 4.

## 6. LD-3 delegated identity

**Recommendation: approve the existing proposal** (`DECISIONS_AND_CONFLICTS.md`, "LD-3 delegated identity") with four refinements:

1. **Origin is decided by the control plane, not the caller (P3-F10).** `ENABLED/LEGACY_COMPAT` is assigned only to agents with a recorded deployment before the customer's cut-over date. The migration report lists every such agent.
2. **Keyed hash key.** The audit hash of the delegated subject uses an HMAC key stored in the customer secret manager. The key is rotatable, and rotation is recorded so old audit entries remain interpretable.
3. **Optional customer sunset date** for `LEGACY_COMPAT`. Nothing expires automatically.
4. **Clones and new agents default to `DISABLED`.** This rule already exists; it is confirmed.

**Tests:** DT-06, DT-07, DT-08, DT-09.

**Blocks:** Cut-over and persistent memory. It does not block Phase 4.
