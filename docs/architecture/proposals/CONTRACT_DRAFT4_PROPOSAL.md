# Contract `1.0.0-draft.4` — proposed changes (rev. 3)

**Status:** **APPROVED 2026-10-09 with conditions** (rev. 3 and `P0_DRAFT4_PLAN.md`): per-operation mapping with default-deny for unlisted operations; effective risk; customer-controlled signing with strict verification; checkpoint sequence + compare-and-set; `subject_binding`; D4-Q5 and D4-Q6 as in §9; legacy hashes preserved; reference providers and contract tests updated together.
**Date:** 2026-10-09 · Baseline: contract `1.0.0-draft.3`, package `0.3.1` (`p0/phase3.1-projection-hardening` @ `070ac11`, Phase 3.1 approved).

**Rev. 3 changes:**
- §2 rewritten for Option B (operation-level registry entries linked to connectors);
- Q1b migration exceptions (§2.4);
- per-operation policies (§4);
- approval status of §5 and §6 recorded;
- the earlier "stop notice" is resolved by D4-Q1a.

**Invariants preserved:**
- default-deny for tools;
- pinned-definition verification, with no fallback;
- mandatory HITL + State for HIGH/DESTRUCTIVE operations;
- explicit legacy compatibility;
- runtime-core keeps pydantic as its only runtime dependency, with no LangGraph, crypto or cloud SDK.

Evaluation and Observability capabilities (RAGAS, LLM-as-a-Judge, confidence, trajectory evaluation, golden datasets, Langfuse) are **not** part of draft.4. They are planned separately in `OPEN_DECISIONS_RECOMMENDATIONS.md` §3.

## 1. Version and rollout

| Item | Value |
|---|---|
| `CONTRACT_VERSION` | `1.0.0-draft.4`: one bundle covering §§2–7 |
| Package | `0.4.0` |
| Provider impact | Descriptors match the contract version exactly (Phase 2), so every provider, fake and kit re-declares draft.4 in the same change |
| Definition hash | Changes for newly built artifacts (new policy shape, `provenance`, operations). No artifact is deployed. **Legacy `AGENT_CONFIG_HASH` is unaffected** |
| Implementation | Only after the complete contract and `P0_DRAFT4_PLAN.md` are approved |

## 2. Tool registry, connectors and operations (P3-F3, D4-Q1a Option B, D4-Q1b)

### 2.1 Findings that drove the decision (unchanged from rev. 2)

- The connector catalog (`connector_id`, one per service) and the tool registry (`tool_id`, one per operation: `jira_search`, `jira_create_issue`, …) are separate namespaces.
- No mapping exists in legacy code or UI.
- **LF-3:** the Edit Agent page writes `tools[].tool_id = connector_id`, which the legacy validator then rejects.

### 2.2 Option B data model

Registry entries stay one per **operation**, and each gains the connector it belongs to. Permissions and risk stay per operation.

```python
# config/catalog.py
class ToolRisk(StrEnum): ...                 # moved here from agent_definition.py; re-exported there

OperationName = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_-]{0,63}$")]
INVOKE: Final = "invoke"                     # the single operation of a single-endpoint tool

class ToolRegistryStatus(StrEnum):           # legacy values (tool_registry/models.py:19)
    APPROVED = "APPROVED"
    DEPRECATED = "DEPRECATED"
    REJECTED = "REJECTED"

class ToolRegistryRef(CoreModel):
    tool_id: Identifier                      # registry id of the OPERATION (e.g. "jira_search")
    connector_id: Identifier | None          # Option B link; None = legacy tools[] entry without a connector
    operation: OperationName                 # e.g. "search"; legacy tools[] entries use "invoke"
    status: ToolRegistryStatus
    risk_level: ToolRisk
    allowed_scopes: tuple[ScopeEntry, ...] = ()

class CatalogResolver(Protocol):             # two new methods
    ...
    def resolve_tool_registry(self, tenant_id: str, tool_id: str) -> ToolRegistryRef | None:
        """Registry entry by registry id (legacy ``tools[]`` path)."""
    def resolve_connector_operations(
        self, tenant_id: str, connector_id: str
    ) -> tuple[ToolRegistryRef, ...]:
        """All registry entries whose connector_id equals ``connector_id`` (any status).
        Every returned ref must carry that connector_id (echo rule)."""
```

### 2.3 Binding rules

**Legacy `tools[]` binding.**
- The bound name is a registry `tool_id`; resolve it with `resolve_tool_registry`.
- The binding has one operation, `invoke`. Its registry entry supplies the status and the risk level.

**Connector binding** (`tool_instances[]`, wizard and Task Planner):
1. Resolve the connector (the Phase 3.1 rules apply).
2. Resolve its operations with `resolve_connector_operations`.
3. The policy (§4) lists the operations the agent may use. Each listed operation must exist among the connector's registry entries. **Unlisted operations are never exposed.**

**Per operation:**

| Registry entry for the operation | Grandfathered legacy (`grandfathered_legacy=True`) | New agents / new versions |
|---|---|---|
| `APPROVED` | usable | usable |
| `DEPRECATED` | usable + warning `deprecated_tool` | `unapproved_tool` |
| `REJECTED` | `unapproved_tool` | `unapproved_tool` |
| **No entry** | **`unregistered_tool` (blocked)** unless a valid migration exception exists (§2.4) | `unregistered_tool` (blocked); no exceptions |
| Echo mismatch / exception from resolver | `resolver_mismatch:tool_registry` / `resolver_failed:tool_registry` | same |

`ProjectionOptions` gains `grandfathered_legacy: bool` and `migration_exceptions: tuple[MigrationException, ...]`. Neither has a default; the control plane must pass both explicitly.

**Model-visible names.**
- A single-operation binding keeps its tool name.
- A multi-operation binding exposes one model-visible tool per permitted operation, named `{tool_name}__{operation}`.
- The Harness maps a model-visible name back to (binding, operation) **only through the verified definition**, so an approved call is bound to exactly one operation.
- `ToolCall` and `tool_call_digest` are **unchanged**: the digest already covers the model-visible name.

### 2.4 Migration exceptions (D4-Q1b)

```python
class MigrationException(CoreModel):
    exception_id: Identifier
    tenant_id: TenantId
    agent_id: AgentId
    tool_name: ToolName                      # the bound legacy tool / connector
    operations: tuple[OperationName, ...] = Field(min_length=1, max_length=16)  # limited scope
    approved_by_ref: Identifier              # customer approver (mandatory)
    approved_at: AwareDatetime
    expires_at: AwareDatetime                # mandatory; validator: expires_at - approved_at <= 90 days
    reason_code: ReasonCode
```

**Rules:**
- **Who:** only for `grandfathered_legacy=True` agents, and only for operations with **no** registry entry. An exception never overrides `REJECTED`.
- **What it grants:** exactly the listed operations of that one tool, for that tenant and agent.
- **Risk:** an excepted operation's effective risk is **at least `HIGH`**, since an unknown risk is treated as high. Every call therefore needs HITL + State approval. The floor can be raised but never lowered.
- **Carried in the definition:** the exception is part of the policy review (§4, `origin = MIGRATION_EXCEPTION`), so it is covered by the definition hash and the signed activation (§5).
- **Expiry:** checked at activation and **before every call**. After expiry the operation is denied (`tool.denied`, reason `migration_exception_expired`); there is no grace period.
- **Audit:** new event `tool.migration_exception_used` on every use, alongside the normal tool events. The migration report lists every exception with its expiry.

### 2.5 Migration approach for registry data (control plane)

1. **Backfill:** a customer administrator registers each connector's operations with `connector_id`, operation, risk level, allowed scopes and status. Panasa ships proposed entries for global connectors (`jira`, `salesforce`, `companies-house`); the customer reviews and approves them. Nothing is auto-approved.
2. **Dry run:** the migration report (Phase 3 review §4.3) lists every agent operation as one of: registered/approved, deprecated, rejected, or unregistered.
3. **Unregistered operations:** the customer either registers them, approves time-limited migration exceptions, or leaves them blocked.
4. **Legacy validator gap:** LF-2 and LF-3 are reported to the legacy product owner; the legacy project is not changed.

## 3. `VerifiedDefinition` (P3-F4)

```python
class VerifiedDefinition:            # token-guarded, immutable, not picklable or copyable, never serialised
    definition: AgentDefinition
    pin: DefinitionPin
    definition_hash: DefinitionHash
    activation: VerifiedActivation | None

async def load_pinned_definition(source, pin) -> VerifiedDefinition                 # was -> AgentDefinition
async def load_active_definition(source, activation: VerifiedActivation) -> VerifiedDefinition
```

Only these loaders create it, and the Harness and runtime APIs accept only it. `AgentDefinitionSource.load()` is called only by the loaders (DT-22).

## 4. ToolPolicy hardening (mandatory before Harness tool execution) — per operation

```python
class PolicyOrigin(StrEnum):
    FACTORY_PROPOSED_CONFIRMED = "factory_proposed_confirmed"
    CUSTOMER_AUTHORED = "customer_authored"
    LEGACY_PROJECTED = "legacy_projected"
    MIGRATION_EXCEPTION = "migration_exception"

class PolicyReview(CoreModel):
    origin: PolicyOrigin
    reviewed_by_ref: Identifier | None = None     # required unless LEGACY_PROJECTED
    reviewed_at: AwareDatetime | None = None      # required unless LEGACY_PROJECTED
    migration_exception: MigrationException | None = None   # required iff MIGRATION_EXCEPTION

class ToolEffect(StrEnum):
    ALLOW = "allow"
    DENY = "deny"

class OperationPolicy(CoreModel):
    operation: OperationName
    registry_tool_id: Identifier | None           # the registry entry for this operation (None only under an exception)
    declared_risk: ToolRisk                       # required
    effective_risk: ToolRisk                      # = max(declared_risk, registry risk_level); >= HIGH under an exception
    requires_human_approval: bool = False         # can only ADD approval (LD-4)

    @property
    def needs_approval(self) -> bool:
        return self.effective_risk in {ToolRisk.HIGH, ToolRisk.DESTRUCTIVE} or self.requires_human_approval

class ToolPolicy(CoreModel):
    tool_name: ToolName
    effect: ToolEffect                            # required (was allowed: bool = True)
    operations: tuple[OperationPolicy, ...] = Field(min_length=1, max_length=64)  # unique names
    data_scope: tuple[ScopeEntry, ...] = Field(default=(), max_length=32)
    review: PolicyReview

class ToolBinding(CoreModel):                     # one new field
    ...
    operations: tuple[OperationName, ...] = (INVOKE,)   # operations the executor accepts

class AgentDefinition(CoreModel):                 # one new field
    ...
    provenance: Literal["legacy_projection", "factory"]
```

**Rules:**
1. **No implicit allow.** `effect`, each operation's `declared_risk`, and at least one operation are required. A bound tool without a policy stays denied; an operation not listed in the policy is never exposed or callable.
2. **Risk (approved):**
   - `effective_risk = max(declared_risk, registry risk_level)`, computed per operation;
   - a lowered legacy value is raised with warning `risk_raised_to_registry_floor`;
   - a new definition with `declared_risk` below the registry level is rejected (`risk_below_registry_floor`);
   - every control uses `effective_risk`: approval, `to_requirements` (HITL + State REQUIRED if any operation is HIGH/DESTRUCTIVE), runtime approval with `approved_call_matches`, and audit;
   - a lower declared risk can never bypass HITL.
3. **Review evidence:**
   - `LEGACY_PROJECTED` is allowed only with `provenance == "legacy_projection"`;
   - `MIGRATION_EXCEPTION` requires a valid, unexpired exception that matches tenant, agent, tool and operations;
   - every other origin requires a reviewer reference and a timestamp.
4. **Scope:** `data_scope` entries must be within the registry `allowed_scopes` of every listed operation when those lists are non-empty. Wildcards are rejected (Phase 3.1).
5. `auto_approve` is never mapped. `requires_human_approval: false` cannot remove approval.

**Legacy mapping:**

| Legacy | New |
|---|---|
| `allowed` (default true) | `effect` |
| `risk` (default `LOW`) | `operations[0].declared_risk` (explicit); `effective_risk` raised per rule 2 |
| `scope` | `data_scope` |
| — | single operation `invoke`, registry entry per §2.3 |
| `requires_human_approval` | on the operation (LD-4) |
| — | `review.origin=LEGACY_PROJECTED` (or `MIGRATION_EXCEPTION`), `provenance="legacy_projection"` |

## 5. Activation-record verification (APPROVED: customer-controlled; mandatory before production activation)

Unchanged from rev. 2:
- `ActivationRecord`, which binds tenant, agent, version, definition hash, **environment**, approver and validity;
- `SignedActivationRecord`;
- `SignatureVerifier` with `trusts(key_id, algorithm)` + `verify(...)`, implemented in a **customer-controlled adapter**;
- `ActivationRecordSource`;
- `VerifiedActivation`;
- `verify_activation(...)`.

**Production refuses start-up for:**
- missing verifier;
- untrusted key (trust comes only from the verifier's customer configuration, never from the payload);
- algorithm mismatch;
- invalid signature, or a verifier error;
- identity mismatch;
- definition-hash mismatch;
- environment mismatch;
- not yet valid, or expired;
- malformed record.

Core stays dependency-free. Panasa never holds a signing key. Legacy hash-only deployments need a signed activation at cut-over (DT-20).

## 6. Phase 4 engine contracts (P4-D4) — D4-Q2 and D4-Q3 APPROVED

As in rev. 2 §6.1–§6.3:
- `GraphSpec`, `Transition`, `RunState`, `StepResult`, `InterruptRequest`, `ResumeInput`, `EngineOutcome`;
- `StepContext`: runtime-only, never checkpointed;
- `ExecutionStep`, `ExecutionEngine`, `CheckpointPayloadStore`;
- one iteration = one executed step; **a pause consumes no iteration**;
- JSON-only state, at most 256 KiB;
- three-layer duplicate-resume protection.

Approved changes to existing contracts:
- **D4-Q2:** `Checkpoint.sequence: NonNegativeInt` and `StateProvider.save(checkpoint, expected_sequence: int | None)` with compare-and-set semantics. A mismatch raises `CheckpointConflictError` (maps to `CHECKPOINT_ERROR`).
- **D4-Q3:**
  - `RunState.subject_binding: SubjectBinding | None`, where `SubjectBinding` is `^hmac-sha256:v[0-9]{1,4}:[0-9a-f]{64}$`;
  - it is produced by a `SubjectBinder` Protocol (customer-keyed adapter; Core holds no key) from the authenticated `SecurityContext` subject;
  - on resume the fresh context must yield the same binding (constant-time comparison), otherwise `AUTHORIZATION_ERROR`;
  - the key version is part of the binding, so a run paused before a key rotation can still be resumed while the old key version is retained.

LangGraph itself stays conditional (P4-D2, `OPEN_DECISIONS_RECOMMENDATIONS.md`). The engine contracts in runtime-core don't depend on it.

## 7. Error code and audit events

| Item | Value |
|---|---|
| `ErrorCode.EXECUTION_LIMIT_EXCEEDED` | HTTP 500, safe message "Execution limit exceeded", not retryable (P4-D6) |
| `AuditEventType.TOOL_MIGRATION_EXCEPTION_USED` | `tool.migration_exception_used` (§2.4) |
| `AuditEventType.ACTIVATION_REFUSED` | `agent.activation_refused`, with reason code only (§5) |

Existing codes, mappings and event values are unchanged (legacy-parity tests keep passing).

## 8. Compatibility impact summary

| Change | Affected | Legacy compatibility |
|---|---|---|
| §2 registry + operations | Projection/validation of every tool | Unregistered operations blocked by default; time-limited, audited exceptions only for grandfathered agents; requires registry backfill (§2.5) |
| §3 `VerifiedDefinition` | Loader return types (tests only) | None |
| §4 per-operation policy | Policy shape; definition hash | Legacy policies projected to one `invoke` operation; risk only ever raised |
| §5 activation | Production start-up | Legacy agents re-activated with signed records at cut-over |
| §6 engine | Additive, plus `Checkpoint.sequence` and `StateProvider.save` signature | No providers exist yet |
| §7 | Additive | Existing values unchanged |

## 9. Resolved questions

| ID | Question | Recommendation |
|---|---|---|
| D4-Q5 | **APPROVED (condition 6):** provider tool-name limits | Validated at definition time against a per-provider rule table: `bedrock` (Converse `ToolSpecification.name`: `[a-zA-Z0-9_-]+`, length 1–64), `azure_openai` ("a-z, A-Z, 0-9, underscores and dashes, maximum length 64"), `self_hosted` (OpenAI-compatible, same rule). Every model-visible name (`tool_name`, or `{tool_name}__{operation}`) must satisfy the rule of the definition's provider and be unique. Invalid or colliding names are **rejected** (`invalid_tool_name_for_provider`, `tool_name_collision`); **never truncated or rewritten** |
| D4-Q6 | **APPROVED (condition 7):** migration exceptions | At most 90 days; customer approval; limited scope; audit on every use; minimum `HIGH` effective risk; mandatory HITL; an expired exception never authorizes execution |
