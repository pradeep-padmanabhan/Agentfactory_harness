# Runtime Core contract draft.11 — Orchestrator delegation: proposal

Status: **PROPOSAL for contract review — not implemented.** Current contract `1.0.0-draft.10` (Core `0.4.8`). Target `1.0.0-draft.11` (Core `0.5.0`).

Basis: Orchestrator Phase 1 approval (2026-10-15) and `P0_PHASE6_LOCAL_PRODUCT_PLAN.md` §10. These approved architecture decisions apply:
- specialists run in separate runtimes and Harness instances;
- delegation only through authenticated, authorized runtime APIs;
- the Harness owns orchestration security, checkpoints and HITL;
- the engine stays pluggable, and LangGraph cannot bypass Harness controls;
- routing conditions are simple and declarative;
- aggregation defaults to concatenation, with model summarization optional;
- UI-created orchestrators default to sequential execution with an explicit specialist order;
- there is no implicit fallback;
- pinned specialist versions are kept while dependent workflows are active.

## 0. Principles

1. **Additive and fail-closed.** Every draft.10 provider, definition and checkpoint keeps working for single agents. An orchestrator definition is **activatable only** when every draft.11 requirement below is met; otherwise it is refused (as H-6 does today).
2. **Contracts carry ids, codes, counters and bounded untrusted content only.** No `SecurityContext`, secrets or framework objects cross a delegation boundary.
3. **The child is the enforcement point for its own execution.** The parent can only narrow, never widen.
4. **Every rule has a kit check** (`panasa_runtime_core.testing`).

## 1. Changes

### X11-1 Version-pinned specialist references

```python
class SpecialistRef(CoreModel):              # replaces SubAgentRef inside orchestration
    agent_id: AgentId
    version: PositiveInt                     # pinned definition version
    definition_hash: DefinitionHash          # pinned definition (sha256)
    agent_name: Label
    capability_description: ShortText = ""   # routing hint for `llm`; untrusted for the model
    order: NonNegativeInt                    # explicit, unique; sequential order and round robin
    ceiling: DelegationCeiling               # X11-6
```

**Rules:**
- unique `agent_id` and unique `order`;
- no self-reference;
- same tenant (checked by the Factory and again by the child at run time).

**Activation rule:** every specialist is pinned to a version that is approved and activatable for the environment. An unpinned legacy `SubAgentRef` stays **parseable** (projection compatibility) but fails validation with ERROR `specialist_not_pinned`, so the definition is not activatable.

### X11-2 Orchestration settings v2

```python
class OrchestrationStrategy(StrEnum):
    SEQUENTIAL = "sequential"    # pipeline in `order` (DEFAULT for UI-created orchestrators)
    PARALLEL = "parallel"        # bounded fan-out, then aggregation
    RULES = "rules"              # first matching rule selects one specialist
    LLM = "llm"                  # model selects among pinned specialists (validated operations)
    ROUND_ROBIN = "round_robin"

class Condition(CoreModel):      # declarative only; no regex, expressions or code (approved)
    field: Literal["message"]    # draft.11: the user message only
    op: Literal["contains", "not_contains", "equals", "starts_with", "one_of"]
    value: str | tuple[str, ...]  # ≤256 chars each, ≤32 values
    case_sensitive: bool = False

class Rule(CoreModel):
    when: tuple[Condition, ...] = Field(min_length=1, max_length=8)   # AND
    route_to: AgentId                                                  # must be a specialist

class SequentialStep(CoreModel):
    agent_id: AgentId
    input: Literal["original", "previous"] = "previous"
    condition: tuple[Condition, ...] = ()          # skip the step when not all true
    on_failure: Literal["stop", "skip", "fallback"] = "stop"

class Aggregation(CoreModel):
    mode: Literal["concatenate", "summarize"] = "concatenate"   # approved default
    max_child_output_chars: PositiveInt = Field(default=8_000, le=32_000)

class OrchestrationLimits(CoreModel):
    max_delegation_depth: int = Field(default=2, ge=1, le=5)
    max_total_steps: int = Field(default=20, ge=1, le=200)        # whole run tree
    max_parallel: int = Field(default=4, ge=1, le=8)
    tree_token_budget: PositiveInt | None = None
    tree_cost_budget_usd: PositiveFloat | None = None
    tree_timeout_seconds: int = Field(default=300, ge=1, le=3600)

class OrchestrationSettings(CoreModel):        # draft.11 shape
    specialists: tuple[SpecialistRef, ...] = Field(min_length=1, max_length=64)
    strategy: OrchestrationStrategy = OrchestrationStrategy.SEQUENTIAL
    sequence: tuple[SequentialStep, ...] = ()  # empty → all specialists in `order`
    rules: tuple[Rule, ...] = ()               # required for RULES; no implicit default route
    fallback_agent_id: AgentId | None = None   # EXPLICIT only; used only by on_failure="fallback"
    aggregation: Aggregation = Aggregation()
    limits: OrchestrationLimits = OrchestrationLimits()
```

**Rules:**
- `RULES` with no match: the run completes with a `no_route` result (code). It **never** falls back implicitly.
- `fallback_agent_id` must be one of the specialists, and is used only where a step says `on_failure="fallback"`.
- `PARALLEL` selects all specialists, bounded by `max_parallel`.
- The legacy `execution_mode` (UI "Sequential"/"Parallel") maps to `SEQUENTIAL`/`PARALLEL`. The legacy `routing_strategy` values map as follows: `pipeline`→`SEQUENTIAL`, `broadcast`→`PARALLEL`, others unchanged.

### X11-3 Run lineage and correlation

```python
class RunLineage(CoreModel):
    root_run_id: RunId
    correlation_id: Identifier                 # = root_run_id (stable across the tree)
    parent_run_id: RunId | None = None         # None for a root run
    parent_agent_id: AgentId | None = None
    parent_version: PositiveInt | None = None
    depth: NonNegativeInt = 0
    ancestry: tuple[AgentId, ...] = ()         # pinned agents from the root; cycle check
```

- `ExecutionState` and `Checkpoint` metadata gain an optional `lineage` field.
- A draft.10 checkpoint without lineage is a root run.
- Audit attribute keys `root_run_id`, `parent_run_id`, `correlation_id` and `depth` become allow-listed. No other new keys.

### X11-4 Delegation request, context and result

```python
class DelegationTarget(CoreModel):
    agent_id: AgentId
    version: PositiveInt
    definition_hash: DefinitionHash

class RunTreeEnvelope(CoreModel):              # remaining shared budget at issue time
    steps_remaining: NonNegativeInt
    tokens_remaining: NonNegativeInt | None
    cost_remaining_usd: NonNegativeFloat | None
    deadline: AwareDatetime
    max_parallel: PositiveInt

class DelegationContext(CoreModel):
    tenant_id: TenantId
    lineage: RunLineage                        # child's lineage (depth = parent + 1)
    target: DelegationTarget
    ceiling: DelegationCeiling                 # X11-6, already intersected by the parent
    envelope: RunTreeEnvelope
    root_run_ref: Annotated[str, ...]          # H-5 ledger reference of the ROOT run
    delegation_key: DelegationKey              # X11-8
    issued_at: AwareDatetime

class DelegationRequest(CoreModel):
    context: DelegationContext
    input: Annotated[str, StringConstraints(min_length=1, max_length=100_000)]
    input_trust: Literal["user", "untrusted_agent"]   # the child guards it accordingly
    request_digest: Sha256Hex                  # canonical digest of (context, input)

class DelegationStatus(StrEnum):
    COMPLETED = "completed"
    PENDING_REVIEW = "pending_review"          # child paused for its own HITL
    DENIED = "denied"                          # refused by the child (identity, ceiling, pin, cycle…)
    FAILED = "failed"
    LIMIT_EXCEEDED = "limit_exceeded"          # depth, steps, tokens, cost, deadline, parallelism

class DelegationUsage(CoreModel):
    input_tokens: NonNegativeInt = 0
    output_tokens: NonNegativeInt = 0
    cost_usd: NonNegativeFloat | None = None   # unknown is None, never 0
    steps: NonNegativeInt = 0

class DelegationResult(CoreModel):
    delegation_key: DelegationKey
    status: DelegationStatus
    child_run_id: RunId | None = None
    child_review_id: ReviewId | None = None    # only with PENDING_REVIEW
    output: Annotated[str, StringConstraints(max_length=32_000)] | None = None  # UNTRUSTED
    usage: DelegationUsage = DelegationUsage()
    reason_code: ReasonCode | None = None      # required for DENIED/FAILED/LIMIT_EXCEEDED
```

Field-combination rules are enforced by validators: `output` only with COMPLETED, `child_review_id` only with PENDING_REVIEW, and so on.

### X11-5 `DelegationProvider` capability

```python
@runtime_checkable
class DelegationProvider(Protocol):
    async def delegate(self, request: DelegationRequest, security_context: SecurityContext) -> DelegationResult:
        """Deliver to the pinned target's runtime and return its result. Idempotent by
        delegation_key: a repeat with the same request_digest returns the stored result and
        never re-executes; a repeat with a different digest is DENIED (replay_conflict).
        Never raises for a child refusal (that is DENIED/LIMIT_EXCEEDED); raises only for
        transport failures, which the Harness treats as FAILED with the hold kept."""

    async def status(self, delegation_key: DelegationKey, security_context: SecurityContext) -> DelegationResult:
        """Current result of an earlier delegation (resume after a child review)."""
```

- New `CapabilityName.DELEGATION`. It is REQUIRED for orchestrator definitions, DISABLED for standard agents, and security-critical.
- The child-side runtime API (`POST /delegations`) is the server half. It belongs to the runtime-api workspace, not Core.

### X11-6 Delegated identity and authorization ceiling

```python
class DelegationCeiling(CoreModel):
    operations: tuple[ToolName, ...] | Literal["child_definition"]   # explicit set, or the child's own
    max_risk: RiskLevel = RiskLevel.MEDIUM          # child operations above it are denied
    allow_review_pause: bool = True                 # False → child HIGH/DESTRUCTIVE ops denied
```

**Effective child operations** = child `exposed_operations` ∩ `ceiling.operations` ∩ risk ≤ `max_risk`.

**Monotonic narrowing:** at depth n+1 the parent intersects its own received ceiling with the specialist ref's ceiling before issuing. A child never receives an operation, risk or pause permission that its parent did not have.

**Identity:**
- The child's `SecurityContext` is issued **by the child runtime's authentication step** from the authenticated parent service credential:
  - `principal_type=SERVICE`;
  - `principal_id = "agent:<parent_agent_id>@v<parent_version>"`;
  - `scopes={"delegation:invoke"}`.
- The end-user subject is carried as `SubjectSource.DELEGATED`, `asserted_by` the parent principal. This is the existing rule: only API_KEY or SERVICE principals may assert a delegated subject.
- `IdentitySettings` gains `accept_delegation_from: tuple[AgentId, ...]` (default empty). A child refuses (DENIED `delegation_not_accepted`) unless the parent agent is listed. It refuses a subject-bearing delegation unless `delegated_subjects` is enabled. It never silently runs anonymous.

### X11-7 Untrusted specialist output

- `ContentTrust.UNTRUSTED_AGENT` is added.
- Child output enters the parent only as an UNTRUSTED_AGENT segment: through the context guardrail (`GuardrailContextRequest`), labelled, ranked with the other untrusted items, never in the system position (R65), and truncated to `max_child_output_chars`.
- `summarize` aggregation sends child outputs to the parent model as untrusted segments only.

### X11-8 Idempotency and replay prevention

```python
DelegationKey = Annotated[str, StringConstraints(pattern=r"^dk1-[0-9a-f]{64}$")]
# dk1 = HMAC(k_derived("panasa:delegation-key:v1"), tenant ‖ parent_agent ‖ parent_run ‖ step_seq ‖ index)
```

- The key is deterministic for the parent (stable across resume and restart, like H-5) and unpredictable to others.
- The child stores `(tenant, child_agent, delegation_key) → (request_digest, result)`.
- **Replay rules:**
  - same key and same digest → stored result;
  - same key with a different digest → DENIED `replay_conflict`;
  - `issued_at` older than the envelope deadline → DENIED `delegation_expired`;
  - target pin ≠ the running definition → DENIED `pin_mismatch`;
  - target already in `lineage.ancestry` → DENIED `cycle_detected`;
  - `depth > limits.max_delegation_depth` → LIMIT_EXCEEDED.

### X11-9 Parent waiting state and HITL coordination

- `ReviewKind.DELEGATION_PENDING` is added.
- When one or more children return PENDING_REVIEW, the parent:
  - saves the delegation table (key, status, child run id, child review id) in its run state;
  - creates **one** `DELEGATION_PENDING` review listing the pending delegation keys (no tool call, so P4-D5 holds);
  - interrupts.
- Humans decide **the child's** `TOOL_APPROVAL` review only. A `DELEGATION_PENDING` review **cannot be decided by a human**: the HITL decide API refuses that kind.
- The new HITL method `settle_delegation_wait(review_id, security_context)` may be called only by the same agent's runtime principal. It sets the review final (APPROVED = "all delegations terminal") after the Harness has verified every pending key through `DelegationProvider.status`. It is idempotent and refuses foreign or unknown reviews.
- Claim-once semantics are unchanged, so a duplicate parent resume never re-runs steps.
- A child rejection or timeout is a **child result** (`DENIED`/`COMPLETED` with a denial), handled by the step's `on_failure`. It is not a parent failure.
- Expiry: the parent review's lifetime is ≥ the longest child review timeout plus margin, under the same CS-1 latch.

### X11-10 Shared run-tree budgets and concurrency

- Each agent's own `QuotaProvider` stays authoritative for that agent's money (no double charging).
- The **envelope** is a limit, not a charge. The parent subtracts each child's reported usage (steps, tokens, cost) and refuses further delegation (LIMIT_EXCEEDED) when any dimension would go negative, or when `deadline` has passed.
- Concurrency: at most `max_parallel` delegations in flight per orchestrator step, and the envelope's `max_parallel` across the tree. Both are enforced by the parent Harness, and re-checked by the child against the envelope.
- The gateway local ledger caps the tree by `root_run_ref` (gateway change, not Core).

### X11-11 Audit and operator scopes

New `AuditEventType` values, with ids, codes and counters only:
- `agent.delegation.requested`
- `agent.delegation.completed`
- `agent.delegation.pending`
- `agent.delegation.denied`
- `agent.delegation.limit_exceeded`
- `agent.delegation.received` (child side)

Attributes are `delegation_key`, `target_agent_id`, `target_version`, `child_run_id`, `reason_code`, `depth` and the lineage keys.

`OperatorScope` gains `hitl:decide` and `run:read` (approved), each checked against the tenant, agent and resource by `require_operator_scope`.

## 2. Version compatibility and migration

| Item | Rule |
|---|---|
| Contract version | `1.0.0-draft.11`; additive for standard agents. Core `0.5.0` (minor: new enum values and protocol) |
| Definitions | `definition_schema_version` stays `"1"`: new orchestration fields are optional with defaults. `SubAgentRef`/`sub_agents` are accepted for parsing (legacy projection) and translated to `SpecialistRef`; an unpinned ref is an ERROR (not activatable). The definition hash covers the new fields, so a pin change is a new version (R23) |
| Legacy projection | Legacy `OrchestrationConfig` maps to draft.11. Pins come from a new `CatalogResolver.resolve_agent_pin(tenant, agent_id) -> (version, hash) \| None` (Factory: the specialist's ACTIVE version at save). `pipeline`/`broadcast` are renamed; `rules` has no legacy syntax, so it is reported as unmapped |
| Checkpoints | Draft.10 checkpoints have no lineage and are treated as root runs. Orchestrator checkpoints require draft.11 |
| Providers | Unchanged for standard agents. `DelegationProvider` is required only when an orchestrator definition is active. `HITLProvider` adds `settle_delegation_wait` (a stub that raises is acceptable for runtimes that never host orchestrators; the kit verifies the refusal) |
| Enum additions | `ContentTrust.UNTRUSTED_AGENT`, `ReviewKind.DELEGATION_PENDING`, `CapabilityName.DELEGATION`, audit types, operator scopes: a consumer exhaustively matching draft.10 enums must handle the new values (kit `check_enum_exhaustiveness` lists them) |
| Harness | H-6 refusal stays until H-7 implements draft.11 orchestration, then becomes "refuse unless every draft.11 requirement holds" |

## 3. Contract kit additions

| Check | Enforces |
|---|---|
| `check_delegation_idempotent` | Same key and digest → same result, no second execution |
| `check_delegation_replay_conflict` | Same key, different digest → DENIED `replay_conflict` |
| `check_delegation_tenant_refused` | Foreign tenant → DENIED, no execution |
| `check_delegation_pin_enforced` | Wrong version or hash → DENIED `pin_mismatch` |
| `check_delegation_ceiling_narrows` | Child cannot use an operation outside child ∩ ceiling, or above `max_risk` |
| `check_delegation_cycle_and_depth` | Ancestry cycle → DENIED; depth over limit → LIMIT_EXCEEDED |
| `check_delegation_envelope` | Exhausted steps, tokens, cost or deadline → LIMIT_EXCEEDED before any model call |
| `check_delegation_identity` | Unlisted parent → DENIED; subject without delegation enabled → DENIED; never anonymous fallback |
| `check_delegation_errors_safe` | Results and audit carry codes, ids and bounded output only |
| `check_delegation_wait_not_human_decidable` | The human decide API refuses `DELEGATION_PENDING`; settling requires the same agent's runtime |
| `check_specialist_refs_pinned` | Unpinned or duplicate-order or self-referencing specialists are not activatable |
| `check_condition_dsl_bounded` | Only the listed operators; size limits; no evaluation of anything else |

## 4. Review questions

1. **X11-9:** is a non-human, runtime-settled `DELEGATION_PENDING` review acceptable inside the HITL provider? The alternative is a separate `DelegationWaitStore`. The recommendation keeps the claim-once and expiry semantics in one place.
2. **X11-6:** default `max_risk = MEDIUM` for specialist ceilings, so HIGH/DESTRUCTIVE child operations require an explicit ceiling. Is that conservative default acceptable?
3. **X11-2:** `Condition.field` is limited to the user message in draft.11; structured-input fields come later.
4. **X11-4:** bounding child output at 32,000 characters (default 8,000) keeps parent run state under 256 KiB for up to 8 parallel children. Larger outputs need payload-store references (draft.12).
5. **X11-6:** parent service credentials are per (parent pin, child pin), provisioned by the deployer. Is a signed `DelegationContext` needed in draft.11, or later hardening?
