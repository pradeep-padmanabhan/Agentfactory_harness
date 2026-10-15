# Runtime Core contract draft.11 — Orchestrator delegation

Status: **v3 — APPROVED and IMPLEMENTED as contracts in Core `0.5.0` (`1.0.0-draft.11`).** No runtime delegation exists yet; H-6 still refuses every orchestrator.
- Previous contract: `1.0.0-draft.10` (Core `0.4.8`).
- The review questions (§18) are answered by D11-A1..A6 (`DECISIONS_AND_CONFLICTS.md`).
- §19 lists where the implementation differs from the v2 text; the code and §19 take precedence.
- Migration: `P0_CORE_DRAFT11_MIGRATION.md`.
- Supersedes the v1 proposal of 2026-10-15 (`80689ae`); v1 → v2 changes are listed in §16.

Basis: H-6 acceptance and draft.11 decisions (2026-10-15), architecture decisions OA-1..OA-8, and `P0_PHASE6_LOCAL_PRODUCT_PLAN.md` §10–§12. H-6 refusal stays active until the orchestrator implementation passes the Phase 1 acceptance gates (decision 8).

## 0. Decision coverage

| # | Decision (2026-10-15) | Contract items |
|---|---|---|
| 1 | Runtime-owned WAITING_ON_SPECIALISTS record in HITL persistence; never a human review, never exposed as one | X11-10 |
| 2 | Default specialist ceiling MEDIUM; HIGH needs parent authorization + specialist authorization + initiating-principal authority + applicable HITL | X11-4, X11-5 |
| 3 | Authenticated, integrity-protected delegation context in Phase 1 | X11-6 |
| 4 | Short-lived, scoped runtime-to-runtime credentials; independent specialist-side validation, expiry, rotation, revocation | X11-6 |
| 5 | Forward verified delegated user or service-principal identity, never credentials | X11-5, X11-6 |
| 6 | Pinned specialist versions and hashes preserved throughout active orchestrator runs | X11-1, X11-9, §15 |
| 7 | Admin-managed local connector registry with approved operations, schemas and risk | X11-14 |
| 8 | H-6 stays active until acceptance gates pass | §15 |

## 1. Principles

1. **Additive for single agents; fail-closed for orchestrators.** No draft.10 standard-agent behaviour changes. An orchestrator is activatable only when every draft.11 rule holds.
2. **The specialist is the enforcement point for its own execution.** It validates every delegation independently and never trusts the parent's say-so for anything it can verify itself. The parent can only narrow.
3. **Ids, codes, counters and bounded untrusted content only** cross a delegation. Never `SecurityContext`, user credentials, secrets or framework objects.
4. **Every rule has a contract-kit check or a negative security test** (§17).

## 2. X11-1 Specialist references — immutable version and hash pins

```python
class SpecialistRef(CoreModel):
    agent_id: AgentId
    version: PositiveInt                     # pinned, immutable definition version (R08)
    definition_hash: DefinitionHash          # pinned definition (sha256), verified by the specialist
    agent_name: Label
    capability_description: ShortText = ""   # routing hint; untrusted text for the model
    order: NonNegativeInt                    # explicit, unique (OA-6)
    grant: DelegationGrant                   # X11-4 (parent-side authorization)
```

- Pins are part of the orchestrator definition, so they are covered by its definition hash. Changing a pin is a new orchestrator version (R23).
- `agent_id` and `order` must be unique; self-reference is refused; the specialist must be in the same tenant.
- **Activation rule:** every specialist pin names an **approved, activatable** version in the same environment. Otherwise validation ERROR `specialist_not_pinned` or `specialist_not_approved`.
- Legacy `SubAgentRef` stays parseable for projection only; unpinned refs are never activatable.

## 3. X11-2 Orchestration settings v2

```python
class OrchestrationStrategy(StrEnum):
    SEQUENTIAL = "sequential"        # explicit `order`; DEFAULT (OA-6)
    PARALLEL = "parallel"            # bounded fan-out, then aggregation
    RULES = "rules"                  # declarative conditions (OA-4)
    LLM = "llm"                      # model chooses among pinned specialists only
    ROUND_ROBIN = "round_robin"

class RoutingCondition(CoreModel):   # no regex, expressions or code
    field: Literal["message"]
    op: Literal["contains", "not_contains", "equals", "starts_with", "one_of"]
    value: Annotated[str, StringConstraints(max_length=256)] | tuple[Annotated[str, StringConstraints(max_length=256)], ...]
    case_sensitive: bool = False

class Rule(CoreModel):
    when: tuple[RoutingCondition, ...] = Field(min_length=1, max_length=8)   # all must hold
    route_to: AgentId

class SequentialStep(CoreModel):
    agent_id: AgentId
    input: Literal["original", "previous"] = "previous"
    condition: tuple[RoutingCondition, ...] = ()
    on_failure: Literal["stop", "skip", "fallback"] = "stop"

class Aggregation(CoreModel):
    mode: Literal["concatenate", "summarize"] = "concatenate"        # OA-5
# Specialist output limit: SPECIALIST_OUTPUT_MAX_CHARS = 32_000 (D11-A6), not configurable

class OrchestrationLimits(CoreModel):
    max_delegation_depth: int = Field(default=2, ge=1, le=5)
    max_total_steps: int = Field(default=20, ge=1, le=200)           # whole run tree
    max_parallel: int = Field(default=4, ge=1, le=8)
    tree_max_tokens: PositiveInt | None = None
    tree_cost_budget_usd: PositiveFloat | None = None
    tree_timeout_seconds: int = Field(default=300, ge=1, le=3600)
    specialist_budgets: tuple[SpecialistBudget, ...] = ()      # D11-A4 per-specialist caps

class OrchestrationSettings(CoreModel):
    specialists: tuple[SpecialistRef, ...] = Field(min_length=1, max_length=64)
    strategy: OrchestrationStrategy = OrchestrationStrategy.SEQUENTIAL
    sequence: tuple[SequentialStep, ...] = ()
    rules: tuple[Rule, ...] = ()
    fallback_agent_id: AgentId | None = None    # explicit only (OA-7)
    aggregation: Aggregation = Aggregation()
    limits: OrchestrationLimits = OrchestrationLimits()
```

**Rules:**
- No implicit fallback: `RULES` with no match gives `no_route`.
- `fallback_agent_id` must be a specialist and is used only where a step has `on_failure="fallback"`.
- `rules` is required for `RULES`; every `route_to` and `sequence.agent_id` must be a pinned specialist.
- Legacy mapping: `execution_mode` Sequential/Parallel → `SEQUENTIAL`/`PARALLEL`; `routing_strategy` `pipeline` → `SEQUENTIAL`, `broadcast` → `PARALLEL`.

## 4. X11-3 Run lineage and correlation

```python
class SpecialistPin(CoreModel):
    agent_id: AgentId
    version: PositiveInt
    definition_hash: DefinitionHash

class RunLineage(CoreModel):
    root_run_id: RunId
    correlation_id: Identifier                     # = root_run_id
    parent_run_id: RunId | None = None
    parent: SpecialistPin | None = None            # the delegating orchestrator's pin
    depth: NonNegativeInt = 0
    ancestry: tuple[SpecialistPin, ...] = ()       # pins from the root to the parent
```

- `ExecutionState` and `Checkpoint` metadata gain an optional `lineage`. A draft.10 checkpoint without one is a root run.
- Lineage is set **only** by the Harness from a verified assertion (X11-6), never from request input.
- Audit attribute keys `root_run_id`, `parent_run_id`, `correlation_id` and `depth` become allow-listed.

## 5. X11-4 Parent authorization — `DelegationGrant` (default MEDIUM)

```python
class DelegationGrant(CoreModel):                 # orchestrator definition, per specialist
    operations: tuple[ToolName, ...] | Literal["specialist_definition"] = "specialist_definition"
    max_risk: Literal["LOW", "MEDIUM", "HIGH"] = "MEDIUM"   # decision 2 default
    allow_review_pause: bool = True
```

`DESTRUCTIVE` is **never** delegable in Phase 1, regardless of HITL (D11-A1); it is not representable in any delegable risk field.

## 6. X11-5 Specialist authorization, initiating authority and identity

```python
class DelegationAcceptance(CoreModel):            # SPECIALIST definition (identity settings)
    orchestrator_agent_id: AgentId
    max_risk: Literal["LOW", "MEDIUM", "HIGH"] = "MEDIUM"
    accept_delegated_subjects: bool = False

class IdentitySettings(CoreModel):                # existing model, field added
    ...
    accept_delegation_from: tuple[DelegationAcceptance, ...] = ()   # empty: refuses all delegation

class InitiatorAuthority(CoreModel):              # computed by the ROOT runtime's auth step
    principal_type: PrincipalType                 # JWT | API_KEY | SERVICE (no credentials)
    principal_id: PrincipalId
    subject_id: SubjectId | None                  # verified subject only
    subject_source: SubjectSource | None          # AUTHENTICATED | DELEGATED
    max_risk: Literal["LOW", "MEDIUM", "HIGH"]    # from the root definition's initiator policy
```

**Effective specialist operations at depth n:**

```
exposed(specialist definition)
  ∩ grant.operations (each orchestrator on the path)
  ∩ risk ≤ min( grant.max_risk (each hop),
                acceptance.max_risk (the specialist's entry for its parent),
                initiator.max_risk )
```

HIGH-risk operations additionally need the specialist's own HITL approval. They are already HIGH → approval in the Harness, and `allow_review_pause` must be true on every hop.

- **Initiator authority (D11-A2)** comes from **verified scopes**, never from the principal type alone. The root definition lists `identity.high_risk_initiator_scopes`; `derive_initiator_authority` grants HIGH only when the authenticated `SecurityContext.scopes` (issued by the authentication step from roles or server-side authorization) contain one of them. Default: every initiator gets MEDIUM.
- **Identity forwarding (decision 5).** The child's `SecurityContext` is issued by the **child's own authentication step** from the verified assertion:
  - `principal_type=SERVICE`;
  - `principal_id="agent:<parent_agent>@v<parent_version>"`;
  - `scopes={"delegation:invoke"}`.
- The forwarded end-user subject (if any) is `DELEGATED`, `asserted_by` that service principal, and **only** if the acceptance entry has `accept_delegated_subjects=True`. Otherwise a subject-bearing delegation is DENIED (`subject_not_accepted`), never run anonymously.
- No token, password, API key or session credential is ever forwarded; only verified identifiers.

## 7. X11-6 Delegation assertion — authenticated, integrity-protected, short-lived (decisions 3 and 4)

```python
class DelegationClaims(CoreModel):
    issuer: SpecialistPin                      # the delegating orchestrator (agent, version, hash)
    audience: SpecialistPin                    # the pinned specialist
    tenant_id: TenantId
    operation: DelegationOperation             # delegate | status | cancel (D11-A3, D11-A5)
    delegation_key: DelegationKey              # X11-8 (idempotency)
    nonce: Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{32}$")]   # single use
    request_digest: Sha256Hex                  # binds the exact request body
    lineage: RunLineage                        # the CHILD's lineage (depth = parent + 1)
    grant: DelegationGrant                     # already intersected along the path
    initiator: InitiatorAuthority
    envelope: EnvelopeSlice                    # X11-11
    root_run_ref: LedgerRunRef                 # H-5 reference of the ROOT run
    issued_at: AwareDatetime
    expires_at: AwareDatetime                  # issued_at + ≤ 120 s

class DelegationAssertion(CoreModel):
    claims: DelegationClaims
    key_id: Identifier
    algorithm: SignatureAlgorithm              # ED25519 | ECDSA_P256_SHA256 (existing Core enum)
    signature: Base64UrlBytes

def canonical_delegation_payload(claims: DelegationClaims) -> bytes: ...   # sorted-key JSON, UTF-8
```

**Signing and verification:**
- **Signing:** the orchestrator runtime signs with its **delegation signing key**, bound to its own pin. Production: customer KMS (private key never exported). Local: key file in the data directory, development only.
- **Verification:** the specialist uses the existing `SignatureVerifier` protocol over a separate **delegation trust set**. Each trust anchor binds `key_id → issuer agent_id (+ allowed versions)` and one algorithm. Anchors are provisioned by the deployer: Factory locally, customer pipeline in production. The Harness `AsymmetricSignatureVerifier` (Ed25519, P-256, `revoked_key_ids`) is reused.

**Lifetime, rotation and revocation:**
- **Short-lived:** `expires_at - issued_at ≤ 120 s`, clock tolerance 5 s (CS-1 drift alarm at 1 s).
- **Scoped:** one audience pin, one request digest, one nonce.
- **Rotation:** several `key_id`s may be valid at once (overlap window). The trust set is re-read within 60 s, and on any unknown key id it is refreshed once, then fails closed.
- **Revocation:** a revoked `key_id` is never trusted (revocation wins, existing mechanism).

**Specialist-side validation, in order; every failure is DENIED with the listed code, audited, and nothing executes:**
1. Well-formed: `assertion_invalid`.
2. `key_id` trusted for `algorithm` and not revoked: `assertion_untrusted`.
3. Signature over the canonical payload: `assertion_invalid`.
4. `issued_at ≤ now + tol` and `now ≤ expires_at + tol`: `assertion_expired`.
5. The key's tenant trust domain equals `claims.tenant_id` (one customer key per tenant trust domain, D11-A5): `issuer_mismatch`.
6. `audience` equals the running definition (agent, version, hash): `pin_mismatch`.
7. `tenant_id` equals the specialist tenant: `tenant_mismatch`.
7b. `operation` equals the endpoint being called (a status assertion cannot start work): `operation_mismatch`.
8. The issuer is in `accept_delegation_from`: `delegation_not_accepted`.
9. `request_digest` equals the digest of the received body: `request_tampered`.
10. Nonce unseen (replay cache retained until `expires_at + tol`): `assertion_replayed`.
11. Lineage: depth ≤ the root limit (carried in the envelope) and the specialist pin not in `ancestry`: `depth_exceeded` / `cycle_detected`.
12. Envelope not exhausted and deadline not passed: `steps_exhausted`, `tokens_exhausted`, `cost_exhausted`, `deadline_passed`.
13. Subject acceptance: `subject_not_accepted`.
14. Idempotency (X11-8).

**Transport:** the assertion travels in a request header of the Runtime API (`POST /delegations`), over TLS in production and loopback locally. Possession of the assertion alone authorises only that one delegation.

## 8. X11-7 Delegation request, result and failure types

```python
class DelegationRequest(CoreModel):
    input: Annotated[str, StringConstraints(min_length=1, max_length=100_000)]
    input_trust: Literal["user", "untrusted_agent"]

class DelegationStatus(StrEnum):
    COMPLETED = "completed"
    PENDING_REVIEW = "pending_review"
    DENIED = "denied"
    FAILED = "failed"
    LIMIT_EXCEEDED = "limit_exceeded"
    CANCELLED = "cancelled"

class DelegationReason(StrEnum):     # CLOSED set; results and audit carry only these
    # DENIED
    ASSERTION_INVALID = "assertion_invalid"; ASSERTION_UNTRUSTED = "assertion_untrusted"
    ASSERTION_EXPIRED = "assertion_expired"; ASSERTION_REPLAYED = "assertion_replayed"
    ISSUER_MISMATCH = "issuer_mismatch"; PIN_MISMATCH = "pin_mismatch"
    TENANT_MISMATCH = "tenant_mismatch"; DELEGATION_NOT_ACCEPTED = "delegation_not_accepted"
    REQUEST_TAMPERED = "request_tampered"; REPLAY_CONFLICT = "replay_conflict"
    CYCLE_DETECTED = "cycle_detected"; SUBJECT_NOT_ACCEPTED = "subject_not_accepted"
    # LIMIT_EXCEEDED
    DEPTH_EXCEEDED = "depth_exceeded"; STEPS_EXHAUSTED = "steps_exhausted"
    TOKENS_EXHAUSTED = "tokens_exhausted"; COST_EXHAUSTED = "cost_exhausted"
    DEADLINE_PASSED = "deadline_passed"; PARALLELISM_EXCEEDED = "parallelism_exceeded"
    # FAILED
    SPECIALIST_UNAVAILABLE = "specialist_unavailable"; SPECIALIST_FAILED = "specialist_failed"
    OUTPUT_REJECTED = "output_rejected"; OUTPUT_TOO_LARGE = "output_too_large"   # D11-A6
    # DENIED also: OPERATION_MISMATCH = "operation_mismatch",
    #              DESTRUCTIVE_NOT_DELEGABLE = "destructive_not_delegable"
    # COMPLETED outcomes that are not answers
    REVIEW_REJECTED = "review_rejected"; REVIEW_TIMED_OUT = "review_timed_out"; NO_ROUTE = "no_route"

class DelegationUsage(CoreModel):
    input_tokens: NonNegativeInt = 0; output_tokens: NonNegativeInt = 0
    cost_usd: NonNegativeFloat | None = None      # unknown is None, never 0
    steps: NonNegativeInt = 0

class DelegationResult(CoreModel):
    delegation_key: DelegationKey
    status: DelegationStatus
    child_run_id: RunId | None = None
    child_review_id: ReviewId | None = None       # only with PENDING_REVIEW
    output: Annotated[str, StringConstraints(max_length=32_000)] | None = None   # UNTRUSTED (X11-12)
    usage: DelegationUsage = DelegationUsage()
    reason: DelegationReason | None = None
```

- Validators enforce the field combinations: `output` only with COMPLETED; `child_review_id` only with PENDING_REVIEW; `reason` required for DENIED/FAILED/LIMIT_EXCEEDED; CANCELLED carries no reason; reason families match the status (`REASONS_BY_STATUS`).
- **Transport failures** (no result received) are not a `DelegationResult`. The parent Harness treats them as FAILED/`specialist_unavailable`, keeps the slice reserved (X11-11), and may re-issue with the same key (idempotent).

**`DelegationProvider` capability** (`CapabilityName.DELEGATION`: REQUIRED for orchestrators, DISABLED for standard agents, security-critical):

```python
class DelegationProvider(Protocol):
    async def delegate(self, assertion: DelegationAssertion, request: DelegationRequest,
                       security_context: SecurityContext) -> DelegationResult: ...
    async def status(self, assertion: DelegationAssertion,
                     security_context: SecurityContext) -> DelegationResult: ...   # fresh assertion, same key
    async def cancel(self, assertion: DelegationAssertion,
                     security_context: SecurityContext) -> DelegationResult: ...
```

The provider only transports. The specialist-side checks run in the **specialist's Harness**, which the Runtime API's `POST /delegations` handler feeds, and never in the provider.

## 9. X11-8 Idempotency and replay prevention

```python
DelegationKey = Annotated[str, StringConstraints(pattern=r"^dk1-[0-9a-f]{64}$")]
# dk1 = HMAC(k_derived("panasa:delegation-key:v1"),
#            len-prefixed tenant ‖ parent agent ‖ parent run id ‖ step sequence ‖ batch index)
```

The key is deterministic for the parent, so it is stable across resume and restart (as in H-5), and unpredictable to anyone else.

| Situation | Specialist answer |
|---|---|
| New key | Execute; store `(tenant, specialist pin, key) → (request_digest, result)` |
| Same key and digest, fresh assertion | Stored result (or current status if still running or paused); **never re-executes** |
| Same key, different digest | DENIED `replay_conflict` |
| Reused nonce | DENIED `assertion_replayed` (independent of the key) |
| Same key under another specialist pin | Not found → executes only if the assertion's audience is this pin. Keys are namespaced per pin |

Result-store retention is at least the tree deadline plus the longest review lifetime.

## 10. X11-10 WAITING_ON_SPECIALISTS — runtime-owned coordination record (decision 1)

```python
class PauseKind(StrEnum):                       # engine interrupt kinds
    TOOL_APPROVAL = "tool_approval"             # = ReviewKind values (human reviews)
    CONVERSATION_REVIEW = "conversation_review"
    WAITING_ON_SPECIALISTS = "waiting_on_specialists"   # NOT a review

class SpecialistWaitStatus(StrEnum):
    OPEN = "open"; SETTLED = "settled"; EXPIRED = "expired"; CANCELLED = "cancelled"

class PendingSpecialist(CoreModel):
    delegation_key: DelegationKey
    specialist: SpecialistPin
    child_run_id: RunId
    child_review_id: ReviewId                   # the specialist's own human review

class SpecialistWait(CoreModel):
    wait_id: Annotated[str, StringConstraints(pattern=r"^SWAIT-[0-9a-f]{32}$")]
    tenant_id: TenantId; agent_id: AgentId; run_id: RunId
    pending: tuple[PendingSpecialist, ...] = Field(min_length=1, max_length=8)
    status: SpecialistWaitStatus
    opened_at: AwareDatetime; expires_at: AwareDatetime; settled_at: AwareDatetime | None = None
```

**Persistence:** in the HITL provider, through a **separate interface** that is not part of the human-review API:

```python
class SpecialistWaitStore(Protocol):            # implemented by HITL persistence providers
    async def open_wait(self, wait: SpecialistWait, security_context: SecurityContext) -> None: ...
    async def get_wait(self, wait_id: str, run_id: str, security_context: SecurityContext) -> SpecialistWait: ...
    async def settle_wait(self, wait_id: str, run_id: str, security_context: SecurityContext) -> bool: ...  # OPEN → SETTLED once
    async def claim_wait(self, wait_id: str, run_id: str, security_context: SecurityContext) -> bool: ...   # single use, SETTLED only
    async def cancel_wait(self, wait_id: str, run_id: str, security_context: SecurityContext) -> bool: ...
```

**Never exposed as a review:**
- `HITLProvider.get_decision`, `claim_resume`, any reviewer list or decide API, and every operator `hitl:decide` endpoint treat a wait id as **unknown** (`LookupError`; no existence oracle).
- Waits are visible only through `run:read` as a run state ("waiting on specialists"), never as an approvable item.
- `settle_wait`/`claim_wait` accept only an `AGENT_RUN`-class context of the **same tenant, agent and run** (the parent Harness). An OPERATOR context is refused.

**Lifecycle:**
1. Children return PENDING_REVIEW. The parent saves its delegation table, calls `open_wait` (one wait per run, P4-D5), and interrupts with `PauseKind.WAITING_ON_SPECIALISTS`.
2. Humans decide each **specialist's own** review in the specialist's HITL (`hitl:decide` on the specialist). The Factory resumes the specialist (`POST /approvals/{id}/resume`), and the specialist completes or reports a denial.
3. The Factory requests the parent resume. The parent Harness:
   - reads the wait;
   - calls `DelegationProvider.status` with a fresh assertion for each pending key;
   - **if any child is non-terminal**, refuses the resume with `specialists_pending` (wait unchanged, nothing claimed);
   - **if all are terminal**, calls `settle_wait`, then `claim_wait` (single use), then `engine.resume`;
   - the `delegate` step then reads stored results through the idempotent key.
4. **Expiry:** `expires_at` = the latest child review expiry + `APPROVAL_EXPIRY_MARGIN` + the tree deadline remainder, with the CS-1 latch (never reverts). An expired wait resumes as `review_timed_out` results for the pending children.
5. **Cancellation:** cancelling the parent run sets the wait to CANCELLED and calls `DelegationProvider.cancel` for each pending key (best effort, audited).

**Engine contract change:**
- `InterruptRequest.kind` widens from `ReviewKind` to `PauseKind`, a superset with the same string values, so draft.10 checkpoints parse unchanged.
- `ResumeInput.status` for a wait is supplied by the Harness: SETTLED→`APPROVED`, EXPIRED→`TIMED_OUT`, CANCELLED→`REJECTED`. The engine never interprets it.

## 11. X11-11 Run-tree budgets with atomic reservation across parallel specialists

```python
class TreeBudget(CoreModel):                    # created once by the ROOT run
    steps: NonNegativeInt; tokens: NonNegativeInt | None; cost_usd: NonNegativeFloat | None
    deadline: AwareDatetime; max_parallel: PositiveInt; max_depth: int

class EnvelopeSlice(CoreModel):                 # reserved for ONE delegation
    steps: NonNegativeInt; tokens: NonNegativeInt | None; cost_usd: NonNegativeFloat | None
    deadline: AwareDatetime                     # ≤ parent deadline
    max_parallel: PositiveInt; max_depth: int   # remaining depth budget below this child
```

**Atomic reservation** (single writer per run, as guaranteed by claim-once and checkpoint compare-and-set):
1. `reserve` step: before any child call in a batch, the parent carves **disjoint slices** whose sum ≤ its remaining budget and **checkpoints the reservation table**. This is write-ahead: a crash after it re-uses the same slices and keys on resume.
2. `dispatch` step: delegates the batch (≤ `max_parallel` in flight) with those slices.
3. Each child enforces its slice, and its own grandchildren carve from it (hierarchical, never exceeding).
4. **Reconcile:** each result's usage (≤ slice) is charged to the tree; the unused remainder returns. A transport failure keeps the slice reserved until the key's status is known.

**Default slicing (D11-A4):** an equal split of the remaining budget across the batch, each slice further capped by that specialist's `specialist_budgets` entry, with at least 1 step (and 1 token / a positive cost where those are limited) per slice. A batch that cannot meet this, exceeds `max_parallel` or depth, or is past the deadline is refused with a typed LIMIT_EXCEEDED reason (`plan_slices`); a batch is never silently reduced.

**Money (no double charge):**
- each agent's own `QuotaProvider` reserves and reconciles that agent's model calls, atomically per agent (existing);
- the envelope is a **limit**, not a charge;
- the gateway ledger additionally caps the whole tree by `root_run_ref`, atomically in its store (gateway change).

## 12. Limits summary

| Limit | Root source | Enforced by |
|---|---|---|
| Depth | `limits.max_delegation_depth` (≤5) | parent before issuing; specialist step 11 |
| Total steps | `limits.max_total_steps` | slices (parent) + specialist slice |
| Concurrency | `limits.max_parallel` (≤8) | parent dispatch; specialist via slice `max_parallel` |
| Tokens / cost | `tree_max_tokens`, `tree_cost_budget_usd`, `specialist_budgets` | slices; per-agent quota; gateway tree cap |
| Deadline | `tree_timeout_seconds` | slices carry the absolute deadline; every hop |

## 13. X11-12 Untrusted specialist output

- `ContentTrust.UNTRUSTED_AGENT` is added.
- Specialist output enters the parent only as an UNTRUSTED_AGENT segment: through the context guardrail, labelled, never in the system position (R65), and never truncated: output above 32,000 characters is **rejected** with `output_too_large` (D11-A6).
- `summarize` passes outputs to the parent model as untrusted segments.
- `concatenate` builds the final text from labelled outputs, and the result passes the output guardrail.
- Output text never enters audit, telemetry or RunRecords.

## 14. X11-13 Audit and operator scopes; X11-14 connector registry

**Audit types:** `agent.delegation.requested`, `received`, `completed`, `pending`, `denied`, `limit_exceeded`, `cancelled`, and `agent.specialist_wait.opened`, `settled`, `expired`. Attributes are the delegation key, specialist pin, child run id, reason and lineage keys only.

**Operator scopes:** `hitl:decide` and `run:read` (approved), each checked for tenant, agent and resource. Neither can see or act on a wait as a review.

**Connector registry (decision 7):**
- `ToolRegistryRef` already carries `connector_id`, `operation`, `status` and `risk_level`.
- draft.11 adds:
  - `input_schema` (must use the Harness argument-validator subset, else not approvable);
  - `output_schema` (optional);
  - review metadata `reviewed_by_ref` and `reviewed_at`.
- The **admin-managed registry** is Factory-side. Only APPROVED operations with a valid schema can be granted.

## 15. Migration and compatibility

| Area | Change | Compatibility |
|---|---|---|
| Contract version | `1.0.0-draft.11`, Core `0.5.0` | Standard agents unchanged |
| Definitions | New optional orchestration and identity fields; `definition_schema_version` stays `"1"` | Draft.10 standard definitions keep their hash. Orchestrator definitions must be re-saved with pins (new versions) |
| Legacy projection | `OrchestrationConfig` → v2; pins from a new `CatalogResolver.resolve_agent_pin(tenant, agent_id)` (Factory: the ACTIVE version at save); `pipeline`/`broadcast` renamed; legacy rule text unmapped | Unresolvable pins → projection ERROR (no unpinned orchestrator) |
| Engine | `InterruptRequest.kind: PauseKind` (superset of `ReviewKind` values) | Draft.10 checkpoints parse; the engine kit gains wait checks |
| Checkpoints | Optional `lineage` | Missing lineage = root run |
| HITL providers | New `SpecialistWaitStore` | Required only where orchestrators run; a provider without it makes orchestrator activation fail |
| Capabilities | `CapabilityName.DELEGATION` | REQUIRED for orchestrators only |
| Enums | `ContentTrust.UNTRUSTED_AGENT`, `PauseKind`, audit types, operator scopes, `DelegationReason` | Exhaustive matchers must add the values (kit lists them) |
| Gateway | Tree cap by `root_run_ref` | Gateway minor version |
| Harness | H-6 refusal stays until H-7 passes the Phase 1 orchestrator gates (plan §11.3 O1–O10); then it becomes "refuse unless every draft.11 rule holds" | Decision 8 |
| Active runs | Pinned specialist runtimes (agent, version, hash) are kept while any non-terminal run tree or active orchestrator references them (OA-8 / decision 6) | Supervisor and deployer responsibility; specialist step 6 guarantees exactness |

## 16. Changes from v1 (`80689ae`)

| Area | v1 | Final |
|---|---|---|
| Parent waiting state | `ReviewKind.DELEGATION_PENDING` review settled by the runtime | Separate `SpecialistWait` record and `SpecialistWaitStore`; never a review; `PauseKind` for the engine |
| Context protection | Service credential per pin pair; signing deferred | Signed `DelegationAssertion` required in Phase 1; ≤120 s; nonce; audience pin; request digest; trust set with rotation and revocation |
| Risk ceiling | MEDIUM default, question | MEDIUM default; HIGH needs grant + acceptance + initiator authority + HITL; DESTRUCTIVE never delegable in Phase 1 |
| Identity | `accept_delegation_from: tuple[AgentId]` | `DelegationAcceptance` per orchestrator, with risk and subject acceptance; `InitiatorAuthority` |
| Budgets | Envelope subtraction | Hierarchical disjoint slices, write-ahead reservation, reconciliation |
| Failures | Free reason codes | Closed `DelegationReason` set, status families |
| Registry | Not in contract | `ToolRegistryRef` schemas and review metadata |

## 17. Contract kit and negative security tests

**Kit checks** (`panasa_runtime_core.testing`):
- assertion verification order and every DENIED code (steps 1–14);
- canonical payload stability;
- idempotency (same key and digest → no re-execution);
- `replay_conflict`; `assertion_replayed`;
- grant ∩ acceptance ∩ initiator narrowing, with HIGH only when all three allow and HITL applies;
- DESTRUCTIVE refused;
- lineage cycle and depth;
- envelope slices disjoint and never exceeded;
- wait lifecycle: OPEN → SETTLED once → claim once; EXPIRED latch; foreign or operator settle refused; wait id unknown to every review API;
- `PauseKind` round trip;
- unpinned or duplicate-order or self specialists not activatable;
- condition DSL bounded;
- result field-combination validators;
- enum exhaustiveness.

**Negative security tests** (Harness and Runtime API, LOCAL_MOCK):
- forged signature;
- revoked key;
- expired assertion;
- audience pin changed;
- tenant swapped;
- body tampered after signing;
- nonce replay;
- unlisted orchestrator;
- subject forwarded without acceptance;
- ceiling widening attempt at depth 2;
- DESTRUCTIVE delegation;
- cycle A→B→A;
- depth 6;
- parallel batch exceeding the slice;
- deadline passed mid-tree;
- specialist output with injection text (context guardrail blocks it);
- operator trying to approve a wait;
- duplicate parent resume during a wait;
- restart of every runtime mid-tree;
- an older pinned specialist served while a newer version is active.

## 18. Review questions — resolved (2026-10-15)

| Q | Question | Decision |
|---|---|---|
| 1 | DESTRUCTIVE delegation | D11-A1: never in Phase 1, regardless of HITL |
| 2 | Initiator authority source | D11-A2: verified scopes, roles or server-side authorization; principal type alone is insufficient; preserved across every hop |
| 3 | Assertion lifetime | D11-A3: ≤120 s, 5 s tolerance; fresh assertion and nonce per request (including status and resume); stable logical delegation ids |
| 4 | Default slicing | D11-A4: per-specialist limits supported; equal split by default; atomic reservation and durable reconciliation |
| 5 | Production signing keys | D11-A5: one customer key per tenant trust domain initially; assertions bound to exact pins, audience, tenant, operation and request digest; rotation and revocation |
| 6 | Child output bound | D11-A6: 32,000 characters; oversize rejected with a typed reason unless an approved bounded-summary operation is used; never truncated |

## 19. Implementation notes (Core 0.5.0) — differences from the v2 text

| Area | v2 text | Implemented |
|---|---|---|
| Routing condition | `Condition` | `RoutingCondition` (`Condition` was already the HITL trigger-condition alias) |
| Tree tokens | `tree_token_budget` | `tree_max_tokens` (the secret-leak scan forbids `token` as a field-name part) |
| Orchestration shapes | v2 replaces the model | Legacy and pinned shapes coexist in one model and are never mixed (`mixed_orchestration_shapes`, `orchestration_shape_required`). Legacy is parseable but never activatable (`specialist_not_pinned`) |
| Hash stability | "standard definitions keep their hash" | New fields are omitted from the canonical form while they hold their default (`CoreModel.CANONICAL_OMIT_IF_DEFAULT`). Standard **and legacy-orchestrator** draft.10 hashes are byte-identical, checked by golden values produced with the committed draft.10 code |
| Lineage | On `ExecutionState` and `Checkpoint` metadata | On `ExecutionState` only, excluded from serialisation when absent, so root-run state is byte-identical to draft.10. `Checkpoint`-metadata lineage is deferred to the runtime-delegation milestone (state providers persist metadata field by field) |
| Trust anchors | key → issuer agent | key → tenant trust domain (D11-A5). The issuer pin is a signed claim, checked against the specialist's `accept_delegation_from` |
| Specialist pins | `CatalogResolver.resolve_agent_pin` | Separate `SpecialistPinResolver` and `check_specialist_pins` (`specialist_unknown`, `specialist_cross_tenant`, `specialist_hash_mismatch`, `specialist_not_approved`). The legacy-projection mapping of orchestrators is **not** implemented in this milestone |
| Operator scopes | Checked for tenant, agent and resource | `hitl:decide` and `run:read` may be granted unbound or as `<scope>:<resource>`; `SecurityContext` treats both forms as operator-only |
| Test signing | — | HMAC test signer over the existing `TestSignatureVerifier` (Core stays pydantic-only); production verification uses the Harness asymmetric verifier |
| Specialist wait store | `wait_id` only | Every call also takes `run_id`; a non-owner (other tenant, agent or run, or any operator) gets `LookupError` (no existence oracle) |
