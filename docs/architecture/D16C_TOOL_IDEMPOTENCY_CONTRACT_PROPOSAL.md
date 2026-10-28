# Tool idempotency: backward-compatible Core contract extension (proposal)

**Date:** 2026-10-23. **Status:** DESIGN for review ("C5 Acceptance" §2; resubmitted for "D16-D Next Decisions" Priority 4 with the exact interface delta and consumer inventory, §3.10). **Nothing implemented; no public interface changed.** **Superseded in part by `D16C_TOOL_IDEMPOTENCY_REVIEW_AND_PLAN.md` (revision 1 2026-10-27, revision 2 2026-10-28; revision 2 also replaces the policy-only `KEYED` trust with a reviewed capability record and moves the window into it):** the capability is declared per operation on `OperationPolicy`, unknown outcomes get a journal state, provider exceptions are unknown outcomes (finding F-1). Where the two differ, the review and plan apply. Every change here is additive; no breaking Core contract change is proposed. Implementing it needs separate approval.

**Builds on:** `D16C_RECOVERY_AMBIGUOUS_COMMIT.md` (the write-ahead tool journal, reconciliation items and operator reconciliation API, commit `c71ba86`).

## 1. Goal and non-goals

**Goal.** Let a tool that can safely be repeated be retried, and recovered automatically after a crash, without ever repeating a tool that cannot. Today every unknown outcome goes to a human, because Core cannot tell the two kinds apart.

**Non-goals:**
- Exactly-once external execution is still **not claimed**. With an idempotency key, the platform sends at most one *logical* operation per call, and a key-honouring tool applies it at most once within its retention window. That depends on the tool's own guarantee, which the platform records but cannot verify.
- No change to the trust model, approval binding, tenant isolation or audit rules.
- No UI change. The operator reconciliation API stays the temporary interface (§3.8).

## 2. Current state (verified in the code)

| Fact | Where |
|---|---|
| `ToolCall` = `call_id`, `tool_name`, `arguments` (immutable). `tool_call_digest` fingerprints all three; approvals are bound to it | `runtime-core/contracts/tools.py` |
| The model step stores the calls (with their `call_id`) in `StepResult.data["pending"]`; the engine checkpoints every step result before the next step. A resume sees the same `call_id` | `agent-harness/execution.py` (model step), `boundaries.py` (`guard_step`) |
| Both engines run the same Harness steps; the tool step is `HarnessExecutionLoop._execute_checked` | Harness suite passes on both engines (`evidence/d16c5/gate_run.txt`) |
| Write-ahead journal: one attempt per (tenant, agent, run, call); an existing attempt is never re-executed; unfinished attempts become `tool_outcome_unknown` reconciliation items | `agent_harness/tool_journal.py`, migration 0009 |
| `ToolBinding.retry_count` (default **1**) and `error_handling` exist, but **nothing reads `retry_count`**: no tool is retried today | `runtime-core/config/agent_definition.py`; grep shows no reader |
| `ToolProvider.execute(call, security_context) -> ToolResult`; denial and approval-required are outcomes, not exceptions | `contracts/tools.py` |
| Core models reject unknown fields (`extra="forbid"`). Agent definitions are hashed, and fields added later are left out of the canonical form while they hold their default (`CANONICAL_OMIT_IF_DEFAULT`) | `contracts/common.py` |
| An idempotency pattern already exists for delegations: a stable logical key (`dk1-…`), and a ledger that returns NEW once, then DUPLICATE (never re-execute) or CONFLICT | `contracts/delegation.py` (X11-8) |

**Hazard found:** `retry_count` defaults to 1 on every binding. An adapter that honoured it as written would retry non-idempotent tools. §3.4 makes retries depend on a declared capability, not on `retry_count` alone.

## 3. Proposal

### 3.1 Stable operation ID and idempotency key

```text
operation_id    = "op1-" + sha256(tenant_id, agent_id, run_id, tool_call_digest(call))
idempotency_key = "ik1-" + sha256("panasa-tool-idempotency/v1", operation_id)
```

| Property | How |
|---|---|
| Stable across retries, resumes, restarts and both engines | Derived only from durable values (`call_id` is checkpointed before the tool step). Nothing is stored in `ToolCall`, so no checkpoint format changes |
| Distinct per call | Each model-proposed call has its own `call_id`. A new call by the model after an error is a **new** operation (see §3.4: unknown outcomes stop the run, so the model is not invited to repeat the call) |
| Tenant-scoped | The tenant and agent are inputs, so the same call in two tenants never shares a key |
| Reveals nothing | Hashes only; no argument, tenant or run value is recoverable. The key is not a secret |
| Fits external limits | 68 characters (Stripe-style APIs allow 255) |
| Bound to approval | `tool_call_digest` is an input, so the approved call and its operation are the same object |

The separate `idempotency_key` derivation means the internal `operation_id` (used in audit and the journal) is never sent to third parties.

### 3.2 Tool capability declaration

A new optional field on `ToolBinding`, with a per-operation override:

```python
class ToolIdempotency(StrEnum):
    NONE = "none"        # default: repeating may repeat the effect
    KEYED = "keyed"      # the executor deduplicates by idempotency key
    NATURAL = "natural"  # repeating has the same effect (read-only, or set-to-value)

class ToolBinding(CoreModel):
    ...
    idempotency: ToolIdempotency = ToolIdempotency.NONE
    idempotency_window_s: PositiveInt | None = None            # required for KEYED
    operation_idempotency: FrozenMap[OperationName, ToolIdempotency] = {}  # per operation
```

| Rule | Reason |
|---|---|
| Default `NONE`, and left out of the canonical hash while default | Every existing definition keeps its exact hash and behaves exactly as today |
| `KEYED` requires `idempotency_window_s`, and the provider adapter must implement `IdempotentToolProvider` (§3.3); otherwise **activation is refused** | A declared key that the executor silently drops would be worse than no declaration |
| `NATURAL` on a `HIGH`/`DESTRUCTIVE` operation is a validation **warning** in the Factory | Usually wrong; allowed only by explicit choice |
| Declared in the signed, hashed agent definition; not changeable at runtime | Same control as risk levels and approvals |

### 3.3 Provider protocol (additive)

```python
class ToolOperation(CoreModel):
    operation_id: str          # "op1-..."
    idempotency_key: str       # "ik1-..."
    idempotency: ToolIdempotency
    attempt: PositiveInt       # 1, 2, ...

class FailureKind(StrEnum):    # carried as ToolResult.reason_code, no enum change to ToolOutcome
    NOT_EXECUTED = "tool_not_executed"          # proven not sent (refused before send, 4xx validation)
    OUTCOME_UNKNOWN = "tool_outcome_unknown"    # may have taken effect (timeout after send, 5xx)
    TRANSIENT = "tool_transient"                # retryable for KEYED/NATURAL only

@runtime_checkable
class IdempotentToolProvider(ToolProvider, Protocol):
    async def execute_operation(
        self, call: ToolCall, security_context: SecurityContext, operation: ToolOperation
    ) -> ToolResult: ...
    async def lookup_operation(
        self, call: ToolCall, security_context: SecurityContext, operation: ToolOperation
    ) -> Literal["executed", "not_executed", "unknown"]: ...
```

- Existing providers implement only `execute`: unchanged. The Harness calls `execute_operation` only when the provider implements it **and** the binding declares `KEYED` or `NATURAL`.
- `lookup_operation` is optional within the protocol (it may always return `"unknown"`). For APIs that support a status-by-key query, it lets the sweep resolve unknown outcomes without a human.
- **No new `ToolOutcome` member.** Failure kinds travel as reason codes on `ERROR`, so older readers of checkpoints and audit events are unaffected.

### 3.4 Retry policy

| Declared | Failure | Action |
|---|---|---|
| any | Policy denied, approval required, activation refused, validation (4xx) | **Never retried** (unchanged) |
| `NONE` | `tool_not_executed` | Returned to the model as an error (unchanged) |
| `NONE` | `tool_outcome_unknown`, timeout, connection lost after send | **Not retried. The run stops** (fails closed) and a `tool_outcome_unknown` reconciliation item is opened. The model is NOT given an error, because it could call the tool again under a new `call_id`. Today an in-process error reaches the model; this is a behaviour **tightening** |
| `KEYED` | `tool_transient`, `tool_outcome_unknown` | Retried with the **same** key, `attempt` incremented. Up to `min(retry_count, 5)` attempts, exponential backoff with full jitter (base 0.5 s, cap 8 s). Bounded by the binding timeout, the run deadline, the run-tree budget and `idempotency_window_s` (no retry after 80 % of the window). When exhausted: `lookup_operation`, then a reconciliation item carrying the key |
| `NATURAL` | `tool_transient`, `tool_outcome_unknown` | Retried as for `KEYED` (the key is still sent, harmlessly) |

- Every attempt is journalled and audited (`tool.invoked` with `attempt`).
- The retry happens inside one tool step. The model sees only the final result.

### 3.5 Durable attempt records (journal extension, additive migration)

New nullable columns on `tool_attempts`:

| Column | Meaning |
|---|---|
| `operation_id` | The §3.1 operation id |
| `idempotency` | The declared mode |
| `attempts` | Number of attempts made |
| `last_failure` | `tool_not_executed`, `tool_outcome_unknown` or `tool_transient` |
| `resolved_by_lookup` | Set when `lookup_operation` resolved an unknown outcome |

Existing rows read as `NONE`, which is today's behaviour. The same RLS policy and grants apply (no isolation change).

`ToolJournal.begin` changes **only for `KEYED`/`NATURAL`**: a re-entry after a crash may take over a started attempt whose lease has expired and continue with the same key. That is the main benefit: crash recovery without a human for idempotent tools. For `NONE`, re-entry is refused exactly as today.

### 3.6 Unknown-outcome handling

```text
started ──► finished(success | error | denied)
   │
   └─(crash / unknown)─► NONE:              reconciliation item → human (unchanged)
                         KEYED/NATURAL:     resume with same key → finished
                                            or exhausted → lookup_operation
                                               executed / not_executed → recorded, audited
                                               unknown → reconciliation item (key included) → human
```

- A reconciliation resolution (`executed`, `not_executed` or `dismissed`) still records what was established. It does **not** resume the run with a fabricated result.
- Resuming from a human-supplied outcome is a possible later step and is out of scope.

### 3.7 Both execution engines

The change lives in the shared Harness tool step (`_execute_checked`) and the provider adapters. It is not engine-specific: the operation id depends only on durable values both engines checkpoint identically. Required tests on **both** engines:
- the same operation id after a resume;
- the same key across retries;
- no retry for `NONE`;
- takeover after an expired lease for `KEYED`;
- run stops on an unknown `NONE` outcome.

### 3.8 Operator reconciliation API (kept as the temporary interface)

`GET /operator/reconciliations` (`run:read`) and `POST /operator/reconciliations/{id}/resolution` (`hitl:decide`) are kept unchanged:
- the same operator authentication and tenant/agent-scoped authorization;
- ids and codes only, never arguments or results;
- resolutions recorded once and audited (`reconciliation.opened` / `reconciliation.resolved`).

Additions: items carry `operation_id` and, for `KEYED`, the `idempotency_key`, so an operator can search the external system by key. Lookup-based resolutions are audited as `reconciliation.resolved` with `resolved_by = system:lookup`.

### 3.9 Compatibility

| Case | Behaviour |
|---|---|
| Existing agent definitions | Unchanged hash (defaults left out of the canonical form), `NONE` everywhere: identical to today |
| Existing providers | Only `execute` is called; no key is sent |
| `KEYED` declared, provider without `IdempotentToolProvider` | Activation refused (fail closed) |
| Existing checkpoints | Nothing new is stored in `ToolCall` or the checkpoint; the operation id is derived |
| Existing journal rows | Null columns read as `NONE` |
| An older runtime reading a definition that uses the new field | Refused (`extra="forbid"`). Activation must require a runtime whose contract version supports it: `CONTRACT_VERSION` minor step (`1.0.0-draft.16`, additive) |
| Approval binding, audit chain, tenant isolation | Unchanged |

### 3.10 Exact public-interface delta (for review before any change)

Everything is **added**; nothing existing is renamed, removed, re-typed or given a new required parameter.

| Package | Addition | Existing interface |
|---|---|---|
| `runtime-core` `contracts/tools.py` | `ToolIdempotency` (enum), `ToolOperation` (model), `FailureKind` reason-code constants, `IdempotentToolProvider` (Protocol extending `ToolProvider`), `tool_operation_id(tenant, agent, run, call)` and `tool_idempotency_key(operation_id)` | `ToolCall`, `ToolResult`, `ToolOutcome`, `ToolProvider`, `tool_call_digest`: **unchanged** |
| `runtime-core` `config/agent_definition.py` | `ToolBinding.idempotency` (default `NONE`), `idempotency_window_s` (default `None`), `operation_idempotency` (default empty), all in `CANONICAL_OMIT_IF_DEFAULT` | All existing fields and defaults, including `retry_count=1`: unchanged. Its **effective** use becomes `0` unless the binding declares `KEYED`/`NATURAL` (today nothing reads it, so no behaviour changes) |
| `runtime-core` | `CONTRACT_VERSION` 1.0.0-draft.15 → draft.16 (minor, additive) | – |
| `agent-harness` `tool_journal.py` | `ToolJournal.begin` gains an **optional** keyword `operation: ToolOperation | None = None` (existing implementations keep working); a new `ToolJournal.takeover` is optional, detected with `hasattr` and used only for `KEYED`/`NATURAL` | `begin`/`finish` signatures and semantics for `NONE`: unchanged |
| `agent-harness` `boundaries.py` | `GuardedToolProvider` forwards `execute_operation`/`lookup_operation` **only when the inner provider implements them**, with the same argument and result guards | Without this forward, a provider's capability would be invisible behind the guard. Found in the consumer inventory |

**Consumer inventory** (every implementer or reader in this repository, 2026-10-24):

| Consumer | Kind | Impact |
|---|---|---|
| `providers-local` `tools.py` (LocalToolProvider) | `ToolProvider` | None; may implement `IdempotentToolProvider` later |
| `runtime-core` `registry/noop.py`, `testing/reference_fakes.py` | Reference providers and kits | None; the kits gain new optional cases |
| `agent-harness` `boundaries.py` (GuardedToolProvider), `execution.py`, `controls.py` | Wrapper, loop, results | Forwarding (above); the tool step adds the §3.4 policy; the `NONE` path is unchanged except the §3.4 unknown-outcome tightening (decision 2) |
| `agent-harness` `tool_journal.py`, `providers-postgres` `tool_journal.py`, `providers-aws` `pending.py` | `ToolJournal` | The optional keyword; the PostgreSQL journal gains nullable columns (additive migration, RLS invariants unchanged); the AWS pending placeholder is unchanged |
| `providers-local` `hitl.py`, `providers-postgres` `runtime_stores.py`, `contracts/hitl.py` | `tool_call_digest` users (approval binding) | None: the digest is unchanged and becomes an input of the operation id |
| `model-gateway` `service.py` | Reads the **model** `retry_count` (a different field) | None |
| `control-plane` `legacy_config.py`, `proxies.py` | Map legacy tool config into `ToolBinding` | None: the new fields default; a later Factory change can expose them |
| `langgraph-adapter` | Runs the Harness steps | None: no tool-specific code |

**Both engines:** the tool step is shared, and the operation id uses only checkpointed values, so the native engine and LangGraph produce the same ids, keys and journal rows. That must be proven by the both-engine tests in §5.

## 4. Alternatives rejected

| Alternative | Why not |
|---|---|
| Add `operation_id` to `ToolCall` | Changes checkpoints and the model-facing call; a downgraded runtime could not read new checkpoints (`extra="forbid"`) |
| Honour `retry_count` for every tool | Repeats non-idempotent effects (the hazard in §2) |
| Let the model see unknown outcomes as errors | Invites a re-call under a new `call_id`, the exact duplicate this is meant to prevent |
| Claim exactly-once | Not provable for external systems |

## 5. Test plan (when implementation is approved)

1. Contract tests:
   - the derivation is deterministic and tenant-distinct;
   - the key reveals nothing;
   - definition hashes are unchanged with defaults;
   - `KEYED` without the provider protocol is refused at activation.
2. Harness, both engines: each §3.7 test, plus a fault injection `exit_after_tool` on a `KEYED` tool (resumed with the same key, executed once by a key-honouring fake), and the same fault on a `NONE` tool (reconciliation, never re-executed).
3. PostgreSQL: the journal migration (additive, RLS invariants still pass); lease takeover is atomic across two processes.
4. Retry budget: retries stop at the run deadline, the tree budget and 80 % of the window.
5. Operator API: unchanged auth and scope tests; lookup resolutions audited.

## 6. Decisions requested

1. Approve the additive contract shape (§3.1–3.3), including `FailureKind` as reason codes rather than new `ToolOutcome` members.
2. Approve the behaviour tightening for `NONE`: an unknown outcome stops the run instead of returning an error to the model.
3. Confirm the retry bounds: at most 5 attempts; backoff 0.5–8 s; no retry after 80 % of the declared window.
4. Approve implementation as a separate, gated phase.
