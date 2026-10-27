# Tool idempotency: contract review and implementation plan

**Date:** 2026-10-27. **Status:** REVIEW AND PLAN for approval.

**Not implemented.** No code, contract, schema or interface has changed. Implementation starts only after approval.

**Reviews:** `D16C_TOOL_IDEMPOTENCY_CONTRACT_PROPOSAL.md` (the proposal), against the code as of commit `eab5664`. Where this document differs from the proposal, **this document is the plan** (§2 lists the differences).

**Preserved guarantees** (every one has a regression test in §7):
- the write-ahead journal: one owner per (run, call);
- unknown outcomes go to human reconciliation;
- HITL approvals stay single-use and bound to `tool_call_digest`;
- the audit chain;
- budget accounting;
- tenant isolation (forced RLS, tenant-bound roles);
- both execution engines;
- the tracing restrictions (ids and codes only).

## 1. Review findings (verified in the code)

| # | Finding | Evidence | Consequence |
|---|---|---|---|
| F-1 | **Existing gap.** A provider *exception* (timeout or connection loss after sending) becomes `ToolResult(ERROR, "tool_failed")`. The attempt is **finished** as `error`, and the error is returned to the model | `agent_harness/execution.py`: `_execute` and `_execute_checked` | An outcome that may have taken effect externally is recorded as a definite error. The model can call the tool again under a **new** `call_id`, so the same effect can happen twice with no reconciliation item. Fixed by §3.5 (needs decision D2) |
| F-2 | Risk and approval are declared **per operation** (`OperationPolicy.effective_risk`, `requires_human_approval`) and carried to the runtime as `ExposedOperation`; one binding can mix safe and unsafe operations | `config/agent_definition.py` (`OperationPolicy`, `ExposedOperation`, `exposed_operations`) | The proposal put idempotency on `ToolBinding` with per-operation overrides. **Revised: declare it per operation on `OperationPolicy`**, next to risk (D1) |
| F-3 | Only **orchestrator** runs are continued automatically after a crash (`recovery_sweep`); standard runs have no recovery path | `runtime/composition.py` `recovery_sweep` | A keyed retry after a crash is possible only when a run is resumed (orchestrator recovery or HITL resume). A crashed standard run still ends in a reconciliation item. The plan does not add standard-run recovery |
| F-4 | `PgToolJournal.begin` does not compare `call_digest` on conflict | `providers-postgres/tool_journal.py` | Harmless today (any second attempt is refused). A takeover for a keyed retry **must** require an equal digest |
| F-5 | Tool calls do not reserve or spend budget (only model calls do) | No budget or quota call in the tool step | Retries change no budget accounting. They are still bounded by the run deadline (§3.4) |
| F-6 | `ToolBinding.retry_count` (default 1) is read by nothing | Repository search | Its effective value becomes 0 unless the operation is declared idempotent; existing definitions behave exactly as today |
| F-7 | `GuardedToolProvider` wraps every provider and only forwards `list_tools`/`execute` | `agent_harness/boundaries.py` | It must forward the new optional methods, with the same argument and result guards |

## 2. Differences from the proposal

1. The capability is declared on **`OperationPolicy`**, not `ToolBinding` (F-2).
2. **Unknown outcomes now have a journal state** (`unknown`) and open a reconciliation item **at once**, not only after the lease (§3.5).
3. **Provider exceptions are unknown outcomes** unless the provider says the call was not executed (F-1, §3.5).
4. Takeover requires the **same digest** and an expired lease, and is a compare-and-set (F-4).
5. Keyed continuation after a crash applies only where a run is resumed (F-3).

## 3. Exact interface changes (all additive)

### 3.1 `panasa-agent-runtime-core`: `contracts/tools.py` (new names only)

```python
class ToolIdempotency(StrEnum):
    NONE = "none"        # default: repeating may repeat the effect
    KEYED = "keyed"      # the executor deduplicates by idempotency key within a window
    NATURAL = "natural"  # repeating has no additional effect (read-only, set-to-value)

ToolOperationId = Annotated[str, StringConstraints(pattern=r"^op1-[0-9a-f]{64}$")]
IdempotencyKey = Annotated[str, StringConstraints(pattern=r"^ik1-[0-9a-f]{64}$")]

def tool_operation_id(tenant_id: str, agent_id: str, run_id: str, call: ToolCall) -> str:
    """sha256 over the canonical JSON [tenant_id, agent_id, run_id, tool_call_digest(call)]."""

def tool_idempotency_key(operation_id: str) -> str:
    """sha256('panasa-tool-idempotency/v1' + operation_id): what an external system sees."""

class ToolOperation(CoreModel):
    operation_id: ToolOperationId
    idempotency_key: IdempotencyKey
    idempotency: ToolIdempotency
    attempt: PositiveInt          # 1, 2, ...

TOOL_NOT_EXECUTED: Final = "tool_not_executed"        # provider proves nothing was sent
TOOL_OUTCOME_UNKNOWN: Final = "tool_outcome_unknown"  # may have taken effect
TOOL_TRANSIENT: Final = "tool_transient"              # retryable only for KEYED/NATURAL

class ToolNotExecutedError(Exception):
    """Raised by a provider ONLY when it knows the request never reached the external
    system (for example, a connection refused before any byte was sent)."""

@runtime_checkable
class IdempotentToolProvider(ToolProvider, Protocol):
    async def execute_operation(
        self, call: ToolCall, security_context: SecurityContext, operation: ToolOperation
    ) -> ToolResult: ...
    async def lookup_operation(
        self, call: ToolCall, security_context: SecurityContext, operation: ToolOperation
    ) -> Literal["executed", "not_executed", "unknown"]: ...
```

**Unchanged:** `ToolCall`, `ToolResult`, `ToolOutcome` (no new member), `ToolProvider`, `tool_call_digest`, `validate_tool_result_pairing`. The failure kinds travel as `ToolResult.reason_code` on `ERROR`.

### 3.2 `panasa-agent-runtime-core`: `config/agent_definition.py`

```python
class OperationPolicy(CoreModel):
    CANONICAL_OMIT_IF_DEFAULT = frozenset({"idempotency", "idempotency_window_s"})
    ...existing fields unchanged...
    idempotency: ToolIdempotency = ToolIdempotency.NONE
    idempotency_window_s: PositiveInt | None = Field(default=None, le=7 * 86_400)
    # validator: KEYED requires idempotency_window_s; NONE/NATURAL forbid it

class ExposedOperation(CoreModel):
    CANONICAL_OMIT_IF_DEFAULT = frozenset({"idempotency", "idempotency_window_s"})
    ...existing fields unchanged...
    idempotency: ToolIdempotency = ToolIdempotency.NONE
    idempotency_window_s: PositiveInt | None = None
# exposed_operations() copies both fields from the OperationPolicy.
```

- Definition hashes are unchanged for every existing definition (defaults are left out of the canonical form; a test pins a known hash).
- `CONTRACT_VERSION` goes from `1.0.0-draft.15` to `1.0.0-draft.16` (additive). Activation refuses a definition that uses the new fields on a runtime older than draft.16.

### 3.3 `panasa-agent-harness`

| Item | Change |
|---|---|
| `tool_journal.py` `ToolJournal` | `begin(..., operation: ToolOperation \| None = None)`: new **optional keyword**. New optional methods (detected with `hasattr`; absent means today's behaviour): `takeover(sc, run_id, call, operation, lease_expired_before, at) -> bool` and `mark_unknown(sc, run_id, call_id, reason, at) -> None`. `finish` is unchanged |
| `boundaries.py` `GuardedToolProvider` | Forwards `execute_operation`/`lookup_operation` only when the inner provider implements them, with the same argument and result guards (F-7) |
| `execution.py` `_execute_checked` | Implements §3.4–3.5; the `NONE` path is unchanged except F-1 (D2) |
| `composition.py` (start-up) | Refuses (fail closed) a definition whose exposed operation is `KEYED` or `NATURAL` when the tool provider is not an `IdempotentToolProvider` |
| `InMemoryToolJournal` (test only) | Implements `takeover`/`mark_unknown` |

### 3.4 Retry policy (inside one tool step; the model sees only the final result)

| Declared | Failure | Action |
|---|---|---|
| any | Policy denied, approval required, activation refused, invalid arguments | Never retried (unchanged) |
| `NONE` | `ToolNotExecutedError` | Finished as `error` (`tool_not_executed`); the error is returned to the model (as today) |
| `NONE` | Any other exception, or `reason_code = tool_outcome_unknown` | **No retry.** `mark_unknown`, a reconciliation item opened **immediately**, an alert, and the **run stops** (fails closed); the model is not given the error (D2) |
| `KEYED` / `NATURAL` | `tool_transient`, `tool_outcome_unknown`, or an exception | Retried with the **same** `operation_id`/`idempotency_key`, `attempt` + 1, each attempt journalled and audited. At most `min(retry_count, 5)` retries; full-jitter backoff (base 0.5 s, cap 8 s). Bounded by the binding `timeout_ms` per attempt, the run deadline and, for `KEYED`, **no attempt after 80 % of `idempotency_window_s`** since the first attempt. When exhausted: `lookup_operation`, then `mark_unknown` and a reconciliation item **carrying the key**; the run stops |
| `KEYED` / `NATURAL` | `ToolNotExecutedError` | Retried like `tool_transient` |

### 3.5 Journal and reconciliation (additive migration `0010`)

`tool_attempts` gains nullable columns:
- `operation_id`;
- `idempotency` (null means `none`);
- `attempts` (default 1);
- `last_failure`;
- `lease_until`.

`state` gains `unknown`; the CHECK becomes `('started', 'finished', 'unknown')`. `reconciliation_items` gains `operation_id` and `idempotency_key`, and the `kind` CHECK adds `tool_outcome_unknown_keyed`.

| Operation | Rule |
|---|---|
| `begin` | Unchanged for `NONE`. With an operation, it stores `operation_id`, `idempotency` and `lease_until = at + binding timeout` |
| `takeover` | **Only for `KEYED`/`NATURAL`:** one atomic `UPDATE … SET claim_token = $new, attempts = attempts + 1, lease_until = … WHERE … AND state = 'started' AND call_digest = $digest AND operation_id = $op AND lease_until < $now RETURNING 1`. Exactly one concurrent recoverer wins; the ambiguous-commit retry uses the per-call token, as `begin` already does |
| `mark_unknown` | `state = 'unknown'`, `last_failure`; idempotent |
| Reconciliation sweep | Unknown attempts open items at once; `started` attempts after the lease (unchanged). For `KEYED` items the sweep may call `lookup_operation` and record `resolved_by = system:lookup` (D4); it never continues or repeats the run |

RLS: the same `tenant_isolation` policy form. The catalogue invariants must still pass unchanged.

### 3.6 Audit and tracing

- `tool.invoked` and `tool.failed` gain the attributes `operation_id`, `attempt` and `idempotency` (ids and codes only).
- The idempotency key is not a secret, but it is logged as an id, never with arguments.
- No new span content; the tracing restrictions are unchanged.

## 4. Affected packages and compatibility impact

| Package | Change | Impact on existing consumers |
|---|---|---|
| `runtime-core` | §3.1–3.2; draft.16; kit cases | None for existing callers; hashes unchanged |
| `agent-harness` | §3.3–3.4 | `NONE` operations: identical except F-1 (D2). Existing `ToolJournal` implementations keep working (optional keyword, optional methods) |
| `providers-postgres` | Migration 0010; journal methods; sweep | Old rows read as `NONE`; RLS form unchanged |
| `providers-local` | `LocalToolProvider` may implement the protocol (optional); fault injections for tests | None |
| `providers-aws` | `PendingToolJournal` unchanged (placeholder) | None |
| `langgraph-adapter` | None (runs the Harness steps) | Both-engine tests only |
| `runtime` | Operator API items show `operation_id`/`idempotency_key`; the sweep calls `lookup_operation` (if D4) | Additive fields; auth, scopes and audit unchanged |
| `control-plane` | None in this phase (the Factory can expose the new policy fields later; protected UI untouched) | None |

**Behaviour changes for existing integrations:** only F-1 (D2). Every other change is inert until an operation is explicitly declared `KEYED` or `NATURAL`.

## 5. Failure scenarios and expected outcomes

| # | Scenario | `NONE` | `KEYED` / `NATURAL` |
|---|---|---|---|
| S1 | Two processes resume the same run and call concurrently | One `begin`/`takeover` winner; the other is refused and does not execute | One `takeover` winner; the same key either way |
| S2 | The model repeats the same call (same `call_id`) after a resume | Refused (an existing attempt); reconciliation | The same key; the external system deduplicates |
| S3 | The journal `begin`/`takeover`/`finish` acknowledgement is lost | The per-call token: only the caller's own retry succeeds | The same |
| S4 | The external acknowledgement is lost (the effect applied, then a timeout) | Unknown: run stops; reconciliation; **not** given to the model (D2) | Retried with the same key: applied once by a key-honouring system |
| S5 | Crash before `begin` | Nothing ran; a resume executes normally | The same |
| S6 | Crash after `begin`, before the call | Unknown by design (conservative); reconciliation after the lease | Orchestrator resume: takeover after the lease, the same key. Standard run: reconciliation (F-3) |
| S7 | Crash after the external effect, before `finish` | Reconciliation (unchanged) | As S6; the external system deduplicates the repeat |
| S8 | HITL: approved, crash after the claim, before `begin` | `approved_resume_interrupted` (unchanged); the approval is not reusable | The same; a new approval is needed |
| S9 | HITL: approved, crash during the call | As S7 for `NONE` | Resume with the same key; the approval is not consumed twice |
| S10 | Window exceeded (`KEYED`) | – | No retry; lookup, then reconciliation |
| S11 | `KEYED` declared but the provider has no protocol | – | Start-up refused |
| S12 | The external system does not support keys | Declare `NONE`: never retried | Must not be declared `KEYED`; the Factory warning plus policy review guard it (D5) |
| S13 | The same `run_id`/`call_id` in two tenants | Different operation ids and keys; journal rows isolated by RLS | The same; tenant B cannot take over A's attempt |

## 6. Decisions that need approval

| # | Decision | Recommendation |
|---|---|---|
| D1 | Declare idempotency per **operation** on `OperationPolicy` (not per binding) | Approve |
| D2 | **F-1 behaviour change:** for `NONE` operations, a provider exception (other than `ToolNotExecutedError`) becomes an unknown outcome: the run stops and reconciliation starts, instead of an error returned to the model | Approve: it closes a real duplicate-execution path. Existing providers that want today's behaviour for pre-send failures raise `ToolNotExecutedError` |
| D3 | Retry bounds: ≤ 5 retries, backoff 0.5–8 s, no `KEYED` retry after 80 % of the window | Approve |
| D4 | The sweep may record `lookup_operation` results (`system:lookup`) without a human, without continuing the run | Approve; a human still resolves `unknown` |
| D5 | Trust in `KEYED`: it requires a provider that implements the protocol (code-level assertion) **and** the operation policy's existing review | Approve; a mis-declaration is a reviewed policy error, guarded by the start-up check and the Factory warning |
| D6 | `CONTRACT_VERSION` draft.16 and migration 0010 (additive) | Approve |
| D7 | The key sent to external systems is `ik1-…`, derived from (not equal to) the internal `operation_id`; each provider adapter maps it to its API's field or header | Approve |

## 7. Tests (to be written with the implementation)

| Area | Test (both engines where the Harness is involved) |
|---|---|
| Contract | `tool_operation_id` is deterministic and tenant/agent/run-distinct; the key format and non-reversibility; definition hash unchanged with defaults (pinned); validation (`KEYED` needs a window); draft.16 activation refusal on an older runtime |
| Concurrent calls (S1) | Two OS processes resume the same orchestrator run: one execution; for `KEYED`, one takeover winner (PostgreSQL CAS) |
| Duplicate requests (S2) | A re-entered call: `NONE` refused and reconciled; `KEYED` resent with the same key, applied once by a key-honouring fake |
| Lost acknowledgements (S3, S4) | The `AckLoss` fixture on `begin`/`takeover`/`finish`/`mark_unknown`; a fake external system that applies the effect, then times out: `NONE` gives an unknown outcome and the run stops, `KEYED` is applied once after retry |
| Runtime crashes (S5–S7) | Fault injections `exit_before_begin`, `exit_after_begin`, `exit_after_tool` in real processes, for `NONE` and `KEYED` |
| HITL recovery (S8, S9) | Approve, crash after the claim; approve, crash during the call: a single-use approval, the same key, no second consumption |
| Cross-tenant isolation (S13) | The same ids in two tenants give different keys; raw SQL as tenant B cannot read or take over A's attempts; the catalogue invariants pass with migration 0010 |
| Unsupported external systems (S11, S12) | `KEYED` without the protocol refuses start-up; `NONE` never retries; `retry_count` has no effect for `NONE` |
| F-1 (D2) | A provider exception gives an unknown outcome, the run stops, an item is opened and nothing is returned to the model; `ToolNotExecutedError` returns an error to the model as before |
| Compatibility | Existing `ToolJournal` and `ToolProvider` fakes unchanged and passing; old journal rows and old checkpoints resume; the full gate (all packages, Harness on LangGraph, tracing-on classification) |
| Retry bounds (S10) | The deadline, the 80 % window rule and the maximum attempts each stop the retries |

## 8. Implementation order (after approval)

1. `runtime-core`: contract additions and kits (no behaviour change).
2. `agent-harness`: guard forwarding, the start-up check, F-1 (D2), the retry policy, journal use.
3. `providers-postgres`: migration 0010, `takeover`/`mark_unknown`, sweep changes, isolation tests.
4. `providers-local`: a key-honouring fake provider and fault injections; `runtime` operator API fields.
5. The full gate, documentation and a stop for review. No push, merge or deploy.
