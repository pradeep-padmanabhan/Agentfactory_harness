# Tool idempotency: contract review and implementation plan (revision 2)

**Date:** 2026-10-28. **Status:** REVISED REVIEW AND PLAN, awaiting final approval.

**Not implemented.** No code, contract, schema or interface has changed. Implementation starts only after final approval.

**Revision history:**

| Rev | Date | Change |
|---|---|---|
| 1 | 2026-10-27 | First review and plan (commit `f2c0a10`) |
| 2 | 2026-10-28 | Revised after the review decision of 2026-10-28: D1, D3, D6 and D7 approved; D2 and D4 conditionally approved; D5 to be revised. Adds three failure classes (§3.2), a reviewed idempotency capability record (§3.4), the adapter audit (§4), the journal transaction design (§5), business-level duplicate prevention (§6) and the revised D4 lookup rules (§5.6) |

**Reviews:** `D16C_TOOL_IDEMPOTENCY_CONTRACT_PROPOSAL.md` (the proposal), against the code as of commit `f2c0a10`. Where this document differs from the proposal, **this document is the plan**.

**Preserved guarantees.** Every one has a regression test in §9.

| Guarantee | Detail |
|---|---|
| Execution engines | Both execution engines (native and LangGraph) |
| Run types | Single-agent and orchestrator runs |
| Write-ahead journal | One owner per (run, call), with claim-token protection |
| Unknown outcomes | Go to human reconciliation |
| HITL approvals | Single-use and bound to `tool_call_digest` |
| Audit | Immutable audit chain |
| Tracing | Restrictions unchanged: ids and codes only |
| Budget and deadlines | Budget accounting and deadline controls |
| Tenant isolation | Forced RLS and tenant-bound roles |
| Existing definitions | Backward compatible; definition hashes unchanged |
| Crash recovery scope | No automatic retry of a crashed standard run in this phase |

**Not claimed:** exactly-once external execution. For an external system without a verified idempotency capability, a tool call is executed at most once by the platform; an uncertain outcome is reconciled, never repeated.

## 1. Review findings (verified in the code)

| # | Finding | Evidence | Consequence |
|---|---|---|---|
| F-1 | **Existing gap.** A provider *exception* (for example a timeout after sending) becomes `ToolResult(ERROR, "tool_failed")`. The attempt is **finished**, and the error is returned to the model | `agent_harness/execution.py` `_execute` (catches `Exception`) and `_execute_checked` | An outcome that may have taken effect externally is recorded as a definite error. The model can call the tool again under a **new** `call_id`, so the effect can happen twice with no reconciliation item. Fixed by the failure classes (§3.2, D2) |
| F-1b | **The same gap inside a provider.** `LocalToolProvider` catches its handler's exception and itself returns `ERROR "tool_failed"` | `providers-local/tools.py` `execute` | Under the new rules, an `ERROR` without a definite reason code is `UNKNOWN` (§3.2), so this path is closed too; the adapter is reclassified (§4) |
| F-2 | Risk and approval are declared **per operation** (`OperationPolicy`, carried as `ExposedOperation`) | `config/agent_definition.py` | Idempotency is declared per operation (D1, approved) |
| F-3 | Only **orchestrator** runs are continued automatically after a crash (`recovery_sweep`) | `runtime/composition.py` | A keyed takeover after a crash happens only on a resume (orchestrator recovery or HITL resume). A crashed standard run ends in reconciliation. Not changed in this phase |
| F-4 | `PgToolJournal.begin` does not compare `call_digest` on conflict | `providers-postgres/tool_journal.py` | Harmless today (any second attempt is refused). Takeover must require an equal digest (§5.3) |
| F-5 | Tool calls do not reserve or spend budget | No budget call in the tool step | Retries change no budget accounting; they are bounded by the run deadline (§3.6) |
| F-6 | `ToolBinding.retry_count` is read by nothing | Repository search | Effective value 0 unless the operation has an approved capability (§3.4) |
| F-7 | `GuardedToolProvider` forwards only `list_tools`/`execute`; the fault wrapper `with_tool_faults` patches only `execute` | `agent_harness/boundaries.py`, `providers-local/faults.py` | Both must cover the new methods, with the same guards and crash points |
| F-8 | **The journal's per-call claim token is not kept by the caller.** `begin` generates it internally and returns only a boolean; the lease and the clock are the runtime's own (`at`) | `PgToolJournal.begin`; `_execute_checked` passes `self._runtime.now()` | An in-step retry cannot prove that it still owns the attempt, and lease comparisons across processes would depend on unsynchronised clocks. The plan returns an owner handle and uses database time for every lease (§5) |
| F-9 | `tool_call_digest` covers `call_id`, `tool_name` and `arguments` | `contracts/tools.py` | A key derived from it protects **one logical tool call** only. A fresh call by the model gets a new `call_id` and a new key (§6) |

## 2. Status of the decisions after the 2026-10-28 review

| # | Decision | Status | Where |
|---|---|---|---|
| D1 | Idempotency declared per operation on `OperationPolicy` | **Approved** | §3.3 |
| D2 | Failure classification | **Conditionally approved; revised** to three classes, default `UNKNOWN`, adapter audit | §3.2, §4 |
| D3 | Retry bounds (≤ 5 retries, backoff 0.5–8 s, no `KEYED` attempt after 80 % of the window) | **Approved** | §3.6 |
| D4 | Automatic reconciliation lookup | **Conditionally approved; revised**: only side-effect-free and authoritative lookups, ambiguous answers stay open | §5.6 |
| D5 | Trust in `KEYED`/`NATURAL` | **Revised**: a reviewed, approved, versioned capability record is required; a declaration or protocol alone enables nothing | §3.4 |
| D6 | `CONTRACT_VERSION` draft.16 and migration 0010 (additive) | **Approved** | §3.3, §5.2 |
| D7 | External key `ik1-…`, derived from the internal operation id | **Approved** | §3.1 |

New decisions raised by this revision: **N1–N8** (§8).

## 3. Exact interface changes (all additive)

### 3.1 `runtime-core`: `contracts/tools.py` (new names only)

```python
class ToolIdempotency(StrEnum):
    NONE = "none"        # default: never retried automatically
    KEYED = "keyed"      # the external system deduplicates by key (verified capability)
    NATURAL = "natural"  # repeating has no additional effect (verified capability)

class ToolFailureClass(StrEnum):
    NOT_EXECUTED = "not_executed"  # DEFINITE_NOT_EXECUTED: proven, no external effect
    FAILED = "failed"              # DEFINITE_FAILED: the external system rejected it, no effect
    UNKNOWN = "unknown"            # execution may have happened

ToolOperationId = Annotated[str, StringConstraints(pattern=r"^op1-[0-9a-f]{64}$")]
IdempotencyKey = Annotated[str, StringConstraints(pattern=r"^ik1-[0-9a-f]{64}$")]

def tool_operation_id(tenant_id: str, agent_id: str, run_id: str, call: ToolCall) -> str:
    """'op1-' + sha256 over the canonical JSON [tenant_id, agent_id, run_id, tool_call_digest(call)]."""

def tool_idempotency_key(operation_id: str) -> str:
    """'ik1-' + sha256('panasa-tool-idempotency/v1' + operation_id): what an external system sees (D7)."""

class ToolOperation(CoreModel):
    operation_id: ToolOperationId
    idempotency_key: IdempotencyKey
    idempotency: ToolIdempotency
    attempt: PositiveInt                      # 1, 2, ... (the journal's durable count)
    capability_id: str                        # the approved capability record (§3.4)
    capability_version: PositiveInt
    business_reference: BusinessReference | None = None   # §6, only when the policy declares one

# Reserved reason codes on ToolResult(outcome=ERROR). The ONLY codes the Harness treats as definite:
TOOL_NOT_EXECUTED: Final = "tool_not_executed"   # -> NOT_EXECUTED
TOOL_REJECTED: Final = "tool_rejected"           # -> FAILED
TOOL_OUTCOME_UNKNOWN: Final = "tool_outcome_unknown"
TOOL_TRANSIENT: Final = "tool_transient"         # UNKNOWN for NONE; retryable for KEYED/NATURAL

class ToolNotExecutedError(Exception):
    """Raised ONLY when the adapter can prove the request never reached the external system."""

class ToolRejectedError(Exception):
    """Raised ONLY when the external system explicitly confirmed a rejection with no effect,
    under a mapping recorded in the adapter's classification record (§4)."""

def classify_tool_failure(result: ToolResult | None, error: BaseException | None) -> ToolFailureClass:
    """The single classification point (pure function, kit-tested):
    ToolNotExecutedError or reason_code tool_not_executed -> NOT_EXECUTED;
    ToolRejectedError or reason_code tool_rejected -> FAILED;
    everything else, including every other ERROR reason code and every other exception -> UNKNOWN."""

@runtime_checkable
class IdempotentToolProvider(ToolProvider, Protocol):
    def adapter_identity(self) -> AdapterIdentity: ...   # (adapter_id, adapter_version)
    async def execute_operation(
        self, call: ToolCall, security_context: SecurityContext, operation: ToolOperation
    ) -> ToolResult: ...
    async def lookup_operation(
        self, call: ToolCall, security_context: SecurityContext, operation: ToolOperation
    ) -> LookupResult: ...

class LookupResult(CoreModel):
    status: Literal["executed", "not_executed", "unknown"]
    authoritative: bool          # the adapter's claim; honoured only if the capability says so (§5.6)
    evidence_code: ReasonCode    # for example "found_by_key", "absent_after_retention_check"
```

**Unchanged:** `ToolCall`, `ToolResult` (no new field), `ToolOutcome` (no new member), `ToolProvider`, `tool_call_digest`, `validate_tool_result_pairing`. The failure class travels as a reserved `reason_code`. The structured error the model sees is `{"outcome": "error", "content": "<reason_code>"}`, the same message form as today.

### 3.2 Failure classification (D2, revised)

| Class | Meaning | Harness action | Journal | Model sees |
|---|---|---|---|---|
| `NOT_EXECUTED` | The adapter proves no external effect (for example a connection refused before any byte was sent, or a local validation refusal before sending) | Finish the attempt; normal policy applies (no retry for `NONE`; retryable for `KEYED`/`NATURAL`, §3.6) | `finished`, `failure_class = not_executed` | A structured error `tool_not_executed` |
| `FAILED` | The external system explicitly confirmed a rejection with no effect, under a **recorded, evidence-backed mapping** for that adapter and response (§4) | Finish the attempt; no reconciliation; never retried (a rejection is not transient) | `finished`, `failure_class = failed` | A structured error `tool_rejected` |
| `UNKNOWN` | Execution may have happened: timeouts after sending, transport failures, unmapped responses, unclassified exceptions, any `ERROR` without a reserved definite code | **No retry for `NONE`.** In one transaction: attempt `unknown` and a reconciliation item (§5.5). Alert. The run **stops** (fails closed) | `unknown` | **Nothing.** The uncertain outcome is never returned as a definite failure |

**Rules:**
- **Unclassified means `UNKNOWN`.** This includes a provider's bare `Exception`, `asyncio.TimeoutError`, `ERROR "tool_failed"` and any reason code outside the two definite ones.
- **No status-code shortcut.** An HTTP 4xx or 5xx is not a definite failure because of its number. An adapter may return `tool_rejected` only for responses listed in its classification record, with provider documentation or sandbox evidence (§4.2). For example, a `400` is `FAILED` only where the provider documents that a `400` is returned before any state change. A `409`, `429` or any `5xx` defaults to `UNKNOWN` unless the record proves otherwise.
- **Unchanged:** `DENIED` (policy, default deny), `APPROVAL_REQUIRED`, activation refusal and argument validation never reach the provider, and keep today's behaviour.
- **Not owned stays refused.** `begin` refused because an attempt already exists means no execution and reconciliation, as today.

### 3.3 `runtime-core`: `config/agent_definition.py`

```python
class OperationPolicy(CoreModel):
    CANONICAL_OMIT_IF_DEFAULT = frozenset({"idempotency", "idempotency_capability", "business_dedupe"})
    ...existing fields unchanged...
    idempotency: ToolIdempotency = ToolIdempotency.NONE
    idempotency_capability: CapabilityRef | None = None     # required for KEYED/NATURAL; forbidden for NONE
    business_dedupe: BusinessDedupePolicy | None = None      # §6

class CapabilityRef(CoreModel):
    capability_id: str
    version: PositiveInt
    digest: Sha256Digest       # the approved record's canonical digest (§3.4)

class ExposedOperation(CoreModel):
    CANONICAL_OMIT_IF_DEFAULT = frozenset({"idempotency", "idempotency_capability", "business_dedupe"})
    ...existing fields unchanged...
    idempotency: ToolIdempotency = ToolIdempotency.NONE
    idempotency_capability: CapabilityRef | None = None
    business_dedupe: BusinessDedupePolicy | None = None
# exposed_operations() copies all three from the OperationPolicy.
```

- **Changed from rev 1:** `idempotency_window_s` moves out of the policy and into the capability record. The window is a property of the external API, not something an author chooses.
- **Hashes:** definition hashes are unchanged for every existing definition, because defaults are omitted from the canonical form. A test pins a known hash.
- **Version:** `CONTRACT_VERSION` goes from `1.0.0-draft.15` to `1.0.0-draft.16` (D6). Activation refuses a definition that uses the new fields on an older runtime.

### 3.4 Idempotency capability record (D5, revised)

**Rule:** a `KEYED` or `NATURAL` declaration enables automatic retry **only** with a reviewed, approved, current capability record that matches the provider, operation and adapter. Neither the declaration alone nor a provider that merely implements the protocol enables anything. An operation without a valid record is `NONE`.

```python
class ToolIdempotencyCapability(CoreModel):          # a reviewed artifact, versioned, immutable once approved
    capability_id: str
    version: PositiveInt
    provider: str                                     # the tool binding's provider id
    operation: str                                    # the exact operation name
    adapter_id: str
    adapter_versions: list[str]                       # the adapter versions this evidence covers
    idempotency: Literal["keyed", "natural"]

    # The external API's documented behaviour
    documentation_ref: str                            # URL or document id plus the retrieval date
    key_transport: str                                # for example "header:Idempotency-Key"
    key_format: str                                   # accepted characters and length; ik1 must fit
    key_scope: str                                    # per account, per endpoint, per credential ...
    retention_window_s: PositiveInt                   # how long the external system remembers a key
    duplicate_behaviour: Literal["returns_original_result", "returns_conflict", "returns_success_no_body"]
    parameter_mismatch_behaviour: Literal["rejects", "ignores_new_parameters", "undocumented"]
    concurrent_request_behaviour: Literal["rejects_in_progress", "serialises", "undocumented"]
    expired_key_behaviour: Literal["treated_as_new", "rejected", "undocumented"]
    lookup: LookupCapability | None                   # §5.6

    # Evidence
    evidence: list[EvidenceRef]                       # adapter integration tests against a real provider sandbox
                                                      # (or an equivalent authoritative verification), with result
                                                      # digests, dates and the adapter version tested
    # Approval
    authored_by: str
    approved_by: str                                  # must differ from authored_by
    approved_at: datetime
    valid_until: datetime                             # re-verification date
    status: Literal["draft", "approved", "revoked"]

class LookupCapability(CoreModel):
    side_effect_free: bool          # documented: the lookup call changes nothing
    authoritative_for: list[Literal["executed", "not_executed"]]
    consistency: Literal["strong", "eventual"]
    max_visibility_delay_s: NonNegativeInt   # eventual consistency: "absent" is not authoritative before this
```

**Approval criteria** (the reviewer refuses the record otherwise):
- `KEYED` requires `parameter_mismatch_behaviour = "rejects"` **and** `concurrent_request_behaviour ∈ {"rejects_in_progress", "serialises"}`. An `"undocumented"` value in either field cannot be approved for `KEYED`.
- `expired_key_behaviour = "treated_as_new"` is acceptable only because the Harness never attempts after 80 % of `retention_window_s` (§3.6).
- `NATURAL` requires evidence that a repeat produces no additional effect (for example a set-to-value or read-only operation), with the same evidence and approval rules.
- Every enumerated behaviour must be backed by `documentation_ref` and by at least one evidence test that exercises it: duplicate, mismatch, concurrent, and expiry where the sandbox allows it.

**Where it lives:**

| Stage | Location |
|---|---|
| Authoring and review | A **new Factory record type** (Factory PostgreSQL, tenant-bound, forced RLS). Draft, then approve (four eyes), then immutable. Approval needs a named approver role and `approved_by ≠ authored_by`, the same rule migration 0008 already applies to review grants. Note: 0007/0008 govern HITL reviews and are not reused for this |
| Activation | Approved records are **embedded in the activation bundle**, so the generated runtime has no runtime dependency on the Factory (R10). Their digests are covered by the verified definition |

**Activation checks (fail closed):** for every exposed operation declared `KEYED` or `NATURAL`, activation refuses unless all of the following hold.
- A record with `capability_id` and `version` is in the bundle, its digest equals `CapabilityRef.digest`, and its status is `approved`.
- `valid_until` is in the future.
- `provider` and `operation` match the operation exactly, and `idempotency` matches the declaration.
- The tool provider is an `IdempotentToolProvider`, its `adapter_identity()` matches `adapter_id`, and its version is in `adapter_versions`.
- `ik1-…` satisfies `key_format`.

Refusal reason codes: `capability_missing`, `capability_unapproved`, `capability_expired`, `capability_mismatch`, `capability_adapter_mismatch`.

**During a run:**
- The capability is re-checked immediately before each attempt, next to the existing activation check (RV-1).
- If it **expired or was revoked** after activation, the operation is treated as `NONE` from that moment: no further retry. An outcome that is not definite becomes `UNKNOWN` and goes to reconciliation. An alert is raised.
- It does not refuse a call that `NONE` semantics would allow (N2).

### 3.5 `agent-harness`

| Item | Change |
|---|---|
| `tool_journal.py` `ToolJournal` | **Unchanged** protocol (`begin`, `finish`). New **optional** protocol `OperationJournal` (§5.4), detected with `isinstance`; required (start-up check) when any exposed operation is `KEYED`/`NATURAL` or has `business_dedupe` |
| `boundaries.py` `GuardedToolProvider` | Forwards `execute_operation`/`lookup_operation`/`adapter_identity` only when the inner provider implements them, with the same argument and result guards (F-7) |
| `providers-local/faults.py` | `with_tool_faults` also wraps `execute_operation`; new test-only crash points `exit_after_begin` and `exit_after_attempt_record` (F-7) |
| `execution.py` `_execute_checked` / `_execute` | Use `classify_tool_failure` (§3.2); the retry policy (§3.6); the journal transactions (§5); the business-reference guard (§6) |
| `composition.py` (start-up) | Refuses (fail closed) any `KEYED`/`NATURAL` operation without the capability checks of §3.4 or without an `OperationJournal`; and any `business_dedupe` operation without a `BusinessOperationGuard` (§6) |
| `InMemoryToolJournal` (test only) | Implements `OperationJournal` with the same semantics |

### 3.6 Retry policy (inside one active tool step; the model sees only the final result)

| Effective idempotency | Class or failure | Action |
|---|---|---|
| any | Policy denied, approval required, activation refused, invalid arguments, capability refused | Never retried (unchanged) |
| `NONE` | `NOT_EXECUTED` | Finish; return `tool_not_executed` to the model |
| `NONE` | `FAILED` | Finish; return `tool_rejected` to the model |
| `NONE` | `UNKNOWN` (including `tool_transient`) | **No retry.** `mark_unknown` and the reconciliation item in one transaction; alert; **the run stops** |
| `KEYED`/`NATURAL` | `FAILED` | Finish; return `tool_rejected`; never retried |
| `KEYED`/`NATURAL` | `NOT_EXECUTED`, `UNKNOWN`, `tool_transient` | Retried with the **same** `operation_id`/`idempotency_key`. **Before every attempt** the attempt number and lease are made durable (§5.3); a failed or unconfirmed record means **no** attempt. Limits: at most `min(retry_count, 5)` retries; full-jitter backoff (base 0.5 s, cap 8 s); the per-attempt `timeout_ms`; the run deadline (active time); for `KEYED`, **no attempt after 80 % of `retention_window_s`** since the first attempt. When the limit is reached: `lookup_operation` if the capability allows it (§5.6); if it is still unknown, `mark_unknown` and an item **carrying the key**; the run stops |

Each attempt is audited (`tool.invoked`/`tool.failed` with `operation_id`, `attempt`, `idempotency`, `failure_class`).

## 4. Adapter audit (D2 condition)

### 4.1 Inventory of every existing tool integration (verified in the repository, 2026-10-28)

| Integration | Kind | Exceptions | API responses | Timeouts | Classification under rev 2 | Change |
|---|---|---|---|---|---|---|
| `LocalToolProvider` (`providers-local/tools.py`) | Development/test synthetic tools; refused in production | Handler exceptions caught and returned as `ERROR "tool_failed"` | None (in-process handlers) | None of its own; the Harness timeout applies | `ERROR "tool_failed"` is **UNKNOWN** (F-1b). Unknown tenant/agent or tool: `DENIED`, unchanged | Keep the behaviour; add an opt-in test mode that raises `ToolNotExecutedError`/`ToolRejectedError`, plus a key-honouring fake (`IdempotentLocalToolProvider`) with configurable duplicate, mismatch, concurrent and expiry behaviour for §9 tests. No capability record (test only) |
| `NoOpToolProvider` (`runtime-core/registry/noop.py`) | Default when no tools capability | None | Always `DENIED "no_tool_provider"` | None | Unchanged (`DENIED` never reaches a provider) | None |
| `DictToolProvider` (`runtime-core/testing/reference_fakes.py`) | Reference fake for the contract kits | None | `SUCCESS` or `DENIED` | None | Unchanged | Kit cases added for `classify_tool_failure` |
| `GuardedToolProvider` (`agent-harness/boundaries.py`) | Wrapper around every provider | Boundary violations raise `RuntimeObjectLeakError` (run fails; never downgraded) | Passes the result through | None | Unchanged; forwards the new methods (F-7) | Forwarding only |
| `with_tool_faults` (`providers-local/faults.py`) | Test-only crash wrapper | Hard exit | – | – | – | Also wraps `execute_operation`; new crash points |
| `PendingToolJournal` (`providers-aws/pending.py`) | AWS placeholder; raises on use | – | – | – | A journal failure before execution means not executed (unchanged) | None; the DynamoDB adapter is future work and must implement §5 |
| Test fakes (`agent-harness/tests/loop_fixtures.py` `ScriptedTools`, `providers-aws/tests/test_activation_runtime.py`, `agent-harness/tests/security/test_boundaries.py`) | Tests | `ScriptedTools` can raise a configured exception | `SUCCESS`, or a callable | – | A raised exception becomes **UNKNOWN** | `test_execution_loop.py` asserts today's `tool_failed`-to-the-model path. It is rewritten to assert the new behaviour (the only existing test that encodes F-1) |
| `legacy-reference/.../tool_executor.py` | Protected legacy snapshot; not used by the new runtime | – | – | – | Out of scope; **not modified** | None |

**Result: there is no production external tool adapter today.** The new runtime has no HTTP or Lambda tool executor yet; that is roadmap item 11 in `PRODUCTION_FIRST_VPC_READINESS.md`. So D2 changes behaviour only for test and development providers, and for the one test above. The classification and capability rules bind every **future** adapter.

### 4.2 Classification record required for every future adapter

Each production adapter ships a reviewed `ToolAdapterClassification` record, committed with the adapter and checked by its tests:

| Field | Content |
|---|---|
| `adapter_id`, `adapter_version` | The adapter's identity |
| `not_executed_conditions` | The exact conditions proven to precede any send (for example a DNS failure, a connection refused, local schema validation, the SSRF guard refusing). Each has a test |
| `rejected_responses` | Per operation: the response (status plus provider error code) that the provider **documents** as "rejected, no state change", with `documentation_ref` and a sandbox test. Only these map to `tool_rejected` |
| `unknown_by_default` | A statement that everything else, including every timeout after the request was written, connection resets, `5xx`, `429`, `409` and malformed responses, is `UNKNOWN` unless listed above |
| `timeouts` | The connect timeout (before send, so `NOT_EXECUTED` only when the adapter can prove no byte was written) and the read timeout (after send, so `UNKNOWN`) |
| Review | Author, approver, date |

The adapter's test suite asserts every row against a fake transport (not a mock of the adapter itself), including a fault after the request was fully written.

## 5. Journal transaction design

### 5.1 Principles

1. **No database transaction spans an external call.** Every journal step is its own short transaction. The external call happens strictly **between** two committed records.
2. **Write ahead.** An external attempt is made only after a committed and **confirmed** record that this process owns the attempt and that this attempt number is the current one.
3. **Ownership is a token, proven on every write.** Every update that precedes an external attempt has the condition `claim_token = $mine`. A lost acknowledgement is resolved by reading back (the existing `retry_ambiguous` pattern). If ownership cannot be confirmed, **no external attempt**.
4. **Database time for leases.** `lease_until` is computed and compared with the database clock (`clock_timestamp()`), never the runtime's clock (F-8).
5. **Unknown and reconciliation together.** The `unknown` state and its reconciliation item are written in one transaction. If that transaction cannot be confirmed, the attempt stays `started` and the existing sweep opens the item after the lease, so the outcome is recoverable either way.

### 5.2 Migration `0010` (additive)

| Table | Change |
|---|---|
| `tool_attempts` | New nullable columns: `operation_id`, `idempotency` (null means `none`), `capability_id`, `capability_version`, `attempts` (default 1), `failure_class`, `last_failure`, `lease_until`, `first_attempt_at`. `state` CHECK becomes `('started', 'finished', 'unknown')`. A unique index on `(tenant_id, operation_id)` where `operation_id` is not null |
| `reconciliation_items` | New nullable columns: `operation_id`, `idempotency_key`, `lookup_status`, `lookup_evidence`. The `kind` CHECK adds `tool_outcome_unknown_keyed`. `resolution` stays `('executed', 'not_executed', 'dismissed')`; `resolved_by` may be `system:lookup` (§5.6) |
| `business_operations` (new, §6) | Created with the same RLS form as the other tables |

**Security unchanged:**
- **RLS:** the same `tenant_isolation` policy form on every new table and column; forced RLS.
- **Grants:** as in 0009 (runtime `SELECT, INSERT, UPDATE`; Factory `SELECT`).
- **Catalogue invariants:** must pass unchanged, with a new catalogue dump in the evidence.

### 5.3 Transactions, in order

| Step | Transaction (one each; `retry_ambiguous` on an ambiguous commit) | Proof of ownership | If not confirmed |
|---|---|---|---|
| T1 `begin_operation` | `INSERT … (state 'started', claim_token $t, operation_id, attempts 1, first_attempt_at = clock_timestamp(), lease_until = clock_timestamp() + lease) ON CONFLICT DO NOTHING RETURNING 1`; on conflict, read `claim_token` | Returned row, or the read-back token equals `$t` | Not owned: **no execution**; the existing "attempt exists" path (alert, run stops, reconciliation) |
| T2 `record_attempt(n)` (before attempt n ≥ 2 in the same step) | `UPDATE … SET attempts = n, lease_until = clock_timestamp() + lease WHERE key AND claim_token = $t AND state = 'started' AND attempts = n − 1 AND operation_id = $op RETURNING 1`; on an ambiguous result, read back `(claim_token, attempts)` | The row, or the read-back shows `($t, n)` | Ownership lost or unknown: **no attempt**; `mark_unknown` is attempted (T5); the run stops |
| External attempt n | No transaction. Hard client timeout `timeout_ms` < `lease`; the lease is checked to have ≥ `timeout_ms` + margin remaining before sending (database time returned by T1/T2) | – | Not enough lease left: renew (T2 semantics without incrementing) or stop |
| T3 `takeover` (resume only: orchestrator recovery or HITL resume) | `UPDATE … SET claim_token = $new, attempts = attempts + 1, lease_until = clock_timestamp() + lease WHERE key AND state = 'started' AND call_digest = $digest AND operation_id = $op AND idempotency IN ('keyed', 'natural') AND lease_until < clock_timestamp() RETURNING attempts`; on an ambiguous result, read back the token | The row, or the read-back token equals `$new` | Not taken over: **no execution**; the existing "attempt exists" path |
| T4 `finish` | `UPDATE … SET state = 'finished', outcome, failure_class, finished_at WHERE key AND claim_token = $t AND state = 'started'` (idempotent) | – | The attempt stays `started`; the sweep opens an item after the lease (conservative; may be a false positive); alert `tool_attempt_not_finished` (unchanged) |
| T5 `mark_unknown` | **One transaction:** `UPDATE … SET state = 'unknown', last_failure WHERE key AND state = 'started'` **and** `INSERT INTO reconciliation_items … ON CONFLICT DO NOTHING` (deterministic `item_id`, the existing `_item_id`) | Idempotent; confirmed by read-back | The attempt stays `started`; the sweep opens the item after the lease. The run stops either way |

**Owner protection:**
- **An active owner cannot be replaced.** T3 requires `lease_until < clock_timestamp()`, and the owner keeps the lease ahead of every attempt (T2).
- **A hung owner** (alive, but stalled past its lease) is the one case where two senders could overlap. The external system's `concurrent_request_behaviour` must then be `rejects_in_progress` or `serialises`, which is an approval criterion for `KEYED` (§3.4). The stalled owner's next T2 or T4 fails on the token, so it never records or continues.
- **`NONE` operations** use T1 (with `operation_id` stored for audit) and T4/T5 only. T2 and T3 are refused for them by the `idempotency` condition.

### 5.4 `OperationJournal` (new optional protocol, `agent-harness`)

```python
class AttemptLease(CoreModel):
    claim_token: str        # opaque; never logged
    attempt: PositiveInt
    lease_until: datetime   # database time
    db_now: datetime        # database time at the write, for the remaining-lease check

@runtime_checkable
class OperationJournal(ToolJournal, Protocol):
    async def begin_operation(self, sc, run_id, call, operation) -> AttemptLease | None: ...      # T1
    async def record_attempt(self, sc, run_id, call_id, lease, attempt) -> AttemptLease | None: ...  # T2
    async def takeover(self, sc, run_id, call, operation) -> AttemptLease | None: ...           # T3
    async def finish_operation(self, sc, run_id, call_id, lease, outcome, failure_class) -> None: ...  # T4
    async def mark_unknown(self, sc, run_id, call_id, operation, reason) -> bool: ...           # T5
```

`None` always means "not owned: do not execute". Existing `ToolJournal` implementations keep working for `NONE` operations.

### 5.5 Resume paths

| Path | `NONE` | `KEYED`/`NATURAL` |
|---|---|---|
| Orchestrator recovery (`recovery_sweep`) | T1 is refused, so the attempt is not executed and goes to reconciliation (unchanged) | T3 with the same operation id, digest and key, only after the lease has expired; then the same retry bounds (the attempts count and `first_attempt_at` are durable) |
| HITL resume | The single-use claim (unchanged), then T1. A crash after the claim leads to `approved_resume_interrupted` (unchanged) | The same; on a re-entry after a crash during the call, T3. **The approval is not consumed twice**: the claim was consumed once, and T3 continues the same operation, not a new approval |
| Crashed **standard** run | Reconciliation (unchanged) | Reconciliation (F-3; no automatic retry in this phase) |
| Attempt `finished` but the step not checkpointed (crash between T4 and the checkpoint) | Refused; reconciliation (unchanged) | Refused; reconciliation. Re-sending to fetch the original result is **not** done in this phase, because the platform does not store tool results (N5) |
| Attempt `unknown` | The run has stopped; no resume | The same |

### 5.6 Reconciliation lookup (D4, revised)

- **When it may run:**
  - **only** for `KEYED` items;
  - **only** if the capability has `lookup` with `side_effect_free = true` (documented and tested);
  - during the sweep, never inside the run.
- **Honoured:**
  - `executed` is honoured only if it is listed in `authoritative_for` and the adapter returns `authoritative = true`;
  - `not_executed` additionally requires `consistency = "strong"`, or that at least `max_visibility_delay_s` has passed since the last attempt (database time).
- **Recorded:** an honoured result is stored as `lookup_status` plus `lookup_evidence` (a code). By default the item is **not** closed (N1). Any other answer (`unknown`, not authoritative, too early, an error, a timeout) is recorded as `lookup_status = 'unknown'` and the item stays open.
- **Never:** the lookup never continues, retries or repeats the run, and never changes the attempt to `finished`.
- **Audit:** every lookup writes `tool.reconciliation_lookup` (ids and codes only).

## 6. Business-level duplicate prevention (generic mechanism)

**Scope of the operation key:**
- The `ik1-…` key protects **one logical tool call** (F-9). It does **not** protect against a fresh call generated by the model (new `call_id`), a user repeating the request, a new session, or a different agent.
- Those are business duplicates. The mechanism below prevents them generically, through policy and adapters; the Harness contains no payment logic.

```python
class BusinessDedupePolicy(CoreModel):            # on OperationPolicy (§3.3); optional
    operation_class: str                          # a tenant-defined label, for example "outbound_transfer"
    reference_source: Literal["arguments", "caller", "arguments_or_caller"]
    reference_fields: list[JsonPointer]           # for "arguments": the fields that identify the business
                                                  # operation, for example ["/payee", "/amount", "/currency", "/invoice_id"]
    scope: Literal["tenant", "agent"]             # default "tenant": across agents, sessions and runs
    window_s: PositiveInt                         # how long a reference blocks a duplicate
    on_duplicate: Literal["deny", "require_approval"]

BusinessReference = Annotated[str, StringConstraints(pattern=r"^br1-[0-9a-f]{64}$")]
# br1 = sha256 over canonical [tenant_id, scope_agent_or_empty, operation_class, source, values]

@runtime_checkable
class BusinessOperationGuard(Protocol):
    async def claim(self, sc, reference, operation_class, run_id, call_id, window_s) -> Literal["claimed", "duplicate"]: ...
    async def settle(self, sc, reference, state: Literal["executed", "not_executed", "unknown"]) -> None: ...
```

**Where the reference comes from:**

| Source | Meaning |
|---|---|
| `arguments` | Derived from declared argument fields, so it is stable across fresh model-generated calls with the same business content. The fields are canonicalised (JSON, sorted keys, normalised numbers) |
| `caller` | A reference supplied by the calling business application with the request (a new optional request field `business_reference`, carried in the run's security context, never in the prompt), so it is stable across user repeats and resumed sessions |
| `arguments_or_caller` | Uses the caller's reference when present, otherwise the argument fields |

**Flow:**
1. After policy and approval and before T1, the Harness calls `claim` (one transaction with a unique `(tenant_id, scope, operation_class, reference)` row in `business_operations`, `expires_at` in database time). A lost acknowledgement is resolved by reading back the owning `(run_id, call_id)`.
2. **Duplicate:**
   - with `deny`: `DENIED "duplicate_business_operation"` to the model (audited); nothing is executed;
   - with `require_approval`: the existing HITL tool approval (single-use, digest-bound) with reason `duplicate_business_operation`. An approved duplicate is claimed under a new suffix bound to the review id.
3. **Settle:**
   - `NOT_EXECUTED` or `FAILED` releases the reference (`not_executed`);
   - `SUCCESS` keeps it (`executed`);
   - `UNKNOWN` keeps it blocked until reconciliation resolves the item.

**Adapters:**
- Where the external API supports a business-level reference (for example a client reference or invoice id), the adapter may send `br1-…` as well, as declared in its capability record.
- The Harness only computes, claims and passes it.

**Payment-specific rules** (amount tolerances, payee normalisation, cut-off times) belong in policy configuration and the adapter, not in the Harness. `reference_fields` with canonicalisation covers the generic need.

## 7. Failure scenarios and expected outcomes

| # | Scenario | `NONE` | `KEYED`/`NATURAL` (approved capability) |
|---|---|---|---|
| S1 | Two processes resume the same run and call concurrently | One T1 winner; the other is refused and does not execute | One T3 winner (CAS); the same key either way; the loser executes nothing |
| S2 | The same `call_id` is re-entered after a resume | Refused; reconciliation | T3 only after lease expiry; the same key; the external system deduplicates |
| S3 | A journal acknowledgement is lost (T1–T5) | Read-back by token; only the owner proceeds; if unconfirmed, no execution | The same, for T2 and T3 as well |
| S4 | The external acknowledgement is lost (effect applied, then a timeout) | `UNKNOWN`: T5, run stops, never shown to the model | Retried with the same key (T2 first); applied once |
| S5 | Crash before T1 | Nothing ran; a resume executes normally | The same |
| S6 | Crash after T1, before the call | Unknown by design; reconciliation after the lease | Orchestrator or HITL resume: T3 after the lease. Standard run: reconciliation (F-3) |
| S7 | Crash after the external effect, before T4 | Reconciliation (unchanged) | As S6; the external system deduplicates |
| S8 | HITL: approved, crash after the claim, before T1 | `approved_resume_interrupted` (unchanged) | The same |
| S9 | HITL: approved, crash during the call | Reconciliation | Resume, T3, the same key; the approval is not consumed twice |
| S10 | Retry limits reached, or 80 % of the window | – | Lookup (§5.6), then an item with the key; the run stops |
| S11 | `KEYED` declared without a valid capability, protocol, adapter match or `OperationJournal` | – | Activation or start-up refused |
| S12 | The external system does not support keys | `NONE`: never retried; `UNKNOWN` is reconciled | No capability can be approved, so it stays `NONE` |
| S13 | The same `run_id`/`call_id` in two tenants | Different operation ids, keys and business references; RLS isolates rows | Tenant B cannot read, take over or settle A's rows |
| S14 | A definite rejection (`FAILED`) | Returned to the model as `tool_rejected`; no reconciliation | The same; never retried |
| S15 | A response the adapter cannot classify | `UNKNOWN`; reconciliation; run stops | Retried within bounds (same key), then reconciliation |
| S16 | An owner stalls past its lease while its request is in flight; another process takes over | – | Two in-flight requests with the same key; the capability's concurrent behaviour (`rejects_in_progress`/`serialises`) prevents a double effect; the stalled owner's T2/T4 fail on the token |
| S17 | A capability expires or is revoked during a run | – | Treated as `NONE` from the next attempt; no retry; uncertain outcomes reconciled; alert |
| S18 | The model issues a fresh call for the same business operation (new `call_id`) | With `business_dedupe`: duplicate, denied or approval required | The same |
| S19 | A user repeats the request in a new session or run | With a caller reference or argument fields: duplicate | The same |
| S20 | An ambiguous lookup result | – | The item stays open; `lookup_status = unknown` |
| S21 | The database is unavailable at T5 | The run stops; the attempt stays `started`; the sweep opens the item after the lease | The same |

## 8. Remaining decisions requiring approval

| # | Decision | Recommendation |
|---|---|---|
| N1 | Does an **authoritative** lookup result close a reconciliation item automatically (`resolved_by = system:lookup`), or only record it for an operator to confirm? | **Record only; an authorised operator closes it.** It is safer, and the run is never continued either way |
| N2 | A capability expiring or being revoked **during** a run: degrade the operation to `NONE` (no further retries), or refuse further calls? | Degrade to `NONE` with an alert (never less safe than `NONE`) |
| N3 | Do existing `ERROR` reason codes other than the two definite ones become `UNKNOWN` (strict), as specified? | **Approve strict.** The only affected integrations are test/development (§4.1) |
| N4 | The default `on_duplicate` and `scope` for `business_dedupe` | `scope = tenant`; `on_duplicate = require_approval` for HIGH/DESTRUCTIVE operations and `deny` otherwise; both explicit in the policy |
| N5 | Re-sending a `finished`-but-not-checkpointed `KEYED` operation to recover its original result (requires `duplicate_behaviour = returns_original_result`) | **Not in this phase**: reconciliation, as today |
| N6 | Where capability records are authored and approved, and who may approve | A new Factory record type with its own table and API; a new approver role (for example `tool_capability_approver`), granted per tenant by another admin, `approved_by ≠ authored_by` (the 0008 rule). The protected React UI is not changed (API only in this phase) |
| N7 | The new optional request field `business_reference` on the runtime invocation API (caller-supplied) | Approve as additive; validated, never placed in the prompt, logged as an id only |
| N8 | Lease length | `lease = timeout_ms + 30 s`, database time; the owner sends only with at least `timeout_ms + 5 s` remaining |

## 9. Tests (written with the implementation; both engines wherever the Harness is involved)

| Area | Tests |
|---|---|
| Contract | `tool_operation_id`/`tool_idempotency_key`/`br1` deterministic and tenant/agent/run-distinct; formats; definition hash unchanged with defaults (pinned); validators (`KEYED`/`NATURAL` require `CapabilityRef`, `NONE` forbids it); draft.16 refusal on an older runtime; `classify_tool_failure` kit cases |
| D2 classes | Every exception type and reason code maps as §3.2: `ToolNotExecutedError` returns an error to the model; `ToolRejectedError` returns `tool_rejected` with no item; bare `Exception`, `TimeoutError`, `ERROR "tool_failed"` and an unknown code are `UNKNOWN` (run stops, item opened atomically, nothing returned to the model); the HTTP-status rule is enforced by an adapter-kit test that a fake adapter returning `tool_rejected` for an unrecorded response fails its classification check |
| D5 capability | Activation refused for missing, unapproved, expired, digest-mismatched, provider/operation-mismatched, adapter-mismatched and key-format-incompatible records; author equals approver refused; `undocumented` mismatch/concurrent behaviour refused for `KEYED`; protocol present without a record gives `NONE` behaviour; mid-run expiry degrades (S17) |
| D4 lookup | Lookup not called without `side_effect_free`; a non-authoritative or eventual-too-early `not_executed` stays open; an adapter error or timeout stays open; an honoured result is recorded and the item stays open (N1); the run is never continued |
| Concurrent calls (S1, S16) | Two OS processes resume the same orchestrator run against PostgreSQL: one execution (`NONE`), one T3 winner (`KEYED`); a stalled owner (paused past its lease) against the key-honouring fake in `rejects_in_progress` mode: one effect, and the stalled owner's T2/T4 fail |
| Duplicate requests (S2, S18, S19) | A re-entered call; a fresh model call with the same business fields; a repeated user request with a caller reference: one effect; `deny` and `require_approval` paths; settle releases on a definite failure |
| Lost acknowledgements (S3, S4, S21) | `AckLoss` fixtures on T1–T5 and on `claim`/`settle`; a fake external system that applies the effect, then times out; the database unavailable at T5 |
| Runtime crashes (S5–S7) | Real-process fault injections `exit_before_begin`, `exit_after_begin`, `exit_after_attempt_record`, `exit_after_tool`, for `NONE` and `KEYED` |
| HITL recovery (S8, S9) | Approve, then crash after the claim; approve, then crash during the call: single-use approval, the same key, no second consumption, the business reference held |
| Cross-tenant isolation (S13) | The same ids in two tenants give different keys and references; raw SQL as tenant B cannot read, take over, mark or settle A's rows in `tool_attempts`, `reconciliation_items` or `business_operations`; catalogue invariants with 0010 |
| Unsupported external systems (S11, S12, S15) | `KEYED` without a capability or protocol refuses start-up; `NONE` never retries; `retry_count` has no effect for `NONE`; an unclassifiable response is `UNKNOWN` |
| Retry bounds (S10) | The deadline, the 80 % window rule, the maximum attempts and a refused T2 each stop retries; each attempt is recorded before it is sent (verified by the fake external system's receipt log against the journal) |
| Compatibility | Existing `ToolJournal`/`ToolProvider` fakes unchanged and passing (except the one F-1 test, rewritten); old journal rows and old checkpoints resume; standard runs are never auto-retried; the full gate (all packages, the Harness on LangGraph, tracing-on classification); a tracing test that no key, token or argument appears in spans |
| Budget and deadline | Retries consume no budget; the active-time deadline stops retries; paused time is excluded (unchanged) |

## 10. Implementation order (after final approval)

1. **`runtime-core`:** §3.1, §3.3, the capability and business-dedupe models, kits. No behaviour change.
2. **`providers-postgres`:** migration 0010 (including `business_operations`); `OperationJournal` T1–T5; `BusinessOperationGuard`; lookup recording; isolation tests; catalogue re-dump.
3. **`agent-harness`:** `classify_tool_failure` (D2), guard and fault-wrapper forwarding, start-up and activation capability checks, the retry policy, the journal transactions, the business guard; the rewritten F-1 test.
4. **`providers-local`:** the key-honouring fake with configurable behaviours, the test-mode exceptions, fault points. **`runtime`:** operator API fields (`operation_id`, `idempotency_key`, `lookup_status`), the optional `business_reference` request field (N7). **`control-plane`:** the capability record type, its approval API and its embedding in the activation bundle (N6); the protected UI is not changed.
5. The full gate, documentation, and a stop for review. No push, merge or deploy.

**Affected packages:**

| Package | Change | Impact on existing consumers |
|---|---|---|
| `runtime-core` | New names, draft.16, kits | None; definition hashes unchanged |
| `agent-harness` | §3.5–3.6, §5, §6 | `NONE`: identical except the D2 classes (affects test/development providers and one test only, §4.1) |
| `providers-postgres` | 0010, journal and guard methods | Old rows read as `NONE`; RLS form unchanged |
| `providers-local` | Fakes and faults | None in production (refused there) |
| `providers-aws` | None (placeholders) | None |
| `langgraph-adapter` | None | Both-engine tests only |
| `runtime` | Additive operator fields and an optional request field | Auth, scopes and audit unchanged |
| `control-plane` | The capability record type (API) | None; the protected UI is not changed |
