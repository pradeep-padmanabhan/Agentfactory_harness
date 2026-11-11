# F-3T: recovery policy for crashed standard runs

**Date:** 2026-11-11. **Status:** POLICY PROPOSAL for architecture review. **No behaviour changed:** production recovery is exactly as before. Implementing any "proposed" action below needs separate approval.

**Identifier.** The tool-idempotency finding previously labelled "F-3" ("only orchestrator runs are continued automatically after a crash") is now **F-3T**. That separates it from **F-3**, the deploy-diagnostics finding (`D16C_DB_0019_DEV_ACTIVATION.md` §7), implemented in this milestone. The four tool-idempotency documents carry a rename note.

---

## 1. Behaviour today (verified in the code)

- **`recovery_sweep`** (`runtime/src/panasa_runtime_api/composition.py`) continues **orchestrator** runs only. It returns nothing when the runtime has no orchestrator loop.
- **`reconciliation_sweep`** opens a reconciliation item, after the owner's lease, for:
  - every tool attempt that started and never finished;
  - every approved review whose claimed resume never reached its tool.
  
  For an open `KEYED` item with an approved side-effect-free lookup, it records the adapter's honoured answer. It never closes the item, sends, resumes or continues anything.
- **No code path continues a crashed standard run.** Its stored state stays as last checkpointed, and nothing re-executes a tool.
- **Closing items:** only an authorised human operator can close a reconciliation item (N1), and the audit event is a precondition (F-10).

This is fail-safe: nothing runs twice. Its cost is availability: a crash before any side effect still needs a human, and a crashed run is never finished automatically.

## 2. The four cases

Classification uses only durable evidence: the tool journal row for the call, its `failure_class`, and, for `KEYED` operations, an honoured lookup. A process's memory never counts. **When the evidence is ambiguous, the case is "unknown".**

| Case | Durable evidence that proves it | Today | Correct action (proposed) |
|---|---|---|---|
| **A. Crash before an external side effect** | No journal row for the step's `call_id` (crash before T1). Or the attempt is `finished` with `failure_class = not_executed` (the adapter proved nothing was sent). A crash during a model call, with no tool row, is also case A for tools. | Not continued; the run waits for a human | **Continue automatically** from the last checkpoint as the checkpointed initiator, through the same least-privilege recovery principal and compare-and-set claim that orchestrator recovery uses. **Model calls:** the gateway's tree ledger already reconciles spend, so a repeated call is charged once against the reservation; retries stay bounded by the run deadline. |
| **B. Confirmed successful side effect** | The attempt is `finished` with a success outcome (T4), but the step was not checkpointed. Or, for `KEYED`, an honoured authoritative lookup answered `executed`. | Refused; reconciliation (the platform does not store tool results, N5) | **Never re-execute.** Keep the reconciliation item; the run stops as **interrupted after effect**. An operator closes the item with the outcome, then either terminates the run or, if separately approved, continues it with an operator-supplied result summary. Automatic continuation would need stored tool results, which is a change to N5 (data-retention review). |
| **C. Confirmed failed side effect** | The attempt is `finished` with `failure_class = failed`: a definite rejection under the adapter's recorded, evidence-backed mapping (§3.2 of the plan), so there was no effect. | Not continued | **Continue automatically** from the checkpoint and give the model the same structured result it would have received (`tool_rejected`), built from the durable `failure_class`. **Never retry** the tool: a definite rejection is not transient (S14). |
| **D. Unknown external outcome** | The attempt is `started` with an expired lease (crash after T1, S6/S7), or `unknown` (T5): timeouts after sending, unmapped responses, unclassified exceptions. | Reconciliation item; run stopped | **Unchanged: never resend.** Reconciliation item, alert. `KEYED` operations with an approved side-effect-free lookup record its answer, but it never closes the item. A human operator resolves it. If the honoured lookup proves `executed` it becomes case B; if `not_executed` with strong consistency, case A. The operator still closes the item, and only then may the run follow the case B or A action. **No automatic resend for standard runs:** the takeover-resend rule (§5.3) applies to orchestrator and HITL resume only. |

**Order of evaluation**, per in-flight step at crash time:

1. No journal row: **A**.
2. `finished` with `not_executed`: **A**.
3. `finished` with `failed`: **C**.
4. `finished` with success but not checkpointed: **B**.
5. Anything else: **D**.

A run with several in-flight steps, such as bounded-parallel tool calls, is continued automatically only if **every** step is A or C. Otherwise the most restrictive case wins: D before B before C before A.

## 3. Invariants that must hold for any implementation

1. **Durable evidence only.** Classification reads the journal and the reconciliation store in the tenant's own transaction (RLS). Never logs, memory or the adapter's live state (except an approved, honoured lookup recorded on the item).
2. **No second execution of a side effect.** Cases B and D never send. Case A sends only when no row exists, and then through a fresh T1, which fails if another process already began. Case C never retries.
3. **Single continuation.** A compare-and-set claim on the run, as orchestrator recovery does: two sweepers can never both continue it.
4. **Least privilege.** Continuation runs as the runtime's recovery principal (`run:recover` only), acting as the checkpointed initiator. It never widens permissions, and HITL and policy are re-evaluated.
5. **Audit.** Every classification and action writes ids and codes only (`run.recovery.classified`, `run.recovery.continued`, `run.recovery.stopped`), committed with the state change.
6. **Fail closed.** If the classification cannot be read or is ambiguous, the answer is D.

## 4. What implementing it would need (not done; separate approval)

| Item | Work | Tests |
|---|---|---|
| Case A and C continuation for standard runs | Extend `recovery_sweep` to standard runs behind a per-agent, default-off setting; classifier over journal rows | Crash before T1 continues once; a crash after a `not_executed` finish continues; `failed` continues with `tool_rejected` and no retry; two sweepers give one continuation; both engines |
| Case B handling | Reconciliation item kind `finished_not_checkpointed`; run state "interrupted after effect"; operator API actions (terminate, or continue with a summary, if approved) | Never re-sent; operator closure audited; the continue-with-summary path only if approved |
| Case D | No change | Existing reconciliation and lookup suites, plus "standard run never resends after takeover" |
| Parallel steps | Most-restrictive aggregation | A mix of A and D stops; all A/C continues |

**Dependencies:** the tool journal on PostgreSQL (in place); adapter classification records for `not_executed`/`failed` (§4 of the plan; required per adapter); decision N5 for case B automation.

## 5. Decision requested

**F3T-D1:** approve this classification and these actions as the target policy. Separately, authorise implementing cases A and C behind a default-off setting. Recommendation: approve the policy; implement A and C after PV-K1 and real-VPC validation, so the recovery principal's credentials are validated first.
