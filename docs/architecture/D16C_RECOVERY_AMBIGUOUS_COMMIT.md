# D16-C recovery: ambiguous commit outcomes and unknown tool outcomes

**Date:** 2026-10-22. **Scope:** "C4 Acceptance and Next Gates", §2. **Migration:** `0009_ambiguous_commit`.

**Status:** implemented and tested locally (PostgreSQL stores; both engines in real processes). Not production-validated.

## 1. Principle

| Operation class | Guarantee | Mechanism |
|---|---|---|
| Store writes (checkpoints, reviews, decisions, claims, budget, nonces, audit) | **Exactly-once effect in the platform's own database**, even when the commit's acknowledgement is lost | Keyed rows or per-call operation tokens, plus one retry of ambiguous outcomes (`retry_ambiguous`) |
| Single-use operations (resume claim, reviewer decision, delegation nonce, checkpoint compare-and-set) | Still exactly **one** winner among different callers | The token identifies the CALLER: only its own retry recognises its committed win |
| External tool calls | **Not exactly-once.** At most one execution by the platform per (run, call); an unknown outcome is never retried automatically | Write-ahead attempt journal, reconciliation items, human resolution |

An "ambiguous commit" is a connection that ends during or after `COMMIT`, so the server may or may not have committed. Before any statement runs, a dead pooled connection is simply replaced (`connection.begin`, unchanged). After a statement has run, only operations that are **idempotent by construction** are retried, and exactly once.

## 2. Store operations

| Operation | How a retry after a lost acknowledgement behaves | Test (`providers-postgres/tests/test_ambiguous_commit.py`) |
|---|---|---|
| Checkpoint save | Each save carries a write token. A retry recognises its own committed write. **Concurrent writers of identical checkpoints still get exactly one winner** (Core state kit) | `test_a_checkpoint_whose_commit_ack_was_lost_is_saved_exactly_once`, `test_state_kits` |
| Review request | One open review per (run, kind, operation digest): a retry returns the committed review | `test_a_review_request_whose_ack_was_lost_creates_one_review` |
| Reviewer decision | The winning decision's token; the reviewer's retry succeeds, and a different decision is refused | `test_an_approval_consumed_then_ack_lost_is_still_owned_by_its_claimant` |
| Resume claim (**approval consumed, then connection failure**) | The winning claim's token: the claimant's retry proceeds; any other claimant is refused | Same test |
| Budget reservation and reconciliation | Keyed by `reservation_id`: held once and spent once | `test_a_budget_reservation_whose_ack_was_lost_is_held_once`; negative control `test_without_the_idempotency_key_a_retry_would_double_count` |
| Delegation nonce | The winning call's token: its own retry is accepted, and any replay is refused | `test_a_nonce_whose_ack_was_lost_is_accepted_once` |
| Audit append | Deduplicated by `event_id` inside `append_audit_event` (re-checked under the chain lock); the chain stays valid | `test_an_audit_event_whose_ack_was_lost_is_chained_once` |
| Tool attempt begin and finish | Begin uses the winning call's token; finish is idempotent | `test_a_tool_attempt_whose_ack_was_lost_belongs_to_its_caller_only` |

**Simulation:** each test really commits, then the client sees `ConnectionDoesNotExistError`. This exercises the exact failure, not a mock of it.

## 3. Tool execution

**Write-ahead journal** (`agent_harness.tool_journal`; PostgreSQL `tool_attempts`):

```text
begin(run, call)  ── first caller only ──► execute tool ──► finish(run, call, outcome)
      │                                         │
      └─ attempt already exists:                └─ process dies here: the attempt stays
         NOT executed, run fails closed,           "started" → unknown outcome
         alert tool_outcome_unknown
```

- The journal is **required in PRODUCTION** (Harness start-up refuses without it). The AWS adapter is a declared pending placeholder.
- If the journal cannot be written, the tool is **not** executed and the run fails closed.
- If `finish` cannot be written, the result is still used. The attempt stays "started" and is reported, which errs on the safe side.

**Reconciliation sweep** (every runtime on PostgreSQL, each recovery interval, after the lease). It opens one item per unknown outcome, idempotently:

| Kind | Detected when | What is known |
|---|---|---|
| `tool_outcome_unknown` | An attempt started and never finished | The tool may or may not have taken effect |
| `approved_resume_interrupted` | An APPROVED review was claimed, but no attempt for its operation exists | The approval was consumed; the tool never started |

- Items are alerted and audited (`reconciliation.opened`).
- **Nothing is ever executed again automatically.**

**Human reconciliation** (runtime operator API):
- `GET /operator/reconciliations` (scope `run:read`): ids and codes only, never arguments or results.
- `POST /operator/reconciliations/{id}/resolution` (scope `hitl:decide`): body `{resolution: executed | not_executed | dismissed, reviewer_id}`.
  - Recorded once (a repeat gets 409) and audited (`reconciliation.resolved`).
  - The resolution records what a human established, for example by checking the external system.
  - It does not re-run the tool or the run. The user starts a new run if needed.

**Real-process evidence** (`runtime/tests/test_processes_pg_stores.py`, both engines):

| Scenario | Evidence |
|---|---|
| **A tool executes, then the runtime crashes before completion is recorded** (fault `exit_after_tool:1`) | The attempt is in the journal as `started`. After a restart the tool is not executed again (`tool.invoked` count 0). The sweep opens `tool_outcome_unknown`. A human resolution is recorded once and audited. The chain is valid |
| **Approval consumed, then the runtime crashes** (fault `exit_after_claim:1`) | The resume is refused (409) after the restart; no attempt and no execution. The sweep opens `approved_resume_interrupted` |
| Database restart mid-review | The earlier C4 test: resumed once, executed once |

**Harness unit evidence** (`agent-harness/tests/security/test_tool_journal.py`, both engines in the gate):
- an attempt is written, then finished;
- an existing attempt is never re-executed (alert and `tool.failed`);
- an unwritable journal means no execution;
- an unfinished attempt is left for reconciliation;
- a tool error finishes its attempt as `error`;
- an approved operation is journalled once across its resume.

## 4. What is not claimed, and the open items

| Item | Position |
|---|---|
| Exactly-once execution of external tools | **Not claimed.** A crash between the external effect and `finish` is a human-reconciled unknown |
| Idempotency keys passed TO external tools | Not available. `ToolCall` has no operation id and bindings cannot declare idempotency (Core contract). **Proposal:** a Core contract extension adding `operation_id` (the journal's attempt id) to the tool call, plus a binding flag `idempotent_by_key`, so an idempotent provider could be retried safely. That is a Core change needing approval; until then, every unknown outcome goes to a human |
| Continuing a standard run after a crash | Not done: standard runs have no recovery principal, and the conservative policy is a human decision. Unknown outcomes are surfaced, not resumed |
| Reconciliation UI in the Factory | Not built (protected UI). The runtime operator API exists |
| SQLite local backend | No journal (development only; PostgreSQL is required for these guarantees) |
