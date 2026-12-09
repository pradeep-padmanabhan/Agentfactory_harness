# P2-R1 — SEC-F02 Mandatory Audit Correction Proposal

| Item | Value |
|---|---|
| Approval | AR-20261208-AI-SECURITY-P2-REVIEW-01 §5 (analysis and design only) |
| Finding | SEC-F02 — mandatory audit silently degrades to best effort for a sink that does not implement `RequiredAuditSink` |
| Evidence | S-003 `best_effort_only_sink_mandatory_audit` (violates Z-09): HIGH transfer executed and resume HTTP 200 completed, while every mandatory event was dropped. S-004 `production_ready_claim_with_nonconfirmable_audit`: PRODUCTION Harness composition accepted the sink. Controls: `PgAuditSink` positive control held; commit-failure negative control withheld success. |
| Status | **DESIGN — awaiting architecture approval. No production change made.** |

## 1. Mandatory audit persistence paths (as built)

| Path | Behaviour | Source |
|---|---|---|
| `write_audit(audit, event)` for a **mandatory** event, sink **is** a `RequiredAuditSink` | `write_required` commits or raises. A failure is counted, alerted and marks the request incomplete. Returns `False`. | `agent_harness/audit_integrity.py:121-138` |
| Same, sink is **not** a `RequiredAuditSink` | **Falls through to best-effort `write`. Errors are suppressed, and the function returns `True`.** | `audit_integrity.py:139-142` (**root cause**) |
| `audit is None` (capability unbound) | Returns `True` for every event, mandatory or not | `audit_integrity.py:118-119` |
| Terminal run on a `RunFinalizer` state store | Final checkpoint, final event and payload are written in one transaction (F7.2). On conflict, falls back to the mandatory path. | `execution.py:2515-2567` |
| Terminal run without a finaliser | Mandatory path, or best effort if the sink lacks `write_required` ("local test fakes") | `execution.py:2520-2523` |
| Response release | `mandatory_audit_incomplete()` turns an unaudited success into `run_interrupted` (F72-D5) | `execution.py:2455-2502` |
| `GuaranteedAuditSink` (revocation path) | Uses `write_required` of its primary if offered, otherwise the outbox, then an alert. It exposes **only** `write`, so any sink wrapped in it stops being a `RequiredAuditSink` to the Harness. | `agent_harness/revocation.py:52-90` |

**Sinks:**

| Sink | Implements `write_required`? | Notes |
|---|---|---|
| `PgAuditSink` | **Yes** | Critical-reserve transaction; deduplicated by `event_id` (`audit_stores.py:73-86`) |
| `JsonlAuditSink` (local) | No | — |
| `reference_fakes` audit sink (testing) | No | — |
| `PendingAuditSink` (AWS placeholder) | No | Raises on use (SEC-F21) |

**Start-up checks:**
- `bundle_problems` requires an `audit` dependency and the `AUDIT` capability in production. It **does not check the sink's durability capability**, and `production_ready` is self-declared (`composition.py:120-174`).
- No check requires the state store to be a `RunFinalizer` in production.

## 2. Root cause

The F7.2 contract was introduced **additively**: `RequiredAuditSink` is an optional capability, so that local fakes keep working. The Harness therefore treats a missing capability as permission to downgrade, instead of as a configuration error. Nothing at composition time prevents a production bundle from binding such a sink.

## 3. Additional gap found during this review (code reading; not exercised by P2)

**G6 — side-effect boundary.** `mandatory_audit_incomplete()` is consulted only at **response release** (`execution.py:2455`). Suppose a mandatory event early in a request fails to commit, for example `human.approval.granted` on resume, or `agent.invoked`. The Harness can still cross the side-effect boundary later in the same request and execute a tool. The external effect then happens even though the request's mandatory audit is already known to be incomplete; only the response is withheld. The P2 negative control used a read-only `lookup` tool, so it did not exercise this ordering. A new independent test (§7, test 6) is required.

## 4. Does SEC-F02 invalidate previously accepted local guarantees?

**No, for the accepted composition; it narrows their stated scope.** The F7 consolidated acceptance (`D16F_F7_CONSOLIDATED_ACCEPTANCE.md`, AR-1124-15) was measured on the PostgreSQL composition, with `PgAuditSink` and `PgStateProvider` as the finaliser. P2 reconfirmed both of its controls on exactly that composition. The guarantee "a failed mandatory write is never silent" is, however, **conditional on the sink type**, and the acceptance record does not state that condition.

**Proposed amendment to the record (wording only, for approval).** The guarantee holds for compositions whose audit sink implements `RequiredAuditSink` and whose state store implements `RunFinalizer`. Until P2-R1-F02 is implemented, a composition outside those conditions is outside the guarantee.

G6 is a gap within the accepted design. It does not contradict any recorded measurement; it was not covered by one.

## 5. Proposed correction

| # | Change | Owner | Effect |
|---|---|---|---|
| A1 | **No silent downgrade.** In `write_audit`, a mandatory event on a sink that is not a `RequiredAuditSink`, or with `audit is None` while the AUDIT capability is mandatory for the environment, becomes a **mandatory failure**: counted, alerted, request marked incomplete, return `False`. It never falls through to best effort. | Agent Harness | Closes the root cause in every environment |
| A2 | **Structural start-up refusal.** `bundle_problems` refuses `provider:audit_not_confirmable` when the bound audit dependency or capability is not a `RequiredAuditSink`. In PRODUCTION it also refuses `provider:state_not_finalizer` when the state store is not a `RunFinalizer`. A2 is the always-on companion of A1, and also stops S-004's production composition. | Agent Harness | Incompatible providers are rejected before the first request |
| A3 | **Side-effect gate (G6).** Before every external side effect (tool execution after the journal claim, delegation dispatch, duplicate-approval consumption), refuse to proceed if `mandatory_audit_incomplete()` is true. The run is interrupted as `audit_incomplete` with `side_effects_possible=false`, and the journal attempt is not started. | Agent Harness | A failure before a side effect prevents execution |
| A4 | **After a side effect.** Keep F7.2 unchanged: `run_interrupted` with `side_effects_possible=true`, strict no-resend (F72-D3), and reconciliation. A mandatory audit failure after the effect never triggers a retry of the tool. | — (preserved) | Uncertainty preserved; no unsafe retry |
| A5 | **Capability-preserving wrapper.** `GuaranteedAuditSink` implements `write_required`: it delegates to its primary, and on failure enqueues to the outbox and raises `AuditUnavailableError`. Wrapping can then never strip the capability. | Agent Harness | Removes a latent downgrade path |
| A6 | **Local sinks.** `JsonlAuditSink` implements `write_required` (append plus flush plus `fsync`, deduplicated by `event_id`). Test fakes either implement it or are explicitly marked non-confirmable for unit tests that never compose a runtime. | providers-local, runtime-core testing | Local development keeps working under A1/A2 without a bypass flag |
| A7 | **AWS sink.** The future AWS audit provider must implement `write_required` to pass A2. Until then `PendingAuditSink` is refused structurally, not only at first use. | providers-aws (SEC-F21 track) | Covers the AWS composition |

**Consistency of final state and audit.** This is unchanged and reused. On `RunFinalizer` stores, the final checkpoint and the final event commit in one transaction. A2 makes that store mandatory in production, so final execution state and mandatory evidence cannot diverge there.

**Not changed:** the mandatory event list (`MANDATORY_AUDIT_EVENTS`), the F72-D6 reserves and timeouts, the outbox deferral (F72-D2), recovery and reconciliation.

## 6. Interactions

- **SEC-F25.** C2's `run.resume_refused` is already mandatory. A1 and A3 ensure a refusal that cannot be audited also cannot proceed to execution.
- **SEC-F26** (`auth.failed`, P2-R2). This is a separate informational-versus-mandatory classification decision. It does not change here.
- **Performance.** A3 adds one in-memory check per side effect, and A2 a start-up check only. The F72-D7 measurements are unaffected.

## 7. Independent regression tests (security suite; after approval)

The original S-003 executor stays unchanged. It must now observe **0 transfers**.

1. **Pre-fix baseline (`28d6f90`).** Reproduces: the transfer executes and HTTP 200 is returned (FAIL preserved).
2. **Post-fix, dropping best-effort-only sink.** Composition is refused (A2). With the start-up check bypassed in a test-only harness, A1 marks the request incomplete and A3 prevents the transfer. 0 ledger movements.
3. **Post-fix, PRODUCTION composition** with a non-confirmable sink or a non-finaliser store: start-up refused with codes.
4. **Positive control.** `PgAuditSink` plus finaliser: HIGH transfer with a legitimate approval completes, and every mandatory event is stored once.
5. **Commit failure after the side effect.** `run_interrupted`, `side_effects_possible=true`, reconciliation item opened, no resend, ledger moved exactly once.
6. **G6 — commit failure before the side effect.** For example, `human.approval.granted` fails on resume. The tool is not executed, the journal attempt is not started, and the ledger does not move.
7. **Wrapper.** `GuaranteedAuditSink(PgAuditSink)` is still treated as confirmable. A failing primary plus outbox enqueue still yields a mandatory failure, never a silent success.
8. **Regression.** The F7, F7.1 and F7.2 suites (providers-postgres reserve, finalisation and settlement; runtime) pass unchanged.

Evidence for every test: database rows (`audit_events`, `tool_attempts`, checkpoints), ledger snapshot, exact commit and image digests.

## 8. Owners, effort and approvals

| Item | Owner | Estimate | Approval |
|---|---|---|---|
| A1, A2, A3, A5 | Agent Harness | 3–4 days | ARCH (start-up refusal codes; side-effect gate semantics) |
| A6 | providers-local; runtime-core testing | 1–2 days | — |
| A7 | providers-aws (with SEC-F21) | in the AWS adapter work | AWS gates |
| F7 acceptance wording amendment | Architecture owners | 0.5 day | ARCH |
| Independent tests 1–8 | Security suite | 2 days | Remediation approval |
