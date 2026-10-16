# Phase 6 — Harness-controlled orchestrator graph (Core draft.12)

Status: **implemented under the H-6 controlled test activation; stopped for architecture
review.** H-6 remains the default refusal. Orchestrators run only through
`start_orchestrator_test_runtime` (explicit `PANASA_ORCHESTRATOR_TEST_ACTIVATION=enabled-incomplete`,
never in production, every activation audited as `agent.activation_recorded` with
`reason_code=orchestrator_test_activation`). Normal orchestrator execution is **not** enabled.

Branch `p0/runtime-delegation-slice` (not pushed, not merged):

| Commit | Content |
|---|---|
| `29b5add` | Implementation |
| `605ac6b` | Tests |
| (this commit) | Documentation and evidence |

Evidence: `evidence/phase6_orchestrator/gate_runs.txt`.

## 1. Architecture rules and how they hold

| Rule | Where it is enforced |
|---|---|
| LangGraph only schedules and routes | The orchestrator graph `panasa.harness.orchestrator.v1` is a `GraphSpec` of Harness steps. LangGraph compiles the same spec as the reference engine and holds no state between calls (`test_orchestrator_graph_declares_only_harness_steps`; parent restart on LangGraph recovers from Panasa checkpoints only) |
| Every specialist executes through its own Harness | Each specialist is a separate runtime with its own `DelegationReceiver`, data directory, database, subject keys and audit log. The parent reaches it only through a signed assertion over the delegation transport |
| Harness remains the security authority | Authorisation, tool permissions (definition ∩ ceiling), guardrails, HITL, quota, envelope and audit run in the Harness on both sides |
| LangGraph owns no checkpoints, HITL, authorisation, tool permissions, budgets or retries | Checkpoints: Panasa `StateProvider` and payload store. Waits: `SpecialistWaitStore`. Budgets: `TreeBudgetLedger`. Retry: one Harness-owned retry on `specialist_unavailable` with the same key |
| Specialist output remains untrusted | `ContentTrust.UNTRUSTED_AGENT`; summarisation passes it through `assemble_model_context` as data; the context guardrail can withhold it (reported, not dropped) |
| Never silently drop required results | Every stage reports every specialist with a typed status. Run state over its bound fails the run (`execution_limit_exceeded`) instead of truncating. After the tree deadline, finished results are still collected (§4, defect 1) |
| Never re-execute a specialist because a node restarted | Deterministic delegation keys per (key version, run, stage, index) plus the receiver's durable ledger; re-dispatch after recovery returns the stored outcome |
| Destructive tools non-delegable | Unchanged from the delegation slice (`test_destructive_is_never_exposed_even_with_every_high_condition`) |
| Routing decisions and delegation outcomes audited | `agent.orchestration.routed` (strategy, selected agents), every `agent.delegation.*` outcome, `agent.orchestration.recovered` |

## 2. What was built

1. **Sequential delegation** in explicit pinned order, `previous`/`original` input, declarative
   step conditions, `on_failure` stop/skip/fallback (explicit fallback only).
2. **Bounded parallel fan-out** inside the Harness `dispatch` step (`asyncio.Semaphore`,
   `max_parallel` ≤ 8; stages chunk at `max_parallel`). LangGraph sees one node.
3. **Rule routing** with the approved declarative conditions only; no match is `no_route`.
4. **LLM routing** offers only the pinned specialists as `delegate_<i>` tools; any other choice
   is refused and audited. Uses a parent tree slice.
5. **Deterministic round robin**: `RoundRobinCursor` advances once per run id, so recovery never
   re-advances it.
6. **Aggregation**: concatenation by default; optional bounded summarisation (fails with
   `ContextOverflowError` rather than dropping a result).
7. **Durable parent checkpoints before dispatch**: the plan step reserves tree slices and
   checkpoints them (write-ahead) before any delegation is sent.
8. **WAITING_ON_SPECIALISTS**: a runtime-owned wait (deterministic id, settle once, claim once,
   expiry latched) pauses the parent; `resume_specialists` polls the children and continues once.
9. **Shared run-tree limits**: steps, tokens, cost, depth and deadline reserved per delegation
   and enforced inside each specialist (unknown cost fails closed; max output tokens capped);
   actual usage is reconciled once per key.
10. **Recovery, cancellation, lineage, idempotency across restart**: `recover` (draft.12) after the
    lease, `cancel` cancels pending specialists, lineage is carried in every assertion, and all
    state is durable in the local SQLite stores.

Core draft.12 additions: `ExecutionEngine.recover`, `RoundRobinCursor`, the
`apply_reservation`/`apply_reconciliation` pure functions, and two audit types. Migration:
`P0_CORE_DRAFT11_MIGRATION.md` §8.

## 3. O1–O10 acceptance gates

The Harness security suite runs on the reference engine and on LangGraph (`PANASA_TEST_ENGINE`,
`panasa_lg_guard`): **490/490 on both**. The orchestrator graph suite is **34/34 on both**.
LOCAL_MOCK end to end: **local engine 15/15** (providers-local) and **LangGraph 5/5** (every
process on LangGraph).

| Gate | Status | Evidence |
|---|---|---|
| **O1** create/edit through the UI, never run as single agent | **BLOCKED** — UI change (OB-2) and Factory API (F-O1) not built. An orchestrator without specialists is refused by the definition model (`orchestration_shape_required`) and H-6 refuses orchestrators on every normal path | `test_h6_default_refusal_and_controlled_test_path`, `test_orchestrator_loop_refuses_a_runtime_without_test_activation`, LOCAL_MOCK `test_h6_refuses_without_the_test_activation` |
| **O2** pinned, approved, same tenant; cycles and depth refused | **MET at runtime**; save-time refusal needs the Factory API (BLOCKED with O1) | `test_pinned_version_is_served_while_a_newer_version_exists`, `test_unapproved_and_cross_tenant_specialists_are_refused_and_reported`, `test_depth_is_carried_to_the_specialist`, delegation slice pin/cycle/depth tests |
| **O3** own runtime and Harness per specialist | **MET over the local transport**; HTTP `POST /delegations` with a service credential (R-O1) is **BLOCKED** (Runtime API not built) | LOCAL_MOCK separate data directories; `test_specialist_runs_under_a_scoped_service_principal` |
| **O4** sequential, rules, bounded parallel, aggregation | **MET** (both engines) | `test_sequential_runs_in_pinned_order_passing_previous_output`, `test_sequence_conditions_skip_and_original_input`, `test_on_failure_policies`, `test_parallel_fan_out_is_bounded_by_max_parallel`, `test_rules_route_first_match_and_no_match_is_no_route`, `test_llm_routing_*`, `test_round_robin_rotates_once_per_run`, `test_summarize_keeps_specialist_output_untrusted` |
| **O5** boundary controls | **MET** | delegation slice suite; `test_blocked_specialist_output_is_withheld_but_reported`; LOCAL_MOCK `test_forwarded_subject_requires_explicit_acceptance` |
| **O6** depth, steps, parallelism, tokens, cost, deadline | **MET** (both engines), including concurrent fan-out | `test_parallel_reservations_never_exceed_the_tree_budget`, `test_tree_step_budget_stops_further_delegation`, `test_specialist_slices_are_enforced_inside_each_specialist[tokens\|cost]`, `test_tree_deadline_refuses_further_delegation`, `test_tree_deadline_stops_new_stages_fail_closed` |
| **O7** parent/child links in audit, RunRecords and Runs | **PARTIAL** — audit carries `root_run_id`, `parent_run_id`, `correlation_id` and depth; RunRecords and the Runs UI are **BLOCKED** (not built) | `test_parent_and_specialist_audit_events_are_correlated`, `test_routing_and_every_delegation_outcome_are_audited`, LOCAL_MOCK root run id assertions |
| **O8** specialist HITL, restart, no duplicates | **MET in the Harness suite** (both engines) and for parent restart in LOCAL_MOCK. **Gap:** specialist HITL across a runtime restart is not exercised in LOCAL_MOCK, because the mock model issues no tool calls | `test_specialist_review_pauses_parent_and_resumes_exactly_once`, `test_expired_wait_reports_review_timed_out`, `test_cancelled_orchestration_cancels_pending_specialists`, `test_reservation_is_checkpointed_before_any_dispatch_and_recovery_never_re_executes`, LOCAL_MOCK `test_parent_restart_*` on both engines |
| **O9** pinned versions keep serving | **PARTIAL** — the exact pin is served while v2 exists; per-pin supervisor runtimes (P-O1) are **BLOCKED** | `test_pinned_version_is_served_while_a_newer_version_exists` |
| **O10** negative suite | **MET** | delegation slice: cross-tenant, unlisted parent, ceiling widening, replay with another digest, expired assertion, pin mismatch, each with a typed audited code; `test_a_normal_caller_cannot_resume_another_users_orchestration` |

Additional verification requested for this milestone:

| Check | Result |
|---|---|
| Concurrent fan-out budget enforcement | `test_parallel_reservations_never_exceed_the_tree_budget`; SQLite reservations atomic in `BEGIN IMMEDIATE` (kit `check_tree_concurrent_reservations_bounded`) |
| Crash and restart recovery | Harness suite (both engines) and LOCAL_MOCK parent restart on both engines: specialists executed once each |
| Replay and duplicate prevention | durable nonces and ledger; deterministic keys; round-robin idempotent per run |
| Cross-tenant and cross-version isolation | cross-tenant pin refused; v1 pin served while v2 is active |
| Failed, expired and cancelled delegations | `test_on_failure_policies`, `test_expired_wait_reports_review_timed_out`, `test_cancelled_orchestration_cancels_pending_specialists` |
| No outbound connections in LOCAL_MOCK | providers-local and adapter conftests refuse non-loopback connects; `outbound_attempts=0` in every guard run |
| Tracing disabled | Tracing off: 490/490 on LangGraph. Tracing switched ON: production refuses (366 refusals, typed `specialist_failed` at the parent), `outbound_attempts=0` |
| Single-agent compatibility and legacy parity | Full suites of all six packages unchanged and green, including Core legacy parity and the single-agent LOCAL_MOCK on both engines |

## 4. Defects found and fixed during this milestone

1. **A finished specialist result was lost after the tree deadline.** On recovery after a long
   outage, re-dispatch sent a new DELEGATE that was refused (`deadline_passed`) before the
   receiver's ledger lookup. Re-dispatch also computed a fresh envelope rather than the reserved
   one. Fix: past the deadline, dispatch only does a STATUS lookup with the reserved envelope
   (never new work); the two other STATUS call sites (wait resume, collect) also pass the
   reserved envelope. Regression tests on both engines and in LOCAL_MOCK.
2. **The forwarded local developer subject was refused** (`subject_not_accepted`). This is correct
   behaviour, not a defect: specialists must opt in with `accept_delegated_subjects`. It is
   kept as a negative test.

## 5. Remaining blockers before H-6 can be lifted

1. **O1 / O2 save-time**: Factory API F-O1 and the approved UI change OB-2 (UI owner decision).
2. **O3**: Runtime API `POST /delegations` with service credentials (R-O1).
3. **O7**: RunRecords and the Runs view for child runs.
4. **O8 gap**: specialist HITL across a runtime restart in LOCAL_MOCK (needs a scripted local
   model that issues tool calls, or an LLM-free local tool trigger).
5. **O9**: per-pin supervisor runtimes (P-O1), plus automatic recovery. Today `recover` is called
   explicitly; nothing schedules it after a crash.
6. **G-O1**: the gateway run-tree cap by `root_run_ref` is not implemented. Tree limits are
   enforced by the Harness envelope only.
7. **LangGraph distribution**: MPL-2.0 legal confirmation and production image scanning
   (unchanged; `production_grade=False`).
8. Open decisions in `DECISIONS_AND_CONFLICTS.md` (D12-4, D12-6).

DT-50..DT-53 remain open. DT-54 is updated to PARTIAL.
