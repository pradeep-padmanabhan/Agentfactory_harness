# H6-NP — Restricted orchestrator acceptance window: runbook and test-window template

**Status:** PREPARED, NOT EXECUTED. Nothing in this folder has been run in AWS. It needs
Approval E (decision E-5, `D16E_PANASA_AWS_NONPROD_READINESS.md` §4.2, §7).
**Scope:** one pinned orchestrator, two pinned synthetic specialists, API only, one named
test window, in the Panasa **non-production** account.
**Not in scope:** lifting H-6, production, any UI (O1 not granted), customer data,
customer accounts.

H-6 stays the default throughout. The orchestrator runs only through the existing controlled
test activation (`agent_harness.runtime.start_orchestrator_test_runtime`): the switch
`PANASA_ORCHESTRATOR_TEST_ACTIVATION=enabled-incomplete`, never PRODUCTION, pinned
orchestrators only, and an audited `agent.activation_recorded` event
(`reason_code=orchestrator_test_activation`) for each activation. Everything below follows
that existing path. Nothing adds a bypass.

---

## 1. Prerequisites (all must be true before the window opens)

| # | Prerequisite | Evidence |
|---|---|---|
| P-1 | **Approval E** recorded: names the window (start/end, UTC), the account, the three pinned definitions (agent id, version, `definition_hash`) and the operators | Approval record id, copied into `approval_ref` |
| P-2 | **§4.1 single-agent E2E passed** in the same non-production environment (Approval D) | §4.1 run log and audit extract |
| P-3 | **Non-production account only**: the workload account id is the Panasa non-production account; the `environment` name is not `prod`/`production`/`live` | `aws sts get-caller-identity` (account id only), stack `environment` value |
| P-4 | W6 database is live with the migrations of the release, so audit, checkpoints, HITL, delegation nonces and ledger, specialist waits and the G-O1 `PgTreeSpendLedger` (`panasa.model_trees` / `panasa.model_tree_attempts`) are on PostgreSQL | Migration log |
| P-5 | The local rehearsal passes on the release commit: `runtime/tests/test_h6np_scenario.py` (both engines) and `runtime/tests/test_h6np_guard.py` | pytest output (see §9) |
| P-6 | The guard reports no deployment file that sets the switch (`test_no_deployment_configuration_sets_the_orchestrator_test_switch`) | pytest output |
| P-7 | Factory sign-in through the approved IdP (W7) and an operator review grant for one named reviewer on the payer specialist. That reviewer must not be the window's caller (separation of duties) | Grant row (ids only) |
| P-8 | Bedrock preflight (W9) passed for the model route used by all three definitions. The fixtures use `local-mock`; replace it with the approved catalog route and re-pin before activation | Preflight report |

If any prerequisite is missing, the window does not open.

## 2. Environment for the window

The window changes the **orchestrator service only**. The two specialists are ordinary
standard agents (H-6 does not apply to them) and get **no** switch.

| Setting | Orchestrator | Each specialist |
|---|---|---|
| `RUNTIME_ENVIRONMENT` | `test` | `test` |
| `PANASA_ORCHESTRATOR_TEST_ACTIVATION` | `enabled-incomplete`, set **only** by the `ecs_service` module through `orchestrator_test_window` | absent |
| `PANASA_H6NP_APPROVAL_REF` | the Approval E id (set by the module) | absent |
| `TENANT_ID` / `AGENT_ID` / `AGENT_DEFINITION_VERSION` / `AGENT_DEFINITION_HASH` | the orchestrator pin | that specialist's pin |
| `PANASA_SPECIALIST_ENDPOINTS` | map `orders-…@1`, `payer-…@1` → internal service URLs (exact pins) | — |
| `PANASA_DELEGATION_TRUST_FILES` / `PANASA_APPROVED_ORCHESTRATORS` | — | the orchestrator's PUBLIC key; `orchestrator@<version>` |
| Automatic recovery of standard runs (`PANASA_RECOVER_STANDARD_RUNS`) | absent (OFF) | absent (OFF) |
| `PANASA_FAULT_INJECTION` | absent. Development/test only; use it in the window only for step S7b and remove it afterwards | absent except S7b on `orders` |

Terraform: copy `h6np_window.tfvars.example` into the non-production stack for the
orchestrator service only, with the recorded `approval_ref`. **Never** add the switch to
`environment_variables`; the module refuses it. The pin approvals (`panasa.approved_agents`)
are written by the Factory (deployer) credential. Runtimes can only read them.

## 3. Agent definitions (synthetic only)

| File | Role | Notes |
|---|---|---|
| `h6np_orchestrator.json` | orchestrator, **pinned** (`specialists[]` with version + `definition_hash`) | `strategy=parallel`, `aggregation.mode=summarize`, `limits`: `tree_cost_budget_usd=1.0`, `max_delegation_depth=1`, `max_total_steps=20`, `tree_timeout_seconds=120`; grant `max_risk=HIGH` to the payer only |
| `h6np_specialist_orders.json` | standard; accepts delegation from the orchestrator at `max_risk=MEDIUM` | Never sees a HIGH-risk tool (no widening) |
| `h6np_specialist_payer.json` | standard; accepts delegation at `max_risk=HIGH`, `accept_delegated_subjects=true` | `wire_transfer` (HIGH) requires the specialist's own human approval |

These are the exact shapes that `runtime/tests/test_h6np_scenario.py` deploys. They were
generated from `tests.cluster.specialist_definition` / `orchestrator_definition`.
`definition_hash` values change with `review.reviewed_at`. Before activation, regenerate
and re-pin them for the window (tenant/agent ids of the non-production tenant, the approved
model route), and record the three final hashes in Approval E. The prompts are synthetic.
No customer data is used.

## 4. Steps (API only), mapped to the eight properties

All calls go to the runtime HTTP API of the orchestrator (or a specialist, where stated).
Record the HTTP status and the response ids. Never record response text.

| Step | Action | Expected | Property |
|---|---|---|---|
| S0 | Deploy both specialists (no switch). Approve the three pins (Factory credential) | Specialists `GET /ready` = 200 | — |
| S1a | Start the orchestrator **without** the window (`orchestrator_test_window = null`) | Task exits; log reason `orchestrator_test_activation_not_enabled`; no `agent.activation_recorded` | **1** |
| S1b | (Plan only, never applied) Plan with the window and `environment = "production"` | Terraform validation refuses: *"The orchestrator test window is refused in any production environment."* At runtime the Harness would refuse with `orchestrator_test_activation_forbidden_in_production` | **1** |
| S1c | Apply with the window (non-production) | `GET /ready` = 200; exactly one `agent.activation_recorded` with `reason_code=orchestrator_test_activation`, `environment=test`, `resource=definition:<version>` | **1** |
| S2 | `POST /chat` with a synthetic question | 200, `status=completed`; `agent.orchestration.routed` selects both specialists; one `agent.delegation.completed` per specialist at the pinned version; each specialist logs `agent.delegation.received` | **2** |
| S3 | `POST /chat` to the orchestrator and to a specialist with a second synthetic tenant's principal; call each agent with the other agent's credential; `GET /operator/runs[/{id}]` with a foreign operator credential and with none | All 401/403; no audit row for the second tenant; nothing executed | **3** |
| S4 | `POST /chat` with the synthetic transfer request | 202, `approval_review_id` starts with `SWAIT-`; orders: no `tool.invoked`, no `human.approval.requested`; payer: `human.approval.requested` for `wire_transfer`, no `tool.invoked`; `POST /approvals/{SWAIT}/resume` → 409 `specialists_pending` | **4** |
| S5a | Grant, then revoke, a reviewer; that reviewer decides the payer review (`POST /operator/reviews/{id}/decision` with a verified assertion) | 403 `reviewer_not_authorised`; the tool has not run; resume still 409 | **5** |
| S7a | Restart (stop the task hard) the orchestrator **and** the payer while the review waits; the granted reviewer approves; resume | After restart, resume 409 until decided; then 200 `completed`, the **same** `run_id`; a second resume 409; payer `tool.invoked` exactly once | **7** |
| S7b | Restart `orders` with `PANASA_FAULT_INJECTION=exit_on_model_call:1`; `POST /chat`; then restart `orders` without it | Tree completes; the orders delegation is reported as not successful (settled once, D13-1); after restart, orders' `agent.invoked` count is unchanged and there is no recovery event (automatic recovery stays off) | **7** |
| S6 | Query `panasa.model_trees` / `panasa.model_tree_attempts` (read-only ops role) | Every tree `cap_usd = 1.0`; all attempts `settled`; spend per tree ≤ cap; the S2 tree has 3 runs (two specialists + summary); every delegation `depth ≤ 1` | **6** |
| S8 | Export the tenant's audit chain and the specialists' `GET /operator/runs/{child}` | Parent/child agree on `delegation_key`, `root_run_id`, `child_run_id`; specialist invocations run as `agent:<orchestrator>@v<version>`; the lineage is visible; the hash chain verifies; no prompt, response, tool argument or model output in any event | **8** |
| S5b | Factory revokes the payer pin approval; `POST /chat` | `agent.delegation.denied` with `reason_code=pin_mismatch` for the payer; the payer never receives the delegation; orders still completes | **5** |
| S9 | Teardown (§6) | H-6 refuses again | **1** |

Not run in the window (they need a different definition, and are proven locally; §8):
refusal at the tree cost cap before any model call, the tree step budget, the tree deadline,
and an unpinned orchestrator.

## 5. Evidence to capture (sanitised, R30)

- Approval E id; window start/end (UTC); account id; the three definition hashes.
- The orchestrator task's environment **keys** (not values) before, during and after the window.
- Terraform plan/apply digests for window open and window close; the S1b refused-plan output.
- For each step S1–S8: HTTP status codes, run ids, review ids, wait ids (no response text).
- Audit extract: event type, result, `reason_code`, ids, timestamps. Include the
  `agent.activation_recorded` row and the hash-chain verification result.
- The `model_trees` / `model_tree_attempts` rows (ids, caps, states, amounts).
- Log scan result: no prompt, response, payload or secret (W11 scrubber).
- The teardown proof (§6).
- The local rehearsal pytest output for the same commit.

Store the evidence beside this runbook as `h6np_results_<date>.json` / `.md`, signed off by the operators.

## 6. Teardown (end of window, always, including after failure)

1. Set `orchestrator_test_window = null`. Delete the stack's copy of the window tfvars.
2. Plan → the diff removes `PANASA_ORCHESTRATOR_TEST_ACTIVATION` and `PANASA_H6NP_APPROVAL_REF` only. Apply that plan.
3. Restart the orchestrator service. **Expected:** the task refuses to start with
   `orchestrator_test_activation_not_enabled`, and no new `agent.activation_recorded` appears.
4. Revoke the window's pin approvals for the orchestrator (Factory credential) and scale the
   orchestrator service to 0.
5. Run the guard again: `runtime/tests/test_h6np_guard.py` must pass, and a search of the
   deployed task definitions must show no `PANASA_ORCHESTRATOR_TEST_ACTIVATION`. A switch found
   after teardown is a **finding**.
6. Record the teardown evidence (§5).

## 7. Rollback

| Situation | Action |
|---|---|
| Any step fails or behaves unexpectedly | Stop the window. Do the teardown (§6). Preserve the audit and logs. Do not retry in the same window without a new approval entry |
| A tool ran without approval, a cross-tenant call succeeded, or content appears in audit/logs | Stop immediately; teardown; scale all three services to 0; treat it as a security finding |
| Terraform drift or a failed apply | Re-apply the previous approved plan (window closed); §5 of D16-E |
| Database state | Non-production rehearsal data only. Restore the pre-window snapshot if required |

## 8. Traceability: property → local test (all passing on the preparation commit)

The consolidated scenario is `runtime/tests/test_h6np_scenario.py::test_h6np_restricted_orchestrator_window[local|langgraph]`.
It uses real processes, the HTTP API, PostgreSQL stores including `PgTreeSpendLedger`, and
both engines. Its named steps are `p1_` … `p8_` and `p5b_`.

| # | Property | Scenario step(s) | Further tests (deeper or variant coverage) |
|---|---|---|---|
| 1 | Activation only under the controlled test switch; refused without it, in PRODUCTION, for an unpinned orchestrator; activation audited | `p1_activation_only_under_the_controlled_test_switch` | `runtime/tests/test_h6np_guard.py` (all tests); `packages/agent-harness/tests/security/test_orchestrator_graph.py::test_h6_default_refusal_and_controlled_test_path`, `::test_orchestrator_loop_refuses_a_runtime_without_test_activation`; `test_h6_orchestrator_refusal.py` (all); `test_delegation_slice.py::test_issuer_runtime_requires_a_pinned_orchestrator`; `runtime/tests/test_processes.py::test_h6_orchestrator_process_refuses_without_the_test_activation` |
| 2 | Delegation to both specialists | `p2_delegation_to_both_specialists` | `test_processes.py::test_orchestrator_and_specialists_run_as_separate_processes`; `test_processes_pg_stores.py::test_orchestrator_specialists_and_one_postgres_tree`; `providers-local/tests/test_orchestrator_local_mock.py::test_sequential_orchestration_end_to_end`, `::test_parallel_fan_out_end_to_end`; `langgraph-adapter/tests/test_orchestrator_local_mock.py::test_orchestrator_and_specialists_run_on_langgraph` |
| 3 | Tenant isolation | `p3_tenant_isolation` | `test_orchestrator_graph.py::test_unapproved_and_cross_tenant_specialists_are_refused_and_reported`, `::test_a_normal_caller_cannot_resume_another_users_orchestration`; `test_delegation_slice.py::test_another_tenants_key_cannot_reach_this_tenant`, `::test_status_from_another_parent_run_learns_nothing`; `providers-postgres/tests/test_tenant_isolation.py`, `test_security.py::test_a_tenant_cannot_read_change_or_insert_another_tenants_rows`, `test_tree_spend.py::test_another_tenant_never_sees_or_spends_the_tree` |
| 4 | Tool authorization: no widening; HIGH-risk needs approval; non-granted tool refused | `p4_tool_authorization` | `test_delegation_slice.py::test_default_ceiling_exposes_only_medium_or_lower_tools`, `::test_destructive_is_never_exposed_even_with_every_high_condition`, `::test_effective_permissions_only_narrow`, `::test_high_risk_delegation_still_requires_the_specialists_hitl`, `::test_rejected_review_never_runs_the_tool`; `test_orchestrator_graph.py::test_specialist_slices_are_enforced_inside_each_specialist`; `test_tool_permission_regressions.py` |
| 5 | Revocation between steps | `p5_revocation_between_steps` (revoked reviewer grant), `p5b_revoked_pin_refused_on_the_next_run` (revoked pin → `pin_mismatch`, never sent) | `providers-local/tests/test_delegation_local.py::test_revoked_specialist_approval_is_refused_before_sending`; `test_delegation_slice.py::test_revoked_delegation_key_is_refused`; `test_tool_permission_regressions.py::test_approval_withdrawn_before_resume_never_executes`, `::test_revoked_activation_blocks_a_paused_tool_call`; `test_draft9_integration.py::test_status_revoked_between_pause_and_resume_refuses_resume`; `test_processes_pg_stores.py::test_d1_verified_operator_identity_through_real_processes` |
| 6 | Budget and execution limits (tree spend cap, depth, step/tree limits, deadline) | `p6_budget_and_execution_limits` (`PgTreeSpendLedger`: one tree, cap, settled, depth) | `test_processes_pg_stores.py::test_the_postgres_tree_cap_refuses_before_any_model_call`; `test_processes_tree_cap.py` (both); `test_orchestrator_graph.py::test_parallel_reservations_never_exceed_the_tree_budget`, `::test_tree_step_budget_stops_further_delegation`, `::test_tree_deadline_refuses_further_delegation`, `::test_tree_deadline_stops_new_stages_fail_closed`, `::test_depth_is_carried_to_the_specialist`, `::test_long_human_review_does_not_consume_active_tree_time` (D12-4), `::test_the_hard_deadline_bounds_every_extension`; `providers-postgres/tests/test_tree_spend.py` |
| 7 | Checkpoint and recovery (specialist crash settled once, resume exactly once, automatic standard recovery off) | `p7_checkpoint_and_recovery` | `test_orchestrator_graph.py::test_specialist_that_died_mid_run_is_settled_once_never_re_executed` (D13-1), `::test_reservation_is_checkpointed_before_any_dispatch_and_recovery_never_re_executes`, `::test_specialist_review_pauses_parent_and_resumes_exactly_once`; `test_processes_recovery.py` (all); `test_processes_pg_stores.py::test_parent_crash_is_recovered_without_re_execution_on_postgres`, `::test_specialist_hitl_survives_restarts_on_postgres`; `test_standard_recovery_setting.py` |
| 8 | Audit and observability (correlated parent/child trail, no payloads/prompts) | `p8_audit_and_observability` (lineage, principal, hash chain, content scan) | `test_delegation_slice.py::test_parent_and_specialist_audit_events_are_correlated`, `::test_refusals_are_audited_with_typed_codes`; `test_orchestrator_graph.py::test_routing_and_every_delegation_outcome_are_audited`; `test_execution_loop.py::test_audit_telemetry_and_checkpoints_carry_no_content_or_identity` |

**Not proven by the local rehearsal (only the window can show these):** the real IdP,
real Bedrock, ECS task stop/restart semantics, network reachability between services, and
the Terraform window validation applied in the real account.

## 9. Local rehearsal command

```bash
cd runtime
PANASA_PG_PORT=55532 uv run --offline pytest -q -p no:cacheprovider \
  tests/test_h6np_scenario.py tests/test_h6np_guard.py
```

The scenario uses a disposable PostgreSQL database (created and dropped per test, under the
shared-cluster lock). It never touches persistent databases or migrations.
