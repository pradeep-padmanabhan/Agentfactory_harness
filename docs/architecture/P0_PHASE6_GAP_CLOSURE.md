# Phase 6: Phase 1 gap closure (G-O1, D13-11, runtime lifecycle, recovery identity)

**Status:** Steps 1–5 delivered locally; Step 6 prepared, awaiting the complete brief and approval.

**Stopped for review.**
- **H-6 remains enabled.** Orchestrators run only under the controlled test activation.
- **Phase 1 is not complete:** O1 is still open.
- Nothing has been pushed or merged.
- The old project and the UI repository are unchanged:
  - old project: `dc1c9b4`, 17 uncommitted entries;
  - UI repository: `0f4a3c8`, 6 uncommitted entries.

The capability matrix (Step 1) is `P0_PHASE6_CAPABILITY_GAP_MATRIX.md`; the UI change request (Step 5) is `P0_PHASE6_UI_CHANGE_REQUEST.md`.

## 1. G-O1: whole-tree spending cap (Step 2)

**Implementation:**
- Model Gateway `TreeSpendLedger`, SQLite with `BEGIN IMMEDIATE`.
- It is shared by every runtime process of a tenant through `PANASA_TREE_LEDGER_FILE`; the Factory supervisor provisions `tenants/<tenant>/tree_spend.sqlite`.

| Requirement | How it is met | Evidence |
|---|---|---|
| Parent and specialist calls share one authoritative tree budget | Every model attempt of the tree holds against one `trees` row keyed by the ROOT run's H-5 reference | `test_parent_and_specialist_gateways_share_one_cap`; real processes `test_parent_summary_and_specialists_charge_one_tree` (both engines) |
| Routing, summarisation and repeated attempts included | The Harness adds `tree_ref` to every model request: parent routing and synthesis (`orchestration.py`), specialist runs (`execution.py`, from the verified assertion's `root_run_ref`), and every retry, which is its own attempt | `test_root_opens_its_tree_before_delegating_and_every_call_carries_it`, `test_summarisation_call_is_inside_the_tree`, `test_every_retry_is_its_own_attempt` |
| Reserve before every attempt; unique persisted attempt ids | `hold(attempt_id, …)` before the adapter call; the primary key is the attempt id; idempotent | `test_attempts_are_idempotent_and_survive_a_crash` |
| Concurrent requests never exceed the cap | Check-and-insert inside `BEGIN IMMEDIATE` | 10 concurrent coroutines; **4 concurrent processes** (exactly ⌊1.0/0.07⌋ = 14 grants) |
| Completed and uncertain attempts reconciled conservatively | Settle to the actual cost; release only for a certainly unbilled call; uncertain attempts keep their worst case until an operator settles them | `test_the_cap_counts_settled_held_and_uncertain`, `test_uncertain_billing_keeps_the_tree_hold` |
| No double charge | The tree ledger is a **limit**: money is charged once, to each agent's quota, by the Harness. The run ledger and the tree row describe the same attempt id | `test_one_attempt_one_record_no_double_charge`, `test_g_o1_specialist_charges_the_shared_tree_ledger` |
| Accounting across crashes and restarts | Durable rows; a holder that crashed stays held at its worst case | `test_attempts_are_idempotent_and_survive_a_crash` |
| Refuse when exhausted | `BudgetExceededError` before any call; an unknown tree → `model_tree_unknown`; a tree call without a tree ledger → `model_tree_ledger_unavailable` | Real processes `test_the_gateway_refuses_specialists_once_the_tree_cap_is_reached` (both engines): `budget_exceeded`, nothing held, nothing sent |

**Opening rule:**
- Only the root opens its tree, in `prepare`, before any delegation.
- `cap = limits.tree_cost_budget_usd`. `None` records the tree with no USD cap; that is accounting only, and setting a cap is recommended.
- This covers rules routing, where a specialist calls a model before the parent does.

**Limits:**
- The tree ledger is local only; the gateway refuses it in production.
- A production store adapter (for example DynamoDB conditional writes) is a separate deliverable.
- Runs checkpointed before this change carry no `tree_ref` and remain uncapped by the tree.

## 2. D13-11: high-risk delegation configuration (Step 3)

All four conditions are enforced. The Factory configures the first two, never grants the third on its own, and the runtime enforces all four.

| Condition | Configured by | Enforced by |
|---|---|---|
| Parent grant `grant.max_risk = HIGH` | **Tenant admin only**. Any change to HIGH policy is admin-only and audited (`delegation_policy.changed` / `.refused`); clone and rollback go through the same gate | The orchestrator definition, plus the Harness `effective_delegation_authority` |
| Specialist acceptance `max_risk = HIGH` | **Tenant admin only**, in the specialist's OWN new immutable version; never written by the Factory | Specialist runtime receiver |
| Initiator authority | Explicit runtime scope `agent:delegate_high_risk` on ONE account, granted by **another** admin (self-grant refused). No role implies it | The orchestrator's `identity.high_risk_initiator_scopes`; the scope must be in the VERIFIED runtime `SecurityContext` |
| Specialist HITL | The tool's risk (HIGH) | The specialist Harness pauses; the parent waits; resume exactly once |

**Verified principal scopes:**
- The playground no longer reaches runtimes as one static developer.
- For each call, the Factory mints a 60-second, single-use HMAC token for the authenticated user, signed with a per-runtime key provisioned by the supervisor. The runtime verifies it: tenant and agent binding, scope allowlist, expiry, nonce.
- Paused runs resume as their initiating user, without scopes.

**Other rules:**
- `DESTRUCTIVE` is refused (`destructive_not_delegable`).
- Orchestrators pin exact specialist versions. A developer may re-pin, because the HIGH policy is unchanged.

**End-to-end evidence:** real processes on both engines, `test_high_risk_delegation_needs_all_four_authorities`.
- Developer, admin and analyst without the scope: the delegation runs, but the HIGH operation is never offered, so the tool runs 0 times and no reviews are created.
- A scoped user: the specialist pauses for HITL; an admin approves; the run is SUCCESS; the tool runs once.
- Revocation takes effect at once.

**O8: met locally**, including the Factory path.

## 3. Runtime lifecycle and recovery identity (Step 4)

### 3.1 Recovery identity (Core draft.14, Harness 0.13.0)

This also fixes a regression that D13-11 would otherwise have caused:
- Playground runs are now bound to the user's subject.
- The old sweep authenticated as the local developer.
- It therefore could no longer recover them (reproduced first: `test_a_factory_users_run_is_recovered_by_the_recovery_principal`).

**Contract (draft.14):**

1. **The principal.**
   - The recovery principal is an `OPERATOR` whose only scope is `run:recover` (`OperatorScope.RUN_RECOVER`), for exactly one tenant and agent (`is_recovery_principal`).
   - It is granted alone: never with `hitl:decide`, `run:read` or any user scope.
2. **What recovery runs as.**
   - `recover()` accepts it and continues the run as its CHECKPOINTED initiator.
   - That context is rebuilt by `recovered_initiator_context` with **no scopes**; the HIGH authority stays in the checkpointed `InitiatorAuthority`.
   - The rebuilt context is verified against the run's HMAC subject binding (tenant, agent, run, subject), so it can only be exactly the original subject.
3. **Audit and lineage.** The run's principal stays the initiator; `recovered_by` names the recovery principal. Tenant isolation and lineage are unchanged.
4. **What it can never do.** It never starts or resumes a run (`ensure_agent_run_principal` refuses operators), never decides HITL (it lacks `hitl:decide`), never reads runs, never gains authority, and never bypasses the Harness (it calls `recover`, which runs the normal graph).
5. **Production.**
   - A dedicated workload identity (for example a customer IAM role assumed only by the recovery worker) must be authenticated by the provider and yield exactly this context shape.
   - The local providers are refused in production.
   - The production adapter is deferred; the contract and checks are in place.

**Tests:**
- Core (6): `test_recovery_principal.py`.
- Harness (8): `test_recovery_principal.py`:
  - recovery as the initiator, nothing re-executed;
  - a subject-bound run;
  - extra scope, HITL operator, read operator and another agent → refused;
  - start and resume refused;
  - a tampered checkpoint initiator fails the binding.
- Real processes, both engines: a Factory user's run hard-crashes and is recovered by the sweep; `recovered_by` is recorded and the principal is unchanged.

### 3.2 Superseded runtime retention (Factory 0.3.0)

| Rule | Implementation | Evidence |
|---|---|---|
| Never terminate a runtime merely because a newer version is deployed | Deployments never stop other runtimes. The supervisor records a spec fingerprint; a start for an unchanged spec is a no-op | `test_pinned_specialists_are_never_restarted_reclaimed_or_repinned`: deploying another agent leaves the specialist pid unchanged |
| Specialist restart only when needed, never mid-step | A new orchestrator version must be approved by the specialist runtime, which needs a restart. It is refused with `specialist_busy` while the specialist has a mid-step run; paused runs and reviews are durable and survive. The previous orchestrator version keeps serving | Same test: busy → FAILED `specialist_busy`, pid unchanged, old version answers; idle → ACTIVE |
| Preserve versions referenced by pinned orchestrators | A retention reason `pinned_by:<orchestrator>@v<n>` for the live and current versions of non-deprecated orchestrators | Same test |
| Preserve versions needed by active runs, checkpoints and pending HITL | Reasons `active_runs`, `pending_reviews` (runtime operator API), `open_specialist_wait`, `deployment_in_progress`, `live_version`; `unreachable` is retained as a precaution | `test_superseded_runtimes_are_kept_while_referenced_then_reclaimed` |
| Reference-aware cleanup | `GET /api/v1/admin/runtimes` (reasons), `POST /api/v1/admin/runtimes/reclaim` (admin): stops only runtimes with no reason; data directories kept; audited `runtime.reclaimed` | Same test: v1 kept while its review is pending; reclaimed after approval; v2 keeps answering; data kept |
| Never silently repin | Reclaim never touches pins; a newer specialist version leaves the orchestrator pin unchanged | Pins assertion in the pinned-specialists test |

**Design choice:** reclaim is explicit (admin), not automatic, so nothing is stopped without an operator decision. Automatic reclaim on a schedule is a small follow-up if wanted.

## 4. Step 6: RAG chatbot validation (prepared, not implemented)

The brief was cut off at "Retrieval and…", so the remaining requirements are unknown. RAG is **MISSING**: only the contract and the fail-closed hook exist (matrix §5), and the Factory refuses KB references. The validation scenario therefore needs a local RAG provider first.

**Proposed local design** (LOCAL_MOCK, no AWS, stdlib only unless approved otherwise):

| Concern | Proposal |
|---|---|
| KB management | Factory API: create a KB, upload synthetic documents (tenant-scoped); version and hash the KB |
| Ingestion (R69) | Type allowlist (`.txt`, `.md`, `.json` locally), size limit, structural parse, prompt-injection scan with the same rules provider as the runtime's context guardrail. Malware scanning has **no local engine**: refused-by-default policy, or an approved scanner dependency (decision needed) |
| Chunking | Deterministic paragraph chunks with a fixed overlap; chunk id = hash of (KB version, document, offset) |
| Embeddings | Local deterministic feature-hashing embeddings (stdlib). Not semantic quality; a real local embedding model needs a dependency review (decision needed) |
| Index | SQLite: FTS5 for lexical search (available in the bundled SQLite) plus vectors, scoped by tenant and KB |
| Hybrid retrieval | Reciprocal-rank fusion of lexical and vector results, honouring `RAGSettings.hybrid_mode` / `fusion_weight` |
| Reranking | Deterministic local reranker (term overlap and proximity) when `reranking_enabled`; a production reranker is deferred |
| Context selection and token limits | `top_k` after reranking; the existing context assembly bounds and drop-reports; token estimate against the model window |
| Guardrails | Retrieved chunks pass the context guardrail as `UNTRUSTED_RETRIEVED` (already wired); input and output unchanged |
| Session memory | The existing `SqliteMemoryProvider`, exercised Factory → runtime |
| Citations and traceability | `RetrievedChunk.source_ref` → a citation list in the chat response. **Needs a Core response field (draft.15)**: decision needed |
| Evaluation | Deterministic retrieval metrics (recall@k, MRR) and groundedness checks on a synthetic Q&A set; RAGAS deferred (dependency) |
| Tests | Unit, kits, Factory API and real processes on both engines; tenant isolation; injection documents refused at ingestion |

**Decisions needed before implementation:**
- the rest of the Step 6 brief;
- malware scanning;
- embedding quality and its dependency;
- the citation field in the Core response contract.

## 5. Versions and commits

| Package | Version |
|---|---|
| Core | 0.8.0 (contract `1.0.0-draft.14`) |
| Harness | 0.13.0 |
| Model Gateway | 0.3.1 |
| providers-local | 0.9.0 |
| providers-aws | 0.3.7 |
| langgraph-adapter | 0.3.3 |
| runtime-api | 0.3.0 |
| Factory | 0.3.0 |

| Commit | Content |
|---|---|
| `b19ac93` | Capability gap matrix |
| `b53e38b` / `5503169` | G-O1 implementation / tests |
| `3d36b0a` / `812316b` | D13-11 implementation / tests |
| `7e5a9a1` / `de169c6` | Recovery identity and retention: implementation / tests |
| *(this document)* | Documentation |

## 6. Test results

Full gate (`evidence/phase6_gap_closure/gate_runs.txt`): runtime-core 1502, Harness 507
(also 507 on LangGraph, 0 outbound attempts), Model Gateway 108, providers-local 92,
providers-aws 170 (+3 live-AWS skips, DT-50), langgraph-adapter 42, runtime 28 (real
processes, both engines), Factory 93 (real processes, both engines). Tracing switched on:
the expected refusal pattern (232 failed, 275 passed, 0 outbound attempts).

## 7. O1–O10

| Gate | Status |
|---|---|
| O1 | **OPEN**: UI owner (see `P0_PHASE6_UI_CHANGE_REQUEST.md`) |
| O2, O3, O7, O9 | Met locally |
| O8 | **Met locally, including the Factory path** (D13-11 end to end) |
| O4, O5, O6, O10 | Met |

H-6 stays enabled.

## 8. Remaining blockers

1. **UI owner:** authorise a protected branch for the changes in `P0_PHASE6_UI_CHANGE_REQUEST.md` (O1).
2. **Step 6:** the complete brief plus the four decisions in §4, then the RAG provider and the chatbot validation.
3. **Manual browser walkthrough** by a person.
4. **Dependencies:**
   - LangGraph needs MPL-2.0 legal sign-off and an image scan.
   - PyJWT ≥ 2.15 is needed once it is obtainable.
5. **Production adapters:**
   - tree ledger;
   - recovery workload identity;
   - customer OIDC in place of Factory principal tokens;
   - DT-50..53 live AWS verification.
