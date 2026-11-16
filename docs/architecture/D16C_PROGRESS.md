# D16-C progress and decisions needed

**Date:** 2026-10-21. **Branch:** `p0/runtime-delegation-slice` (nothing pushed or merged).

**Constraints, unchanged:**
- H-6 enabled; O1 open; C3 (HNSW) blocked.
- No UI or legacy changes.
- Phase 1 is not production-ready.

## 0. "D16-C Review Decisions": work done within the authorised scope

Gate: `evidence/d16c5/gate_run.txt` (2026-10-23, after the recovery round). Every package passes, and the tracing-on classification passes (248/248 explained, 0 outbound attempts; `evidence/d16c5/tracing_on_classification.json`).

| Package | Result |
|---|---|
| runtime-core | 1515 |
| rag-engine | 65 |
| agent-harness | 523 (+6 tool-journal tests) |
| model-gateway | 109 |
| providers-local | 96 |
| providers-aws | 170 |
| langgraph-adapter | 42 |
| runtime | 48 (+2 crash-recovery tests) |
| **control-plane** | **145** |
| **providers-postgres** | **216** (+9 ambiguous-commit tests) |
| Harness on LangGraph | 526 |

**Test defect found and fixed:** `test_concurrent_updates_from_two_replicas_never_lose_or_duplicate_a_version` sent `temperature = (index % 9) / 10`, so some updates were identical. Two identical updates in a row are a correct no-op save (FC-7) that creates no version, so under full-suite timing the test saw a repeated version number. Each update now differs; the assertions are unchanged (`evidence/d16c5/control_plane_rerun.txt` shows the failing run).

The ClamAV tests run as **required** in the gate (`PANASA_CLAMD_TESTS=required`).

### 0.1 Decision 1: isolation evidence for final C3 authorisation

Final review material is in `D16C_TENANT_ISOLATION.md`:
- §3a: roles;
- §3b: every workload's credential;
- §3c: lifecycle;
- §3d: negative tests;
- §4: residuals R1–R9;
- §4a: items 1–8 mapped to tests;
- **Appendix A:** the exact policy SQL, every grant and membership, and the SECURITY DEFINER functions, generated from the catalogue.

New `test_isolation_lifecycle.py` (21 tests) plus `test_isolation_catalog.py` (12).

| Found during this review | Result |
|---|---|
| **Vacuous evidence:** the catalogue grant checks committed in `9d4be89` read `information_schema.table_privileges`, which hid most grants from the reading role | Now read from the ACLs (`aclexplode`), with a guard against an implausibly short list. The real grants matched the design; `schema_migrations` is readable by the workload groups (for the schema-version check, and holds no tenant data) |
| **A tenant role can change its own defaults** (`ALTER ROLE <self> SET statement_timeout = 0`, `RESET ALL`) and its own password | Watchdog `tenancy.enforce_limits`: restores the canonical defaults, cancels runaway statements, ends idle open transactions (tested). The connection limit, role attributes and database defaults cannot be changed by a tenant (tested). Residuals R6 and R8 |
| Sessions survived rotation and deprovisioning | `rotate()` and `deprovision()` now end every session of the role (`deprovision`: NOLOGIN → unbind → terminate → drop). The provisioner gains `pg_signal_backend` and `pg_read_all_stats` (cluster grants; local upgrade script). Unbinding alone already blinds live sessions (tested) |
| Pools kept the old password | `DatabaseSettings.password_file` is re-read on every new connection. A connection the server ended is discarded and one fresh connection is tried **before** any statement runs (`connection.begin`), so nothing executes twice. Four requests after a rotation: none failed |

### 0.2 Decision 2: bridge acceptance (retained, extended)

| Requirement | Test / result |
|---|---|
| Queue saturation and bounded waiting | Per-tenant admission (`offload.Admission`, 16 of 48 workers, 30 s): a flood gets bounded 503 `tenant_busy`. Write queue wait bounded (`test_a_tenants_write_queue_wait_is_bounded`) |
| Request cancellation | A slot is released when the **worker** finishes, not when the request is cancelled: no over-admission (`test_a_cancelled_request_releases_its_slot_only_when_its_work_ends`). A cancelled transaction completes or is bounded by the server timeouts |
| Multi-replica concurrency | 4 OS processes, one claim winner (retained) |
| Fairness between tenants | While tenant A is saturated, tenant B's request takes < 0.5 s (`test_a_tenant_flood_is_bounded_and_other_tenants_are_unaffected`) |
| Pool exhaustion | Bounded acquire (retained) |
| p95/p99 | `evidence/d16c3pre/factory_bridge_benchmark.json`: no regression. At concurrency 16: 65 rps, list p95 61 ms, detail 47 ms, update 854 ms (was 44 rps and 1,762 ms before admission) |
| No event-loop blocking | Bridge refusal plus a stalled-call test (retained) |
| No weakening of role timeouts | Factory sessions ≤ Factory role limits; runtime pools keep 10 s / 15 s (both tested) |

### 0.3 Decision 3: approval authority (preserved, extended)

- Added explicit **revocation at decision time**: a grant issued, then revoked, then the reviewer attempts → 403.
- Added **audit assertions** in the end-to-end test: grant changed, decision refused (not authorised and self-approval), decision recorded.
- Everything else (agent and version grants, no self-grant, no self-approval, exact binding, specialist restrictions) is unchanged and still tested.

### 0.4 Decision 4: ClamAV local integration (done; not production-approved)

`deploy/local/compose.yaml`:
- `clamav` on an internal network: no egress, 2 GiB / 2 CPU / 256 pids, StreamMaxLength 3M.
- `clamd-gateway`: a stdlib forwarder, read-only, non-root, published on 127.0.0.1 only.

Factory: `PANASA_KB_SCANNER=clamd`. Only a loopback address is accepted; misconfiguration means refusing every upload.

`test_kb_clamav.py` (11 tests, required in the gate):

| Behaviour | Tested |
|---|---|
| Clean document | Scanned, then indexed |
| EICAR | Refused, never indexed, never stored, audited |
| Archive, even renamed `.txt` | Refused before the scanner is called (scanner call count 0) |
| Stale signatures, outage, misconfiguration | Refused |
| Oversized upload | 413 |
| The daemon's network | No egress |

Signature mirror and GPL/licence review stay open; see D16C2 §8.

### 0.5 Decision 5: SeaweedFS rejected

Not adopted. The dependency register records the re-review checklist for an upstream fixed release; no source rebuild. AWS: S3 + KMS.

### 0.5a C4 security and recovery scenarios (2026-10-22)

| C4 scenario | Status and evidence |
|---|---|
| Single-agent KB chatbot; orchestrator to KB specialist | Done earlier (`test_e2e_rag.py`, both engines) |
| Cross-tenant isolation | Done (decision 1 evidence) |
| ACL revocation; unauthorised citation prevention | Done earlier: KB-level (`test_e2e_rag.py`) and document-level (`test_processes_postgres_rag.py`) revocation takes effect on the next question, with no citation |
| HITL exactly once; crash and recovery; tree-budget concurrency | Done earlier (`test_processes_pg_stores.py`, both engines) |
| **Database restart** | **New.** Runtime: the database restarts while a run waits for a human. The runtime (not restarted) reconnects, the decision and resume work, the tool runs exactly once, and new chats are served (both engines). Factory: requests and a versioned update succeed after a restart. Enabled by expiring the pool before the reconnect-once retry (`connection.begin`) |
| **Concurrent Factory updates** | **New.** Two Factory replicas apply 20 updates to one agent at once: versions 2–21, unique and gap-free, none lost |
| **Nonce replay** | **New.** One nonce presented concurrently to six independent pools: accepted exactly once |
| Malicious ingestion | Done with the real ClamAV (§0.4) |

### 0.6 Still not done (needs approval)

- C3 HNSW: blocked on final isolation approval.
- Semantic models: not installed. The selection proposal is ready for review (§0.7).
- Production promotion: none.
- The ClamAV signature mirror: design ready for review (§0.7); licence review open.

### 0.7 "C4 Acceptance and Next Gates" (2026-10-22)

| Item | Result |
|---|---|
| 1. Tenant isolation final review | `D16C_TENANT_ISOLATION.md` (commit `f04ef62`) is the complete package. It covers role-to-tenant bindings and RLS SQL, grants and privileged-role boundaries, the Factory/runtime/recovery credential mapping, session termination on rotation and deprovisioning, global tables, resource exhaustion, and direct-SQL attack evidence. §4a and Appendix A are generated from the live catalogue. **Awaiting the architecture decision; no new isolation implementation** |
| 2. Ambiguous commit outcomes | Done: `D16C_RECOVERY_AMBIGUOUS_COMMIT.md`. Migration 0009 adds per-call operation tokens, audit dedupe by `event_id`, a write-ahead tool-attempt journal, and reconciliation items. All four scenarios are tested: ack lost after commit; approval consumed then connection failure; budget reservation then connection failure; tool executed then runtime crash. **Exactly-once external execution is not claimed:** unknown outcomes go to human reconciliation (runtime operator API). The new tables follow the existing RLS pattern (`tenant_isolation`, forced) and introduce no new isolation design |
| 3. ClamAV signature mirror | Design only: `D16C2_SIGNATURE_MIRROR_DESIGN.md`. It covers trusted fetch via cvdupdate, `.sign` and CA verification, signed manifests, an in-VPC mirror or sidecar, 24 h freshness with fail closed, versioned rollback, isolation, limits, outage handling, and GPL and signature-terms review. Decisions requested in §6 |
| 4. Semantic models | Proposal only: `D16D_MODEL_SELECTION_PROPOSAL.md`. Shortlist: Qwen3-Embedding-0.6B and granite-embedding-311m-multilingual-r2; bge-reranker-v2-m3 and Qwen3-Reranker-0.6B. Separate inference workers. **Nothing downloaded** |

### 0.8 "C5 Acceptance" and "D16-D Evaluation Continuation" (2026-10-23 / 24)

| Item | Result |
|---|---|
| 1. Tenant isolation | `D16C_TENANT_ISOLATION.md` regenerated for the 0009 schema: Appendix A from `evidence/d16c5/isolation_catalogue.json`; new §3a.1 lists exactly what 0009 changed (two tenant tables under the standard policy, the owner-only `audit_dedupe` policy, the replaced `append_audit_event`). The catalogue invariants pass at 0009. **No isolation change; awaiting final sign-off.** C3 HNSW not started |
| 2. Tool idempotency | Design only: `D16C_TOOL_IDEMPOTENCY_CONTRACT_PROPOSAL.md` (additive Core extension: stable operation ids and keys, capability declarations, retry policy, unknown outcomes, journal extension, both engines). Hazard found: `ToolBinding.retry_count` defaults to 1 but nothing reads it today. Operator reconciliation API kept as the temporary interface |
| 3. ClamAV mirror | Decisions recorded and the customer-controlled fetcher specified: `D16C2_SIGNATURE_MIRROR_DESIGN.md` §6–7. Production not authorized |
| 4. Semantic models | Isolated evaluation complete: `D16D_EVALUATION_RESULTS.md`. No combination passes every pre-registered check. Granite-311M-r2 recommended as the embedding candidate; no reranker recommended yet (bge fails cross-lingual; Qwen3-Reranker fails citation correctness; both too slow on CPU). The baseline's ~21 % incorrect refusals are explained (lexical reranker scores below `min_score`). No model integrated or promoted |
| Security | certifi GHSA-6q48-6c7w-9gw2 (CRITICAL) and werkzeug CVE-2026-102598 (MODERATE) **resolved** in the product lockfiles (reviewed constraint sets of `langgraph-adapter` and `runtime` updated after a wheel diff). All 10 product lockfiles: 0 OSV findings. `legacy-reference`: 75 advisories, not changed (protected) |
| Gate | First run failed one runtime test while the laptop entered Modern Standby (`evidence/d16d/gate_run_failed_standby.txt`); the test passed in 3 isolated runs. Re-run with keep-awake: **all gates passed** (`evidence/d16d/gate_run.txt`): runtime-core 1515, rag-engine 65, agent-harness 523, model-gateway 109, providers-local 96, providers-aws 170, langgraph-adapter 42, runtime 48, control-plane 145, providers-postgres 216, Harness on LangGraph 526; tracing-on 248/248 explained, 0 outbound attempts |

### 0.9 "D16-D Next Decisions" (2026-10-24)

| Priority | Result |
|---|---|
| 1. Tenant isolation | `D16C_TENANT_ISOLATION.md` is current: the live catalogue was re-dumped and matches `evidence/d16c5` exactly (tables, policies, grants, functions, roles, memberships); §3a.1 moved next to §3a. **Awaiting final approval; C3 HNSW not started** |
| 2. Granite embedding | Design only: `D16D_GRANITE_EMBEDDING_INTEGRATION_DESIGN.md` (profile, worker API, limits, pinning, lifecycle, side-by-side reindex generations, rollback, isolation). Gap found: today's reindex replaces vectors in place (outage, no rollback) |
| 3. Rerankers | Pre-registered: `D16D_RERANKER_V3_PREREGISTRATION.md` (`cc1655c`): held-out datasets, 5 fixed variants, a separate language-aware answer metric. Done: `D16D_RERANKER_V3_RESULTS.md`. **No variant passes.** bge fails English and cross-lingual (model limitation). Qwen3 + instruction: citation 1.0 on both sets, but cross-lingual false refusal 13.9 %. The extractive answer metric fails everywhere (also in English); the language-aware measure passes for Qwen3. **The GPU benchmark needs a GPU host (none here)** |
| 4. Tool idempotency | `D16C_TOOL_IDEMPOTENCY_CONTRACT_PROPOSAL.md` §3.10: exact additive interface delta and the consumer inventory (found: `GuardedToolProvider` must forward the optional methods). No interface changed |
| 5. Legacy advisories | `LEGACY_ADVISORY_ASSESSMENT.md`: 47 distinct advisories (78 OSV records; the earlier "75" was the record count), risk by cluster and reachability. No legacy file changed |

### 0.10 Tool idempotency review and plan (2026-10-27)

`D16C_TOOL_IDEMPOTENCY_REVIEW_AND_PLAN.md`: the exact additive interface changes, affected packages, compatibility impact, 13 failure scenarios, the tests, and decisions D1–D7. **Not implemented; awaiting approval.** New finding F-1: a provider exception is recorded as a definite error and returned to the model, a duplicate-execution path without reconciliation (fixed by the plan, decision D2).

### 0.11 Tool idempotency plan revision 2 (2026-10-28)

`D16C_TOOL_IDEMPOTENCY_REVIEW_AND_PLAN.md` revised after the 2026-10-28 review decision (D1, D3, D6, D7 approved; D2, D4 conditional; D5 revised): three failure classes with unclassified = unknown; a reviewed, approved, versioned idempotency capability record required before any automatic retry; the adapter audit (no production external tool adapter exists; D2 affects test/development providers and one test); the journal transaction design (owner token, database-time leases, atomic unknown + reconciliation item); business-level duplicate prevention; restricted lookup; 21 scenarios; remaining decisions N1–N8. New findings F-1b (the same gap inside `LocalToolProvider`), F-8 (the claim token is not kept by the caller; runtime-clock leases) and F-9 (the key covers one logical call only). **Not implemented; awaiting final approval.**

### 0.12 Tool idempotency plan revision 3 (2026-10-28)

Finalised after the second review decision (N1, N3–N7 approved; N2, N8 conditionally approved). Applied: capability expiry or revocation stops new attempts and retries but never cancels a dispatched operation (journal state kept, uncertain outcomes reconciled); lease expiry is not proof that an earlier request stopped, so a takeover transfers ownership only and resends only under an approved provider-specific `takeover_resend` guarantee; durable duplicate approvals bound to tenant, provider, operation, business reference and argument digest, revalidated and consumed atomically before execution; operator-only, audited closure. New finding F-10: reconciliation resolution is audited best-effort today (fixed by the plan, fail closed). Scenarios S22–S30 and their tests added. Failure classification unchanged. **Not implemented; awaiting the final review.**

### 0.13 Tool idempotency implemented (2026-10-28)

Plan revision 3 implemented in P1-P6 (`D16C_TOOL_IDEMPOTENCY_IMPLEMENTATION.md`): Core draft.16 contracts; migrations 0010 (journal leases, unknown state, business operations, duplicate approvals) and 0011 (Factory capability records, approver grants); the Harness tool executor (classification, keyed retries, takeover rule, business duplicates, start-up checks); the runtime (atomic, audited resolution; lookup recording; optional business reference); the Factory capability API (four eyes, immutable, embedded in definitions). **F-1 and F-10 closed** (implemented and tested, PET local). Full gate passed. Stopped for architecture review; not pushed, merged or deployed.

### 0.14 Review defects D-1, D-2 and D-3 remediated (2026-10-28/29)

`D16C_TOOL_IDEMPOTENCY_REMEDIATION.md`:

- **D-3:** the sweep fences a stalled owner atomically; T2 needs a live lease and no open item; resolution is refused while a lease is live.
- **D-2:** a takeover resend goes through the retry policy and the pre-send checks.
- **D-1:** verified human operator identity: Ed25519 `pa1` assertions signed by the Factory and verified by the runtime; current grant, separation of duties, single-use nonce and audit in one transaction; migration 0012; Factory resolution proxy.

Full gate passed. PET local; not production-validated; not pushed, merged or deployed.
The 420 s agent-harness run is investigated but its cause is unexplained (§6).

### 0.15 D-1 follow-up (2026-10-29)

- **Test clocks:** crash-recovery tests run on a virtual-clock loop with anchored fixture clocks (test support only; deadlines and assertions unchanged).
- **Nonce retention:** migration 0013, a restrictive DELETE policy and a batched sweep.
- **Designs only** (decisions K-1, K-2, D-A, D-B, E-1, E-2 pending): production signing keys and trust distribution, the runtime database-role review, end-user identity (`D16C_D1_FOLLOWUP_DESIGNS.md`).

Full gate passed. Not pushed, merged or deployed.

### 0.16 Follow-up decisions: D-A (P1) and E-1 implemented (2026-10-29)

`D16C_TOOL_IDEMPOTENCY_REMEDIATION.md` §9:

- **Migration 0014:** column-level runtime privileges; database guards making decisions, claims and resolutions final and rows born undecided; an unknown business outcome released only by its resolution; append-only decision evidence.
- **Detective verifier** with public keys only.
- **E-1** named-subject separation of duties.
- **Tests:** 65 adversarial direct-SQL tests with the runtime credential.
- **D-B designed** (`D16C_DB_DECISION_AUTHORITY_DESIGN.md`; DB-1 to DB-5 pending). K-2a proposed; K-1, K-2 and E-2 not implemented.

Full gate passed on the third attempt; the earlier attempts are retained with their causes (an overlapping gate run; an unexplained host stall). Not pushed, merged or deployed.

### 0.17 D-B and K-2a final-review package; host stalls explained; single gate runner (2026-10-29)

- **`D16C_DB_FINAL_REVIEW.md`:** requirements R1–R10 mapped to DB-1 to DB-5 and K-2a; exact SQL (0015 to 0017); service interfaces; per-tenant rollout state machine. FR-1 to FR-5 await final approval; no component boundary changed.
- **Host stalls explained** (`D16C_TOOL_IDEMPOTENCY_REMEDIATION.md` §10): the host suspended (Modern Standby and sleep) during unattended gate runs, and the monotonic clock counts through it.
- **One active gate runner enforced:** a shared-cluster database lock, and `deploy/local/run_gate.py` (Job Object, keep-awake, stall watchdog). Full gate passed.

### 0.18 D-B / K-2a Phase 1: database foundation (2026-11-02)

FR-1 to FR-5 approved. As built: `D16C_DB_FINAL_REVIEW.md` §0.

- **Roles:** `panasa_decider` (per-tenant Decision Authority logins) and `panasa_secadmin` (security administration); bootstrap plus an upgrade script for existing clusters.
- **Migration 0015:** the decider principal.
- **Migration 0016:** per-tenant enforcement, the K-2a key-status registry, the legacy snapshot, security-administration-only functions, and evidence-requiring guards.
- **The runtime path** refuses unknown or revoked keys, and refuses decisions for an enabled tenant (410).
- **`panasa-db` security commands.**
- **Detective verifier:** `legacy_unevidenced` and `key_revoked_before_decision`.

Also in this step:

- **Fixed:** the cluster lock now re-acquires after a lost connection, and reports `GATE INVALID` if another runner took it; keep-awake now also prevents Modern Standby.
- **ClamAV re-pinned** (D16C2 §9).

Full gate passed (`evidence/d16c_db/gate_run_phase1.txt`); failed attempts retained with their causes: stale ClamAV signatures, the lock defect, a host standby. The Decision Authority service (Phase 2) and migration 0017 are not built. Not pushed, merged or deployed.

### 0.19 D-B Phase 2: Decision Authority service and Factory routing (2026-11-02)

- **Decision Authority** (`decision-authority/`): its own decider login, mutual TLS, bindings taken from the stored rows, reuse of the runtime's decision transaction code.
- **Migration 0017:** resolutions bind to a Factory-approved version.
- **Factory routing:** decisions follow the tenant's database enforcement state, with no runtime fallback; the Factory never signs with a non-active key.
- **Runtime:** `410` for enforced tenants.
- **Reviewed M1 rollback script**, with a preservation test.

Full gate passed (`evidence/d16c_db/gate_run_phase2.txt`, skips listed). Migration 0018 is not written. Not pushed, merged or deployed.

### 0.20 D-B Phase 2 review; global contract drafted for review (2026-11-03)

`D16C_DB_PHASE2_REVIEW_AND_CONTRACT.md`:

- **Isolation verified** at the process, credential, database-role and network boundaries; the local-only limitations are classified.
- **CA-only mTLS** is classified as local-testing only; SAN/SPIFFE is proposed for production (SP-1).
- **Fixed:** the DA loaded RAG engine modules. They are now never loaded, and the DA refuses to start if one is.
- **0018 (heartbeat) and 0019 (contract) are drafted, unbundled and applied nowhere,** with their precondition, privilege, rollback and preservation tests.
- **Fixed:** a latent nonce-pruning deadlock (bounded retries in fresh transactions; 20/20 race runs), and a test that left a cluster-wide login disabled.

Final gate passed; failed and earlier attempts retained. Not pushed, merged or deployed.

### 0.21 D-B Phase 2 final architecture decisions implemented (2026-11-04)

`D16C_DB_PHASE2_REVIEW_AND_CONTRACT.md` §8:

- **CT-3:** 0018 (heartbeat) verified (authenticated writes, database time, tenant-specific readiness, fail-closed) and bundled. Readiness is reported by `panasa-db readiness`.
- **CT-1:** nonce retention moved to the DA. A catalog inventory proves the runtime has no decision-writing or privileged cleanup path after 0019. The whole DA suite and the Factory-to-DA path were run again after the contract, on both engines.
- **CT-2:** the ordinary rollback is an application rollback that keeps every restrictive privilege (0019 is pinned as forward-compatible). There is a fail-closed service-recovery procedure, tested. The privilege-restoring script is a separate, UNAPPROVED emergency script that refuses without an approval reference.
- **SP-1:** SPIFFE identity proxy, the DA task's only ingress. The DA is loopback-only and pins a task-local CA.
- **PS-1:** RAG removed from the DA's closure.

0019 is still unbundled and applied nowhere shared; final approval is requested before activation. Not pushed, merged or deployed.

### 0.22 Migration 0019: controlled activation on disposable databases (2026-11-07)

`D16C_DB_0019_ACTIVATION_REPORT.md`:

- **0019 bundled unchanged and gated:** only an explicit `--activate` applies it, and services accept the schema at 0018 or 0019.
- **Activated on a clean and on a populated disposable database only:** readiness refused until every tenant beat; 21 runtime decision privileges revoked and none granted; every record and tenant isolation unchanged; the application rollback restored nothing.
- **Factory → Decision Authority after activation verified on both engines:** approval, duplicate, rejection, resolution, outage.
- **Finding ACT-1** (resolution binding vs. Factory-approved versions): fails closed; needs a decision.

The emergency script was not executed. Not applied to any persistent environment; not pushed, merged or deployed.

### 0.23 ACT-1 fixed (option 2); activation evidence repeated (2026-11-07)

`D16C_DB_0019_ACTIVATION_REPORT.md` revision 2:

- **Migration 0020 (routine)** persists the original agent version with every tool attempt and reconciliation item. The database derives the item's version, and both are immutable.
- **The Decision Authority** binds a resolution to that version, run and tool, verified against the stored definition artifact, and fails closed otherwise.
- **The Factory** signs from the item's row for enforced tenants, so retired versions are supported.
- **The migration runner** now skips a non-activated gated migration.
- **0019 is unchanged**, the same 21 runtime privileges are revoked, and rollback fails closed (releases before 0020 refuse).
- **Not done:** a backfill of pre-0020 items is reported, not performed.

The first gate failed: new trigger functions were executable by PUBLIC. That was fixed and the gate rerun passed. Nothing is applied to any persistent database; nothing is pushed, merged or deployed.

### 0.24 0019 activated on one isolated persistent development database; read-only backfill assessment (2026-11-08)

`D16C_DB_0019_DEV_ACTIVATION.md`:

- **`panasa_devact_0019` activated** after every pre-check passed: 0020 installed, a Decision Authority per tenant, readiness, no unresolved unversioned item. A snapshot was taken, and activation and the fail-closed rollback were rehearsed on a disposable restore of it. The 21 runtime privileges were revoked and none granted. Decisions and resolutions went through the real Decision Authority, and releases before `b2accf0` refuse.
- **New `panasa-db backfill-assess`**: a read-only classification of unversioned items. It requires a Factory-written and a runtime-written source to agree. The backfill procedure is proposed, not executed.
- **Superuser scope corrected.** The signature-verification design is recorded as a production prerequisite.
- **Findings:** F-1 (snapshot restore needs database-level grants), F-3 (intermittent deploy failure whose cause cannot be recovered).

Nothing was activated anywhere shared; nothing pushed, merged or deployed.

### 0.25 Customer signature verification in the Decision Authority (2026-11-09)

`D16C_DB_0019_DEV_ACTIVATION.md` §9:

- **Signed records required.** The Decision Authority records a review decision or a resolution only for an agent version with a customer-signed activation record. The record must be verified with its own read-only trust anchors, in its environment, and valid when the work ran.
- **Refuses to start** without a trust file and an environment.
- **Migration 0021** (routine): the append-only `activation_records` transport table.
- **F-4:** the M1 rollback now also revokes decider rights from later migrations; this needs re-review.

0021 has not been applied to the persistent development database, because doing so moves its rollback target off `b2accf0`. Nothing pushed, merged or deployed.

### 0.37 K2-E2 closure (F1–F4), P5 investigation, customer acceptance packages (2026-11-13)

`D16C_K2_E2_CLOSURE.md`:

- **F1:** cancellation of a pending reset; never an approved one; the race with approval has one outcome.
- **F2:** a database-enforced single active reset per tenant and environment.
- **F3:**
  - a chained outbox, plus an exporter (chain check, write-once, read-back, idempotent acknowledgement);
  - no approval and no recovery without acknowledged evidence;
  - local write-once store only.
- **F4:**
  - individual administrators registered by customer provisioning;
  - shared login refused;
  - person-level separation;
  - authentication evidence on history.
- **P5:**
  - the original failure was a start-up refusal misreported as "not disposable" (fixed in 0.36); the underlying exception class is unrecoverable, so it stays open;
  - deterministic revocation and start-up-check faults added;
  - a recovered run that failed closed is no longer audited as a successful recovery.
- `D16C_CUSTOMER_ACCEPTANCE_PACKAGES.md`: seven customer packages.

Nothing pushed, merged or deployed; no persistent activation.

### 0.36 F3T-D3, F3T-E1, K2-E1 local integration; K2-E2 runbook; T12 backups; acceptance matrix (2026-11-13)

`D16C_FINAL_LOCAL_INTEGRATION_ACCEPTANCE_PREP.md`:

- **F3T-D3:** the Core rebuilds a recovered context with original ∩ current scopes (delegation and operator scopes always stripped). Every external operation of a recovered run is revalidated and fails closed on any change.
- **F3T-E1:** standard-run recovery wired into the LOCAL runtime only: default off; development/test, PostgreSQL, a disposable database and 0024 required; production and persistent environments refused. Real-process tests cover all eight cases on both engines. No external effect executes twice.
- **K2-E1:** local trust-update job (no AWS client); real-database proof of verify-before-raise, scope, role separation, fail-closed, rotation and compromise.
- **K2-E2:** customer emergency-reset runbook, findings F1–F4. The superuser immutability claim is corrected.
- **T12:** complete-backup controls documented; dump and restore tested for isolation, expiry, tombstones and audit.
- Acceptance matrix separating local implementation, customer acceptance and production readiness.

Nothing pushed, merged or deployed; no persistent activation.

### 0.35 F-3T authorisation and cleanup, K-2 floor privilege separation and emergency reset (2026-11-13)

`D16C_F3T_K2_FINAL_LOCAL_HARDENING.md`:

- **F-3T authorisation:** effective = original ∩ current. The original is reconstructed and verified (scopes against digest, derived risk); the current comes from a customer `CurrentAuthorizationSource`. Terminal runs and version changes are refused; conflicting attempts have exactly one winner.
- **F-3T cleanup:** expired-only, bounded, crash-safe and concurrent-safe pruning with audit events in the same transaction; tombstones prevent re-recording a terminated run.
- **K-2 privilege separation:** workloads read only; a registered trust-update login (one tenant and environment) is the only raiser; privilege inventory recorded.
- **K-2 emergency reset:** two-person approval, reason, irreversible root revocation, no reactivation of older trust, fail closed until a new document.
- 0024/0025 revised in place before any persistent activation (gated, re-pinned).

Gate passed. Nothing pushed, merged or deployed.

### 0.34 F3T-D2 recovery identity, F3T-A1 audit contract, K2-F1 durable trust floor (2026-11-12/13)

`D16C_F3T_IDENTITY_K2_FLOOR_GATE.md`:

- **F3T-D2:** gated migration 0024 `run_recovery_identities` (no table privilege for any application role; write once; expiry at read; retired at termination); Harness `RecoveryIdentityStore` and `PrincipalStatusCheck` revalidation. Automatic recovery still refused at start-up everywhere.
- **F3T-A1:** `run.recovered` with phases attempted/completed/refused and deterministic event ids; repeated-recovery and crash-during-emission tests.
- **K2-F1:** gated migration 0025 `trust_version_floor` (raise-only for workloads; security-administration reset with reason and history); `trust_floor.FlooredTrustFetcher` (unwired).
- Gate attempt 1 invalid (16-hour host stall, preserved); it also caught one real test assumption (schema version = highest bundled), fixed. Attempt 2 passed.

Nothing pushed, merged or deployed; 0024/0025 applied only to disposable databases.

### 0.33 PV-K1 acceptance package, emergency trust drills, operational checkpoint failures, F-3T (2026-11-12)

`D16C_PV_K1_RECOVERY_MILESTONE.md`:

- **PV-K1:** acceptance package (runbook, example configuration, offline `check-config` and `verify-report` with report digest, live acceptance tests). Not run; PV-K1 stays open.
- **Emergency drills:** K-2 root-key compromise, total key loss, `pa1` key compromise, deleted parameter, tampered bootstrap; K-1 approval-key compromise. New finding K2-F1 (rollback across a restart), fixed with a deployment version floor.
- **C-1 operational failures:** stalled mirror, partial upload, backlog, gap, revoked key, corrupted or lost cursor, clock skew, key rotation mid-cadence.
- **F-3T:** classifier, journal read, standard-run `recover` with replay of recorded outcomes. Enabling it is refused until decision F3T-D2 (initiator identity source; standard checkpoints hold no identity, by an enforced privacy property). Additive audit type `run.recovered` (F3T-A1, to confirm).

Gate passed. Nothing pushed, merged or deployed.

### 0.32 K-1 split enforced, K-2 signed trust, C-1 checkpoint cadence, F-3, F-3T policy (2026-11-11)

`D16C_SECURITY_INTEGRATION_MILESTONE.md`:

- **K-1:** K1-D1 enforced in the signer and the IaC; DIGEST, DER and wrong-key tests; Terraform binding tests with a mocked provider (6/6). PV-K1 live acceptance tests prepared and skipped (target account required).
- **K-2 (K2-D1):** customer-signed trust documents verified against a pinned, mounted bootstrap key set; signer independent of SSM writers; SCP defense in depth. Not wired.
- **C-1:** cadence constants (15/60/5) and minute-by-minute readiness simulation; complete-state commitment, isolation and conflict tests.
- **F-3:** the deployer records the failed stage and the exception class (audit only; API shape unchanged).
- **F-3T:** renamed; recovery policy for crashed standard runs (cases A–D); behaviour unchanged.

Gate passed. Nothing pushed, merged or deployed.

### 0.31 K-1/PV-K1 prepared, K-2 SSM client, C-1 cursor binding, acceptance matrix (2026-11-11)

`D16C_K1_K2_C1_ACCEPTANCE_MILESTONE.md`:

- **K-1:** a bound KMS signer for every customer-signed item and for `pa1`: exact binding, default deny, replay ledger, local verification of every KMS signature, fail-closed audit. Key IaC `deploy/aws/k1_signing` validated, not applied. Findings K1-F1 (Ed25519 RAW limit of 4096 bytes), K1-F2 (non-canonical timestamps; fixed), K1-F3 (checkpoint window vs `max_age`), K1-F4 (emulator double-hashes DIGEST).
- **PV-K1:** validator and policy analyser prepared; never run (needs the target account).
- **K-2:** SSM `ParameterStore` client (emulated); integration design; gap K2-G1 (the trust document is unsigned) for decision.
- **C-1:** cursor bound to tenant and environment (a real gap, fixed); checkpoint cadence validator.
- **Acceptance matrix:** K-1, PV-K1, K-2, C-1, F-3, H-6, O1 and real-VPC all OPEN, with what each still needs.

Gate passed. Nothing pushed, merged or deployed.

### 0.30 Credential rotation, A-1 (0023 on the dev DB), E-1 applied, gate cleanup (2026-11-11)

`D16C_APPROVAL_ROUND_ROTATION_A1_E1.md`:

- **Rotation:** all local database credentials rotated (5 administrative logins, 261 tenant logins) over peer authentication, using SCRAM verifiers only. Old credentials refused, new ones verified, health checks pass. The exposed value appears in no file or commit.
- **A-1:** 0023 applied to `panasa_devact_0019` with backup, rehearsal and allowlist; the real diff is identical to the rehearsal. Fail-closed: `no_checkpoint` refuses every decision.
- **E-1:** hardening applied to the persistent local cluster (271 roles inventoried; no non-superuser right on `postgres` or `template1`); repeatable through `initdb/30`; verified on a fresh cluster.
- **Cleanup:** marked disposable test databases are swept by the gate runner, with killed-run regression tests.

Nothing pushed, merged or deployed.

### 0.29 B-1 enforced (0023), E-1 validated, C-1 transport, D-1 IaC (2026-11-10)

`D16C_SECURITY_GATE_B1_E1_C1_D1.md`, with the contract `D16C_B1_REVOCATION_CHECKPOINT_CONTRACT.md` written first:

- **B-1:** migration 0023 (append-only checkpoints, relay insert, decider read). The Decision Authority refuses every decision without a fresh, complete, unambiguous customer checkpoint (503), and attested revocations survive key retirement. The relay and preflight support checkpoints. Disposable databases only; `panasa_devact_0019` stays at schema 22.
- **E-1:** hardening of `postgres` and `template1` validated on a disposable cluster. The persistent cluster is unchanged.
- **C-1:** `ManifestStore` transport, `pending` state for an eventually consistent store, durable cursor.
- **D-1:** `deploy/aws/k2_trust` (validated, not applied); publisher and fetcher (unwired).

Nothing pushed, merged or deployed.

### 0.28 0022 on the isolated dev database; readiness, delivery, K-2 designs (2026-11-10)

`D16C_DB_0022_ACTIVATION_AND_NEXT_GATE.md`:

- **A:** 0022 applied to `panasa_devact_0019` only, after a verified backup and a rehearsal on a restored copy whose privilege diff matched an allowlist. The real diff is identical to the rehearsal's. Records and default privileges unchanged; runtime decision privileges still revoked; nothing authorised (`devact_0022/apply.json`). Two stopped runs recorded, with their causes.
- **B:** revocation readiness (signed checkpoints; fail closed when stale, incomplete, conflicting or absent), local and unwired.
- **C:** customer-controlled delivery adapter (signed manifests, ordering, replay protection, retries, recovery), local and unwired.
- **D:** K-2 integration design. Trust v2 stays disconnected.

Nothing pushed, merged or deployed.

### 0.27 0021 on the isolated dev database; relay, revocation, K-2 local validation (2026-11-10)

`D16C_DB_0022_RELAY_REVOCATION.md`:

- **D1:** 0021 applied to `panasa_devact_0019` only (`devact_0021/apply.json`). Before: no unresolved work, checksums verified, backup restored and compared. After: history 1–21, privileges, tenant isolation, start-up and fail-closed verified. No approvals synthesised.
- **D2:** amended M1 rollback provisionally accepted; extended for 0022; not executed.
- **D3:** relay group `panasa_record_relay` and `relay` tenant workload; migration 0022 (relay is the only writer of activation records; Factory INSERT revoked; append-only `activation_revocations`); signed revocations enforced by the Decision Authority with its own trust; `panasa_decision_authority.relay` (verifies, idempotent, audited, cannot mint).
- **D4:** trust document v2 validator and cache, local and unwired.

0022 not applied to any persistent database. Nothing pushed, merged or deployed.

### 0.26 0021 preflight, revised F-4 review, signed-record ingestion design (2026-11-10)

`D16C_DB_0021_PREFLIGHT_F4_INGESTION.md`:

- **Read-only 0021 preflight** (`version_preflight`, decider login) run on `panasa_devact_0019`: no unresolved work; 0021 not applied; trust file and environment missing for both tenants, so not ready; no approvals synthesised.
- **`d1ba603` compatibility and recovery rehearsal** on disposable databases: the backup and restore came back identical (ledger, records, complete privilege inventory); earlier releases refuse; `d1ba603`+ starts.
- **F-4:** a complete before-and-after inventory, with the actual principals. Only the decider's rights are removed.
- **Ingestion design** (design only).

0021 not applied to any persistent database. Nothing pushed, merged or deployed.

## 1. Delivered

| Step | Commit | Content |
|---|---|---|
| Decision 1: tenant-bound roles | `42235f0` | Migration 0003; per-tenant login roles; protected mapping; policies bound to the authenticated login |
| C1a: runtime stores | `3d48071` | Migration 0004; all Core contract kits on PostgreSQL |
| C1b: G-O1 tree ledger | `7bba88b` | `PgTreeSpendLedger` (0005) |
| C1c: runtime composition | `cfeaf6d` | Every durable runtime store on PostgreSQL; both engines |
| C1d: Factory on PostgreSQL | `7c1cf43` | 0006/0007; Factory registry, KB administration and audit through each tenant's Factory role |
| **C1d review and C2 review** | `9d4be89` (code), `78f6f01` (docs) | §2 below |

## 2. "C1d Review and C2 Authorization": results by item

### 2.1 Synchronous bridge (§1): verified, with fixes

| Requirement | Finding | Result |
|---|---|---|
| No blocking DB work on the event loop | **Failed initially:** every async route called synchronous services on the server loop | Fixed. All blocking work now runs on a dedicated, bounded worker pool (`offload.off`, 48 threads). The bridge **refuses** any call made on a running loop (`BlockingDatabaseCallError`), so a missed call site fails the tests instead of stalling. A test holds a service call for 0.6 s and shows the loop keeps ticking (≥ 20 ticks) |
| Check-and-write atomicity across replicas and processes | Advisory lock plus row state | Four separate OS processes (separate pools) race one deploy claim: exactly one wins, three get `deployment_in_progress`, one row exists. **Database-enforced**: no process-local lock exists across processes |
| Database-enforced concurrency, not only process-local locks | — | `pg_advisory_xact_lock` is the authority. A per-tenant in-process **write gate** was added in front of it **only to queue writers before they take a connection** (see the benchmark). Correctness does not depend on it |
| Pool limits and timeouts | Server-enforced | Statement (30 s), lock wait (10 s, which also covers the advisory lock) and idle-in-transaction (30 s) limits are tested: a runaway statement is cancelled, a waiting writer gets `LockNotAvailable` within the limit, and an abandoned open transaction is ended by the server and its lock released. Acquiring a connection from an exhausted pool times out (bounded). Pool close is bounded and terminates stuck connections. Everything is configurable via `PANASA_DB_*`; it can only be **tighter** than the role defaults |
| p95/p99 | Measured (`evidence/d16c2/factory_bridge_benchmark.json`) | See the table below |

Benchmark: in-process ASGI calls, local Docker PostgreSQL, one tenant, 400 mixed requests per concurrency level, no TLS or network hop.

| Concurrency | Throughput | List p95 / p99 | Detail p95 / p99 | Update (new version) p95 / p99 | Loop lag p99 |
|---|---|---|---|---|---|
| 1 | 48 rps | 17 / 19 ms | 11 / 14 ms | 56 / 77 ms | 12 ms |
| 8 | 65 rps | 62 / 320 ms | 31 / 233 ms | 439 / 587 ms | 12 ms |
| 16 | 44 rps | 85 / 105 ms | 72 / 181 ms | 1,762 / 1,783 ms | 13 ms |

- **Before the write gate**, concurrency 16 collapsed to 3 rps with read p95 of **9.7 s**. Queued writers held pooled connections while waiting for the tenant lock.
- **Design limit:** writes within one tenant are serialised (about 40 ms each, roughly 25 per second per tenant across all replicas). Writes of different tenants run in parallel.
- **Recommendation:** retain the synchronous bridge. The remaining limit is per-tenant write serialisation, which is the atomicity model, not the bridge.

### 2.2 Tenant isolation (§2): evidence extended; review still pending

`D16C_TENANT_ISOLATION.md` §3a–3d now contains:
- the exact role mapping and policy predicate;
- every workload with its credential: runtime, runtime recovery, Factory API, Factory background deployer, restore and supervisor, KB ingestion, migrations, onboarding, operators;
- the credential lifecycle;
- the arbitrary-SQL negative tests.

New `test_isolation_catalog.py` (10 tests) asserts the invariants **from the database catalogue**, so a new table or grant cannot slip through. The dump is in `evidence/d16c2/isolation_catalogue.json`: 39 tables, 36 with RLS forced plus 3 declared global tables; 39 policies; 4 SECURITY DEFINER functions.

New database-level attacks:
- `SET [LOCAL] row_security = off` is an **error**, never a bypass;
- role and identity resets leave the bound tenant unchanged;
- rotation kills the old password at once;
- deprovisioning removes the role and the mapping.

| Correction found during review | Fix |
|---|---|
| The client-side limits added in this step overrode the stricter **role** defaults: the runtime statement timeout went 10 s → 30 s, and the Factory idle limit 30 s → 60 s | Client-side limits are now opt-in, and the Factory's are bounded to be no looser than its role's. New residuals: R6 (a tenant can raise its own role-default timeouts; bounded by its connection limit) and R7 (sessions opened before a rotation stay valid until terminated) |

### 2.3 Approval authority (§3): implemented

- **Migration 0008:** `review_grants` (tenant, reviewer, agent, version or all versions, granted by; the database refuses `granted_by = user_id`), under forced RLS. `hitl_decisions` now records the run, tool, requester and reviewer.
- **Factory:**
  - Tenant-wide **visibility** is unchanged.
  - A decision requires an explicit grant covering the agent **and** version.
  - The reviewer must not be the run's requester (`self_approval_refused`).
  - Admins grant through `PUT /api/v1/admin/accounts/{id}/review-grants`. Self-grants are refused, other-tenant accounts and agents get 404, and every change is audited.
- **Runtime:** the operator decision must carry its binding: `run_id`, `agent_version`, `tool_name`, `reviewer_id`. An unbound decision is a 422. Any mismatch with the stored review is a 409 `approval_binding_mismatch`, and the review stays pending.
- **Tests:**

  | Attempt | Result |
  |---|---|
  | No grant | 403 |
  | Grant for another agent (cross-agent) | 403 |
  | Grant on the orchestrator, applied to the specialist's review | 403 |
  | Grant for v2 applied to v1's review (cross-version) | 403 |
  | The requester approving their own run | 403 |
  | Decision bound to another run, version or tool (cross-run, at the runtime) | 409; nothing decided |
  | Valid grant | Decision recorded with its full binding |

- Specialist acceptance, signed definitions and HIGH-risk rules are unchanged.
- **Changed existing tests:**
  - Approvals in `test_e2e_processes.py` now go through a granted `reviewer` account, not the requester.
  - Runtime tests send bound decisions (`Cluster.decide`).

  Every original assertion is kept.

### 2.4 C2 dependency review (§4): done; nothing promoted

Full report in `D16C2_DEPENDENCY_REVIEW.md`.

| Service | Result |
|---|---|
| **ClamAV 1.5.4** | 0 critical, 0 high. Detection, limits, freshness and fail-closed behaviour are verified against the real daemon, offline, through the new `ClamdScanner`. **F-C2-2:** clamd silently trims ZIP members to `MaxFileSize`, so EICAR past 27 MiB in a ZIP is missed. This is mitigated because Panasa refuses archives before scanning (14 tests). **F-C2-1:** a private signature mirror is required; offline signatures go stale |
| **SeaweedFS 4.48** | **Not approved:** unresolved **critical** GO-2026-6612 (Go HTTP/2 server). Its S3 compatibility and tenant isolation are 24/24, offline |
| Licences | GPL-2.0 redistribution (source offer) and the ClamAV signature-database terms need legal review; the SeaweedFS Go-module licences need a source scan |

### 2.5 Tracing-on gate (§5): classified and asserted

- **Classification:** the guard records, per test, whether the engine's production refusal ("LangSmith tracing must be disabled in production") fired.
  - **All 242 failures are that refusal; 0 are unexplained.**
  - 13 more tests passed although a run was refused.
  - Outbound attempts: 0.
  - The tracing-on session now passes **only** under that condition (`evidence/d16c2/tracing_on_classification.json`).
- **Dedicated negative tests** (`agent-harness/tests/security/test_production_tracing_refusal.py`, run on LangGraph in the normal gate):
  - a production run with tracing on is refused before any model call, tool call or review;
  - the same run executes once tracing is off.
- **No tracing was disabled to pass the gate.** LangSmith is third-party SaaS egress (R30/R45). Panasa's own tracing is unaffected.

### 2.6 Gate

`evidence/d16c2/gate_run.txt`: every package passes; the tracing-on classification passes.

| Package | Result |
|---|---|
| runtime-core | 1515 |
| rag-engine | 65 |
| agent-harness | 517 (+3 skipped: the LangGraph-only negative tests) |
| model-gateway | 109 |
| providers-local | 96 |
| providers-aws | 170 |
| langgraph-adapter | 42 |
| runtime | 42 |
| control-plane | 128 |
| providers-postgres | 183 |
| Harness on LangGraph | 520 |

## 3. Decisions needed

| # | Decision | Recommendation |
|---|---|---|
| 1 | Isolation design review (`D16C_TENANT_ISOLATION.md` §1–4) | Approve. The main residuals are within-tenant ACLs (R1) and per-tenant resource governance (R6) |
| 2 | Retain the synchronous bridge with the per-tenant write gate | Retain. Per-tenant write serialisation is the stated limit |
| 3 | Approval-authority model (§2.3) | Accept |
| 4 | ClamAV for local integration; open items F-C2-1 and F-C2-3, and the licence review | Approve local integration only |
| 5 | SeaweedFS path: wait for an upstream release built with Go ≥ 1.26.9, or a reviewed source build | Wait for upstream and re-scan; AWS stays on S3 + KMS |

### 0.38 Final local security closure: K2E2-N1, F3a, F4a; acceptance handoff (2026-11-13)

`D16C_FINAL_LOCAL_SECURITY_CLOSURE.md`:

- **N1:** the reset functions are granted per registered individual login and revoked on deregistration; the shared bootstrap login has no effective EXECUTE (before/after inventory).
- **F3a:** `panasa_providers_aws.trust_audit_s3`: Object Lock COMPLIANCE adapter with preflight, write-once, customer-KMS encryption, bucket-owner pinning and verified read-back; a read-only scheduled verifier; IAM templates. Emulation only. Exporter `drain` with backoff.
- **F4a:** `security_admin_identity`: signed IdP assertion contract and a provisioner without manual MFA input; single-use assertions and one login per IdP subject in 0025.
- **Handoff:** `D16C_CUSTOMER_ACCEPTANCE_PACKAGES.md`, nine packages, each with owner, prerequisites, execution, rollback, evidence and acceptance criteria (adds DB-A and H-6/O1).

0025 revised in place again (gated, disposable databases only) and re-pinned. Nothing pushed, merged, applied or activated persistently.

### 0.39 Security acceptance readiness: N2 detection, S3 and IdP acceptance preparation, consolidated plan (2026-11-14)

`D16C_SECURITY_ACCEPTANCE_READINESS.md`:

- **N2:** read-only evidence-integrity monitor; disabled or dropped triggers, replaced functions, schema and grant changes, hidden updates, truncation and identity resets detected on disposable databases; migration-role capability boundary tested; custody separation on the AWS side.
- **S3:** real-AWS acceptance tests prepared (not run); scheduled verification with alert delivery and recovery; write-once bucket policy.
- **IdP:** JWKS key rotation and the checklist validated with local fixtures.
- **Plan:** `D16C_CUSTOMER_ACCEPTANCE_PLAN.md`, execution order across nine items.

No migration change. Nothing pushed, merged, applied or activated persistently.

### 0.40 AWS Emulator local integration (2026-11-15)

`D16C_AWS_EMULATOR_LOCAL_TESTING.md`: the official AWS Emulator (1.0.382, verified build) as an optional local backend for the providers-aws suite. Final emulator run 351 passed, 12 skipped; 20-row compatibility matrix (KMS, SSM, S3/Object Lock, DynamoDB, Lambda, Step Functions, Secrets Manager, SNS/SQS, STS). Test fixes made tests match real AWS (table visibility, SQS queue policy, asynchronous delivery, single-hash KMS digest). H-6 refusal confirmed on the AWS composition. No production change; nothing deployed; no AWS endpoint contacted.
