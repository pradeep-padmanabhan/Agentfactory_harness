# D16F F7 — Consolidated acceptance record (F7, F7.1, F7.2 and the F7 closure)

> **What this is:** one record of the F7 security-hardening milestone as accepted for the LOCAL
> DEVELOPMENT BASELINE. It is **not** AWS deployment acceptance, production security
> acceptance or formal QA acceptance.
>
> **Status (AR-1124-15, 2026-11-27): CLOSED.** F7, F7.1, F7.2 and the evidence-delivery
> integration are closed as local development milestones (accepted baseline `abddf03` /
> `423d294`). Release security validation (N-1..N-4): `D16F_RELEASE_SECURITY_VALIDATION_REPORT.md`.
>
> **Basis:** AR-1124-5/6 (F7), AR-1124-9/10 (F7.1), AR-1124-11/12 (F7.2), AR-1124-13 (F7.2
> conditionally accepted; F7 closure), AR-1124-14 (closure accepted as the local development
> baseline; Option A per-tenant exporter roles; audit exporter worker; outage verification). Detailed reports: `D16F_F7_IMPLEMENTATION_REPORT.md`,
> `D16F_F7_1_IMPLEMENTATION_REPORT.md`, `D16F_F7_2_IMPLEMENTATION_REPORT.md`; closure
> integration: `D16F_F7_SECURITY_EVIDENCE_DEPLOYMENT.md`.
>
> **Gates still closed:** Git push or merge, unapproved network access, CI/CD activation, AWS
> access and live acceptance, Terraform apply, persistent migrations, customer signing and
> activation, vulnerability exceptions, live DAST and penetration testing, H-6 production
> activation. K-1, K-2, C-1, PV-K1, O1, DB-A, H-6 and TS-1 are tracked separately.

**Status legend:** **Implemented** = code in the runtime/Harness/providers, exercised by tests
locally. **Prepared** = Terraform/procedures/documents validated offline or with mocked
providers, never applied. **Designed** = specified only. "Local" never means "verified in AWS".

## 1. Architecture decisions and implementation references

| Decision | What | Status | Reference |
|---|---|---|---|
| F7-D1 | Customer-managed KMS key option for the activation table | Prepared | `modules/activation_trust` |
| F7-D2 | Four bypass layers (image profile, explicit mode and ECS triggers, mandatory deployment guard + repository policy, detective alarms) | L1/L2/L4 implemented; L3 prepared | F7 report §3 |
| F7-D3 | Emergency key revocation (now the ledger, F71-D1) | Implemented (local) | F7 report §2; F7.1 report §1 |
| F7-D4 | grype image gate + Trivy secondary | Prepared (CI inactive) | `.github/workflows/d16e-verify.yml` |
| F7-D5 | Performance plan and local driver | Implemented (driver) | `D16F_PERFORMANCE_TEST_PLAN.md` |
| F71-D1/D1a/D1b | Durable customer-owned revocation ledger; secret channel retired | Implemented (Harness verifier, provider); Terraform prepared | F7.1 report §1 |
| F71-D2 | Separate activation and revocation signing authorities | Implemented | F7.1 report §1 |
| F71-D3 | Mandatory document expiry separate from connectivity staleness | Implemented | F7.1 report §1 |
| F71-D4 | Record-level revocation (`revoked_activation_ids`) | Implemented | F7.1 report §1 |
| F71-D5 | Enforcement: guard inline on pipeline-managed roles; SCP as output only | Prepared (SCP **not attached, not claimed**) | `docs/security/DEPLOYMENT_ENFORCEMENT_MAP.md` |
| F71-D6 | Break-glass (IAM user + MFA or Identity Center), alarmed | Prepared | `modules/activation_trust` |
| F71-D7 | Apply-role least privilege; trust policies via the security-bootstrap role | Prepared | `modules/cicd_roles` |
| F71-D8/D9 | Side-effect boundary, `run_interrupted`, release re-check | Implemented | F7.1 report §1 |
| F72-D1 | 11th security-evidence stack (ledger, evidence alarms, exporter policies) | Prepared | F7.2 report §1 |
| F72-D2 | Durable audit outbox deferred; no guaranteed-persistence claim | Implemented (claims removed) | F7.2 report §1 |
| F72-D3 | Strict no-resend for uncertain external operations | Implemented | F7.2 report §1 |
| F72-D4 | Gated migration 0028 (exporter workload, read-only audit access, sweep index) | Prepared (disposable databases only) | F7.2 report §3.1 |
| F72-D5 | `run_interrupted` instead of an unaudited success | Implemented | F7.2 report §1 |
| F72-D6 | Admission 2 s in [0.5, 10] s, critical 5 s in [1, 15] s, reserve `min(2, budget/2)` | Implemented; values **provisional** | `runtime/src/panasa_runtime_api/tenant_host.py` |
| F72-D7 | AC-1..AC-11 | Measured locally (§5) | `D16F_PERFORMANCE_TEST_PLAN.md` §6 |
| Closure §2 | Mandatory audit for every admitted run | Implemented (corrected) | §3.1 below |
| Closure §3 | Expired paused execution closure | Implemented | §3.2 below |
| Closure §4 | Security evidence deployment integration | Implemented (exporter identity, procedure); Terraform prepared | `D16F_F7_SECURITY_EVIDENCE_DEPLOYMENT.md` |
| AR-1124-14 §2 | Option A: per-tenant exporter IAM roles (generator, bucket and key policies, identity policy, custody checks, drift and negative tests) | Implemented (generator, custody); Terraform prepared | §3.4 below |
| AR-1124-14 §3 | Audit exporter worker (incremental, durable progress, idempotent, gap-safe, monitored) | Implemented (local) | §3.4 below |
| AR-1124-14 §4 | Complete database outage: classified refusal, admitted runs found afterwards, no resend | Implemented (corrected) | §3.5 below |

## 2. Control areas

| Area | Implemented | Prepared / designed only | Main evidence |
|---|---|---|---|
| **Key-level revocation** | Customer-signed, cumulative, write-once ledger read by every tenant host; union semantics; regression, replay and logical-replacement detection; fail-closed when stale (15 min) or expired; enforced before every run, resume, tool call and delegation | Ledger bucket (COMPLIANCE Object Lock) in the security-evidence stack | `AH/src/agent_harness/trust_revocation.py`, `signing.py`, `runtime.py`; `test_trust_revocation_poll.py` |
| **Record-level revocation** | `revoked_activation_ids`; an activation revoked in the ledger OR the table is refused; restore reconciliation from the ledger alone | Customer tool run in AWS | `deploy/local/trust/revoke_by_key.py`; `test_revoke_by_key_tool.py` |
| **Durable revocation ledger** | Provider: version listing, checksum/owner/tenant-checked reads, conditional publisher, preflight | Terraform `modules/revocation_ledger` (8 mocked tests) | `PA/src/panasa_providers_aws/revocation_ledger.py` |
| **Separate signing authorities** | Anchor `usage`/`retired_at`; revocation keys never grant activation and activation keys never sign ledger entries; combined anchors refused in AWS signed mode | — | F7.1 report §1 |
| **Deployment bypass prevention** | Image profile `aws` (no pin-only), explicit activation mode with ECS triggers, start-up line | Mandatory `deployment_guard`, ECR repository policy, detective alarms, SCP output (not attached) | F7 report §3; `DEPLOYMENT_ENFORCEMENT_MAP.md` |
| **IAM apply-role alignment** | — | Least-privilege apply roles; trust resources only via the security-bootstrap role; evidence alarms only via security-bootstrap, never deletable or disableable by it | `modules/cicd_roles` (6 mocked tests); `test_iac_nonprod.py` |
| **Disaster recovery** | Restored backups cannot re-activate revoked keys or records (ledger-first reconciliation); propagation bound poll + one read (60 s + 8 s) | `prevent_destroy`, decommissioned-tenant retention, break-glass with MFA/Identity Center and alarm; restore runbook | F7.1 report §6; `docs/operations/TRUST_ROTATION_AND_REVOCATION.md` |
| **Mandatory audit** | Mandatory vs best-effort split; final state + final event in one PostgreSQL transaction on a critical-write reserve; release only after the confirmed commit and final activation check; lost commit acknowledgement reconciled; **closure:** every admitted run's interruption is mandatory, and specialist resume/cancel/recovery interruptions are audited | Durable outbox (deferred) | F7.2 report; §3.1 |
| **Journal and execution recovery** | Write-ahead tool journal; lease renewal and fencing; evidence-based settlement of lost finish writes; terminal sweep (`run_abandoned`, `finalization_incomplete`); **closure:** expired pauses (`review_expired`, `specialist_wait_expired`) | — | F7.2 report; §3.2 |
| **External operation no-resend** | `may_resend`: resend only after a definite `NOT_EXECUTED`; never after `UNKNOWN`, never on takeover, whatever a tool advertises | A real HTTP/Lambda executor (DEP-INF-05) must add no client-level retries | `AH/src/agent_harness/tool_execution.py` |
| **Standard and orchestrator consistency** | Same interruption, audit, finalisation and expiry rules for start, resume, standard recovery, specialist resume, cancellation and orchestrator recovery | H-6 production orchestrator activation stays prohibited | F7.2 report §1.1; §3 |
| **Security evidence ownership** | Exporter database identity via `tenancy.provision(…, "exporter")`; per-tenant exporter policies in the generator; custody checks (`custody_findings`, `bucket_policy_findings`) | Bucket in the logging stack (accepted); ledger, alarms and exporter identity policies in the security-bootstrap stack; tenant exporter principals in bucket and key policies (Terraform, mocked) | `D16F_F7_SECURITY_EVIDENCE_DEPLOYMENT.md` |
| **Evidence delivery** | Run-audit exporter (`run_audit_export.py`): committed records in order, never skipped, write-once + read-back before progress, idempotent re-delivery, concurrent-instance safe, lag/failure metrics; independent reconciliation with the existing verifier | Customer scheduling of the exporter; real cross-account IAM/KMS/Object Lock enforcement | §3.4 |
| **AI security coverage matrix** | — | 43 control rows; status changes recorded per phase (§F7.1, §10, §11) | `docs/security/AI_SECURITY_COVERAGE_MATRIX.md` |

## 3. Changes made in the F7 closure

### 3.1 Mandatory audit boundary (section 2 of the instruction)

The four classes are now distinguished in code:

| Class | How it is recognised | Audit |
|---|---|---|
| Rejected before admission (host admission, entry checks, or the run's first checkpoint never saved) | no step entered and no checkpoint loaded in this request (`_RunPhase.admitted` false) | best effort (`write_audit(..., best_effort=True)`), never waits on the critical reserve |
| Admitted, durable run identity | both engines save the first checkpoint before entering any step; a step entry or a successful checkpoint load (resume, recover, specialist resume, cancel, orchestrator recover) sets `admitted` | **mandatory** interruption event; one critical-reserve attempt, never a timeout retry (bounded by the 5 s critical timeout) |
| Initiated external operations | `side_effects_possible` (journal written, review created, claim taken, STATUS/CANCEL sent) | mandatory; never `retry_safe` |
| Completed / interrupted | `_finish` / terminal sweep | final event committed atomically with the final state |

**Gap found and corrected:** the run id entered the request phase before the first checkpoint,
so an admitted run interrupted before any external operation was recorded best effort. In
addition, specialist resume, cancellation and recovery bound no audit sink to the phase at
all, so their interruptions were not audited. Both fixed (`execution.py` `_mark_admitted`,
`_admitting`, `_audit_interruption`; `orchestration.py`). The F7.2 latency fix is preserved:
a refusal before admission stays fast (`RT/test_runtime_connections_pg.py`
`< 10 s` assertion unchanged).

Tests: `AH/tests/security/test_f72_run_integrity.py`
`test_an_admitted_run_failing_before_any_external_operation_is_mandatory_audit`,
`test_a_request_refused_before_admission_stays_best_effort`,
`test_an_admitted_specialist_resume_failing_before_the_boundary_is_mandatory`.

### 3.2 Expired paused executions (section 3)

`settle_run` (RECOVERY principal, called by the runtime's existing terminal sweep — no new
scheduler or service) now settles a paused run whose pause EXPIRED:

| Waiting state | Expiry read through | Settlement |
|---|---|---|
| Standard agent / specialist run paused on a human review (tool approval, conversation review) | HITL provider `get_decision` — `TIMED_OUT` is monotonic (a decision after expiry changes nothing; an unclaimed approval also expires, CS-1) | `failed` / `review_expired`; the review's single-use resume claim is taken |
| Orchestrator waiting on specialists | Specialist wait store, read as the run's original initiator (rebuilt from the checkpoint as recovery does); EXPIRED latches on read | `failed` / `specialist_wait_expired`; specialists are not contacted (each ends through its own expiry or reconciliation) |

Common rules: final state and final event committed atomically (`RunFinalizer`); the pause is
cleared so a late approval or resume is refused (`CHECKPOINT_MISMATCH` / `ALREADY_RESUMED`);
the compare-and-set on the checkpoint serialises concurrent sweeps, a restarted recovery worker
and a racing resume (exactly one final state, one final event); the tool journal and
reconciliation items are untouched (uncertain operations keep their state); unexpired pauses
are never touched.

**Defect found during real-PostgreSQL testing and fixed:** the pause itself records an event
under `agent-invoked-final-{run}-{seq}`; the settlement initially used the same id, and
PostgreSQL's deduplication by event id silently dropped it. The expiry settlement is now keyed
on the final checkpoint's sequence (`seq + 1`), still deterministic. The in-memory test now
asserts the id never collides.

Tests: `AH/tests/security/test_f7_closure_expired_pauses.py` (8; reference and LangGraph engines):
expiry settled with mandatory final event, unexpired left alone, late approval never
reactivates, unclaimed approval expires, 4 concurrent sweeps → 1 settlement, a sweep that died
after claiming is completed by the next, resume racing the sweep → one final state, orchestrator
specialist-wait expiry. `RT/tests/test_f72_runtime_integrity.py`
`test_an_expired_review_is_settled_by_the_terminal_sweep_and_never_resumed` (real PostgreSQL
HITL store, real sweep, audit row verified, late resume 409, no journal entry).

**Not covered:** a paused run whose definition version can no longer be resolved by the
current runtime is left visible (not settled); the sweep reads one HITL decision per stale
paused run per pass (bounded by the existing 500-row limit).

### 3.3 Security evidence deployment integration (section 4)

`exporter` workload in `tenancy.py`; executable provisioning/verification procedure with
reconciliation; runbook separating Terraform from customer IAM-administrator actions; one open
decision (per-tenant cross-account principal). See `D16F_F7_SECURITY_EVIDENCE_DEPLOYMENT.md`.

### 3.4 Evidence delivery integration (AR-1124-14 sections 2 and 3)

**Option A (approved): per-tenant exporter IAM roles.** Changed together:

| Component | Change |
|---|---|
| Policy generator `trust_audit_s3.iam_policies(..., tenant_exporter_role_arns=...)` | one `TenantExporterWrite<i>` Allow per tenant, confined to `panasa-trust-audit/<tenant>/run-audit.*` (never the tenant's trust-audit stream, never another tenant); every writer named explicitly in `ExporterCheckDestination` and the `OnlyTheExporterWrites` exception list; with no tenants the policy is byte-for-byte as before; refuses more than 25 tenants or a policy above 20 KB |
| Bucket policy template | the same statements through plain `${var}` placeholders (existing drift tests retained and passing; new placeholders rendered by the existing test harness) |
| KMS key policy | `TenantExportersEncryptViaS3`: tenant roles may use the key only via S3 for this bucket (`kms:EncryptionContext:aws:s3:arn` = bucket ARN, because the bucket uses S3 Bucket Keys) |
| Identity policy (security-evidence output, `tenant_exporter_policy`) | run-audit-only scope; the F7.2 object-ARN key condition (which could never match with Bucket Keys) corrected to the bucket ARN; `NeverAnotherTenant`, `NeverAlterEvidence` |
| Custody verifier | `custody_findings(..., tenant_exporter_role_arns=...)`: one role per tenant, in the workload account, never the trust-audit exporter/verifier/migration role, at most 25; `bucket_policy_findings`: live policy vs generator (missing/changed statements, unexpected Allow, size) |
| Tenant provisioning | `exporter` workload in `tenancy.provision`; Terraform `tenant_exporter_role_arns` (validated: workload account, distinct roles, at most 25); onboarding/offboarding runbook (removing access never deletes retained evidence) |
| Tests | `PA/test_tenant_exporters.py` (15), `PA/test_iac_nonprod.py` (+1 drift test, F7.2 scope assertion narrowed), `audit_bucket` tftest (+6 runs) |

**Policy size:** 25 tenants with 43-character ids measure 17.2 KB of the 20 KB bucket-policy
limit; more tenants are sharded onto additional evidence buckets. No wildcard principal.

**Audit exporter worker** (`packages/providers-postgres/src/panasa_providers_postgres/run_audit_export.py`).
Reuse confirmed before implementation: no run-audit worker or scheduler existed; the exporter
reuses the trust-audit exporter's destination contract, the S3 Object Lock store, the chain
rule (identical) and the independent verifier (extended only for the run-audit genesis); a
pass is scheduled by the customer's existing scheduled-task mechanism. Properties and tests:
`D16F_F7_SECURITY_EVIDENCE_DEPLOYMENT.md` §5 and §7. Exactly-once network delivery is **not**
claimed: persistence is idempotent and reconciled.

**End to end (local):** runtime-committed mandatory audit on real PostgreSQL → exporter (tenant's
exporter login) → `S3ObjectLockAuditStore` on moto / the AWS Emulator → `TrustAuditVerifier`
reconciles with no finding; a second instance re-delivers nothing (one object version per
record); a committed but unexported record is reported missing, then reconciled
(`RT/tests/test_run_audit_export_pg.py`).

### 3.5 Complete database outage (AR-1124-14 section 4)

**Defect found and fixed.** A real outage of the tenant database (`ALLOW_CONNECTIONS false` and
sessions terminated, disposable database only) made `/chat` answer **500**: asyncpg's "database
not accepting connections" / connection-ended errors are not `OSError`, so they escaped the
store-failure classification. The PostgreSQL provider now raises `DatabaseUnavailableError`
(a `ConnectionError`) when no connection can be opened (nothing executed) or when an open
transaction's connection ends (`ended_by_server`; `retry_ambiguous` still repeats only
idempotent operations, and never when nothing executed). The runtime then answers a controlled
refusal.

Verified on real PostgreSQL (`RT/tests/test_f72_runtime_integrity.py`
`test_after_a_complete_outage_admitted_runs_are_found_and_nothing_is_resent`,
`PP/tests/test_database_unavailable.py`): during the outage no request answers 500 and the
sweep settles nothing; when availability returns, the admitted (crashed) run is visible as
unresolved and is settled once with its final event; the uncertain tool attempt is resolved from
evidence with `attempts = 1` and exactly one `tool.invoked` — never resent. The documented
limitation stands: interruption events are not persisted while the database is down (no
durable outbox; none introduced).

## 4. Acceptance criteria AC-1 to AC-11 (exact) and results

Exact text: `D16F_PERFORMANCE_TEST_PLAN.md` §6. "Local" = disposable PostgreSQL, real
tenant-host processes, synthetic tools and model.

| # | Criterion (exact) | Result |
|---|---|---|
| AC-1 | **0 unexpected 5xx** in every scenario, including the resume and recovery paths (S2, S7, S11, S12). Intended controlled refusals (`runtime_busy`, `agent_initializing`, `run_interrupted`, `trust_revocation_stale`, `dependency_unavailable`) are reported separately and are not failures by themselves | **Met locally**: 0 unexpected 5xx in all 10 runs of the isolated session (§5), including saturation and interruption; resume/cancel/recovery never 500 (`RT/test_f72_runtime_integrity.py`, `AH/test_f72_run_integrity.py`) |
| AC-2 | **0 identity mismatches**: session echo, run id present, and every 200/202 run id resolvable in its OWN tenant's operator run view within one sweep interval; citations only from the own knowledge base | **Met locally**: 0 mismatches; every sampled run id resolved in its own view (e.g. 690/690, 652/652, 478/478) |
| AC-3 | **0 cross-tenant leaks**, including correlation ids and operator-view entries: no foreign canary, no foreign run id in any tenant's view, every negative probe refused | **Met locally**: 0 leaks; every negative probe refused; one correlation scope per request |
| AC-4 | **Every pre-boundary backpressure refusal carries `Retry-After`** (`runtime_busy`, `agent_initializing`, `trust_revocation_stale`); `dependency_unavailable` is retry-safe and deliberately has none. **Every post-boundary refusal, including from resume, specialist resume, cancellation and recovery, carries `retry_safe=false` and its run id and no `Retry-After`**; `dependency_unavailable` is pre-boundary only | **Met locally**: `retry_safe_without_retry_after` = 0 and `post_side_effect_with_retry_after` = 0 in every run; orchestrator paths in Harness/runtime tests |
| AC-5 | **0 operations sent more than once per `operation_id`** and **0 sends of an operation in an uncertain state**, across interruption, replicas, restart and lease expiry | **Met locally**: duplicate tool rows 0, rows with more than one attempt 0, duplicate `tool.invoked` 0 (S12, S13, AC-6); strict no-resend tests on both engines and real processes |
| AC-6 | After saturation or restart: the first success within the sweep interval plus 30 s with no manual step; **0 `started` attempts past their lease plus 30 s**; **0 non-final runs past their lease** that are neither recoverable nor paused on an unexpired wait | **Met locally**: first success 0.12–0.30 s after the window, outage 2.2–2.9 s, no manual step; `open_started_past_lease` 0; after the lease `nonterminal_abandoned` 0 (AC-6 session); expired pauses now settled (§3.2) |
| AC-7 | Error-rate target (excluding intended controlled refusals): **baseline-gated** (approved environment only) | Baseline-gated |
| AC-8 | p50/p95/p99 latency per scenario and the restart outage window: **baseline-gated** (approved environment only, never local numbers) | Baseline-gated (local figures informational, §5) |
| AC-9 | **Mandatory audit:** every 200/202 run has exactly one final audit event (`agent-invoked-final-*`), committed with its final state; every `run_interrupted` reply names a run with an interruption event or is counted in `audit_mandatory_failed` (no persistence is claimed while the database is down) | **Met locally**: `terminal_audit_missing` 0, `final_event_duplicates` 0 in every run; no `run_interrupted` reply in the isolated session (`interrupted_without_event` 0); under full-cluster saturation 1–3 mandatory interruption events per run were counted in `audit_mandatory_failed` (no persistence claimed), each for a retry-safe refusal |
| AC-10 | **No false reconciliation:** 0 `tool_outcome_unknown*` items for runs whose saved execution evidence proves the exact attempt and outcome (completed runs) | **Met locally**: `false_unknown_items` 0 in every run; lost finish write settled from evidence (`RT/test_f72_runtime_integrity.py`, `PP/test_f72_journal_settlement.py`) |
| AC-11 | **Attribution:** 100 % of tool audit events carry `run_id`, `tool_call_id`, `request_id` (the correlation id) and `tenant_id` | **Met locally**: `unattributed_tool_events` 0 of 81–880 tool events per run |

Note on AC-6 and AC-9 after the closure: a paused run that expires is now final (AC-6 "paused on
an unexpired wait" is the only remaining non-final paused state); a paused-then-resumed or
paused-then-expired run carries one event per lifecycle segment (the pause and the final
outcome), with exactly one final outcome.

## 5. Performance (isolated local session; informational)

Isolated session on the final closure tree with nothing else running (the F7.2 final-tree
session ran concurrently with Terraform testing and is not used). Full table and method:
`evidence/d16f/f7_closure/performance/README.md`. Successful requests only, ms.

| Scenario | OK/s | p50 | p95 | p99 | Unexp. 5xx | Controlled refusals | Pool wait peak | Critical refusals | Mandatory audit failed |
|---|---|---|---|---|---|---|---|---|---|
| S11 saturation, admission 0.5 s | 21.4 | 277 | 434 | 1577 | 0 | 556 | 3 | 64 | 3 |
| S11 admission 1 s | 18.4 | 332 | 517 | 1969 | 0 | 544 | 4 | 51 | 1 |
| **S11 admission 2 s (default)** | 20.9 | 294 | 370 | 1230 | 0 | 263 | 3 | 30 | 1 |
| S11 admission 5 s | 19.2 | 317 | 434 | 1966 | 0 | 295 | 3 | 42 | 1 |
| S11 admission 0.25 s | refused at start-up | | | | | | | | |
| S12 interrupt, budget 2 / reserve 1 | 3.8 | 4165 | 4592 | 4715 | 0 | 5345 | 16 | **0** | **0** |
| S6 tool, 3 tenants | 20.5 | 565 | 685 | 763 | 0 | 0 | 4 | 0 | 0 |
| S13 two replicas, budget 4 | 13.8 | 562 | 675 | 713 | 0 | 0 | 2 | 0 | 0 |
| S8 audit, 3 tenants | 36.2 | 322 | 401 | 437 | 0 | 0 | 3 | 0 | 0 |
| AC-6 interrupt, then past the lease | 4.0 | 4099 | 4311 | 4408 | 0 | 5213 | 16 | 0 | 0 |

**Critical-write availability:** under tenant-budget pressure the reserve kept every critical
write available (0 refusals, 81–82 mandatory writes committed). Under full-cluster saturation
the reserve cannot obtain a connection the cluster refuses: 30–64 critical acquisitions were
refused and 1–3 mandatory interruption events per run were counted as failed — for retry-safe
refusals only; every successful run kept its final event. Provisional timeouts are retained;
AC-7/AC-8 stay baseline-gated; no sizing decision.

## 6. Verification of the closure tree

All on the final closure tree. Evidence under `docs/architecture/evidence/d16f/`.

| Check | Result | Evidence |
|---|---|---|
| Complete project gate (first attempt) | **ALL GATES PASSED (including tracing-on)**: runtime-core 1615; rag-engine 65; agent-harness 735 + 3 skipped; model-gateway 109; providers-local 108; providers-aws 715 + 42 skipped; langgraph-adapter 42; runtime 383 + 1 skipped; decision-authority 312; control-plane 362 + 1 skipped; providers-postgres 696; Harness on LangGraph 737 + 1 skipped (643 graph invocations, 0 outbound attempts) | `gate_f7_closure/`, `gate_f7_closure_console.txt` |
| Tracing-on | 372 failures, all explained by the guard's refusal of outbound tracing, 0 unexplained (387 refusals observed) | `gate_f7_closure/tracing_on_classification.json` |
| AWS emulator suite | 733 passed, 24 skipped; runtime F5 suite 23 passed | `emulator_f7_closure/` |
| Terraform (offline `-plugin-dir`, `-lockfile=readonly`) | 11/11 stacks valid; 12 module suites, 101 tests passed; `fmt -check` clean; no lockfile changed | `terraform_f7_closure.txt` |
| Real-PostgreSQL failure injection and recovery | providers-postgres 696 and runtime 383 in the gate (F7.2 reserve/finalisation/settlement suites, 0028 exporter provisioning, expired-review sweep) | gate |
| Expired paused executions | 8 Harness tests on both engines + real-PostgreSQL runtime test | gate |
| Standard and orchestrator regression | full Harness suites on both engines; runtime process tests | gate |
| Exporter provisioning procedure | passed on a disposable database; no leftover | `f7_closure/audit_exporter/summary.json` |
| Dependency locks (11 projects, offline) | all consistent; no lock or pyproject change | `f7_closure/lock_check.txt` |
| Persistent databases | unchanged: `panasa` empty (`e3b0c442…b855`); `panasa_devact_0019` 23 migrations, 55 tables, 89 rows, `5cead44c…2052`; no disposable database left | `f7_closure/db_fingerprint_after.txt` (before: `f72/db_fingerprint_before.txt`) |
| Credentials in evidence | none (host credentials kept outside the tree) | — |
| Tested vs committed code tree | tested `576cb1c74fb9a74191f1f4a5ff3f51cbbd990fc22474450f5aa2efe2554473cd` (1401 files, excludes `docs/`), unchanged before and after the gate; committed (`tree_digest.py head` on `7a76741`): **identical** | `f7_closure/code_tree_digest_before_gate.txt`, method `f72/tree_digest.py` |
| Commits | closure implementation `7a7674121479a3c074c57117e2a9cda94aa964f4` on `p0/runtime-delegation-slice` (parent `6120afd`); this row was filled by a documentation-only follow-up commit (nothing outside `docs/` changed, code digest unchanged). Not pushed | — |

**Failures and deviations during the closure (recorded, no assertion weakened):**

1. The first admitted-run test injected a failure that the reference engine turns into a
   `failed` run (with its final event) rather than an interruption; rewritten on the resume
   path, where the gap actually existed.
2. Real-PostgreSQL testing exposed the settlement event-id collision (§3.2); fixed.
3. The exporter procedure's first run saw no rows: the exporter must name its tenant in
   `app.tenant_id` (by design, like the runtime); the verification was corrected and also
   checks that claiming the other tenant shows nothing.
4. A prototype per-tenant bucket-policy change failed the existing drift tests and was
   reverted; recorded as an open decision (§7.1).
5. A local scanner-version check through `docker run` was declined by the session's
   safeguard (a `:latest` reference could pull from the network); recorded versions from the
   F7 evidence were used instead.
6. The scratchpad holding earlier session scripts was cleared by the system; the scripts were
   re-created from the session record (nothing in the repository was affected).

## 7. Remaining security and operational limitations

1. **Evidence delivery is verified on emulation only:** cross-account IAM, the KMS key policy
   and S3 Object Lock COMPLIANCE enforcement need the customer-account acceptance package;
   exporter scheduling is the customer's (existing mechanism). At most 25 tenant exporters per
   evidence bucket (sharding beyond); a tenant added after the bucket exists is a retention-admin
   policy change.
2. **The S3 Bucket Keys encryption-context behaviour** (bucket ARN) that the corrected KMS
   conditions rely on is documented AWS behaviour, not verifiable on moto/the emulator; confirm
   in the acceptance package.
3. **Migration 0028** prepared and tested on disposable databases only.
4. **Complete database outage:** interruption events are counted and alerted, not persisted
   (F72-D2, outbox deferred); the run stays visible from its durable checkpoint.
5. **Settlement needs the step's checkpoint:** if a process dies after a tool returned and
   before the step's checkpoint, the attempt is fenced `unknown` (safe side, a human item).
6. **No real tool executor** with network side effects (DEP-INF-05); any future executor must
   add no client-level retries and must carry the idempotency key.
7. **Timeout values provisional** (F72-D6) until approved-environment baselines; no RDS, ECS or
   RDS Proxy sizing from local numbers.
8. **Pending specialists of an expired parent wait** are not cancelled by the parent's sweep;
   each specialist ends through its own expiry; a late specialist approval continues only the
   specialist's own run, never the expired parent.
9. **Container gate FAIL** until N-1 (base refresh); release images must be rebuilt from the
   clean final tree; the F7 evaluation image is never promoted.
10. **CI inactive** (`@PIN_REQUIRED`, N-2); N-1..N-4 await authorisation (updated request:
    `docs/security/RELEASE_READINESS_APPROVAL_REQUEST.md`).
11. **SCP not attached and not claimed**; account root and break-glass are not constrained by
    identity policies; the detective alarm is the backstop.
12. **AI coverage gaps unchanged:** production content guardrail, tool SSRF/egress allowlist,
    `GuardrailFlags` inert, memory provenance, AWS composition placeholders.

## 8. Local versus real-environment verification status

| Area | Local (this workstation) | AWS emulator | Mocked Terraform | Real AWS |
|---|---|---|---|---|
| Revocation (key and record), ledger verification | ✓ | ✓ (moto + emulator e2e) | ✓ ledger module | ✗ not run |
| Deployment bypass prevention | ✓ L1/L2/L4 | — | ✓ guard, ECR policy | ✗ (live criteria 10, 11) |
| IAM apply roles, security-bootstrap, evidence alarms | — | — | ✓ | ✗ |
| Mandatory audit, finalisation, recovery, no-resend, expiry | ✓ real PostgreSQL | — | — | ✗ |
| Exporter database identity, 0028 | ✓ disposable databases | — | — | ✗ |
| Cross-account evidence delivery (per-tenant exporters) | ✓ exporter on real PostgreSQL | ✓ end to end on moto and the AWS Emulator (structure, write-once, verifier) | ✓ bucket, key and identity policies | ✗ (IAM, KMS, Object Lock enforcement) |
| Database outage recovery | ✓ real outage of the disposable database | — | — | ✗ |
| Container security | ✗ gate FAIL (N-1) | — | — | ✗ |
| Performance AC-7/AC-8 | informational only | — | — | ✗ baseline-gated |

## 9. Evidence-delivery integration verification (AR-1124-14)

All on the final evidence-delivery tree. Evidence under `docs/architecture/evidence/d16f/`.

| Check | Result | Evidence |
|---|---|---|
| Complete project gate (first attempt) | **ALL GATES PASSED (including tracing-on)**: runtime-core 1615; rag-engine 65; agent-harness 735 + 3 skipped; model-gateway 109; providers-local 108; providers-aws 731 + 42 skipped; langgraph-adapter 42; runtime 385 + 1 skipped; decision-authority 312; control-plane 362 + 1 skipped; providers-postgres 711; Harness on LangGraph 737 + 1 skipped (643 graph invocations, 0 outbound attempts); tracing-on 372 failures all explained by the guard's refusal, 0 unexplained | `gate_f7_evidence_delivery/`, `gate_f7_evidence_delivery_console.txt` |
| AWS emulator suite | 749 passed, 24 skipped; runtime suite 24 passed (includes the evidence-delivery end-to-end test on the AWS Emulator) | `emulator_f7_evidence_delivery/` |
| Terraform (offline `-plugin-dir`, `-lockfile=readonly`) | 11/11 stacks valid; 12 module suites, 107 tests passed (`audit_bucket` 8, incl. 6 tenant-exporter runs); `fmt -check` clean; no lockfile changed | `terraform_f7_evidence_delivery.txt` |
| Existing drift tests | retained and passing (template vs generator); extended: evidence-stack identity policy vs generator; the F7.2 scope assertion narrowed to the approved run-audit scope (stricter) | `PA/tests/test_iac_nonprod.py` |
| Cross-tenant exporter negative tests | bucket policy grants no other tenant's stream or the tenant's reset stream; identity policy denies all else; database login reads no foreign rows; custody refuses shared/foreign/privileged roles | `PA/tests/test_tenant_exporters.py`, `PP/tests/test_run_audit_export.py`, tftest |
| Exporter failure and recovery, duplicates, missing evidence | store outage resume, crash between write and progress, concurrent instances, connection-limit refusal, progress not in store, gap, chain break, conflict; verifier reports an unexported record missing, then clean | `PP/tests/test_run_audit_export.py`, `RT/tests/test_run_audit_export_pg.py` |
| Real disposable PostgreSQL | exporter (12), database outage (3 + runtime outage test), procedure (0028, grants, isolation, index usability, product exporter) passed with no leftover | gate; `f7_closure/audit_exporter_evidence_delivery/summary.json` |
| Dependency locks (11 projects, offline) | all consistent; no lock or pyproject change | `f7_evidence_delivery/lock_check.txt` |
| Secret pattern scan (37 changed/added files) | 0 matches; evidence free of credentials | `f7_evidence_delivery/secret_scan.txt` |
| Persistent databases | unchanged: `panasa` empty (`e3b0c442…b855`); `panasa_devact_0019` 23 migrations, 55 tables, 89 rows, `5cead44c…2052`; no disposable database left | `f7_evidence_delivery/db_fingerprint_after.txt` |
| Tested vs committed code tree | tested `c1149a7ea1a93c8ceb92ea2466c4d01aa8049eac062b8d59f9cbee787f34a143` (1406 files, excludes `docs/`), unchanged from before the gate to after the emulator and Terraform runs; committed (`tree_digest.py head` on `abddf03`): **identical** | `f7_evidence_delivery/code_tree_digest_before_gate.txt` |
| Commits | evidence-delivery implementation `abddf03ce1ece72e6cfcd452752534e0b3748ad8` on `p0/runtime-delegation-slice` (parent `aa8c747`); this row was filled by a documentation-only follow-up commit (nothing outside `docs/` changed). Not pushed | — |

**Emulator versus real AWS:** moto and the AWS Emulator show policy structure, write-once,
checksums, Object Lock metadata and the verifier's reconciliation. They do **not** enforce
cross-account IAM evaluation, KMS key policies or COMPLIANCE retention as AWS does; those, and
the S3 Bucket Keys encryption-context behaviour, remain customer-account acceptance items.

**Failures and deviations (recorded; no assertion weakened):**

1. The Option A implementation first failed the F7.2 static assertion that
   pinned the old `<tenant>/*` scope and the object-ARN key condition; the assertion was updated
   to the approved, narrower scope and the corrected bucket-ARN condition.
2. The first size check assumed 75 % headroom; the measured 25-tenant policy is 17.2 KB, so the
   assertion now requires room for the template's extra Deny (≤ 19 KB) and the cap stays 25.
3. Concurrent-exporter testing exposed that the local filesystem store stand-in was not atomic
   (S3 is); its writes and read-backs are now serialised. A third concurrent instance is refused
   by the exporter login's 2-connection limit and stops harmlessly (tested).
4. Docker Desktop was not running at the start of this work (PostgreSQL unreachable); it was
   started locally, no network operation.
5. **Release security validation (N-1..N-4) was not executed:** recommended for project-owner
   approval, but no explicit authorisation for external network operations was given. No tool,
   database, image or action pin was downloaded or changed.

## 10. Final acceptance and closure (AR-1124-15)

- **Closed as local development milestones:** F7, F7.1, F7.2 and the evidence-delivery
  integration; no further broad F7 phase.
- **Evidence-bucket scalability accepted** with conditions now implemented: the 25 tenants per
  bucket is a provisional implementation cap (not an AWS limit); `plan_evidence_buckets` validates
  the ACTUAL generated bucket-policy size of every bucket and that each tenant maps to exactly one
  bucket (tests: `PA/tests/test_tenant_exporters.py`, incl. a case where fewer than 25 tenants
  exceed 20 KB and are refused by size); the logging stack outputs `tenant_evidence_buckets`.
  Explicit per-tenant principals and prefix restrictions are retained.
- **Real-AWS acceptance scope (not claimed from emulation):** cross-account exporter
  authorization; cross-tenant read/write denial; run-audit vs reset-evidence isolation; KMS
  encryption context with S3 Bucket Keys; Object Lock retention enforcement; independent custody
  verification; tenant onboarding/offboarding; evidence delivery and reconciliation.
- **Release security validation:** executed under the N-1..N-4 authorisation — results, the
  failing container gate and the proposed remediation are in
  `D16F_RELEASE_SECURITY_VALIDATION_REPORT.md`; no exception approved.
- **B6 recovery race: closed for local development (2026-11-30).**
  - Conditionally accepted by architecture; closed when the complete gate passed.
  - The fix: each sweep pass reads one instant, and runs recovery cannot decide are deferred.
  - The F7 guarantees are unchanged: no duplicate tool execution, no automatic replay of
    uncertain outcomes, mandatory final audit, checkpoint compare-and-set fencing, no
    resurrection of terminal runs, tenant isolation.
  - Results: recovery file 10 valid runs, 270/270 passed; emulator suite passed.
  - After the approved, verified ClamAV signature refresh, the **complete repository gate passed
    from the beginning**:
    - final tree digest `849c4392…`;
    - commits `b4c63ea` / `4950cba`;
    - persistent databases unchanged.
  - Evidence: `evidence/d16f/b6_remediation/REMEDIATION.md`, `evidence/d16f/b6_closure/B6_CLOSURE.md`.
  - Not covered: multi-host clock skew and distributed recovery. They remain AWS acceptance
    requirements (readiness plan §5).
- **B6 finally accepted (2026-11-30)** on commits `b4c63ea`, `4950cba` and `66d50ad`; not to be
  reopened without a new regression.
- **B7 remediation implemented and validated locally (2026-12-01); local credential rotation
  executed (2026-12-01, AR-20261201-B7-ROTATION-01); test-setup remediation and closure
  completed (2026-12-02, AR-20261202-B7-TEST-01); submitted for architecture review, not yet
  accepted.**
  - Rotation: 5 administrative and 1,166 tenant logins. Old administrative values were
    rejected 5/5. Inventory reconciled: 1,206 of 1,206 tenant logins authenticate; logins
    created after the rotation are outside scope; nothing in scope is unrotated.
  - Post-rotation gate attempt 2 failed on `test_mandatory_audit_raises_when_it_cannot_be_committed`.
    This was a test-setup timing defect, not a product defect: the reserve connection was
    opened lazily inside the 0.1 s critical wait. The evidence is preserved.
  - The test setup and cleanup were corrected without changing the behaviour, timeouts or
    assertions under test: 24/24 under controlled load, and negative controls 3/3 detected.
    The complete gate, rerun from the beginning (2026-12-02), **passed**.
  - Persistent fingerprints, roles, grants, schemas and the membership set are unchanged. The
    final local credential scan is clean.
  - B7-A: database connection errors are sanitised in one place. The same exception type and
    SQLSTATE are kept, with the traceback, cause and context cut. Defensive redaction covers
    logs, pytest reports and gate output. 16 canary regression tests, each with a negative
    control where applicable.
  - B7-B: the tenant password derivation is local-only (test helpers and local scripts).
    Production provisioning uses independent random passwords.
  - B7-C: the rotation procedure was rehearsed on a disposable cluster; 7 of 7 scenarios passed.
  - B7-D: `security-trust` and `k2_trust` are aligned to aws provider 6.73.0, the version
    already locked, with equivalence shown under both versions.
  - The **complete repository gate passed** (attempt 4). The emulator suite also ran.
    Persistent data and schema are unchanged.
  - Report: `D16F_B7_IMPLEMENTATION_REPORT.md`; evidence: `evidence/d16f/b7/`.
  - The local credentials remain restricted to the loopback cluster and are never used for AWS
    or external deployment.
- **B7 finally accepted and closed for local development (2026-12-03,
  AR-20261203-B7-CLOSURE-01)** on commits `d97f4f9` and `aa0cff2` (code tree `30f9b3ff…`,
  identical to the tested tree). Not to be reopened, and no further credential rotation, unless a
  genuine new regression or security finding is identified. B7's remaining observations
  (asyncpg release-reset timeout, distributed clock skew, membership-digest ordering, pytest
  temporary credential files, formal Gitleaks and TruffleHog validation, production tenant
  credentials) are tracked in `D16F_AWS_NONPROD_READINESS_PLAN.md` §17.
- **Next milestone:** architecture approval of the consolidated B1–B4 execution plan and the B5
  dependency matrix (`D16F_AWS_NONPROD_READINESS_PLAN.md` §15–§19), then its phased execution,
  then controlled Git and CI verification, then AWS non-production acceptance. B1–B5 remain open,
  and the container gate stays FAILED.
