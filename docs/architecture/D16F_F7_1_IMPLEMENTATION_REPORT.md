# D16F F7.1 — Security closure and release readiness: implementation report

> Status: **implemented and verified LOCALLY (2026-11-24), awaiting architecture review.**
> Basis: AR-1124-7 (F7 conditionally accepted), AR-1124-9 (F7.1 approved with decisions
> F71-D1..D10). Record: AR-1124-10. Plan: `D16F_F7_1_PLAN.md` (§8 binding).
>
> Nothing was deployed or applied; no real AWS credential or AWS call; no live acceptance test;
> no persistent migration; no network download; no CI/CD activation; no vulnerability exception;
> no customer signing; H-6 unchanged. No customer private signing key entered the Factory or the
> Harness. Panasa AWS and customer VPC deployment remain **not authorized**.

## 1. Architecture decisions implemented

| Decision | Implemented as | Main evidence |
|---|---|---|
| F71-D1 ledger | Customer-owned write-once ledger. **Harness verifier** (`trust_revocation.py`): whole-ledger integrity (complete listing; one version per key and no delete markers, which detects logical replacement; contiguity; chain digests; cumulative entries; unchanged applied entry; regression and floor), union semantics, bounded start-up from checkpoints, documented propagation bound. **Provider** (`revocation_ledger.py`): version listing, checksum/owner/tenant-checked reads, conditional publisher, preflight, IAM policy model. **Terraform** `modules/revocation_ledger` | `test_trust_revocation_poll.py` (38), `test_revocation_ledger.py`, `test_tenant_s3_signed_pg.py` ledger tests, `revocation_ledger` tftest (8) |
| F71-D1a placement | Logging-account bucket, COMPLIANCE, configurable retention (1–36500 days). Cost, recovery and operations documented. Prepared, not applied | module header; runbook §2 |
| F71-D1b secret retired | Runtime reads ONLY the ledger. Secret channel code, environment and IAM removed; retired secrets kept frozen (`prevent_destroy`). Transition and rollback in runbook §7 | `test_tenant_f7_invariant.py::test_the_retired_secret_channel_is_not_a_revocation_source`; `test_revocation_source.py` |
| F71-D2 authorities | Anchor `usage` and `retired_at`. Revocation keys never grant activation; activation keys cannot sign ledger entries. AWS signed mode refuses combined anchors and requires both authorities; combined anchors only with an explicit local switch (itself refused in AWS). Historical verification for retired revocation keys. The customer tool enforces the split and re-verifies with the Harness verifier | harness and runtime tests; `test_combined_usage_anchors_are_refused_by_the_tool` |
| F71-D3 freshness | Mandatory `expires_at` (≤ 24 h by default, bounds 1 h–7 d). Document expiry (`trust_revocation_expired`) is separate from connectivity staleness (`trust_revocation_stale`, 15 min). Re-reading never extends validity; heartbeat entries do | `test_rereading_a_frozen_document_never_extends_its_validity`, `test_failed_polling…`, skew tests |
| F71-D4 record level | `revoked_activation_ids` by immutable content-addressed id. The Harness refuses an activation revoked by the ledger OR the table. Customer tool: ledger-FIRST, re-read and verify, then table reconciliation; idempotent and retried on conflict; restore reconciliation from the ledger alone | `test_an_individually_revoked_activation…` (harness and e2e); `test_revoke_by_key_tool.py` (37) |
| F71-D5 enforcement | Guard inline only on pipeline-managed roles. SCP and operator snippet as outputs (no enforcement claim). Corrected detectives: role passing via request parameters, `userIdentity.arn`, us-east-1 IAM rule. Full deny set incl. ECS Exec, task sets, Scheduler/EventBridge targets. Enforcement map | `deployment_guard` tftest (12); matcher tests in `test_iac_nonprod.py`; `DEPLOYMENT_ENFORCEMENT_MAP.md` |
| F71-D6 break-glass | `break_glass_mechanism` = `iam_user_mfa` (MFA keys) or `identity_center` (no MFA keys; attributable identity via `aws:SourceIdentity` or a principal tag). Alarm in both modes | `activation_trust` tftest (15) |
| F71-D7 apply role | Least-privilege additions on named resources. Trust resource and key policies denied to the workload role and moved to a separate customer security-bootstrap template/role; boundaries and existing denies kept | `cicd_roles` tftest (6); `test_iac_nonprod.py` |
| F71-D8 failures | Side-effect boundary (tool send started, review created, resume claimed). `RunInterruptedError`. Before the boundary: 503 `runtime_busy` + Retry-After for exhaustion (budget, cluster, pool creation), 503 `dependency_unavailable` otherwise. After it: 503 `run_interrupted`, run id, `retry_safe=false`, no Retry-After. No automatic re-execution. Retry/idempotency review: no uncertain business repeat | `test_run_interruption.py` (11), `test_api_run_interruption.py` (10), `test_pool_cluster_exhaustion.py` (7) |
| F71-D9 release check | Activation re-verified before a COMPLETED response is released; withheld and audited; post-side-effect semantics when a tool ran. Running external operations are not cancelled or reversed; streaming out of scope | harness and runtime release tests |
| D4 404 vs 503 | 503 `agent_initializing` + Retry-After for desired (reconcile) or prepared-but-not-yet-handled (control, start-up window) versions; 404 otherwise, incl. after deactivation | `test_tenant_f7_invariant.py` D4 tests; load restart scenario (16 × 503, 0 × 404) |
| F71-D10 performance | Canaries, identity and cross-tenant checks, new scenarios, draft AC-1..AC-8 (saturation = zero UNEXPECTED 5xx) | `D16F_PERFORMANCE_TEST_PLAN.md` §6; `evidence/d16f/f71_performance/` |
| AI coverage matrix | 43 controls across 6 categories: 16 implemented, 22 partial, 5 gaps at `7c9a513`, plus an F7.1 status-change section | `docs/security/AI_SECURITY_COVERAGE_MATRIX.md` |
| N-1..N-4 request | Updated per AR-1124-9 (Bandit/Semgrep required, TruffleHog without verification, Semgrep metrics off, transitive action review, hash-enforcement negative test). **Nothing performed** | `docs/security/RELEASE_READINESS_APPROVAL_REQUEST.md` |

## 2. Files changed

- **Harness:**
  - `signing.py` (usage, retirement, activation-level denial, revocation-document verification);
  - `trust_revocation.py` (ledger verifier, rewritten);
  - `runtime.py` (activation-id check);
  - `execution.py`, `errors.py`, `tool_execution.py` (side-effect boundary, interruption, release check);
  - tests: `test_trust_revocation_poll.py` (rewritten), new `test_run_interruption.py`.
- **providers-aws:**
  - new `revocation_ledger.py`;
  - `factory.py` (`revocation_ledger_source`; secret channel removed; production ECDSA check covers every anchor);
  - tests: new `test_revocation_ledger.py`, `ledger_world.py`; `test_revocation_source.py` replaced; `test_revoke_by_key_tool.py` reworked; `test_iac_nonprod.py` extended.
- **providers-postgres:** `pools.py` (cluster refusal at acquire and at pool creation); new `test_pool_cluster_exhaustion.py`.
- **Runtime:**
  - `aws_delivery.py` (ledger settings and source, authority check);
  - `tenant_host.py` (ledger poll, `agent_initializing`, stats);
  - `reconciler.py` (desired set);
  - `app.py` (interruption mapping, operator-view backpressure);
  - tests: new `test_api_run_interruption.py`; updated invariant and e2e tests.
- **Customer tooling:** `deploy/local/trust/revoke_by_key.py` (reworked), new `ledger_publish.py`; `deploy/local/load/` (driver and fixture).
- **Terraform:**
  - new `modules/revocation_ledger`;
  - `modules/activation_trust`, `deployment_guard` (new `event_patterns/`), `cicd_roles` (new `apply_security_bootstrap.json.tpl` and tests), `tenant_runtime`;
  - environments `platform` and `logging`.
- **Docs:** this report; `D16F_F7_1_PLAN.md` §8; runbook (rewritten); `DEPLOYMENT_ENFORCEMENT_MAP.md`; `AI_SECURITY_COVERAGE_MATRIX.md`; performance plan; approval request; decision record.

## 3. Earlier tests changed (intended behaviour changes; no assertion weakened)

| Test | Change | Why |
|---|---|---|
| harness `test_draft9_integration::test_status_reads_replace_record_reads_per_run`, `test_phase4a4b::test_every_tool_call_reads_activation_status_first` | One more status read per run | F71-D9 release check |
| runtime `test_tenant_host::test_every_run_in_the_shared_host_is_rechecked_by_the_harness` | Checked list gains the release check | F71-D9 |
| runtime `test_runtime_connections_pg::test_exhausting_the_tenant_budget…` | Body gains `retry_safe: true` (Retry-After unchanged) | F71-D8 |
| providers-postgres `test_pool_budget` | `stats()` gains `cluster_exhausted` | D1 counter |
| runtime signed-mode fixtures and the F7 invariant/e2e revocation tests | Secret channel replaced by the ledger; anchors carry separate usage | F71-D1b, F71-D2 |
| `deployment_guard` tftest | Attachment to operator/`-cicd-` roles replaced by inline copies on pipeline-managed roles; `PassRole` asserted absent from event names | Findings C2, C4 (F71-D5) |
| `tenant_runtime` tftest | Credential lists drop exactly the retired revocation-secret parameter; revocation test asserts the ledger wiring | F71-D1b |
| `test_iac_nonprod.py` | Revocation static test asserts the ledger; policy list gains `apply_security_bootstrap` | F71-D1b, F71-D7 |
| customer tool tests | CLI tests use the separated anchor document | F71-D2 |

## 4. Negative-test evidence (selection)

- **Revocation:**
  - incomplete listing, unexpected object, foreign-tenant key, a second version under a key, delete marker, gap, empty, regression, changed entry, broken chain, non-cumulative entry, sequence mismatch, wrong tenant, future issue time, validity too long or zero, below floor, missing checkpoint;
  - activation key signing an entry, a revoked signer, a retired key after retirement;
  - frozen document, failed polling, clock skew.

  All fail closed and never un-revoke.
- **Enforcement points:** new run, activation revoked by id while its key stays valid, expired trust, checkpoint resume, sensitive tool, in-progress run, response release with and without a prior tool.
- **Runtime start-up:** missing, modified and conflicting variables; combined usage in AWS; the combined switch in AWS; missing revocation authority; the ledger settings bounds.
- **Tool:** writer and publisher role checks, roles must differ, ambient credentials, publisher failure leaves the table untouched, table failure repaired by a re-run, concurrent publishers, restore without the source table, revocation during restore, refusal on missing evidence.
- **Failures:** pre- versus post-boundary, the claim kept before resume, no duplicate journal entry, cluster refusal at acquire and at pool creation, operator view under exhaustion.

## 5. Runtime resilience and performance (local, indicative only; no sizing)

- **Fixed:** D1 cluster exhaustion (acquire and pool creation), D2/D3 post-side-effect semantics, D4 `agent_initializing`, D5 release check, operator-view 500 (performance finding 2).
- **Load results:**
  - unexpected 5xx: 0 in every scenario after the fixes. One saturation run before the pool-creation fix had 222 × 500; that is now classified;
  - identity mismatches and cross-tenant leaks: 0 in every run (20–36 negative probes per run, all refused);
  - noisy neighbour: quiet tenants unaffected;
  - two replicas: 275 runs, 275 journal rows, no duplicates;
  - restart: 16 × 503 `agent_initializing`, 0 × 404.
- **Open findings (not fixed in F7.1; recorded for review):**
  - (3) under pool pressure, some successful runs are missing from the operator run view. This needs reconciling with the "missing audit refuses the operation" rule;
  - (4) tool-journal entries left `started` after a 200 when the finish write hits an exhausted pool. Later recovery sweeps settle them; there is no duplicate execution;
  - (6) very short acquire timeouts starve the pool, so the acquire timeout may need a lower bound;
  - (7) `tool.invoked` audit events are not attributed to a run in the operator view.
- **AC-4 reconciled:** `dependency_unavailable` is retry-safe without Retry-After by design.

## 6. Revocation and disaster-recovery evidence

- **Key revocation without a redeploy:** e2e on moto and the AWS Emulator.
- **Logical replacement detected and fail-closed**, with nothing un-revoked: e2e.
- **Activation revoked in the ledger while the table says ACTIVE**, which simulates a restored backup: refused (e2e).
- **Restore without the original table, and revocation during restore:** tool tests.
- **Restart and replica consistency, bounded reconstruction:** harness tests.
- **Maximum propagation delay:** poll interval plus one ledger read (60 s + 8 s by default); tested.

## 7. Verification

Evidence is under `docs/architecture/evidence/d16f/`. Every check below ran on the same code
tree: `65bb4279…4463` (1,381 files). It was identical before the gate, after the gate and after
the emulator run. §9 states how the committed tree is checked against it.

| Check | Result |
|---|---|
| Full project gate (`gate_f71/`, `gate_f71_console.txt`) | **ALL GATES PASSED, including tracing-on.** runtime-core 1615, rag-engine 65, agent-harness 687 (3 skipped), model-gateway 109, providers-local 108, providers-aws 713 (42 skipped; the live tests refused by design), langgraph-adapter 42, runtime 361 (1 skipped), decision-authority 312, control-plane 362 (1 skipped), providers-postgres 664. Harness on LangGraph: 689. Tracing-on: 341 failures, all explained by refusal, 0 unexplained |
| Gate attempt 1 (`gate_f71_attempt1_interrupted/`) | **Interrupted, not failed.** The Claude Code process running it exited during the runtime suite; every suite completed up to that point had passed. Docker Desktop then had to be restarted. Preserved, and superseded by the rerun above on the same tree |
| AWS Emulator suite (`emulator_f71/`) | providers-aws 729 passed, 24 skipped, **2 setup errors**: the emulator container was not ready within 60 s for two tool tests, which never started. Both pass on an isolated emulator rerun (`rerun_two_setup_errors.txt`). Runtime end-to-end on the emulator: **23/23**, including the ledger revocation tests on emulated S3 Object Lock and KMS. Emulator results do not validate real AWS IAM, KMS boundaries, Object Lock compliance or VPC isolation |
| Terraform (`terraform_f71.txt`) | 10 stacks validate. Module tests: activation_trust 15, agent_runtime 3, artifact_store 5, audit_bucket 2, cicd_roles 6, deployment_guard 12, ecr 2, ecs_service 12, network 4, revocation_ledger 8, tenant_runtime 28 (mocked; nothing applied). `fmt -check` clean. Every init was offline (`-plugin-dir`) with existing locks; no provider download. New module locks are copies of the approved 6.73.0 lock |
| Load driver self-test (`load_selftest_f71.txt`) | 15/15 |
| Performance scenarios (`f71_performance/`) | §5 |
| Dependency locks (`lock_check_f71.txt`) | All 11 consistent offline; no `uv.lock` changed |
| Persistent databases (`db_fingerprint_f71.txt`) | Unchanged: `panasa` empty; `panasa_devact_0019` 23 migrations, 55 tables, 89 rows, fingerprint `5cead44c…2052`. No leftover disposable database |
| Secret scan (`secret_scan_f71.txt`) | 107 changed or added files: 0 matches. Pattern scan only |
| Container | `runtime/Dockerfile` is unchanged in F7.1, so no image rebuild. The F7 evaluation image is not promoted. The release rebuild from the clean final tree waits for N-1. The container gate stays FAIL |
| TS-1 | Did not recur (providers-postgres 664 passed in the gate). It stays open: a passing run does not prove reliability under load |
| Other intermittent failures | Two emulator start-up timeouts (above). The ledger agent saw `test_secret_files::test_main_with_moto_never_prints_the_value` fail once outside the gate's temp-directory settings; it passes in the gate. Recorded as environmental |

## 8. Remaining blockers, deviations and decisions needed

**Deviations:**

- the interrupted first gate attempt and the Docker Desktop restart (both above);
- the emulator start-up timeouts (rerun green);
- no image rebuild (Dockerfile unchanged; N-1 pending).

No network download, no Terraform provider download, no persistent migration.

**Open items:**

- **Decision needed: security-bootstrap coupling** (from the Terraform work).
  - The workload and logging pipeline roles are now denied trust-resource policies. The platform stack therefore outputs the activation-table and secret policies, which the customer security-bootstrap role must apply.
  - The logging stack (which now holds the ledger) can no longer be applied by the logging pipeline role. It needs the security-bootstrap role, or the ledger moves to its own stack. No 11th stack was added.
- **AWS behaviour to verify live:**
  - EventBridge `anything-but` with wildcard lists and nested `$or`;
  - the `events:TargetArn` condition key;
  - the KMS create path;
  - Identity Center principal ARNs;
  - ledger conditional-write ambiguity after a lost response (the tool re-reads and skips an already-present entry).
- **Not wrapped:** orchestrator `resume_specialists` and `recover()` are not covered by the interruption wrapper. Orchestrator delegation boundaries are conservative. H-6 is unchanged.
- **Tool limitations:**
  - the KMS `DIGEST` signing path (payloads over 4 KiB) is untested on moto;
  - owner mismatch cannot be told apart from `denied` in real S3.
- **Unchanged blockers:**
  - container gate FAIL (N-1 base refresh needed); the release image must be rebuilt from the clean final tree, and the F7 evaluation image is never promoted;
  - CI inactive; action references still `@PIN_REQUIRED`;
  - N-1..N-4 await project-owner authorisation;
  - no real-AWS validation;
  - SCP not attached and not claimed.
- **Gates still open:** K-1, K-2, C-1, PV-K1, O1, DB-A, H-6, TS-1.

## 9. Committed tree versus tested tree

The local commit contains exactly the tested working tree plus evidence and documentation,
which sit under `docs/` and are excluded from the code-tree digest. After committing, the
digest of the clean working tree, which equals `HEAD`, is recomputed and must equal
`65bb4279…4463`. That result is recorded in the completion message.
