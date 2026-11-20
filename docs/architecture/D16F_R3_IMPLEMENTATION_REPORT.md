# D16F R3 — Agent artifact publishing and pull delivery: implementation report

> Status: **implemented and verified LOCALLY (2026-11-20), awaiting architecture review.**
> Decision basis: AR-1120-1 (F2 follow-up accepted; D-R3-1..6). Record: AR-1120-2. Review
> items: D16F-R3-R1..R5 (`DECISIONS_AND_CONFLICTS.md`). Design: `D16F_F2_R3_ARTIFACT_DELIVERY_DESIGN.md`.
>
> Nothing was deployed. No real AWS credential was used, no AWS pipeline was activated, and no
> migration was applied to a persistent database. Gated 0027 is applied only to disposable test
> databases; 0024, 0025 and 0026 stay gated. Panasa AWS and customer VPC deployment remain
> **not approved**.

## 1. What changed

| Before (F2) | After (`artifact-store` delivery, per-tenant topology) |
|---|---|
| The Factory wrote definitions and the catalog into the version's directory and called `PUT /control/agents/...` on the tenant runtime | The Factory writes the immutable artifacts and catalog to a **content-addressed artifact store** and records the version as desired `active` in **PostgreSQL** (gated 0027). The tenant runtime **pulls**, verifies against the exact pin, activates through the unchanged path and reports what it observed. The control channel's PUT and DELETE are disabled in this mode |
| Rollback, retirement and restart went through the control channel | Rollback means the desired state points at an earlier version; retirement means desired `inactive`. A restarted runtime rebuilds its active set from the desired state alone |

The F2 control-channel delivery remains the default (`PANASA_FACTORY_ARTIFACT_DELIVERY=control`). Per-agent topology and customer-hosted topology are unchanged.

## 2. Components

| Component | Files |
|---|---|
| Artifact-store contract and local store | `packages/runtime-core/src/panasa_runtime_core/config/artifact_store.py` |
| Authoritative desired versions | `packages/providers-postgres/.../migrations/0027_agent_publications.sql` (GATED), `publications.py` (`PgPublicationStore`) |
| AWS artifact store (prepared, not wired) | `packages/providers-aws/src/panasa_providers_aws/artifact_store.py` (`S3ArtifactStore`, `iam_policies`) |
| Pull reconciliation | `runtime/src/panasa_runtime_api/reconciler.py`; `tenant_host.py` (`PANASA_TENANT_DELIVERY=reconcile`, control PUT/DELETE disabled, reconcile loop, start-up pass) |
| Factory publishing | `control-plane/src/panasa_factory_api/tenant_supervisor.py` (`_publish`, `_unpublish`, delivery checks), `settings.py` (`PANASA_FACTORY_ARTIFACT_DELIVERY`, `PANASA_FACTORY_ARTIFACT_STORE_DIR`), `supervisor.py` (`_write_inputs` hook) |
| 503 conditions | `runtime/src/panasa_runtime_api/app.py` (`Retry-After`), `tenant_host.py` (`Retry-After` on 429, `rejected_busy`), providers-postgres `pools.py` (`exhausted`) |

## 3. The six decisions as implemented

| Decision | Implementation |
|---|---|
| D-R3-1 Publisher | Locally the Factory publishes to the file store under one identity (`factory-deployer`, recorded as the actor). The S3 store separates publisher and runtime principals in `iam_policies`. Wiring the Factory to S3 needs a boundary exception (D16F-R3-R1); customer CI/CD publishing uses the same store and table contract |
| D-R3-2 Pull | The runtime retrieves; the Factory never calls the runtime to activate (409 `control_channel_disabled`) |
| D-R3-3 Tenant keys | S3: one store per tenant, the tenant's own CMK, encryption context `panasa-tenant=<t>`, verified on every read; IAM conditions on key and context |
| D-R3-4 Object Lock | S3: write-once with GOVERNANCE retention (1–3650 days, default 30); `preflight` refuses buckets without Object Lock, with a non-GOVERNANCE default, without versioning or without KMS default encryption; COMPLIANCE is refused (separate decision) |
| D-R3-5 PostgreSQL | Gated 0027: publications (immutable pin, generation), append-only events (actor, reason), observed status; row-level security for both logins; listings are never consulted |
| D-R3-6 No secrets | Only definition artifacts and catalogs are stored; local credentials still use the existing local delivery (version directory); AWS uses the approved mechanisms (F1/F3) |

## 4. Additional requirements (AR-1120-1) and their evidence

| Requirement | How it holds | Tests |
|---|---|---|
| The Factory cannot forge activation approvals | Publishing records intent only; the Harness still verifies the customer-signed activation (production) or refuses (pin-only not permitted) | `test_tenant_reconcile_pg::test_publishing_is_not_activation_the_harness_still_decides`; R1 evidence (F2 report §8.1) |
| The runtime validates tenant, agent, version, hash and signed authorisation | `verify_published` against the record's pin before writing; the Harness re-verifies the pin and the activation when composing | `test_artifact_store::test_published_bytes_verify_only_against_the_exact_pin`; `test_tenant_reconcile_pg::test_missing_tampered_and_foreign_artifacts_fail_closed` |
| Object Lock protects but does not authorise | A stored artifact that is not desired never serves | `test_storing_an_artifact_activates_nothing` |
| Publishing does not activate | As above; plus the Harness decision | as above |
| Revocation prevents new execution while the artifact stays stored | Desired `inactive` retires at once (404); the artifact remains; the Harness refuses a withdrawn activation on the next run (R1) | `test_a_version_no_longer_desired_is_retired_but_stays_stored`; `test_tenant_host::test_every_run_in_the_shared_host_is_rechecked_by_the_harness` |
| Retrieval fails closed | Missing, tampered, foreign or unreachable artifacts are refused per version; an unreadable desired state changes nothing | `test_missing_tampered_and_foreign_artifacts_fail_closed`, `test_an_unreadable_desired_state_changes_nothing`; S3 `test_reads_fail_closed_on_anything_unverified` |
| Concurrency control | `change(expected_generation=…)` under a row lock; the trigger enforces +1 | `test_publications::test_a_stale_update_changes_nothing`, `test_concurrent_changes_have_exactly_one_winner` |
| Separate retention policies | Artifact retention is `ArtifactLocation.retention` (Object Lock); audit history lives in `agent_publication_events` and the audit stores, with their own policies | design / configuration |

Negative cross-tenant and unauthorised-publishing tests:

- providers-postgres:
  - a runtime login cannot publish, change intent or read history;
  - tenant B's Factory login can neither see nor insert tenant A's rows;
  - pins and history are immutable even through direct SQL.
- runtime: another tenant's artifact planted under the pinned hash is refused.
- S3:
  - a store refuses another tenant's prefix before sending any request;
  - an object under another tenant's key, or claiming another tenant, is refused;
  - least-privilege policies.
- Factory: nothing is written in another tenant's prefix; another tenant's login sees no publications.

## 5. Verification

Focused results (before the gate):

| Suite | Result |
|---|---|
| runtime-core `test_artifact_store.py` (new) | 5 passed |
| providers-postgres `test_publications.py` (new) + migrations + 0026 | 28 passed |
| providers-aws `test_artifact_store.py` (new), moto | 9 passed |
| providers-aws `test_artifact_store.py`, **AWS Emulator** | 9 passed |
| runtime `test_tenant_reconcile_pg.py` (new, real PostgreSQL, 0027 on a disposable database) | 10 passed |
| runtime host suites (`test_tenant_host`, `test_listen_host`, `test_runtime_connections_pg`) | 86 passed |
| control-plane `test_e2e_processes` artifact-store variant (full Factory lifecycle) | 7 passed |
| control-plane `test_artifact_delivery` + `test_tenant_supervisor` + `test_boundaries` | 19 passed |

Full verification on the final tree: §7.

## 6. Not proven / remaining gaps

- **Not wired to AWS:** the Factory's S3 publisher needs a boundary exception (D16F-R3-R1), and runtime S3 retrieval is part of the AWS composition (F5, D16F-R3-R2).
- **No Terraform** for the artifact bucket, per-tenant keys or policies (D16F-R3-R3).
- **Not validated against real AWS** (separately gated): IAM, KMS and `ExpectedBucketOwner` enforcement, Object Lock semantics, VPC endpoints, KMS cost and quotas per tenant. Emulator and moto results are not evidence for any of these.
- **Revocation locally:** activation is pin-only, so local tests exercise intent revocation and the Harness's per-run check; signed revocation is proven only on the AWS activation adapter (D16F-R3-R5).
- **Write-once by JSON value** (D16F-R3-R4) for review.
- Container vulnerability approvals, F5 capacity, ClamAV, CI/CD, K-1, K-2, C-1, PV-K1, H-6, O1 and DB-A remain open.

## 7. Final verification (same code tree)

Code tree digest `deeab9141189776ee77922b021ec9e574313fd619434cd7cb0f8dec61ce2a09a`, 1,332 files,
base HEAD `b126ff9`. The digest was identical before the gate and after both the gate and the
emulator suite (`evidence/d16f/gate_r3/`).

| Check | Result | Evidence |
|---|---|---|
| Full project gate | **ALL GATES PASSED (including tracing-on)**. runtime-core 1615 (+7); rag-engine 65; agent-harness 638 (3 skipped); model-gateway 109; providers-local 107; providers-aws 507 (+9; 31 skipped); langgraph-adapter 42; runtime 258 (+16); decision-authority 312; control-plane 356 (+11; 1 skipped); providers-postgres 657 (+8); harness-on-langgraph 641 (585 invocations, 0 outbound); tracing-on: 332 failures all explained by refusals, 0 unexplained | `evidence/d16f/gate_r3/` |
| AWS Emulator suite | 526 passed, 12 skipped, 0 failed (includes the 9 artifact-store tests) | `evidence/d16f/emulator_r3/`, `emulator_r3_console.txt` |
| Factory end-to-end, all five variants (per-agent and per-tenant × engines, plus artifact-store) | 48 passed (with `test_artifact_delivery` and `test_tenant_supervisor`) | focused run |
| Dependency locks (11 projects) | all consistent | `gate_r3/lock_check.txt` |
| Terraform | 10 stacks validate; 31 mocked tests pass (unchanged in R3) | `gate_r3/terraform.txt` |
| Secret scan of changed files (pattern scan) | no matches (gitleaks, trufflehog, bandit not installed; semgrep needs network) | — |

Persistent databases, identical before and after: `panasa` empty; `panasa_devact_0019` 23
migrations (last 23), 55 tables, 89 rows, fingerprint `5cead44c…2052`. Gated 0027 was applied
only to disposable test databases; no persistent migration.

**Failed attempts during development (fixed before the gate; the gate passed on its first run):**

- A missing version directory in artifact-store mode gave `internal_error`.
- An artifact conflict between differently serialised copies of the same artifact (D16F-R3-R4).
- The local PostgreSQL went down once because Docker Desktop stopped; it was restarted and the persistent databases verified unchanged.

These results are local only. They do not validate real AWS IAM, KMS, `ExpectedBucketOwner`,
Object Lock compliance, VPC endpoints or customer VPC isolation.
