# Phase 4A.4-b — Provider skeleton, composition and approved decisions

> Status: **IMPLEMENTED 2026-10-12 — awaiting architecture review.**
> Branch `p0/phase4a4b-provider-skeleton` from `4acae54`. Implementation commit `e4e8be6`.
> Runtime Core `0.4.7` (contract `1.0.0-draft.10`), Agent Harness `0.6.0`, new `panasa-providers-aws` `0.1.0`.
> No real AWS provider (Phase 4A.5), no LangGraph (P4-D2 conditional on MPL-2.0 legal approval), no Factory integration, no Model Gateway. Old project untouched. Nothing pushed or merged.

## 1. Decisions applied

| ID | Decision | Implementation |
|---|---|---|
| RV-1 | APPROVED | `HarnessExecutionLoop._execute_checked`: authoritative activation status read immediately before **every** tool call; revoked / unknown / mismatched / unavailable → `tool.denied` audited and the run fails closed (`policy_blocked`), so no further model or tool work runs under a revoked activation |
| CS-1 | APPROVED | Core `APPROVAL_EXPIRY_MARGIN = 5 s`, `CLOCK_DRIFT_ALARM = 1 s`, `is_expired`; HITL contract: expiry with the margin and **monotonic** (never pending/approved again); reference fake latches expiry and ignores late decisions; kit `check_hitl_expiry_is_early_and_never_reverts`; Harness `ClockDriftMonitor` (alarm only) |
| OR-1 | CONDITIONALLY APPROVED | Bounds enforced by `panasa-providers-aws` settings (`PANASA_ORPHAN_MIN_AGE_SECONDS` ≥ 3600, `PANASA_ORPHAN_SWEEP_INTERVAL_HOURS` ≤ 24); sweeper conditions in §4 (implementation in 4A.5-3) |
| KR-1 | APPROVED | `PANASA_SUBJECT_KEY_ROTATION_MAX_DAYS` ≤ 90 enforced; retention = `KeyRetentionPolicy.minimum_retention` (§5) |
| PC-2 | Preserved | Redis only for rate-limit counters (`PANASA_RATE_LIMIT_REDIS_URL`, `rediss://` in production); DynamoDB authoritative for money (`PANASA_AWS_BUDGETS_TABLE`) |
| PC-1 | Documentation corrected | §6 |

## 2. Implementation (commit `e4e8be6`)

| # | Requirement | How |
|---|---|---|
| 1 | `panasa-providers-aws` skeleton | `packages/providers-aws`: `settings`, `factory`, `pending`, `_sdk`; README/CHANGELOG |
| 2 | AWS SDK isolated | `boto3` imported lazily in `_sdk.py` only; AST and runtime-probe tests; Core and Harness import-boundary tests also forbid `boto3`, `botocore`, `aioboto3`, `aiobotocore`, `s3transfer`, `moto`, `panasa_providers_aws` |
| 3 | Registration, DI, configuration validation | Harness `composition.ProviderFactory` → `ProviderBundle` (dependencies + `ProviderRegistration`s) → `compose_harness`; `AwsProviderFactory.build` validates configuration (codes only, never values) and loads customer trust anchors |
| 4 | Local test infrastructure | In-process emulation with `moto` (`emulation` marker; never contacts AWS; proves conditional-write semantics through the SDK seam); endpoint override for LocalStack-style emulation outside production |
| 5 | Harness wired without cloud dependencies | `compose_harness` uses only Core / Harness Protocols; Harness dependencies unchanged (Core + PyCA) |
| 6 | Production start-up refusal | `bundle_problems`: missing mandatory dependency (`definition_source`, `activation_source`, `activation_status`, `verifier`, `key_store`, `audit`, `payload_store`, `reconciliation_recovery`, `alerts`, `drift_alerts`, `time_reference`) or capability (`state`, `quota`, `audit`); anything declared not production-ready; non-customer-anchored verifier; mismatched registration; other contract version; unresolvable capability. AWS settings: all stores, TLS Redis, trust anchors, no endpoint override, no static access keys |
| 7 | Untyped reconciliation | `QuotaSafety`: contract violation → hold kept, usage recorded for replay, alert `quota_contract_violation`, audit `quota.contract_violation`, quarantine (every reservation and new run refused until restart); deferrals audited `quota.reconciliation.deferred`; operator replay refuses untyped replies |
| 8 | Activation before every tool call | RV-1 above |
| 9 | Negative tests | Harness `test_phase4a4b.py` (RV-1 incl. cross-replica and check-to-action race; quarantine; 20+ composition refusals; drift); Core `test_cs1_approval_expiry.py`; providers-aws settings, factory/composition, isolation and emulation tests |
| 10 | Deferred-test register | Updated without closing real-provider items (§8) |

The AWS factory currently returns Phase 4A.5 **placeholders** (Protocol-shaped, raising `ProviderNotImplementedError`) that are declared not production-ready; a PRODUCTION `compose_harness` with it is refused and lists every placeholder.

## 3. Remaining limitations (recorded)

**Revocation (RV-1).** Guaranteed: every run start, resume and tool call whose status read starts after the revocation commit is refused. Remaining windows:
1. **Check-to-action:** a revocation committed after the pre-tool status read but before the provider executes does not stop that one call (no other I/O happens in between; tested in `test_check_to_action_window_is_the_documented_residual_race`). With the DynamoDB adapter (Phase 4A.5-1) the window is one strongly consistent `GetItem` round trip plus local verification (`P0_PHASE4A5_1_ACTIVATION.md` §7).
2. **In-flight model call:** a model call that started before the revocation completes; its reply cannot trigger a tool (the next tool call is refused) and the run fails.
3. **Tools that are themselves long-running** keep running after the check; cancellation is the tool provider's concern.

**Clock skew (CS-1).** The 5 s margin protects only while drift stays below it. The drift monitor alarms above 1 s but never refuses work; drift beyond 5 s between a reviewer-side writer and the runtime can still let an approval be honoured up to `drift − 5 s` late (conditional writes bound it to the stored `expires_at`). DynamoDB conditions have no server time, so the margin relies on monitored time sync (Amazon Time Sync). The in-memory fake applies the margin but no skew between parties.

## 4. OR-1 sweeper conditions (for Phase 4A.5-3)

An object is deleted only if **all** hold, evaluated at deletion time:
1. It is older than `PANASA_ORPHAN_MIN_AGE_SECONDS` (≥ 1 h).
2. No **live** checkpoint references it: a strongly consistent read of the run's metadata shows a different current `payload_ref`, or no metadata.
3. No **recoverable** checkpoint references it: the run's metadata is not PAUSED/RUNNING with this ref, and the object is not the payload of the latest sequence of a run that still has metadata; where the table has point-in-time recovery, payloads younger than the PITR window are kept (a restored metadata item must not point at a deleted payload). If any read fails, nothing is deleted.
4. The sweeper never decrypts: it lists keys, reads metadata (no content) and deletes; its role has no `kms:Decrypt`.

Sweeps run at least daily. A payload missing after restore makes resume fail closed (`checkpoint_mismatch`), never run under other data.

## 5. KR-1 retention

Subject keys rotate within 90 days. A superseded version stays usable for `KeyRetentionPolicy.minimum_retention` = max(approval lifetime + resume window, checkpoint lifetime) + safety margin (38 days with defaults) and is deleted only afterwards; a revoked version is unusable immediately and permanently (revocation is durable before local effect; replicas converge through the generation check).

## 6. PC-1 documentation correction

- The workspace instruction file `E:\Generic Agent Creation\CLAUDE.md` (outside every git repository, so not part of the commits) was corrected in F11: the architecture diagram, the image-signing section and the "what this achieves" row no longer claim native ECR/ECS signature enforcement; they describe customer pipeline verification and re-signing, digest-pinned task definitions, preventive IAM/SCP deployment restrictions and a detective signature check.
- `docs/legacy/LEGACY_CLAUDE_FULL_UNMODIFIED.md` is **not** edited (repository rule: the legacy specification is never modified); it therefore still contains the original F11 wording. This document and `P0_PHASE4A4A_RESOLUTIONS.md` §2 take precedence.

## 7. Verification

| Check | Result |
|---|---|
| Runtime Core | 1340 passed |
| Agent Harness | 324 passed |
| panasa-providers-aws | 53 passed (incl. emulation) |
| Engine contract checks / legacy parity | 30 / 106 passed (inside the Core suite) |
| mypy strict, Ruff | clean in all three packages |
| AWS SDK in Core / Harness | none imported or declared (probe + AST + metadata tests) |
| Real cloud adapters | none (placeholders only) |

## 8. Compatibility changes

| # | Change | Impact |
|---|---|---|
| CB-1 | RV-1: a refused activation check before any tool call now fails the run (`policy_blocked`); previously only approval-gated tools were checked and the run continued with a denied tool | Intentional (approved); one A43 test updated |
| CB-2 | Untyped reconciliation reply: contract violation + quarantine (was deferral) | Intentional; one draft.9 test updated |
| CB-3 | HITL expiry 5 s early and monotonic; late decisions ignored (reference fake) | Providers must pass the new kit |
| CB-4 | New Harness module `composition`; `HarnessExecutionLoop` and `start_harness` unchanged in signature | Additive |
| CB-5 | New package `panasa-providers-aws` depends on `boto3==1.43.78` (dev: `moto==5.2.2`); lock pins `charset-normalizer==3.5.0` for offline reproducibility | Approved isolation boundary |

Legacy behaviour: legacy parity (106) unchanged; the 15 legacy audit types unchanged; `/chat` refusal text and budget/rate-limit codes unchanged.

## 9. Open risks

1. Placeholders mean no production deployment is possible yet (by design).
2. Operator authentication/tooling still only a contract (DT-17, DT-44).
3. Revocation and clock-skew windows in §3.
4. Quarantine is per process: other replicas keep reserving against a misbehaving quota provider until they observe their own violation (each fails closed on its first untyped reply).
5. The Harness still does not consume a Context provider (DT-45).
6. Legacy specification snapshot keeps the original F11 wording (§6).

## 10. Readiness for Phase 4A.5-1 (signer/trust anchors + activation records/status)

Ready: composition layer and production refusal; AWS settings incl. trust-anchor file; SDK seam with emulation; Core kits `check_activation_status_reflects_revocation` and `check_activation_status_unknown_is_typed`; Harness RV-1 consumer. Needs confirmation before starting: P4A4-D3 (local verification from anchors), P4A4-D4 (unsigned status items in the first release), the activation table key design (§4.1 of the provider plan), and whether trust anchors are delivered as a file (current) or read from SSM Parameter Store at start-up.
