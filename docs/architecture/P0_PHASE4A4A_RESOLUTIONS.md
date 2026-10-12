# Phase 4A.4-a — Core draft.10 and architecture resolutions

> Status: **IMPLEMENTED 2026-10-12 — awaiting architecture review.**
> Branch `p0/core-draft10` from `2b34637`. Runtime Core `0.4.6` / `1.0.0-draft.10`; Agent Harness `0.5.1`.
> No AWS adapters, LangGraph, Factory integration or Model Gateway. Old project untouched. Nothing pushed or merged.
> This document is authoritative where it differs from `P0_PHASE4A4_PROVIDER_PLAN.md` (§4.2, §4.3, §4.4, §4.5, §4.6, §11).

## 1. Draft.10 implementation (code commit `8afc940`)

| ID | Implementation | Negative tests |
|---|---|---|
| X10-1 | `ContextProvider.prepare_context(ContextRequest) -> PreparedContext`; `PreparedItem` accepts memory / retrieved / plan trust only, ≥ 1 unique cited source; `validate_prepared_context` refuses invented sources, sources of another trust class (relabelling / cross-class compaction), oversize results and any non-`PreparedContext` answer (e.g. a `ModelContext`); `prepared_segments` → Core `assemble_model_context` (system prompt always the caller's). `build_context` removed | injecting, relabelling, oversized, user-turn and trusted-context-building providers; a draft.9 provider no longer satisfies the Protocol |
| X10-2 | `KnownActivationStatus` (ACTIVE / REVOKED; `UNKNOWN` refused) ∪ `UnknownActivationStatus` (`reason: not_found`), discriminated by `kind`; errors stay exceptions (`activation_status_unavailable`); untyped answers refused as unavailable; unknown for another identity → `activation_status_mismatch` + `activation_status_unknown` | draft.9 placeholder refused; `None`/dict/bool/str answers; wrong-version unknown; ACTIVE for an unknown version |
| X10-3 | Kits `check_reconcile_returns_outcome`, `check_hitl_expired_approval_never_claimable`, `check_state_concurrent_create_single_winner`, `check_activation_status_unknown_is_typed`, `check_context_provider_is_advisory`; in-memory HITL fake evaluates expiry on read and freezes the claimed decision | bool and dict reconcile replies; HITL without expiry; racy State create |
| X10-4 | Audit types `subject_key.rotated`, `quota.reconciliation.deferred`, `quota.reconciliation.replayed`, `quota.contract_violation`; legacy-parity allow-list updated (15 legacy types unchanged) | parity test |
| X10-5 | `PrincipalType.OPERATOR` + `OperatorScope` (`quota:reconcile`, `subject_key:revoke`): operator contexts need operator scopes only and no subject; other principals cannot hold operator scopes; `require_operator_scope` (exact tenant/agent); `ensure_agent_run_principal` in Core `StepContext` and at Harness `start`/`resume` entry (before any checkpoint read or approval claim); memory scope refuses operators; Harness `replay_reconciliation` requires `quota:reconcile` | operator start, resume (claim not consumed), replay by API key / JWT / wrong scope / wrong agent |

Verification: Runtime Core **1332 passed** (+50), Agent Harness **285 passed** (+8), engine kit and legacy parity included, mypy strict and Ruff clean in both packages.

## 2. PC-1 — image-signing enforcement on ECS/ECR (corrected)

**Correction.** Neither ECR nor ECS verifies image signatures: ECR has no signature check on push or pull and ECS has no admission control at task launch. The ECR "policy" in CLAUDE.md F11 cannot enforce signatures; F11 is kept as **intent**, implemented as follows (CLAUDE.md itself is not edited here; this document supersedes its enforcement wording for this repository).

| Layer | Control | Type |
|---|---|---|
| Pipeline | Verify the Panasa Cosign signature (and SBOM attestation) of the release digest; refuse on failure | preventive |
| Pipeline | Mirror to customer ECR (immutable tags), re-sign the **digest** with the customer KMS key | preventive |
| Deployment | Task definitions reference `repository@sha256:<digest>` only; tags are never deployed | preventive |
| IAM / SCP | Only the `pipeline` role may `ecr:PutImage`, `ecs:RegisterTaskDefinition`, `ecs:CreateService`, `ecs:UpdateService` | preventive |
| Detective | Scheduled verifier lists running task digests and verifies the customer signature; unsigned or unknown digest → alarm and (optional) scale the service to zero | detective |
| Runtime | No self-verification of the image from inside the container (meaningless: a tampered image controls the check); license validation (F11) is separate | — |

Residual risk: an administrator with the pipeline role's rights can bypass the preventive layers; detection latency equals the verifier schedule (recommend ≤ 15 min).

## 3. PC-2 — rate limits and monetary budgets

- **Rate limits (`rpm`, `rpd`)** live in Redis only: atomic `INCR` with TTL per window. A Redis error returns `ALLOWED` with `failed_open=true` and reason `rate_limit_unavailable` — the only fail-open control (R29, R39, R70).
- **Monetary budgets** are authoritative in DynamoDB only: reserve / reconcile / release transactions, full actual cost and overruns recorded, fail closed. Redis never holds or caches money.
- One Core `QuotaProvider` facade; the AWS adapter composes both stores. `check()` evaluates rate limits in Redis and the budget with a consistent DynamoDB read; a budget read error refuses.
- A Redis loss resets counters: at most one window may exceed the configured rate; budgets are unaffected.

## 4. Approval expiry and clock skew

1. `expires_at = requested_at + min(definition timeout, KeyRetentionPolicy.max_approval_lifetime)` is fixed at request time and immutable.
2. Comparisons use the runtime's clock (Amazon Time Sync / NTP, drift monitored with an alarm above 1 s) with a **skew budget `S` (default 5 s)** applied conservatively: approvals expire **early**, never late. Effective expiry everywhere is `expires_at − S`.
3. Every time comparison is part of the store's conditional write (`expires_at > :now_plus_S`), so concurrent replicas decide against the stored value atomically; single use is guaranteed by the `claimed_at` condition independently of clocks.
4. Reviewer decisions are accepted only while `now + S < expires_at`.
5. A pending review, or an unclaimed approval, past effective expiry reads `TIMED_OUT`; a resume claim then carries `TIMED_OUT`, the tool is denied and `human.approval.timeout` is audited. A claimed decision is frozen and never revived by later reads (kit `check_hitl_expired_approval_never_claimable`; in-memory fake).
6. The approved tool runs inside the same resume, right after the claim and an activation-status check; no further expiry check is made after a successful claim (the claim is the authoritative moment).
7. Server-side time (e.g. a store-provided timestamp) is preferred where a backend offers it in conditions (P4A4-D8); DynamoDB does not, hence the skew budget.

## 5. Activation revocation race boundaries

- **Linearisation point:** the conditional update that sets `REVOKED` (commit time `T_r`). Revocation never deletes the item; re-activation needs a new approval, hence a new digest, so a stale ACTIVE answer for an old digest is never accepted.
- **Guaranteed:** every status read that starts after `T_r` returns `REVOKED` (strongly consistent, single region). Therefore every **new run, every resume and every approval-gated tool action** whose check starts after `T_r` is refused and audited.
- **Not guaranteed (bounded windows):**

| Window | Bound |
|---|---|
| A run that passed its start check before `T_r` continues its model calls and LOW/MEDIUM tool calls | Until its next check point (a pause for approval, a resume, or an approval-gated tool) or the end of the run; bounded by `ExecutionSettings` iteration and time limits |
| An approval-gated tool whose status check completed before `T_r` | The interval between the status read and the tool invocation (no other I/O in between; target < 1 s) |
| A model reply already in flight | Returned to the caller |

- **RV-1 APPROVED and implemented in Phase 4A.4-b** (status read before every tool call; see `P0_PHASE4A4B_SKELETON.md` §3 for the remaining windows). Original option text: a status check before every model call and every tool call (one strongly consistent read each), or before every tool call only. Recommendation: before every tool call in Phase 4A.4-b (tools have side effects; model calls do not).
- Multi-region replication (e.g. DynamoDB global tables) is eventually consistent and is **forbidden** for the status table.

## 6. Orphaned S3 checkpoint cleanup

Sources of unreferenced payloads: a writer that lost the compare-and-set; a crash between payload write and metadata write; payloads of superseded sequences; runs whose metadata expired.

1. **Unique keys.** `tenant/agent/run/<sequence>-<uuid>`: a losing writer never overwrites the winner's payload. Only the metadata's current `payload_ref` is live.
2. **Writer clean-up (best effort).** After a successful CAS, delete the previous sequence's payload; after a lost CAS, delete the writer's own payload. A writer abandons a save attempt that has not completed its CAS within `G/2`.
3. **Sweeper (daily).** For each run prefix, read the metadata consistently; delete objects that are not the current `payload_ref` **and** are older than the grace period `G` (default 1 h ≫ write latency); delete whole prefixes whose metadata no longer exists and whose newest object is older than `G`. The referenced payload is never deleted.
4. **Lifecycle backstop.** Bucket lifecycle expires every object after `max_checkpoint_lifetime + safety_margin`, matching the metadata TTL; if versioning is enabled, non-current versions expire after 1 day.
5. **Permissions.** The sweeper role may list and delete in the payload bucket and read the metadata table; it has no `kms:Decrypt` (deletion needs no content). No Object Lock on payloads (they must be erasable).
6. **Tests.** Lost-race, crash-before-CAS and expired-run cases at L1/L2; the sweeper must never delete a referenced payload under a concurrent save.

## 7. Key rotation and retention requirements

| Key | Rotation | Retention / removal | Evidence |
|---|---|---|---|
| Subject-binding keys (HMAC, Secrets Manager material + DynamoDB metadata) | Scheduled at most every 90 days (default) and on suspected compromise; new version current in one transaction with `generation += 1` | Superseded versions held for `KeyRetentionPolicy.minimum_retention` (= max(approval lifetime + resume window, checkpoint lifetime) + safety margin; **38 days with defaults**); deleted only after that. A revoked version is unusable immediately; its material may be deleted after revocation is recorded | `subject_key.rotated`, `subject_key.revoked` (ids, versions, generation only) |
| Activation signing key (KMS asymmetric) | KMS has no automatic rotation for asymmetric keys: manual rotation at least yearly and on compromise — new key → anchor added and deployed → new activations signed → old-key ACTIVE records re-signed or revoked → old anchor removed → old key disabled → scheduled deletion (≥ 30-day waiting period) | Old anchor kept until no ACTIVE record references its key id | Approval-system audit + deployment record of anchor changes |
| Image signing key (customer KMS) | Same manual procedure | Old public key kept in the verifier until every running digest is re-signed | Pipeline logs |
| Symmetric CMKs (DynamoDB, S3, Secrets Manager, envelope keys) | KMS automatic annual rotation enabled | KMS keeps prior key material for decryption | CloudTrail |

Rules: rotation never shortens retention below `minimum_retention`; a rotation or revocation is durable before it takes local effect (existing Harness order); replicas converge through the generation check before the next run (no reliance on invalidation messages).

## 8. Compatibility changes

| # | Change | Impact |
|---|---|---|
| CB-1 | `ContextProvider.build_context` removed; `prepare_context` required | Only test stubs implemented it; any draft.9 Context provider must be rewritten (it no longer satisfies the Protocol) |
| CB-2 | `ActivationStatus` is now a union type alias, not a class | Providers construct `KnownActivationStatus` / `UnknownActivationStatus`; validation via `ACTIVATION_STATUS_ADAPTER` |
| CB-3 | `check_activation_status` returns `KnownActivationStatus` | Callers that read `.state` keep working |
| CB-4 | New `PrincipalType.OPERATOR`; operator scopes refused for other principals | Exhaustive matches over `PrincipalType` must handle it; existing contexts unaffected (no prior use of these scope names) |
| CB-5 | Harness `replay_reconciliation` requires an operator context | Operator tooling must authenticate as OPERATOR with `quota:reconcile` |
| CB-6 | `InMemoryHITLProvider(clock=...)` evaluates expiry; approvals past `expires_at` read `TIMED_OUT` | Test-only behaviour now matches the contract text |
| CB-7 | Draft contracts match exactly: providers declaring draft.9 are refused by the registry | All providers must declare `1.0.0-draft.10` |

No change to activation signing, checkpoint binding, guardrail, RAG or reservation semantics, definition hashes, legacy `AGENT_CONFIG_HASH` or the 15 legacy audit types.

## 9. Remaining risks

1. **Untyped reconciliation in production** is caught by the new kit (CI gate) but the Harness still treats an untyped reply as "deferred + alert"; production fail-closed handling and the `quota.*` audit events are Phase 4A.4-b.
2. **Harness does not yet call the Context capability**; Core assembly is the only path (safe, but ranking/compaction by a provider is unused).
3. **Operator authentication** exists only as a contract: no operator authenticator or tooling yet; `SecurityContext.issue` remains callable by any code in the process (DT-17).
4. **Revocation windows** in §5 remain until RV-1 is decided.
5. **Clock skew** handling depends on monitored time sync; the in-memory fake has no skew budget.
6. **Image-signature enforcement** is preventive by IAM and detective by schedule; a privileged insider can bypass until detection.
7. Deferred tests close only with the real adapters (unchanged mapping in the plan §7).

## 10. Decisions requested

| ID | Question | Recommendation |
|---|---|---|
| RV-1 | Tighten revocation windows | Activation-status check before every tool call (4A.4-b) |
| CS-1 | Skew budget `S` | 5 s, with a drift alarm at 1 s |
| OR-1 | Orphan grace period `G` and sweep cadence | 1 h, daily |
| KR-1 | Subject-key rotation cadence | ≤ 90 days |
