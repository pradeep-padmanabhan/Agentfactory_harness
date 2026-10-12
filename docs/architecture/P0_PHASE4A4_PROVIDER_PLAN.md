# Phase 4A.4 — Production-provider implementation plan

> Status: **PLAN — for architecture review. Nothing implemented.**
> Baseline: Runtime Core `0.4.5` / `1.0.0-draft.9` and Agent Harness `0.5.0` (accepted 2026-10-12). Branch `p0/phase4a4-provider-plan` from `4678ef6`.
> Supersedes the outline `P0_PRODUCTION_PROVIDER_PLANS.md` (reviewed in §1).
> **Update 2026-10-12 (Phase 4A.4-a):** draft.10 implemented; PC-1, PC-2, approval expiry and clock skew, revocation race boundaries, orphan cleanup and key rotation/retention are resolved in `P0_PHASE4A4A_RESOLUTIONS.md`, which takes precedence over §4.2–§4.6 and §11 here.
> Out of scope: LangGraph and its adapter (P4-D2 conditional on MPL-2.0 legal approval), Factory integration, Phase 5 Model Gateway, any change to the old project.

## 0. Summary of choices

| Topic | Choice (recommendation where open) |
|---|---|
| Provider-neutral interfaces | The Core and Harness Protocols are the interfaces. Each provider adds a **backend capability requirement** (§3) instead of a second abstraction layer |
| Initial deployment target | **AWS, customer account (Enterprise mode)**, region chosen by the customer. The same adapters serve Prototype mode in the Panasa account (R01: mode changes targets only) |
| Packaging | New package `packages/providers-aws` (`panasa-providers-aws`). Runtime Core stays pydantic-only; the Harness stays framework- and cloud-neutral. Only this package may import an AWS SDK |
| AWS SDK | `boto3` wrapped with `asyncio.to_thread` (one well-known dependency, no `aiobotocore`); dependency approval required (P4A4-D1) |
| Consistency backbone | DynamoDB: strongly consistent reads, conditional writes and transactions for every security decision; Secrets Manager only for key material; KMS for signing and envelope keys |
| Factory independence | No provider reads, calls or waits on the Factory. All writers that providers depend on (approval system, reviewers, operators) are customer-side |
| Failure posture | Every security control fails closed; only rate limiting may fail open (R29, R39) |
| Context capability (C9-4) | Advisory only: prepares, ranks and compacts untrusted items; Core `assemble_model_context` stays the only authority over trusted messages (Core draft.10, §6) |

## 1. Review of `P0_PRODUCTION_PROVIDER_PLANS.md`

| # | Finding | Resolution in this plan |
|---|---|---|
| R-1 | §5 states "ECS/ECR admission refuses unsigned images". ECR and ECS have **no native signature admission control** (the same claim appears in CLAUDE.md F11) | §4.2: enforcement by pipeline verification + digest-pinned task definitions + IAM restriction of `ecs:RegisterTaskDefinition` + drift detection. Recorded as conflict PC-1 |
| R-2 | Key ring and cross-replica invalidation were missing | §4.6 |
| R-3 | Quota plan covered the budget only; `rpm`/`rpd` (R70: Redis, fail open) were missing | §4.5 splits rate-limit and budget stores |
| R-4 | Legacy boolean reconciliation was handled as "deferred + alert" | §4.5: production treats it as a contract violation and fails closed (new requirement) |
| R-5 | `UNKNOWN` activation status uses placeholder identity fields | §6 X10-2: typed `UNKNOWN` response |
| R-6 | Status items unsigned; integrity relies on IAM | Kept for the first release (digest binding + single-writer IAM), signing offered as P4A4-D4 |
| R-7 | HITL reviewer path implied a console | §4.4: decision writes come through the customer runtime API / approval tool, never the Factory |
| R-8 | State: payload-before-metadata ordering correct; orphan collection unspecified | §4.3: lifecycle rule + orphan sweep keyed by run prefix |

## 2. Security boundaries and tenancy (all providers)

1. **Account boundary.** All stores, keys and queues live in the customer account. No Panasa principal appears in any key policy, bucket policy, table resource policy or IAM trust policy (F0, R03, R04). Telemetry stays opt-in and sanitised (R16).
2. **Role separation.** Distinct IAM roles, none shared:

| Role | May | May not |
|---|---|---|
| `agent-runtime` (per agent, R21) | read own activation status/record; read key metadata + material; State read/write own `tenant#agent` partition; HITL request/read/claim own reviews; quota reserve/reconcile/release own scope; publish/receive invalidations | write activation status; decide reviews; revoke keys; replay reconciliations; read other partitions |
| `approval-system` (customer) | write activation records/status; `kms:Sign` with the activation key | anything at runtime data level |
| `reviewer-api` (customer runtime API) | write HITL decisions for its tenant | claim resumes; execute tools |
| `operator` (customer IdP-federated) | revoke subject keys; replay reconciliations; read recovery store | read conversation data; change budgets |
| `pipeline` (customer CI/CD) | sign images; register task definitions | runtime data access |

3. **Tenancy isolation.** Every key is prefixed `tenant_id#agent_id`; every adapter re-checks the item's stored `tenant_id`/`agent_id` against the `SecurityContext` after reading (never trusting the key alone). IAM `dynamodb:LeadingKeys` conditions scope per-agent roles to their own partition where the key design allows it (State, HITL, quota, memory); tables keyed differently (activation status) are read-only to the runtime and keyed by the runtime's own pinned identity.
4. **Encryption.** DynamoDB tables and S3 buckets with customer-managed KMS keys; encryption context includes `tenant_id` and `agent_id` where the SDK supports it (S3 SSE-KMS, envelope encryption for key material).
5. **No content in control stores.** Control stores hold ids, digests, counters and states only (R30, R61). Checkpoint payloads (plain JSON enforced by `GuardedPayloadStore`) are the only run content and live in the State payload bucket.
6. **Factory independence.** No provider has a Factory endpoint, credential or dependency. E2E tests run with the Factory unreachable (§8).

## 3. Provider-neutral interface and backend requirements

| Provider | Interface (existing unless marked) | Backend must provide | AWS initial target |
|---|---|---|---|
| Activation status + record source | Core `ActivationStatusProvider`, `ActivationRecordSource` | Linearizable single-item read; single-writer append of signed records | DynamoDB `ConsistentRead`, conditional `PutItem` |
| Signer / verifier | Core `SignatureVerifier`; Harness `AsymmetricSignatureVerifier`, `load_trust_anchors` | Asymmetric signing with non-exportable private key (signing side only) | KMS `ECC_NIST_P256` / `ECDSA_SHA_256` (DER) |
| Image signing | Pipeline contract (no runtime interface) | Signature format verifiable offline | Cosign with `awskms://` key; or AWS Signer/Notation (P4A4-D5) |
| State | Core `StateProvider`, `CheckpointPayloadStore` | Conditional write on a version attribute; read-after-write; TTL; object store with server-side encryption | DynamoDB conditional writes + TTL; S3 SSE-KMS |
| HITL | Core `HITLProvider`; **new** Harness-side `ReviewDecisionWriter` for the reviewer API | Conditional update evaluated against server time or a monotonic condition | DynamoDB conditional updates; SNS for notification ids |
| Quota (budget) | Core `QuotaProvider` (reserve / reconcile → `ReconcileOutcome` / release) | Multi-item transactions with conditions | DynamoDB `TransactWriteItems` |
| Quota (rate limits) | Core `QuotaProvider.check` (rpm/rpd) | Atomic increment with TTL | ElastiCache Redis (fail open, R29) |
| Reconciliation recovery | Harness `ReconciliationRecovery`; **new** `RecoveryStore` (list / mark-replayed) for operator tooling | Durable idempotent put keyed by reservation id | DynamoDB table |
| Alerts | Harness `RecoveryAlerts`, `InvalidationAlerts` | At-least-once delivery | CloudWatch metric + alarm, SNS topic |
| Key ring | Harness `SubjectKeySecretStore` (`generation` / `load` / `revoke`), `SecretStoreKeyRing` | Strongly consistent monotonic generation; immutable versioned material | DynamoDB metadata + generation; Secrets Manager (one immutable secret per version) |
| Invalidation | Harness `KeyInvalidationPublisher` + `KeyInvalidationListener` | Best-effort fan-out (correctness from generation reads) | SNS → per-service SQS, or none (P4A4-D6) |

Any other cloud qualifies if it meets the "backend must provide" column and passes the kits (§7).

## 4. Provider plans

### 4.1 Customer activation-status provider (D9-6)

- **Data model.** Table `panasa-activations` (customer-owned, written only by the approval system). Item key `tenant_id#agent_id` + `version`. Attributes: `signed_record` (the `SignedActivationRecord` JSON), `activation_digest`, `definition_hash`, `environment`, `state` (`ACTIVE`/`REVOKED`), `updated_at`, `updated_by_ref`. One item serves both `ActivationRecordSource.load` and `ActivationStatusProvider.status`.
- **Writer protocol.** Activate: conditional put (`attribute_not_exists` or same digest) with `state=ACTIVE`. Revoke: conditional update `state=REVOKED` where `activation_digest = :d` — never delete (the digest must stay answerable). Re-activation of a revoked digest is refused; a new approval produces a new record and digest.
- **Reads.** `GetItem` with `ConsistentRead=true`, timeout 2 s, no cross-request cache (strong consistency, A43-1). Missing item → typed `UNKNOWN(not_found)` (draft.10 X10-2; until then the draft.9 placeholder form). SDK error → raise → Harness refuses (`activation_status_unavailable`).
- **Rotation.** Not applicable to status; signing-key rotation in §4.2.
- **Failure.** Unavailable store blocks new runs, resumes and sensitive actions (accepted availability trade-off; documented SLO dependency).
- **Kits / tests.** `check_activation_status_reflects_revocation`; `check_activation_status` mismatch/expired cases with real items; multi-replica revocation (DT-39); a new kit `check_activation_status_unknown_is_typed` after X10-2.

### 4.2 Customer signer/verifier and image signing

- **Activation signing (customer approval system).** KMS asymmetric key `ECC_NIST_P256`, `SIGN_VERIFY`, signs `canonical_activation_payload(record)` with `ECDSA_SHA_256` (`MessageType=RAW`); the DER output matches `SignatureAlgorithm.ECDSA_P256_SHA256`. Ed25519 only where the customer's KMS/HSM offers it. Key policy: `kms:Sign` for `approval-system` only; `kms:GetPublicKey` for the pipeline that renders trust anchors.
- **Verification (runtime).** Trust-anchor document (`load_trust_anchors` JSON) delivered as deployment configuration (SSM Parameter or Secrets Manager, read at start-up only); local PyCA verification — no KMS call at runtime (P4A4-D3 recommends local).
- **Key rotation.** (1) create new KMS key, (2) add its anchor to the document and redeploy, (3) sign new activations with it, (4) re-sign or revoke every ACTIVE record of the old key, (5) remove the old anchor. The runtime refuses records whose key id is not in the anchors (existing behaviour). Disabling the old KMS key never affects running replicas (verification is local).
- **Image signing.** Panasa signs release images (Cosign). Customer pipeline: verify Panasa signature → mirror to customer ECR (immutable tags) → re-sign with customer KMS key → register the ECS task definition **by digest**. Enforcement without native admission control: only the `pipeline` role may call `ecs:RegisterTaskDefinition`/`UpdateService`; an AWS Config rule / scheduled job flags task definitions whose image digest lacks a valid customer signature (alarm, optional auto-stop). (Conflict PC-1 with F11 wording.)
- **Kits / tests.** Signature compatibility tests with real KMS DER signatures; tamper tests; untrusted key id; rotation overlap test; DT-24.

### 4.3 Durable State provider (atomic compare-and-set)

- **Metadata.** Table `panasa-run-state`, key `tenant_id#agent_id` + `run_id`; attributes = `Checkpoint` fields + `expires_at` (TTL = `created_at` + `KeyRetentionPolicy.max_checkpoint_lifetime`, DT-32).
- **CAS.** Create: `PutItem` with `attribute_not_exists(run_id)` and `sequence = 0`. Update: `PutItem` with `sequence = :expected` and new sequence `expected + 1`. `ConditionalCheckFailedException` → `CheckpointConflictError` (stores nothing). Reads `ConsistentRead=true`; a stored `tenant_id`/`agent_id` mismatch → not found.
- **Payloads.** S3 bucket `panasa-run-payloads-<account>`, key `tenant/agent/run/sequence`, SSE-KMS with encryption context `{tenant_id, agent_id}`, written **before** the metadata CAS; a lost race leaves an orphan removed by a lifecycle rule on prefixes whose run metadata is gone (sweep job) and by the TTL horizon.
- **Failure.** Store errors → `DependencyUnavailableError`; the engine does not advance; no partial resume. Throttling retried with jitter inside a bounded budget (3 attempts) only for reads and for creates whose outcome is unknown, re-read to resolve.
- **Kits / tests.** `check_state_cross_tenant_refused`, `check_state_compare_and_set`, engine kit (16 checks) over the real store, concurrent-resume race across two processes (DT-12, DT-18), lifetime test (DT-32).

### 4.4 HITL provider (single-use approvals, expiry)

- **Data model.** Table `panasa-reviews`, key `tenant_id#agent_id` + `review_id`; attributes: `run_id`, `kind`, `tool_call_digest`, `status`, `requested_at`, `expires_at`, `decided_at`, `decided_by_ref`, `claimed_at`.
- **Request.** `PutItem` (`attribute_not_exists`) with `expires_at = requested_at + min(definition timeout, retention policy)` (DT-32). SNS notification carries `review_id`, tenant/agent ids only.
- **Decide (reviewer API, customer side).** Conditional update `status = PENDING AND expires_at > :now` → `APPROVED`/`REJECTED`; self-approval prohibited by default (P4A4-D7). Decision writes never come from the agent runtime role.
- **Read.** `ConsistentRead`; `PENDING` with `expires_at <= now` is returned as `TIMED_OUT` (evaluated on read, contract text). Unknown → `LookupError`; other tenant/agent → refused.
- **Claim.** Conditional update `attribute_not_exists(claimed_at) AND ((status = APPROVED AND expires_at > :now) OR status = REJECTED OR (status = PENDING AND expires_at <= :now))` → exactly one winner; later calls `False`. An expired pending review or unclaimed approval reads `TIMED_OUT` and is claimable only to resume as `TIMED_OUT` (the tool is denied); it is never claimed as an approval (I-5; details and skew budget in `P0_PHASE4A4A_RESOLUTIONS.md` §4).
- **Clock.** `:now` from the runtime's clock with a skew budget; decision tie-breaks evaluated in the condition, so two replicas with skewed clocks cannot both win (P4A4-D8 on server time).
- **Kits / tests.** HITL kits (single-use, concurrent, unknown, cross-tenant, tool-call binding) on the real table (DT-05); new kit `check_hitl_expired_approval_never_claimable`; DT-03/DT-04 end to end.

### 4.5 Quota and reconciliation recovery stores

- **Budget store.** Table `panasa-budgets`: item `tenant#agent#YYYY-MM` (UTC month, P4A4-D9) with `spent_usd`, `held_usd`, `overrun_usd`, `unpriced_calls`, token counters; reservation items `tenant#agent#reservation_id` with `amount`, `state` (`HELD`/`RECONCILED`/`RELEASED`), and the stored `ReconcileOutcome`.
  - `reserve`: one transaction — put reservation (`attribute_not_exists`) + update month (`spent + held + :amount <= :budget`). A repeat returns the stored decision (idempotent).
  - `reconcile`: transaction — reservation `state = HELD` → `RECONCILED` with the outcome; month `held -= amount`, `spent += cost` (full cost, D9-7), `overrun += max(0, cost − amount)`. A repeat returns the stored outcome with `applied=False`. Unknown id → `LookupError`.
  - `release`: reservation `HELD` → `RELEASED`, `held -= amount`; no-op otherwise.
  - Errors: `reserve` raises/refuses (fail closed); `reconcile` errors trigger the Harness retry → recovery path.
- **Typed reconciliation (new requirement).** Production quota providers must return `ReconcileOutcome`. Plan: (a) Core kit `check_reconcile_returns_outcome` (draft.10 X10-3) gates the provider's `production_ready` flag; (b) Harness: in PRODUCTION a non-`ReconcileOutcome` reply is a **contract violation**, not a deferral — the hold is kept, the usage recorded for replay, alert `quota_contract_violation`, and the loop refuses further reservations for that provider until restart (fail closed). Outside production the current deferred path stays.
- **Rate limits.** `check` uses Redis atomic `INCR` with TTL per `rpm`/`rpd` window; Redis errors → `ALLOWED` + `failed_open` (only permitted fail-open, R29/R39); budget part of `check` reads the month item consistently and fails closed.
- **Recovery store.** Table `panasa-reconciliation-pending`, key `tenant#agent` + `reservation_id` (idempotent put); fields = `PendingReconciliation` (ids, counters, usage) + `recorded_at`, `replayed_at`. Alarm on oldest unreplayed age.
- **Operator replay.** A customer operator CLI (in `providers-aws`, not the runtime API) authenticates via the customer IdP, obtains an operator `SecurityContext` for exactly the entry's tenant/agent (draft.10 X10-5), calls `replay_reconciliation`, marks `replayed_at`, writes audit `quota.reconciliation.replayed` (X10-4). Optional automatic replayer (P4A4-D10).
- **Kits / tests.** `check_budget_never_fails_open`, `check_budget_reservations_atomic`, `check_reservation_and_reconcile_idempotent`, `check_release_frees_the_hold`, `check_reconcile_counts_overrun_in_full`, new `check_reconcile_returns_outcome`; concurrency across replicas (DT-11, DT-38, DT-40, DT-42, DT-44).

### 4.6 Secret-store key ring and cross-replica invalidation

- **Metadata (strongly consistent).** Table `panasa-subject-keys`: item `ring` with `generation` (monotonic counter) and `current_version`; one item per version with `state`, `created_at`, `superseded_at`, `revoked_at`, `secret_arn`.
- **Material.** One Secrets Manager secret per version (never updated after creation, ≥ 32 random bytes, customer KMS key). Material is read only after the metadata says the version is held; `generation()` reads only the DynamoDB item (cheap, consistent), satisfying the `SubjectKeySecretStore` contract without relying on Secrets Manager consistency.
- **Rotation.** Operator/rotation job: create secret for `v+1` → transaction (put version item, set `current_version`, mark `v` superseded, `generation += 1`) → publish `KeyInvalidation(kind="rotated")`. Retention of superseded versions = `KeyRetentionPolicy.minimum_retention` (G4); a scheduled job deletes secrets only after expiry.
- **Revocation.** `revoke_subject_key_version` path (existing Harness): durable `revoke` (transaction: version `revoked_at`, `generation += 1`) **first**, then local effect, guaranteed audit, then invalidation publish. Revoking the current version requires a prior rotation (existing rule).
- **Invalidation.** Correctness comes from `ensure_authoritative` reading `generation` before every new run and from the fresh check on every resume (C4A-1). Messaging only shortens the window for in-flight cache use: SNS topic → one SQS queue per service, long-polled by a listener task calling `KeyInvalidationListener.handle` (P4A4-D6: messaging optional in the first release).
- **Failure.** Metadata unreadable → no new runs or resumes (`SubjectKeyStoreError`); cached snapshot never serves past its TTL (≤ 5 min, existing).
- **Kits / tests.** `testing.key_ring_kit.run_key_ring_kit` on the real store (DT-30); revocation on replica A blocks resume on replica B immediately (DT-33); invalidation dedupe/out-of-order; secret deletion only after retention.

## 5. Consistency, rotation and failure — matrix

| Provider | Consistency guarantee | Rotation | Store unavailable |
|---|---|---|---|
| Activation status | Linearizable read per item | Signing-key rotation via anchors (§4.2) | New runs/resumes/sensitive actions refused |
| Signer/verifier | Offline verification | Anchor overlap, re-sign, remove | Start-up refused if anchors unreadable |
| State | CAS on `sequence`, consistent reads | KMS key rotation automatic | Run does not advance; resume refused |
| HITL | Conditional claim, consistent reads | — | No approval assumed; claim not consumed |
| Budget | Transactional reserve/reconcile | — | Reserve refused (closed); reconcile → recovery |
| Rate limit | Atomic INCR | — | Fail open (only exception) |
| Recovery store | Idempotent put | — | Alert `quota_reconciliation_failed`, hold kept |
| Key ring | Consistent `generation`; immutable material | Versioned rotation + retention | No new runs/resumes |
| Invalidation | Best effort | — | No effect on correctness |

## 6. Runtime Core contract changes required before implementation (draft.10)

Detail: `proposals/CORE_DRAFT10_PROPOSAL.md`.

| ID | Change | Needed by |
|---|---|---|
| X10-1 | Context capability advisory (C9-4): replace `ContextProvider.build_context -> ModelContext` with `prepare_context(ContextRequest) -> PreparedContext` (untrusted items only, ranked; compaction merges items of one trust class only and cites every source). Core `assemble_model_context` stays authoritative | DT-45; any Context provider |
| X10-2 | Typed `UNKNOWN` activation status: `ActivationStatus` as a discriminated union (`KnownActivationStatus` with identity + digest; `UnknownActivationStatus` with requested identity and `reason: not_found`) | §4.1 |
| X10-3 | Kits: `check_reconcile_returns_outcome`, `check_hitl_expired_approval_never_claimable`, `check_state_concurrent_create_single_winner`, `check_activation_status_unknown_is_typed` | §4.3–4.5 |
| X10-4 | Audit types: `quota.reconciliation.replayed`, `quota.reconciliation.deferred`, `quota.contract_violation`, `subject_key.rotated` | §4.5, §4.6 |
| X10-5 | `PrincipalType.OPERATOR` with explicit scopes (`quota:reconcile`, `subject_key:revoke`); `SecurityContext.issue` only through an operator authenticator; operator contexts refused by the agent-run path | §4.5, §4.6 |

No change to activation signing, checkpoint binding, guardrail, RAG, reservation or legacy parity semantics. Versioning proposal: Core `0.4.6` / `1.0.0-draft.10`.

Harness changes (not Core contracts), implemented with the providers: production refusal of untyped reconciliation (§4.5); `RecoveryStore` and `ReviewDecisionWriter` Protocols; a composition root `agent_harness.compose` that wires providers from deployment configuration only.

## 7. Provider → kit → deferred-test mapping

| Provider | Core / Harness kits | Deferred tests closed (when run against the real store in CI) |
|---|---|---|
| Activation status + records | `check_activation_status_reflects_revocation`, `check_activation_status_unknown_is_typed` (X10-3) | DT-39, DT-26 (with composition root) |
| Signer / image signing | signature compatibility + tamper suite (new, in `providers-aws`) | DT-24 |
| State | `check_state_cross_tenant_refused`, `check_state_compare_and_set`, `check_state_concurrent_create_single_winner`, engine kit | DT-12, DT-18, DT-32 (State part) |
| HITL | five HITL kits + `check_hitl_expired_approval_never_claimable` | DT-05, DT-03, DT-04, DT-32 (HITL part) |
| Quota + recovery | five quota kits + `check_reconcile_returns_outcome`; recovery/replay suite | DT-11, DT-38, DT-40, DT-44; DT-42 needs Phase 5 pricing |
| Key ring + invalidation | `run_key_ring_kit`; invalidation suite | DT-30, DT-33 |
| Context (advisory) | new X10-1 kit | DT-45 |
| Not closed by this phase | — | DT-01/02/43 (Phase 5), DT-29/31 adapter path (P4-D2), DT-27 (Factory), DT-13/16/17 (runtime API) |

## 8. Test environments

| Level | Environment | Purpose | Notes |
|---|---|---|---|
| L0 unit | In-memory fakes (existing) | Contract logic | Unchanged |
| L1 adapter-local | `moto` in-process (preferred, no daemon) and/or DynamoDB Local + LocalStack via docker-compose | Run every kit against the adapters on a developer machine/CI without AWS | DynamoDB Local/moto do not prove production consistency; L2 is mandatory |
| L2 cloud integration | Dedicated customer-like AWS test account; ephemeral stack per CI run (Terraform), destroyed after | Kits against real DynamoDB/KMS/Secrets Manager/S3/SNS/SQS/Redis; multi-process concurrency and multi-replica revocation | Run on merge to the provider branch and nightly; no customer data |
| L3 end to end | Staging account with bootstrap stage0/stage1, runtime image composed with `start_harness` + real providers, deterministic model double behind `ModelGateway` (Phase 5 gateway not required) | Full scenarios: activation/revocation, HITL pause/approve/expire/resume, CAS races across 2+ ECS tasks, budget exhaustion and overrun, key rotation and revocation, image-signature drift alarm | Factory endpoints blocked by security group to prove independence; legacy parity suite re-run |
| L4 fault injection | L2/L3 with throttling, IAM denial, endpoint blackholing (VPC endpoint policy toggles) | Fail-closed behaviour per §5 | Rate-limit fail-open verified as the only open path |

## 9. Implementation sequence (each step separately reviewed)

| Step | Content | Exit criteria |
|---|---|---|
| 4A.4-a | Decisions P4A4-D1..D10; Core draft.10 (X10-1..X10-5) with kits and fakes | Core suite, engine kit, legacy parity green |
| 4A.4-b | `providers-aws` scaffold, boto3 dependency, L1 environment, Harness composition root + new Protocols, production refusal of untyped reconciliation | Import-boundary tests (only this package imports boto3) |
| 4A.5-1 | Signer/trust-anchor delivery + activation records/status | Kits on L1 and L2; DT-39 |
| 4A.5-2 | Key ring + invalidation | `run_key_ring_kit` L2; DT-30, DT-33 |
| 4A.5-3 | State | State kits + engine kit L2; DT-12 |
| 4A.5-4 | HITL + reviewer API writer | HITL kits L2; DT-05 |
| 4A.5-5 | Quota, rate limits, recovery store, operator CLI | Quota kits L2; DT-11, DT-38, DT-40, DT-44 |
| 4A.5-6 | Image-signing pipeline templates and drift rule | DT-24 tamper suite |
| 4A.5-7 | L3 end-to-end and L4 fault injection | All mapped DTs linked; review |

## 10. Open decisions

| ID | Question | Recommendation |
|---|---|---|
| P4A4-D1 | AWS SDK dependency for `providers-aws` | `boto3` + `asyncio.to_thread`; no `aiobotocore` |
| P4A4-D2 | Initial target | AWS customer account (Enterprise); same adapters in Prototype |
| P4A4-D3 | Activation verification | Local PyCA verification from anchors (no runtime KMS dependency) |
| P4A4-D4 | Sign activation-status items | Not in the first release (digest binding + single-writer IAM); revisit with X10-2 |
| P4A4-D5 | Image signing tool | Cosign with customer KMS key (matches F11); AWS Signer/Notation as alternative |
| P4A4-D6 | Invalidation messaging in the first release | Optional; correctness from generation reads. SNS→SQS when enabled |
| P4A4-D7 | Reviewer self-approval | Prohibited by default; customer may allow per tenant |
| P4A4-D8 | Expiry time source | Runtime clock with skew budget in conditions; evaluate server-side time options per backend |
| P4A4-D9 | Budget period | UTC calendar month; holds carried into the new month until reconciled |
| P4A4-D10 | Automatic reconciliation replayer | Operator-only first; automatic replayer later |
| P4A4-D11 | Key material store | Secrets Manager (one immutable secret per version) + DynamoDB metadata |

## 11. Conflicts recorded

| ID | Conflict | Recommendation |
|---|---|---|
| PC-1 | CLAUDE.md F11 says the ECR policy enforces signatures before pull; ECR/ECS have no such native control | **RESOLVED** — `P0_PHASE4A4A_RESOLUTIONS.md` §2 |
| PC-2 | CLAUDE.md §32.2/R70 place rate counters in Redis; draft.8/9 `QuotaProvider` combines rate limits and budget in one provider | **RESOLVED** — Redis for rate limits, DynamoDB authoritative for money (`P0_PHASE4A4A_RESOLUTIONS.md` §3) |
