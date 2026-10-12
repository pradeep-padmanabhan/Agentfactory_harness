# Production provider implementation plans (Phase 4A.3 review, Task 3)

> Status: **SUPERSEDED 2026-10-12 by `P0_PHASE4A4_PROVIDER_PLAN.md`** (review findings in its §1). Kept for history.
> Original status: PLAN — for architecture review. No adapter implemented. Cloud-specific adapters need a separate review before implementation (Phase 4A.3 review restriction).
> Contracts: Runtime Core `0.4.5` / `1.0.0-draft.9`; Agent Harness `0.5.0`.
> Every provider below runs **in the customer account**, holds no Panasa credentials, sends nothing to Panasa (F0, R03, R04, R15) and is wired by the runtime image's composition root.

Each plan lists: the Core contract it implements, the guarantees it must give, a reference storage design (described provider-neutrally, with the AWS mapping as the expected first target), failure behaviour, the conformance tests that close the related deferred items, and the open decisions.

## 1. Customer activation-status provider (D9-6)

| Item | Plan |
|---|---|
| Contract | `panasa_runtime_core.config.ActivationStatusProvider.status(identity, version) -> ActivationStatus`; Harness `HarnessDependencies.activation_status` (required in production) |
| Guarantees | Strongly consistent: a read reflects every revocation committed before it, on every replica. Answers about one exact activation: tenant, agent, version, definition hash, environment and `activation_digest` (SHA-256 of the canonical signed record). Unknown identity → `UNKNOWN`, never `ACTIVE` |
| Writer | The customer's approval system only (the same system that signs activation records). Activating writes the signed record **and** an `ACTIVE` status for its digest in one transaction; revoking flips the status to `REVOKED` (never deletes, so the digest stays answerable) |
| Storage (reference) | One item per `(tenant_id, agent_id, version)`: `activation_digest`, `definition_hash`, `environment`, `state`, `updated_at`, `updated_by_ref`. AWS mapping: DynamoDB table in the customer account, `GetItem` with `ConsistentRead=true`; runtime role has `dynamodb:GetItem` on that table only |
| Integrity | The status item is not signed in this plan. Its integrity rests on IAM (only the approval system can write) plus the digest binding (a forged `ACTIVE` for another record does not match). Option for review: sign the status item with the activation key so the runtime verifies it like the record |
| Failure | Timeout / throttling / access denied → raise → Harness refuses (`activation_status_unavailable`, audited). No caching across requests (a cache would break strong consistency); per-read timeout ≤ 2 s |
| Tests to close | Core kit `check_activation_status_reflects_revocation` against the real store; multi-replica revocation test (DT-39); `check_activation_status` mismatch cases with real records |
| Open decisions | AP-1 sign status items (yes/no); AP-2 read timeout and retry budget; AP-3 whether revocation also notifies running replicas (not required for correctness: every run, resume and sensitive action reads status) |

## 2. Durable State provider with atomic compare-and-set

| Item | Plan |
|---|---|
| Contract | `StateProvider.save(checkpoint, expected_sequence)` / `load(run_id, security_context)`; payloads via `CheckpointPayloadStore` behind the Harness `GuardedPayloadStore` |
| Guarantees | Compare-and-set on `sequence` (I-4): a save with a stale `expected_sequence` raises `CheckpointConflictError`; a first save (`None`) succeeds only if no checkpoint exists. Tenant + agent scoping on every read (cross-tenant → not found). Checkpoint metadata keeps `definition_hash` (draft.7). TTL bounded by `KeyRetentionPolicy.max_checkpoint_lifetime` (DT-32) |
| Storage (reference) | Metadata item keyed `(tenant_id#agent_id, run_id)` with `sequence`, `definition_hash`, `agent_version`, `payload_ref`, `expires_at`. AWS mapping: DynamoDB conditional `PutItem` (`attribute_not_exists` / `sequence = :expected`), TTL attribute; payloads in an S3 bucket (SSE-KMS, customer key, versioning, object key includes tenant/agent), written **before** the metadata CAS so a lost race leaves only an orphan payload |
| Failure | Store unavailable → raise `DependencyUnavailableError`; the run fails safely (no partial resume). Orphan payloads collected by a lifecycle rule |
| Tests to close | Core kits `check_state_cross_tenant_refused`, `check_state_compare_and_set`, engine kit against the real store (DT-12); concurrent-resume race (two replicas, one winner) |
| Open decisions | SP-1 payload encryption context (tenant/agent/run) for KMS; SP-2 retention of completed-run checkpoints (delete on completion vs. TTL) |

## 3. HITL provider: single-use approvals with expiry

| Item | Plan |
|---|---|
| Contract | `HITLProvider.request_review`, `get_decision(review_id, security_context)`, `claim_resume(review_id, security_context)`; `approved_call_matches` binding |
| Guarantees | Review bound to tenant, agent, run and the exact tool-call digest; `claim_resume` succeeds at most once (conditional write), concurrent claims have one winner; unknown review → `LookupError`, never approved; after `expires_at` the decision reads `EXPIRED`/`TIMED_OUT` and cannot be claimed (I-5); timeout ≤ deployment retention policy (DT-32) |
| Storage (reference) | Item keyed `(tenant_id#agent_id, review_id)`: `run_id`, `tool_call_digest`, `status`, `decided_by_ref`, `decided_at`, `expires_at`, `claimed_at`. AWS mapping: DynamoDB conditional updates (`status = PENDING AND expires_at > :now` for decisions; `attribute_not_exists(claimed_at) AND status = APPROVED AND expires_at > :now` for claims); SNS (customer topic) for reviewer notification carrying ids only |
| Reviewer path | Reviewer identity comes from the customer's authenticated console/API; only `decided_by_ref` (an opaque reference) is stored. A reviewer cannot approve their own request (policy option) |
| Failure | Store unavailable → no approval is assumed; resume refused (`DependencyUnavailableError`) and the claim is not consumed |
| Tests to close | Core HITL kits (single-use, concurrent, unknown, cross-tenant, tool-call binding) against the real store (DT-05); expiry boundary tests; DT-03/DT-04 end to end |
| Open decisions | HP-1 self-approval prohibition default; HP-2 expiry clock source (store-side condition with server time vs. runtime clock) |

## 4. Quota recovery store and operator authorisation

| Item | Plan |
|---|---|
| Contracts | `QuotaProvider` (reserve / reconcile → `ReconcileOutcome` / release); Harness `ReconciliationRecovery.record(PendingReconciliation)`, `RecoveryAlerts.raise_alert`, `replay_reconciliation` |
| Quota store guarantees | Atomic reservation across replicas (spent + held + amount ≤ budget); idempotent per `reservation_id`; reconcile counts the **full** actual cost and records `overrun_usd` (D9-7); release is a no-op once reconciled; budget errors fail closed. AWS mapping: DynamoDB item per `(tenant, agent, month)` with `spent_usd`/`held_usd` updated in a `TransactWriteItems` with the reservation item (condition on budget), reservation items carry `state` and the reconcile outcome for idempotent replies |
| Recovery store | Durable queue/table of `PendingReconciliation` (ids, counters, usage — no content). AWS mapping: DynamoDB table (or SQS FIFO with dedupe on `reservation_id`) in the customer account; alarm on age of oldest entry |
| Operator authorisation | Replay runs only in an operator tool (not the agent runtime API), authenticated by the customer IdP; the operator obtains a `SecurityContext` for exactly the entry's tenant/agent through a dedicated `operator` principal type with scope `quota:reconcile`; every replay is audited (`quota.reconciliation.replayed`, ids only). `replay_reconciliation` already refuses another tenant/agent |
| Failure | Quota store down at reserve → the call is refused (budget fails closed); at reconcile → 3 retries, hold kept, pending entry + alert (A43-4) |
| Tests to close | Quota kits incl. `check_budget_reservations_atomic`, `check_reconcile_counts_overrun_in_full` against the real store (DT-11, DT-38); recovery end to end (DT-40); reservation sizing (DT-42) |
| Open decisions | QP-1 operator principal type and scope name (needs a Core audit type for replays); QP-2 auto-replay worker vs. operator-only; QP-3 monthly roll-over of held amounts |

## 5. Customer signing and KMS integration

| Item | Plan |
|---|---|
| Contracts | Core `SignatureVerifier` / `SignedActivationRecord` (Ed25519 raw or ECDSA P-256 DER); Harness `AsymmetricSignatureVerifier` + `TrustAnchor` (public keys only); image signing and verification in the customer pipeline (DT-24) |
| Signing side (customer approval system) | Signs `canonical_activation_payload(record)` with a customer KMS asymmetric key (AWS: `KMS Sign`, `ECC_NIST_P256`/`ECDSA_SHA_256`, DER output — matches the accepted encoding). Key policy: `kms:Sign` only for the approval system role; no Panasa principal |
| Runtime side | Trust anchors loaded from deployment configuration (public key PEM + key id + algorithm), verified locally with PyCA — no KMS call at runtime, so verification works without network access to KMS. Optional alternative for review: `KMS Verify` adapter (adds a runtime dependency on KMS availability) |
| Rotation | New key id added to trust anchors before first use; old key kept until every active record signed with it is re-signed or revoked; removal is a deployment change |
| Image signing | Customer pipeline verifies Panasa image signatures (Cosign public key) and re-signs mirrored images with the customer key; ECS/ECR admission refuses unsigned images (F11, R31) |
| Tests to close | Signature compatibility tests against real KMS-produced signatures (DER) in the customer pipeline; end-to-end tamper tests (DT-24) |
| Open decisions | KS-1 local verification (recommended) vs. KMS Verify; KS-2 whether the activation-status item (§1) is signed with the same key |

## 6. Common requirements

- No adapter logs or emits prompt, response, tool payload, memory or secret content (R30, R61); audit and telemetry carry ids and codes only.
- Every adapter passes its Core kit in the customer's CI before production (`registry` production-ready flag only after the kit passes).
- Each adapter has its own least-privilege IAM role statement, reviewed with the customer deployment templates.
- Adapter packages live outside Runtime Core (Core stays pydantic-only) and outside the Harness (framework-neutral); the cloud SDK dependency is confined to the adapter package.
