# Next architecture milestone: K-1/PV-K1, K-2, C-1, acceptance matrix (F-3, H-6, O1)

**Date:** 2026-11-11. **Base:** `a72727c`. **Branch:** `p0/runtime-delegation-slice` (local commits only).

**Instruction implemented:** "Panasa Agent Factory — Next Architecture Milestone", phases 1–4.

**Not done, as instructed:**
- no push, merge, release or AWS deployment: no AWS account was contacted, no Terraform was planned or applied;
- no production migration and no protected UI change;
- no customer-system integration: everything new is prepared and unwired;
- the D16-C local security milestone (0023, rotation, E-1, gate cleanup) was not repeated.

**Still open, with the evidence needed to close each:** K-1, K-2, PV-K1, F-3, H-6, O1 and real-VPC validation (§5).

**Not claimed:** production readiness, or completion of any requirement on the strength of unit tests alone.

---

## 1. Summary

| Phase | Built this round | Decisions or approvals needed |
|---|---|---|
| 1. K-1 / PV-K1 | A bound KMS signer for every customer-signed item and for `pa1`; PV-K1 validation tool; K-1 key IaC (validated, not applied). Four findings, one fixed in code before it could ship (K1-F2). | K1-D1 algorithm split, K1-D2 per-tenant `pa1` keys, PV-K1 run in the target account |
| 2. K-2 | SSM client behind the existing `ParameterStore` protocol; integration design, including its compatibility with revocation-checkpoint trust | K2-D1 (signed trust document or SCP), D-1 non-production apply |
| 3. C-1 | Cursor bound to tenant and environment (a real gap, fixed); checkpoint cadence validator; final contract | C1-D1 transport and cursor storage, C1-D2 cadence values |
| 4. Acceptance matrix | K-1, PV-K1, K-2, C-1, F-3, H-6, O1, real-VPC | §5 |

New tests: 78 in providers-aws and 7 in decision-authority. Full gate: §6.

---

## 2. Phase 1 — K-1 signing integration and PV-K1

### 2.1 What exists now

| Artifact | Purpose |
|---|---|
| `packages/providers-aws/src/panasa_providers_aws/kms_bound_signing.py` | `KmsBoundSigner`: signs activation records, activation revocations, revocation checkpoints and delivery manifests (the customer approval system), and `pa1` operator assertions (the Factory, via `KmsOperatorAssertionSigner`, which implements the Factory's existing `Signer` protocol). Not wired. |
| `packages/providers-aws/src/panasa_providers_aws/pv_k1.py` | PV-K1 target-account validator and static key-policy analyser. Never run against AWS. |
| `deploy/aws/k1_signing/` | One KMS key per (purpose, tenant, environment), each with a default-deny key policy. `fmt` is clean; `validate` passes with AWS provider 6.72.0. Not applied. |
| `decision-authority/tests/test_k1_golden_vectors.py` | Proves that the signer's bytes are the bytes the Decision Authority verifies (the packages share no code). |

The existing `kms_signing.KmsActivationSigner` (P4A4-D3) is unchanged.

### 2.2 Key model

- **One key per (purpose, tenant, environment).** That gives exact tenant and environment binding at the key level, because KMS `Sign` cannot inspect message content.
  - Approval purposes: `activation`, `activation_revocation`, `revocation_checkpoint`, `delivery_manifest`.
  - Factory purpose: `operator_assertion`.
- **Separate signing principals.** Only the customer approval-system role can sign approval keys; only the Factory task role can sign `pa1` keys.
  - A Terraform precondition refuses configurations where the two roles are the same, or where a signer also administers its own key.
  - So the Factory can never mint an approval, and the relay holds no KMS permission at all.
- **Algorithms (decision K1-D1, no contract change).** These follow from finding K1-F1.
  - `pa1`: Ed25519 only, as K-1 decided (`ECC_NIST_EDWARDS25519`, `ED25519_SHA_512`, `MessageType=RAW`). A `pa1` signing input is at most 4096 characters, so it fits KMS's RAW limit.
  - Approval items: ECDSA P-256 (approved P4A4-D3), signed with `MessageType=DIGEST` over the locally computed SHA-256. That is the same signature as ECDSA-SHA256 over the bytes, so verifiers are unchanged and size is unlimited.

### 2.3 What every signature must satisfy before release

| Control | Implementation | Tests (`test_kms_bound_signing.py`) |
|---|---|---|
| Exact binding | The key is selected by the item's own `key_id`. Its purpose, tenant and environment must equal the item's. The signed bytes are produced by the signer from the item, which must have exactly the Decision Authority model's field set and canonical timestamps. `pa1`: the issuer, the audience of its own tenant and agent, lifetime ≤ 60 s, issued now, canonical payload. | tenant, environment, purpose, unknown key, window, schema; Factory key cannot sign approvals and vice versa; `pa1` issuer, audience, lifetime, freshness, canonical form |
| Default-deny configuration | Full single-region key ARN in the configured account and region. Aliases, `mrk-` keys, other accounts and regions, imported key material (`EXTERNAL`) and disabled keys are refused, as is a key spec that does not match the algorithm. At most one current key per scope. | 5 ARN cases, 5 metadata cases, algorithm per purpose |
| Key substitution | The public key is pinned at start-up. When the trust anchors are supplied, it must equal the published anchor. | `test_the_kms_public_key_must_equal_the_published_trust_anchor` |
| Replay and rollback | A durable sequence ledger per (purpose, tenant, environment[, channel]): a lower sequence is refused; the same sequence with other bytes is refused, which prevents a `checkpoint_conflict`; the same bytes are idempotent. The ledger is written before KMS is called. `pa1` nonces are signed once per process; the decision store remains the single-use authority. | rollback and conflict across a restart, per-channel sequences, write-before-KMS, nonce reuse, unavailable ledger |
| Signature verification | KMS's answer must name the same key and algorithm, and the signature must verify locally with the pinned key. Otherwise nothing is released and nothing is audited. | corrupted signature, wrong key, access denied |
| Audit | A hash-chained JSONL event before release: ids, digests and sequence only. If it cannot be written, the signature is withheld. | chain verification and tamper detection; no content in the log; withheld on audit failure |
| Rotation | A `retired` key never signs but stays in the anchors, so old items still verify. | `test_rotation_…` |
| Compromise | The key is removed from the configuration, so it can sign nothing, and listed in `revoked_key_ids`. | `test_compromise_…` |

### 2.4 Findings

| # | Finding | Effect | Resolution |
|---|---|---|---|
| **K1-F1** | KMS Ed25519 supports `MessageType=RAW` only, limited to **4096 bytes** (pinned botocore model). A revocation checkpoint over about 55 revocations, or a large delivery manifest, exceeds it. | Ed25519 approval keys could not sign real checkpoints. Readiness would then fail closed (`revocation_state_stale`) as revocations accumulated. | ECDSA P-256 with DIGEST for approval keys (K1-D1). The signer refuses an oversized Ed25519 payload before calling KMS. The Decision Authority verifies a DIGEST-mode checkpoint of more than 4096 bytes unchanged (`test_a_kms_digest_mode_ecdsa_checkpoint_verifies_in_this_service`). |
| **K1-F2** | The Decision Authority re-serialises the parsed model, so UTC timestamps become `…Z`. A raw document carrying `+00:00` would be signed over bytes the verifier never reconstructs. **Found by the golden vectors in this round.** | Valid-looking signatures that never verify. | The signer refuses non-canonical timestamps and any field set other than the model's (`document_not_canonical`, `document_fields_mismatch`); it never rewrites, so stored and signed bytes cannot differ. Golden vectors are pinned in both packages. |
| **K1-F3** | The Decision Authority ignores a checkpoint whose window exceeds its `max_age` (default 1 h). | A checkpoint that looks valid reads as `no_checkpoint`. | The signer's `checkpoint_max_window` defaults to 1 h and must equal `PANASA_DA_REVOCATION_MAX_AGE_SECONDS`. C-1's cadence validator enforces the same rule (§4.3). |
| **K1-F4** | moto 5.2.2 hashes a DIGEST message a second time; real KMS does not. | Emulated ECDSA signatures do not match real semantics. | The signer's local verification refuses them, which shows the safeguard works. PV-K1's live-signature check is what proves the real behaviour. |
| K1-F5 | `GetPublicKey.KeyId` is documented as the key ARN; moto returns the bare key id. | — | Both are accepted only when they name the same key. PV-K1 records what the account returns. |

**Verified offline:** the pinned SDK model includes `ECC_NIST_EDWARDS25519`, `ED25519_SHA_512` and `ED25519_PH_SHA_512`, and AWS provider 6.72.0 accepts the key spec (`evidence/d16c_milestone_k1_k2_c1/k1/provider_ed25519_key_spec_probe.txt`).
**Not verified:** availability in the customer's region. That is PV-K1.

### 2.5 Key policy (`deploy/aws/k1_signing/policies/signing_key_policy.json.tpl`)

- **Allow:**
  - `kms:Sign` only to the bound signer role (in the account);
  - public-key export to the K-2 publisher and the PV-K1 reader;
  - administration to the customer key-admin roles, never with Sign.
- **Explicit Deny (no IAM policy can override it):**
  - Sign by any principal other than the signer;
  - any other signing algorithm or message type;
  - every KMS action from another account;
  - policy, lifecycle, tag and grant changes by anyone but the key admins.
- **Static analysis** (`pv_k1.analyze_key_policy`, `test_pv_k1.py`): the rendered template passes all seven checks, and seven weakened variants are each detected.

### 2.6 Rotation and compromise runbook

- **Planned rotation (per scope):**
  1. Create the new key; run PV-K1 on it.
  2. Publish its public key: the activation anchors for approval keys; the K-2 trust document for `pa1`.
  3. Make it `current` and mark the old key `retired`.
  4. **Approval keys only:** issue the next checkpoint with the new key before removing the old anchor.
  5. Once no stored item depends on the old key, drop it from anchors and configuration, and schedule KMS deletion (30 days).
- **Compromise:**
  1. Remove the key from the signer configuration. It can sign nothing, so this takes effect immediately.
  2. The key admins disable it in KMS.
  3. Add it to `revoked_key_ids`, and publish the next K-2 version for `pa1`.
  4. **Approval keys:** every item it signed stops verifying, including checkpoints and revocations.
     - The customer re-issues a checkpoint with a current key: revocations listed there keep counting by digest (B-1 rule).
     - The customer re-signs, with a current key, the activations that should stay valid.
  5. Until then, the Decision Authority fails closed (`no_checkpoint`).
  6. **`pa1` keys:** K-2a's registry revokes in the decision transaction, independent of the trust-document cache.

### 2.7 PV-K1 procedure (requires the target account and separate approval)

`python -m panasa_providers_aws.pv_k1 --config pv_k1.json --out pv_k1_report.json`. It uses three credential profiles: a reader, the signer and an unauthorised principal.

The report records, per key:
- metadata: account and region, enabled, `SIGN_VERIFY`, key spec, single region, origin;
- binding tags;
- the public key type and offered algorithm: **this is where Ed25519 availability is confirmed**;
- the seven policy checks;
- a DryRun `Sign`: permitted for the signer (`DryRunOperationException`), denied for the unauthorised principal (`AccessDeniedException`);
- optionally, one live signature over a domain-separated validation message, which must verify locally with the correct encoding. For ECDSA this proves DIGEST is single-hash (K1-F4).

The report contains no key material or signatures. PV-K1 stays **open** until it passes in the target account.

---

## 3. Phase 2 — K-2 trust distribution: integration design

### 3.1 Components

| Component | State |
|---|---|
| Trust document v2 validator and cache (`decision-authority/trust_v2.py`) | Local; tested |
| Publisher and fetcher (`trust_distribution.py`) | Local; tested; not wired |
| SSM `ParameterStore` (`providers-aws/ssm_trust_store.py`) | **New**; tested against emulated SSM; not wired |
| IaC (`deploy/aws/k2_trust/`) | Validated, not applied |
| `pa1` public keys from KMS | `KmsOperatorAssertionSigner.trust_document()` (Phase 1) |

### 3.2 Requirement coverage

| Requirement | How it is met | Evidence |
|---|---|---|
| Customer-controlled SSM publisher | A publisher role assumable only by named customer principals; writes exactly one parameter; reads only KMS public keys | `k2_trust` IaC tests; `ssm_trust_store` publisher mode |
| Read-only workload permissions | IAM: `ssm:GetParameter` on exactly the parameter ARN; explicit Deny of every write and of `kms:Sign`. Locally: workload-mode `put`/`history` raise before any SDK call; the name is pinned. | `test_workloads_can_only_read`, `test_only_the_one_trust_parameter_is_reachable`, `test_trust_distribution.py` IaC tests |
| Signed version monotonicity | The `version` inside the document, not SSM's, is authoritative. The publisher publishes above the highest version the parameter **ever** held (full history, all pages). Readers refuse a lower version and the same version with different content. | `test_a_restored_old_value_is_still_visible_in_history`, `test_the_publisher_overwrites_and_reads_the_full_history` (61 values), `test_an_ssm_history_rollback_is_refused_by_the_reader` |
| Fail-closed start-up and cache expiry | `start` raises until a document is accepted; the last good document serves at most 15 min, and never after its own `not_after` | `test_start_fails_closed…`, `test_cache_expiry_fails_closed_and_recovers` |
| Rotation | Overlap: the new key is published before use; the old key is retired by a later version; one rate-limited refresh on an unknown `kid` | `test_rotation_…`, `test_an_unknown_kid_…` |
| Compromise | The key is removed at the next refresh (≤ 60 s polling); K-2a revokes immediately in the decision transaction | `test_compromise_removes_the_key_at_the_next_refresh` |

**Gap K2-G1: the "signed" version is not cryptographically signed.** The trust document carries no signature. Its integrity rests entirely on IAM: no SSM resource policy is possible on a Standard parameter, so any principal with `ssm:PutParameter` on `*`, such as an account administrator or a broad CI role, could write a document that adds a key. Monotonicity then protects only against rollback, not forgery.

**Decision K2-D1** (contract change to trust v2):
- **(a)** A detached signature by a dedicated customer **trust-root** KMS key (Ed25519, its own purpose and signer = the publisher role). Its public key is pinned in each workload's task definition, so changing it requires a redeploy.
- **(b)** Keep IAM-only, plus an SCP denying `ssm:PutParameter`/`DeleteParameter` on `/panasa/*` to everyone except the publisher role.

**Recommendation:** both. (b) is a customer-side control that needs no code; (a) also covers a misconfigured SCP. Nothing was implemented, because (a) changes an approved format.

### 3.3 Compatibility with revocation-checkpoint trust

There are two distinct trust domains, and they must not be merged:

| Domain | Keys | Signs | Distributed by | Verified by |
|---|---|---|---|---|
| Operator-assertion trust (K-2) | `pa1` keys (Factory signer) | `pa1` | SSM trust document v2 | runtimes, Decision Authority |
| Activation trust | approval keys (customer approval system) | activation records, revocations, **checkpoints**, delivery manifests | read-only file today (`PANASA_DA_ACTIVATION_TRUST`); generated by `KmsBoundSigner.anchor_document` | Decision Authority, relay, runtimes |

Rules this design keeps:
1. **No checkpoint can ever verify against a K-2 key, or a `pa1` against an activation anchor.** The domains, key purposes and signing roles are separate, and the trust-v2 algorithm allowlist is Ed25519 only, for `pa1`.
2. **Approval-key rotation must preserve readiness.** A checkpoint signed by a retired, removed or revoked key stops verifying, and readiness becomes `no_checkpoint` (fail closed). So the runbook orders "issue a checkpoint with the new key" before "remove the old anchor" (§2.6).
3. **A revocation signed by a later-revoked key keeps counting only while a current checkpoint lists it** (the B-1 rule). Compromise handling must re-issue a checkpoint promptly.
4. **Distributing the activation anchors through SSM** (a second parameter per tenant and environment) is possible with the same publisher, fetcher and SSM code. It is **not** part of approved K-2 and needs a decision (K2-D2). Until then, the anchors stay a customer-mounted read-only file.

### 3.4 Gated cut-over (unchanged order; nothing here is activated)

1. PV-K1 in the target account.
2. D-1: `k2_trust` and `k1_signing` applied in a non-production account.
3. The fetcher behind the existing `TrustCache`, reading through `SsmParameterStore(mode="workload")`.
4. The Decision Authority and runtimes switch from file trust behind a configuration flag, after review.
5. Production cut-over, separately approved.

---

## 4. Phase 3 — C-1 customer delivery contract (final for review)

### 4.1 Contract

| Requirement | Contract (`decision-authority/delivery.py`) |
|---|---|
| Authentication | Every item is customer-signed and re-verified by the relay and again by the Decision Authority. Each batch has a manifest signed with an approval key (domain `panasa.approval-delivery.v1\n`). |
| Tenant isolation | The manifest names tenant, environment and channel; all must match the relay's configuration; each item is checked individually; the relay login is tenant-bound and INSERT-only (0022). **New:** the cursor is bound to tenant and environment. |
| Durable cursor and recovery | `(channel, sequence, manifest digest, tenant, environment)`, written with fsync and atomic rename after a manifest is fully applied. If lost: delete it, and every manifest is re-applied idempotently with the chain re-verified. |
| Replay and out-of-order protection | Contiguous sequence plus hash chain. A manifest at or below the cursor is a replay (skipped, audited). The same sequence with different content is a `replay_conflict` (security alert). A gap stops ingestion (`delivery_gap`). An item not yet visible stops as `pending`. On the signing side, the K-1 ledger refuses sequence rollback and conflicts. |
| Checkpoint cadence and freshness | **New** `checkpoint_cadence_defects`: validity ≤ the Decision Authority's `max_age`, and validity > 2 × publication interval + delivery latency + clock skew, so one missed publication is survivable. Recommended values: publish every 15 min, validity 60 min, latency ≤ 5 min. |
| Independent Decision Authority verification | The Decision Authority trusts only its own anchor file and re-verifies every record, revocation and checkpoint. Nothing the relay or transport asserts widens authorisation. |
| No relay-generated approvals | The relay has no signing key or KMS permission; its login can only insert; a static test asserts it cannot mint. The K-1 IaC grants approval-key Sign only to the customer approval system. |

### 4.2 Gap fixed this round: the cursor was not bound to the tenant

- **Before:** the cursor recorded only the channel. A cursor copied, mounted or misconfigured for another tenant with the same channel name would have made that tenant's manifests 1…N read as replays, and they would have been skipped silently.
  - B-1 readiness would eventually refuse decisions (`revocation_state_incomplete`), but only if a checkpoint listed a skipped revocation.
- **Now:** the cursor records tenant and environment. A mismatch raises before the store is read, and a cursor written before the binding (`cursor_not_bound`) must be deleted, which leads to idempotent re-application.
- **Tests:** `test_the_cursor_is_bound_to_tenant_and_environment`, `test_another_tenants_cursor_stops_delivery_before_anything_is_read`, `test_a_delivered_cursor_records_its_tenant_and_environment`.
- **Compatibility:** delivery has never been deployed, so no stored cursor needs migrating.

### 4.3 Remaining customer decisions

- **C1-D1:** the VPC transport, for example a customer S3 prefix mirrored by a customer sync job into the relay's read-only mount, and where the cursor volume lives. Designed with the customer.
- **C1-D2:** the cadence values, validated with `checkpoint_cadence_defects`, and `PANASA_DA_REVOCATION_MAX_AGE_SECONDS` set to the same validity.

---

## 5. Phase 4 — Acceptance matrix

**Rule applied:** a requirement is complete only with evidence from the environment it targets. Unit and emulated tests are listed as completed work, never as acceptance.

**Label collision:** "F-3" is used twice in the record.
- **F-3 (deploy):** `D16C_DB_0019_DEV_ACTIVATION.md` §7. This is the F-3 in the open list.
- **F-3 (tool review):** `D16C_TOOL_IDEMPOTENCY_REVIEW_AND_PLAN.md` §1, "crashed standard runs are not auto-continued".

Both are listed below. I recommend renaming the second to **F-3T**.

| Req. | Completed work (evidence) | Missing tests | Operational dependencies | Production blockers | Status |
|---|---|---|---|---|---|
| **K-1** signing integration | Bound KMS signer for all customer-signed items and `pa1`; exact binding, default deny, replay ledger, local verification, fail-closed audit, rotation and compromise (`test_kms_bound_signing.py`, 55); golden vectors and DA compatibility (`test_k1_golden_vectors.py`, 3); key IaC validated | Against real KMS: Ed25519 sign/verify and DIGEST single-hash (PV-K1); signer composed into the Factory and the approval-system tooling (not wired); multi-instance ledger and nonce behaviour | Customer KMS keys and roles; ledger storage for the approval system (single issuer); K1-D1/K1-D2 decisions | PV-K1 not run; signer not wired; `FileKeyRing` still the Factory's signer | **OPEN** |
| **PV-K1** target-account validation | Validator and policy analyser (`test_pv_k1.py`, 14, emulated) | The real run itself | The customer target account; three credential profiles; approval to create keys (`k1_signing`) | No report from the target account | **OPEN** |
| **K-2** trust distribution | Validator, cache, publisher and fetcher (local); SSM client (`test_ssm_trust_store.py`, 9, emulated SSM); IaC validated; integration design §3 | Real SSM (IAM denies, `GetParameterHistory` paging, throttling); the fetcher running inside the Decision Authority and runtimes behind a flag; end to end rotation and compromise across services | D-1 non-production account; SSM VPC endpoint (R17); K2-D1 decision | K2-G1 (unsigned document) unresolved; not wired; no non-production apply | **OPEN** |
| **C-1** customer delivery | Signed manifests, chain, cursor (now tenant-bound), `pending`, replays, conflicts, audit (`test_delivery.py`, DB-backed); cadence validator | A delivery run over the real transport (customer mirror); cursor volume crash and restore; checkpoint publication by the real approval system on the agreed cadence | Customer transport and sync job (C1-D1); cadence (C1-D2); customer checkpoint publication (not activated, as instructed) | Transport not designed with the customer; publication not activated | **OPEN** |
| **F-3 (deploy)** undiagnosable `internal_error` | Classified (intermittent; passed in later gates) | A regression test that injects an unexpected exception and asserts its class is recorded | None | The deployer's final `except Exception` still records no exception type (`control-plane/.../deployer.py`), so the next occurrence cannot be diagnosed. The fix is small; not done, being outside this milestone's scope. | **OPEN** (ready for approval) |
| **F-3T (tool review)** crashed standard runs | Orchestrator recovery and HITL resume use keyed takeover; standard runs go to reconciliation (by design in that phase) | Crash-recovery suite for standard runs, if automatic continuation is approved | A decision on whether standard runs are continued or stay on reconciliation | None, if reconciliation is accepted as the behaviour; otherwise unimplemented | **OPEN** (decision) |
| **H-6** orchestrator refusal | Refusal enforced at start and resume (`orchestration_not_available`, audited); orchestrator graph implemented behind the explicit test activation; LOCAL_MOCK end to end on both engines (`test_orchestrator_local_mock.py` and others); O2–O10 met locally per `DEFERRED_TEST_REGISTER.md` DT-54 | O1–O10 re-run on the production-grade composition (Postgres stores, AWS providers, real delegation credentials); the H-6 lift itself (refuse unless every draft.11 rule holds) with tests | O1 (UI owner); real runtime-to-runtime credentials in a VPC | D11-8: H-6 is lifted only after the orchestrator passes the acceptance gates, **including O1**. Production must keep refusing until then. | **OPEN** (H-6 stays enabled) |
| **O1** orchestrators through the existing UI | Factory API path for orchestrators (legacy-compatible); orchestrator without specialists refused (422); never saved or run as a single agent | Recorded UI walkthrough: specialists in order, sequential or parallel mode, load and display | **The UI owner's authorisation** of a separate branch that preserves the 6 uncommitted entries (OB-2) | Blocked on the UI owner; UI changes are protected | **OPEN** (blocked) |
| **Real-VPC validation** | Local compose and emulated AWS only | Everything in a real VPC: default-deny egress, VPC endpoints (SSM, KMS, DynamoDB, S3), mTLS identity, Decision Authority isolation, delivery transport | A customer or non-production VPC account; separate approval | Not started | **OPEN** |

---

## 6. Validation

**Focused tests (before the gate):**
- providers-aws: `test_kms_bound_signing.py` (55), `test_pv_k1.py` (14), `test_ssm_trust_store.py` (9), `test_dependency_isolation.py`: all pass. `ruff` and `mypy` are clean.
- decision-authority: `test_k1_golden_vectors.py` (3), `test_delivery.py` (4 new, DB-backed) and `test_trust_distribution.py`: all pass. `ruff` and `mypy` are clean.

**Failures found and fixed during development (recorded, not hidden):**
1. **Golden-vector mismatch (K1-F2):** a real defect in the signer's first version; fixed before commit.
2. **moto DIGEST double-hash (K1-F4):** the signer correctly refused the emulator's signature; the test now asserts the refusal.
3. **moto `GetPublicKey` bare key id (K1-F5):** handled.
4. **A test-helper bug in `test_pv_k1.py`:** a shared `__dict__` made every emulated principal the last one created; fixed by composition.

**Terraform:** `evidence/d16c_milestone_k1_k2_c1/k1/terraform_validate.txt` and `provider_ed25519_key_spec_probe.txt`. The provider cache (`.terraform/`) was removed; the lock file is kept.

**Privilege inventories:** unchanged this round. No database role, grant or migration was touched; the inventories of record remain those of `a72727c`.

**Full gate:** passed on the first attempt (`evidence/d16c_milestone_k1_k2_c1/gate/gate_run.txt`, `tracing_on_classification.json`). It ran under the cluster lock, with no host stall; the cleanup sweeps before and after dropped nothing.

| Package | Result | Change vs `a72727c` |
|---|---|---|
| runtime-core | 1606 passed | = |
| rag-engine | 65 passed | = |
| agent-harness | 573 passed, 3 skipped | = |
| model-gateway | 109 passed | = |
| providers-local | 107 passed | = |
| providers-aws | 248 passed, 3 skipped | +78 (K-1 signer, PV-K1, SSM store) |
| langgraph-adapter | 42 passed | = |
| runtime | 96 passed | = |
| decision-authority | 237 passed | +7 (golden vectors, DA compatibility, cursor binding, cadence) |
| control-plane | 198 passed, 1 skipped | = |
| providers-postgres | 510 passed | = |
| Harness on LangGraph | 576 passed, 0 outbound attempts | = |
| Tracing on | 285 failed, all explained by the tracing refusal; 0 unexplained | = |

The skips are unchanged and environmental.

---

## 7. Decisions requested

| Id | Decision | Recommendation |
|---|---|---|
| K1-D1 | Algorithms: `pa1` Ed25519 (K-1, unchanged); approval keys ECDSA P-256 with DIGEST (finding K1-F1) | Approve |
| K1-D2 | `pa1` keys per (tenant, environment) rather than one per Factory deployment, for exact tenant binding and a smaller blast radius | Approve |
| PV-K1 | Run in the target account; approve creating the `k1_signing` keys there | Schedule with the customer |
| K2-D1 | Trust-document integrity beyond IAM: (a) a trust-root signature (contract change), (b) an SCP, or both | Both |
| K2-D2 | Distribute activation anchors through SSM as well (a second parameter) or keep the mounted file | Keep the file for the first release |
| D-1 | Non-production apply of `k2_trust` and `k1_signing` | After PV-K1 |
| C1-D1 | VPC transport and cursor storage | Design with the customer |
| C1-D2 | Checkpoint cadence (15 min / 60 min / ≤ 5 min latency) and the matching `max_age` | Approve as the default |
| F-3 | Record the exception class in the deployer's final handler, plus a regression test | Approve (small) |
| F-3T | Rename; decide automatic continuation of crashed standard runs vs reconciliation | Keep reconciliation for Phase 1 |
