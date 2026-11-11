# Security and integration milestone: K-1 compatibility, K-2 signed trust, C-1 checkpoints, F-3, F-3T

**Date:** 2026-11-11. **Base:** `9d7372e`. **Branch:** `p0/runtime-delegation-slice` (local commits only).

**Instruction implemented:** "Panasa Agent Factory — Next Security and Integration Milestone", priorities 1–4.

**Decisions applied (approved for local development):**
- K1-D1: the algorithm split;
- K1-D2: one operator-assertion key per tenant and environment;
- K2-D1: signed trust documents plus an SCP;
- K2-D2: mounted activation anchors kept;
- C1-D1: a customer-controlled, read-only mirror;
- C1-D2: 15/60/5-minute cadence, subject to operational validation;
- F-3: implemented;
- F-3T: renamed, with a recovery policy.

**Not done, as instructed:**
- no push, merge, release or AWS apply; no AWS account contacted. Terraform was validated and tested with a **mocked** provider only;
- no production migration and no protected UI change;
- no live customer integration, and no synthetic customer approval in any persistent environment: every new test is pure or uses a disposable database;
- production recovery behaviour is unchanged (F-3T is a policy only);
- trust v2 and signed trust stay disconnected from every service.

**Still open:** K-1, K-2, C-1, PV-K1, H-6, O1 and real-VPC validation. **Not claimed:** production readiness.

---

## 1. Priority 1 — K-1 signing compatibility

### 1.1 The approved split, enforced in two places

| Purpose | Algorithm | KMS profile | Signer role |
|---|---|---|---|
| `operator_assertion` (`pa1`) | Ed25519 | `ECC_NIST_EDWARDS25519`, `ED25519_SHA_512`, `RAW` (≤ 4096 bytes) | Factory task role, **one key per tenant and environment** (K1-D2) |
| `activation`, `activation_revocation`, `revocation_checkpoint`, `delivery_manifest` | ECDSA P-256 / SHA-256 | `ECC_NIST_P256`, `ECDSA_SHA_256`, `DIGEST` | Customer approval-system role |
| `trust_document` (new, K2-D1) | ECDSA P-256 / SHA-256 | as above | Customer **trust-signer** role (a third role) |

1. **Signer** (`packages/providers-aws/src/panasa_providers_aws/kms_bound_signing.py`): `ALLOWED_ALGORITHMS` refuses any other combination at configuration time (`algorithm_not_allowed_for_purpose`).
2. **IaC** (`deploy/aws/k1_signing`):
   - preconditions refuse an Ed25519 approval or trust key, and an ECDSA operator-assertion key;
   - the three signer roles must all differ;
   - no SSM writer may be a signer;
   - no signer may administer its own key.

### 1.2 Compatibility checks

| Property | Evidence |
|---|---|
| **Canonical payload construction** | The signer builds the bytes from the item: the exact Decision Authority field set, canonical timestamps (K1-F2), and the domain label. Golden vectors are pinned in both packages (`test_document_domains_match_the_decision_authority_golden_vectors`, decision-authority `test_k1_golden_vectors.py`). |
| **Exact key scope** | The key is selected by the item's `key_id`; its purpose, tenant and environment must equal the item's. 9 refusal cases for checkpoints, plus activation, `pa1` and trust-document scopes. |
| **ECDSA P-256 / SHA-256, digest signing** | `test_ecdsa_items_are_signed_as_a_32_byte_sha256_digest_in_der`: KMS receives `MessageType=DIGEST` with exactly `SHA-256(canonical bytes)`. The DER signature verifies as ECDSA-SHA256 over the bytes. The Decision Authority verifies a DIGEST-mode checkpoint of more than 4096 bytes (`test_a_kms_digest_mode_ecdsa_checkpoint_verifies_in_this_service`). |
| **DER signatures** | The signature parses with `decode_dss_signature`. A raw `r‖s` (P1363) answer from KMS is refused (`test_a_raw_r_s_signature_from_kms_is_refused`), and so is a raw `r‖s` trust envelope at the verifier. |
| **Wrong-key rejection** | A KMS answer signed by another key, under the right key id, is refused before release (`test_a_signature_by_another_key_is_refused`). An answer naming another key ARN is refused (`kms_key_mismatch`). A checkpoint signed by an impostor key with the same key id never counts at the Decision Authority (`test_a_checkpoint_signed_by_another_key_never_counts`). |
| **Replay protection** | A durable ledger refuses a lower sequence or a conflicting same-sequence item for checkpoints, manifests and now trust-document versions. `pa1` nonces are signed once. |
| **Verification** | Every KMS signature is verified locally with the pinned public key before release and audit. |

Terraform (mocked provider, no credentials; `evidence/d16c_milestone_security_integration/k1/terraform_validate_and_binding_tests.txt`):
- `fmt` clean; `validate` passes with AWS provider 6.72.0;
- `terraform test`: 6 of 6 pass:
  - one plan of the approved split, asserting the key specs, each key's sole signer and its binding tags;
  - five refusals: an Ed25519 approval key, an ECDSA operator-assertion key, an SSM writer as trust signer, the Factory as approval signer, and a signer administering its own key.

### 1.3 PV-K1 acceptance tests (prepared; not run)

`packages/providers-aws/tests/test_pv_k1_live.py` runs **only** when `PANASA_PV_K1_CONFIG` names a target-account configuration. It is skipped in the gate, adding 2 skips to providers-aws. It accepts:

1. `pv_k1.run`, which must pass for every key, with `live_sign=true` mandatory:
   - metadata and binding tags;
   - Ed25519 availability in the region;
   - the default-deny key policy;
   - signer DryRun permitted, unauthorised DryRun denied;
   - one live signature verifying locally, with DER ECDSA proving single-hash DIGEST;
2. `KmsBoundSigner` start-up against the real keys.

It writes `pv_k1_report.json` (ids, ARNs, PASS/FAIL only). **PV-K1 stays open until that report exists from the target account.**

---

## 2. Priority 2 — K-2 customer-signed trust documents

### 2.1 Design (`decision-authority/src/panasa_decision_authority/trust_signed.py`)

```
bootstrap root keys          read-only customer-mounted file (panasa.trust-root.v1),
                             SHA-256 pinned in the deployment; never from SSM
      │ verify (ECDSA P-256 / SHA-256, DER)
signed envelope              {format, key_id, algorithm, payload_b64, signature_b64}
      │ payload = "panasa.operator-assertion-trust.signed.v1\n" + {tenant_id, environment, trust}
trust document v2            the existing TrustCache: monotonic version, not_after, staleness
      │
pa1 keys (Ed25519)
```

| Requirement | How it is met |
|---|---|
| **Signing authority independent of SSM writers** | The trust-document KMS key's only signer is the customer trust-signer role. The SSM publisher role can write the parameter but has an explicit Deny on `kms:Sign` (`k2_trust/policies/publisher.json.tpl`). The K-1 IaC refuses any SSM writer as a signer. The SCP enforces both organisation-wide. Forging a document needs both roles. |
| **Separately protected bootstrap key** | `RootTrust.from_file(path, expected_sha256=…)`: a read-only mounted file. Its digest is pinned in the task definition, so editing the file without a redeploy fails closed (`bootstrap_digest_mismatch`). Public keys only (`bootstrap_private_key_refused`), at most 4 (current and next), ECDSA P-256 only. |
| **Tenant and environment binding** | Inside the signed payload and in the bootstrap file. A mismatch is refused (`tenant_mismatch`, `environment_mismatch`, `bootstrap_for_another_scope`). |
| **Monotonic version** | The inner document goes through `TrustCache` (rollback and conflict refused). The KMS signer's ledger refuses signing a lower version or another document under the same version. `publish_signed` publishes only above the highest **verified** version the parameter ever held, so a forged huge version is ignored. |
| **Expiry and cache freshness** | `not_after` and the 15-minute staleness, unchanged. |
| **Key rotation** | Add the next root key to the bootstrap file (redeploy), sign with it, remove the old one (redeploy): no gap (`test_root_key_rotation_needs_no_gap`). |
| **Compromise recovery** | Remove the key from the bootstrap file and redeploy. Its documents are refused; workloads fail closed until a document signed by a remaining key is published (`test_root_key_compromise_recovery`). **Residual risk, stated:** until that redeploy, the stolen key can sign accepted documents. |
| **Forged, altered, replayed, downgraded** | Forged: `signature_invalid` (another key under the same id) or `unknown_root_key`. Altered payload: `signature_invalid`. Replayed older: `version_rollback`; conflicting: `version_conflict`. Downgraded: an unsigned v2 document gives `unsigned_document_refused`; another algorithm, `algorithm_not_allowed`; an older envelope format, `envelope_unknown_format`; a raw `r‖s` signature, `signature_invalid`. A refused document never replaces the last good one and raises a security alert. |
| **Fail-closed start-up and refresh** | `TrustFetcher(..., cache=SignedTrustCache(...)).start()` raises while the current value is a forgery or the store is down, and recovers when a signed document is available (`test_an_ssm_writer_cannot_forge_or_block_the_version_sequence`, `test_signed_fetcher_start_fails_closed_when_the_store_is_down`). |

**Signer side** (`KmsBoundSigner.sign_trust_document`, `trust_root_document`):
- checks the inner document (format, version, `not_after` in the future, Ed25519 keys only, no private key) and its scope;
- produces the envelope and the bootstrap file.

**Cross-package proof:** an envelope produced by the KMS signer is frozen in `decision-authority/tests/fixtures/k2_signed_envelope.json` (public keys only) and verifies in the Decision Authority's verifier (`test_an_envelope_produced_by_the_kms_signer_verifies_here`).

### 2.2 SCP defense in depth

`deploy/aws/k2_trust/scp/trust_document_guard.json.tpl` (statically tested; to be attached by the customer to its organisational unit). It denies:
- writes to any `/panasa/*/operator-assertion-trust` parameter, except by the publisher roles;
- `kms:Sign` on any key tagged `panasa:purpose=trust_document`, except by the trust-signer role;
- policy, grant, tag, disable and deletion changes to those keys, except by the key admins.

### 2.3 Still disconnected

`trust_signed`, `trust_distribution` and `trust_v2` are imported by no service module; two tests assert it. The production cut-over order is unchanged: PV-K1, then a D-1 non-production apply, then a fetcher behind a flag, then review.

---

## 3. Priority 3 — C-1 signed checkpoint publication and delivery (final contract)

| Requirement | Contract | Evidence |
|---|---|---|
| **Complete revocation-state commitment** | Each checkpoint lists **every** revocation in force (sorted, unique digests). A listed revocation that is not stored gives `revocation_state_incomplete`. A stored, verified revocation omitted from a later checkpoint still counts: revocations never disappear by omission. | `test_the_checkpoint_commits_to_the_complete_revocation_state` |
| **Hash-chain continuity** | Manifests carry `previous_manifest_digest` and a contiguous sequence. `chain_broken` and `delivery_gap` stop ingestion. | `test_delivery.py` (DB-backed, existing) |
| **Tenant and environment isolation** | The manifest, checkpoint and cursor are all bound. Another tenant's or environment's checkpoint never counts (ignored); another tenant's cursor stops delivery before reading. | `test_another_tenants_or_environments_checkpoint_never_counts`, `test_another_tenants_cursor_stops_delivery_before_anything_is_read` |
| **Cursor durability and recovery** | Written with fsync and atomic rename after full application. If lost, delete it, and everything is re-applied idempotently with the chain re-verified. | `test_delivery.py` |
| **Missing and delayed checkpoints** | Simulated minute by minute against the Decision Authority's own `assess`: two consecutive missed publications are tolerated; a third makes readiness stale for exactly the gap (minutes 105–109), then it recovers. A delivery 40 minutes late is covered by the previous checkpoint. A checkpoint delivered after its own `valid_until` **never** restores readiness. | `test_c1_checkpoint_delivery.py` (11 tests) |
| **Replay and conflicting manifests** | A replay at or below the cursor is skipped and audited. The same sequence with other content is a `replay_conflict`. Two checkpoints with one sequence and different content give `checkpoint_conflict` (refuse). The K-1 signer refuses to create either. | `test_delivery.py`, `test_conflicting_checkpoints_for_one_sequence_refuse`, K-1 ledger tests |
| **15/60/5 configuration** | `delivery.CHECKPOINT_PUBLISH_INTERVAL`, `CHECKPOINT_VALIDITY` and `CHECKPOINT_DELIVERY_TARGET`. Validity equals the Decision Authority's default `max_age` (3600 s) and the K-1 signer's default checkpoint window. `checkpoint_cadence_defects` passes. | `test_the_approved_cadence_is_consistent_with_the_decision_authority` |
| **Transport (C1-D1)** | Customer-controlled, read-only mirror: the relay reads a read-only mount through `DirectoryStore`, with no cloud SDK and no egress. The customer's sync job and its IAM are the customer's. | Contract; operational validation pending |

All checkpoints in the new tests are ECDSA P-256 (K1-D1). The existing Ed25519 test fixtures still verify, because the verifier accepts both per anchor (no contract change).

---

## 4. Priority 4 — F-3 and F-3T

### 4.1 F-3 implemented (`control-plane/src/panasa_factory_api/deployer.py`)

On an unexpected exception during a deploy:
- the stage that was running is marked `FAILED` with `blocking_issue = internal_error`, and `failed_stage` is recorded. These are existing record fields: **the public deployment response shape is unchanged** (a test asserts no new field);
- the runtime is stopped if it had started;
- the `agent.deploy.failed` audit event carries `failure_cause`: the exception's fully qualified **class** name, at most 128 characters. Never its message, arguments or traceback.

Tests:
- `test_f3_an_unexpected_deploy_failure_records_its_cause_class_only`: an injected fault whose message is a synthetic secret. The secret appears neither in the audit store nor in the record.
- `test_f3_cause_is_a_bounded_class_name`.

### 4.2 F-3T

- **Renamed:** the tool-idempotency finding "F-3" is now F-3T in all four tool-idempotency documents, each with a rename note.
- **Policy:** `D16C_F3T_STANDARD_RUN_RECOVERY_POLICY.md`. It classifies crashed standard runs from durable evidence only:

  | Case | Proposed action |
  |---|---|
  | A. Before any external side effect | Continue automatically |
  | B. Confirmed successful side effect | Never re-execute; operator closure |
  | C. Confirmed failed side effect | Continue with `tool_rejected`; never retry |
  | D. Unknown outcome | Reconciliation, unchanged; never resend |

  The most restrictive case wins, and ambiguity means D.
- **Production behaviour is unchanged.** Implementing A and C needs decision F3T-D1.

---

## 5. Validation

**Focused tests** (`evidence/d16c_milestone_security_integration/{k1,k2,c1}/`):
- providers-aws:
  - `test_kms_bound_signing.py` and `test_pv_k1.py`: 76 passed;
  - `test_pv_k1_live.py`: 2 skipped (target account required);
  - `test_trust_document_signing.py` and `test_ssm_trust_store.py`: 25 passed.
- decision-authority:
  - `test_trust_signed.py` (20), `test_trust_v2.py` and `test_k1_golden_vectors.py`: 43 passed;
  - `test_c1_checkpoint_delivery.py`: 11 passed.
- control-plane: 2 F-3 tests.
- `ruff` and `mypy` are clean on every changed package.

**Failures during development (preserved here; none reached a commit):**
1. Adding the `trust_document` constants, a byte-string literal lost its `\n` escape through shell quoting (a syntax error). Fixed with an exact edit.
2. Enforcing K1-D1 made 38 existing signer tests fail, as expected: their test world held an Ed25519 checkpoint key. The world was updated, and the old Ed25519-checkpoint test became the K1-D1 refusal test.
3. `test_an_algorithm_that_does_not_match_the_key_spec_is_refused` started hitting the new algorithm check first. It was re-targeted at an operator-assertion binding.
4. My first C-1 outage test expected recovery from checkpoints delivered after their own `valid_until`. The Decision Authority correctly refused them; the test expectation was wrong and was corrected. This is now an explicit assertion.
5. The first F-3 test called the synchronous audit store on the event loop. The repository's own guard (`BlockingDatabaseCallError`) refused it; it is now called on a worker thread.
6. `trust_signed.py` tripped the two existing "not wired" tests, which are now extended to cover it.

**Full gate:** passed on the first attempt (`evidence/d16c_milestone_security_integration/gate/gate_run.txt`, `tracing_on_classification.json`). It ran under the cluster lock, with no host stall; the cleanup sweeps before and after dropped nothing.

| Package | Result | Change vs `9d7372e` |
|---|---|---|
| runtime-core | 1606 passed | = |
| rag-engine | 65 passed | = |
| agent-harness | 573 passed, 3 skipped | = |
| model-gateway | 109 passed | = |
| providers-local | 107 passed | = |
| providers-aws | 271 passed, 5 skipped | +23 passed (K1-D1, DIGEST/DER/wrong-key, trust-document signing); +2 skipped (PV-K1 live tests, target account required) |
| langgraph-adapter | 42 passed | = |
| runtime | 96 passed | = |
| decision-authority | 268 passed | +31 (signed trust 20, C-1 checkpoints 11) |
| control-plane | 200 passed, 1 skipped | +2 (F-3) |
| providers-postgres | 510 passed | = |
| Harness on LangGraph | 576 passed, 0 outbound attempts | = |
| Tracing on | 285 failed, all explained by the tracing refusal; 0 unexplained | = |

Terraform `test` (mocked provider): 6 of 6 (§1.2).

---

## 6. Remaining customer and AWS approvals

| Item | Needed from | Before |
|---|---|---|
| **PV-K1** | Customer target account; three credential profiles; approval to create the `k1_signing` keys there; run `test_pv_k1_live.py` | K-1 can close |
| **D-1** | Non-production account for `k1_signing` and `k2_trust` apply | K-2 cut-over |
| **SCP** | Customer organisation admin attaches `trust_document_guard` to the OU | K-2 production |
| **Bootstrap file** | Customer distributes the trust-root file read-only, and pins its SHA-256 in each task definition | K-2 production |
| **Trust-signer role** | Customer creates a role distinct from the publisher, the Factory and the approval system | K-2 production |
| **C-1 transport** | Customer mirror and sync job (C1-D1); operational validation of 15/60/5 in their environment | C-1 can close |
| **Checkpoint publication** | Customer approval system publishing on the cadence (not activated, as instructed) | C-1 can close |
| **F3T-D1** | Approve the recovery policy; authorise cases A and C behind a default-off setting | F-3T implementation |
| **H-6 / O1** | UI owner authorisation (OB-2); orchestrator acceptance gates on the production composition | H-6 lift |
| **Real-VPC validation** | A customer or non-production VPC | All production claims |
