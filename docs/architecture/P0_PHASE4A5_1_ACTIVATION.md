# Phase 4A.5-1 — Customer activation status and signing on AWS

> Status: **IMPLEMENTED on emulated AWS 2026-10-12 — awaiting architecture review. NOT yet verified in a real AWS account.**
> Branch `p0/phase4a5-1-activation` from `3ad1a92`. Implementation commit `c09cd88`.
> Runtime Core `0.4.8` (contract `1.0.0-draft.10`), Agent Harness `0.6.1`, `panasa-providers-aws` `0.2.0`.
> Out of scope (not implemented): State, HITL, quota, key-ring, image-signing and other AWS providers; LangGraph; Factory integration; Model Gateway. Old project untouched. Nothing pushed or merged.

## 1. Approved decisions → implementation

| Decision | Implementation |
|---|---|
| P4A4-D3: local verification with customer-approved ECDSA P-256 keys; private keys stay in customer KMS | `KmsActivationSigner` calls KMS `Sign` (`ECDSA_SHA_256`, `RAW`, DER); the runtime verifies with `AsymmetricSignatureVerifier` from the trust-anchor file, never calling KMS (test proves no KMS access). Production refuses non-P-256 anchors |
| P4A4-D4: unsigned status records with strict IAM, audit, strong consistency, fail closed | Status lives in DynamoDB items written only by the approval-writer role; every read is a `ConsistentRead` base-table `GetItem`; every write is audited; every anomaly fails closed. Additionally the stored signed record is re-verified on every status read |
| Composite key `PK=TENANT#<tenant>#AGENT#<agent>`, `SK=ACTIVATION#<activation_id>` | Exactly; plus `SK=VERSION#<v:010d>` (pointer to the current activation of a version) and `SK=GENERATION` (agent generation counter) in the same partition |
| Immutable activation ids bound to exact activation and definition hashes | `activation_id` = SHA-256 of the canonical signed activation record (content-addressed): written once (`attribute_not_exists`), never reused; the item also stores `activation_hash`, `definition_hash`, `environment`, `version`, tenant and agent, all re-validated on every read and recomputed from the record |
| Read-only customer trust-anchor files (SSM deferred) | `PANASA_TRUST_ANCHORS_FILE`; production refuses a group/world-writable file |

**Design note — activation id.** The Core `ActivationRecord` has no approval-system-assigned id field. Using the record digest as the id gives an immutable id the runtime can recompute from the record it verified, so "status of the exact activation" needs no extra trust. If an approval-system-assigned id (e.g. a ULID) is preferred, it requires a Core contract change (new signed field → new canonical payload); not done.

## 2. Data model and protocol

| Item | Attributes | Written by |
|---|---|---|
| `ACTIVATION#<id>` | `signed_record` (JSON), `activation_id`, `activation_hash`, `tenant_id`, `agent_id`, `version`, `definition_hash`, `environment`, `key_id`, `state` (`ACTIVE`/`REVOKED`), `generation_activated`, `generation_revoked`, `revoked_reason`, timestamps | approval writer |
| `VERSION#<v>` | `current_activation_id`, `generation` (= the activation's `generation_activated`) | approval writer |
| `GENERATION` | `generation` (monotonic per agent) | approval writer |

**Writes** are one `TransactWriteItems` each, every item conditional:
- *activate*: generation `g → g+1` (`generation = :g` or `attribute_not_exists`); put the activation (`attribute_not_exists`); move the version pointer (`generation = :previous` or `attribute_not_exists`); revoke the previous ACTIVE activation of that version (`state = ACTIVE`, reason `superseded`).
- *revoke*: generation `g → g+1`; `ACTIVE → REVOKED` (`attribute_exists AND state = ACTIVE`). No code path sets `ACTIVE` on an existing item; a revoked activation can never return (re-approval = new record = new id).
- Concurrent writers: exactly one transaction commits; the others get `ActivationWriteConflictError` and write nothing. The writer verifies the signature against the anchors before storing (an unverifiable or compromised-key record is never stored).

**Reads** (runtime role, `GetItem` only, `ConsistentRead=true`): pointer → activation. Missing pointer → typed `UnknownActivationStatus(not_found)`. Every other anomaly raises and the Core check refuses with `activation_status_unavailable`: dangling pointer, partition/identity/version/hash/environment mismatch, tampered payload, pointer generation mismatch, invalid state, `ACTIVE` with a revocation generation, untrusted/compromised key, invalid signature, generation lower than previously observed in this process, an activation previously seen `REVOKED` reported `ACTIVE`, throttling (`throttled`), access denied, timeouts and outages (2 s connect/read timeouts, 2 attempts). `load` (start-up) returns only the current ACTIVE signed record.

## 3. Keys

- **Key ids:** the record's `key_id` selects a KMS key through an explicit map (signer) and an anchor (runtime); unknown ids are refused, never a fallback.
- **Rotation overlap:** several anchors may be trusted at once; activations signed by either verify (tested).
- **Compromised keys:** trust-anchor documents now accept `revoked_key_ids` (Harness 0.6.1). A revoked key is never trusted even if still listed; stored activations signed by it fail the status read (run refused), new ones are never written, start-up is refused. Taking effect requires redeploying the read-only anchor file (SSM-based reload is deferred).

## 4. Customer IAM (`panasa_providers_aws.iam`)

| Role | Allowed | Explicitly denied |
|---|---|---|
| signer | `kms:Sign` (ECDSA_SHA_256, RAW) and `GetPublicKey`/`DescribeKey` on the activation keys only | `dynamodb:*` |
| approval writer | `GetItem`, `PutItem`, `UpdateItem`, `ConditionCheckItem` on the activation table | deletes, batch writes, PartiQL, table changes/restores, `kms:Sign` |
| runtime reader | `GetItem` on its own partition (`dynamodb:LeadingKeys`) | everything else on the table (`NotAction`), `kms:Sign`/`Verify`/`GetPublicKey` |

Tests assert the separation (one role may sign, one may write, none both; no wildcard allows; reader confined to its partition).

## 5. Audit

New Core types: `agent.activation_signed`, `agent.activation_recorded`, `agent.activation_revoked` — attributes `activation_id`, `version`, `generation`, `key_id`, `reason_code`, `superseded_activation_id` only; never the signature, the record payload or the approval reference (tested). Runtime refusals keep `agent.activation_refused` with reason codes.

## 6. Test results and AWS integration evidence

| Suite | Result |
|---|---|
| Runtime Core | 1340 passed (engine checks and legacy parity included) |
| Agent Harness | 332 passed (+8 compromised-key tests) |
| panasa-providers-aws | 113 passed, 3 skipped (live suite) |
| mypy strict / Ruff | clean in all three packages |

Requested scenarios (emulated AWS, `moto`, in-process, never contacts AWS):

| Scenario | Tests |
|---|---|
| Cross-tenant isolation | other tenant/agent reads UNKNOWN; an item copied into another partition is rejected; `#` in identifiers refused |
| Concurrent activation writes and revocations | deterministic gated races: 3 concurrent activations → 1 winner; 2 revocations → 1 winner; activation vs revocation → 1 winner, never a revoked activation left ACTIVE; generation advances exactly once |
| Revocation across replicas | 3 independent readers refuse immediately after revocation |
| Missing / mismatched records | unknown version (typed), dangling pointer, 7 tampered fields, tampered payload, reverted revocation, regressed generation |
| Throttling and outages | 3 throttling codes, access denied, connection error, timeout, missing table → fail closed (status, Core check, start-up) |
| Signing-key rotation and revoked public keys | overlap verifies; compromised key rejected for stored and new activations and at start-up |
| Tampered signatures and wrong key | wrong KMS key, swapped signature → refused |
| Status changes during execution | revocation or re-approval while the model is answering → next tool call refused, run fails `policy_blocked`, later runs refused |
| Production start-up refusal | no activation, store unavailable, revoked activation, unreadable anchors, compromised signing key, writable anchors, non-P-256 anchors |
| Core contract kits | `check_activation_status_reflects_revocation`, `check_activation_status_unknown_is_typed` pass on the real adapter |

**Real AWS account: NOT verified.** No AWS test-account credentials are available in this environment, and contacting a cloud account is outside what this session may do without explicit authorisation. Emulation does not prove DynamoDB strong consistency, transaction isolation or IAM enforcement. The opt-in suite `tests/test_live_account.py` (`PANASA_AWS_LIVE_TESTS=1`, test account only) covers cross-replica revocation visibility on real DynamoDB, runtime-role write/partition denial and writer-role signing denial; it must be run by an operator of the dedicated test account before production approval (DT-50).

## 7. Remaining risks

1. **Real-account consistency and IAM unverified** (DT-50).
2. **Check-to-action race (RV-1):** a revocation committed after the pre-tool status read but before the tool executes does not stop that one call; an in-flight model call completes; long-running tools are not cancelled. Measured window: one `GetItem` round trip plus local work (no other I/O between the read and the tool call).
3. **Compromised-key response requires redeploying the anchor file** (no live reload; SSM deferred).
4. **Unsigned status items (D4):** an actor with the approval-writer role can revoke or supersede activations (denial of service) but cannot make an unsigned or untrusted record ACTIVE for the runtime (every read re-verifies the signature and recomputes the content-addressed id).
5. **Per-process monotonic guard** does not survive restarts; protection against restored/stale data relies on generation checks within a process and on the table not being replicated (global tables forbidden).
6. **Shared cross-replica quota quarantine** is still per process — required before real quota production approval (carry-forward, DT-51).
7. The legacy-specification snapshot keeps the outdated F11 wording by rule; active documentation supersedes it (`CLAUDE_COMMON.md` §3, `P0_PHASE4A4A_RESOLUTIONS.md` §2).

## 8. Readiness for Phase 4A.5-2 (key ring + invalidation)

Ready: SDK seam with timeouts/error classification, emulation fixtures, the conditional-transaction and generation patterns (directly reusable for the key-ring generation item), IAM-policy test pattern, composition path. Before starting: confirm P4A4-D11 (Secrets Manager material + DynamoDB metadata) and P4A4-D6 (invalidation messaging optional), and schedule the DT-50 live run so 4A.5-2 does not stack further unverified consistency assumptions.
