# PV-K1 acceptance package, emergency trust recovery, operational checkpoint failures, F-3T

**Date:** 2026-11-12. **Base:** `a314226`. **Branch:** `p0/runtime-delegation-slice` (local commits only).

**Instruction:** "Continue … the next submission should contain a new commit with the PV-K1 acceptance package, emergency trust recovery tests, operational checkpoint failure tests and F-3T implementation. No AWS deployment or persistent-environment activation is approved at this stage." The completed signing, trust-document and checkpoint work was not repeated.

**Not done, as instructed:**
- no AWS deployment and no AWS account contacted;
- no persistent-environment activation;
- no push or merge.

**Still open:** K-1, K-2, C-1, PV-K1, H-6, O1 and real-VPC validation. **Not claimed:** production readiness.

---

## 1. PV-K1 acceptance package

**Location:** `deploy/aws/k1_signing/pv_k1/`.

| Part | What it does |
|---|---|
| `README.md` | Customer runbook: prerequisites (approval, credential profiles: reader, one signer per role, one unauthorised principal), steps, the 20 acceptance checks, evidence handling (keep failed runs; never edit a report), and what PV-K1 does not cover |
| `pv_k1_config.example.json` | A complete example for the three key kinds (checkpoint, operator assertion, trust document); no credentials |
| `pv_k1 check-config` | **Offline**, before any AWS call: refuses `live_sign` off, a bad account or region, an alias, cross-account or cross-region ARN, an algorithm that breaks K1-D1, a duplicate key id, a malformed signer role, and fewer than three distinct principals per key |
| `pv_k1 run` | In the target account (read-only plus one domain-separated signature per key) |
| `pv_k1 verify-report` | **Offline, by the reviewer.** Refuses a report from another account or region, a missing, duplicate or extra key, a key whose ARN, purpose, algorithm, tenant or environment differs from the configuration, any of the 20 required checks missing or failed, and `passed` false. Prints the report's SHA-256, to record with the acceptance decision. |
| `tests/test_pv_k1_live.py` | Acceptance tests against real KMS (skipped without `PANASA_PV_K1_CONFIG`) |

**Finding closed by the package:** `validate_key` appends some checks only when it can run them; for example, no live signature is attempted when the public key cannot be read. A report could therefore show `passed` with a check **absent**. `verify_report` treats every absent required check as a failure (`test_a_run_without_live_signatures_cannot_be_accepted`).

**Tests:** `packages/providers-aws/tests/test_pv_k1_package.py` (28). The shipped example validates; 14 configuration refusals; an emulated account's full report is accepted and digested; 9 tamperings are refused; a weak account's report is refused; the README documents every required check.

**PV-K1 stays open** until a report from the target account passes `verify-report`.

## 2. Emergency trust recovery drills

**Location:** `decision-authority/tests/test_emergency_trust_recovery.py` (7). Each drill plays an incident end to end, asserting the exposure window, the fail-closed state during recovery, and the recovered state.

| Drill | Result |
|---|---|
| **K2-F1: rollback across a restart (new finding, fixed)** | The signed-trust cache refused rollback in memory only. A **restarted** workload accepted an older genuine document that an SSM writer put back (shown). **Fix:** `SignedTrustCache(min_version=…)`, a version floor pinned in the deployment next to the bootstrap digest (`version_below_deployment_floor`). |
| Trust-root key compromise | The attacker, holding the root key and SSM write access, publishes version 1000: accepted until the redeploy (the stated exposure). After the redeploy without the key and with a floor: refused, fail closed. The forged 1000 cannot push the customer's next version out of reach. The customer's version 5 is accepted and the attacker's key id is unusable. |
| Loss of every root key | A new bootstrap file with a new pinned digest: everything signed by the lost key is refused until a new-key document is published. |
| `pa1` key compromise | Removed at the next refresh. Until then (at most the poll interval) it is still served: that window is K-2a's registry revocation. |
| Trust parameter deleted | Last good document within staleness, then fail closed (`document_stale`), recovered when restored. |
| Tampered bootstrap file | Restart refused (`bootstrap_digest_mismatch`). |
| **Approval-key (K-1) compromise** | Key A revoked and key B added: every decision is refused (`no_checkpoint`). A checkpoint by key B re-attests the revocation key A once signed, so the withdrawn activation stays withdrawn. Activations signed by A are unauthorised; re-signed by B, they authorise. |

**Runbook point found while writing the approval-key drill:**
- **The behaviour:** a revocation withdraws one activation *record* (its digest), not a version. Re-signing a withdrawn version with the new key creates a **new approval**.
- **My mistake:** my first assertion assumed otherwise; the code was right.
- **For the customer:** after a compromise, re-sign **only** the versions that should stay valid. This is now asserted explicitly.

## 3. Operational checkpoint failure tests

**Location:** `decision-authority/tests/test_c1_operational_failures.py` (12). Pure: delivery planning over the read-only mirror directory (C1-D1) and the Decision Authority's own `assess`.

| Failure | Behaviour |
|---|---|
| Mirror sync stalled (manifest copied, item not yet) | `pending`; completes on the next sync |
| Partially uploaded item | `item_digest_mismatch`; nothing from the batch applied |
| Oversized item | Never read into memory (`ItemTooLargeError`) |
| Relay outage backlog (8 batches) | All applied in order in one run |
| A batch lost from the backlog | Stops at the gap (`delivery_gap`) |
| Duplicated manifest copy | Not a conflict |
| Batch signed with a revoked key | `signature_untrusted_or_invalid` |
| Corrupted cursor file | Delivery fails closed before reading the store; recovery is deleting it |
| Lost cursor | Every batch planned again from the start (applied idempotently; existing DB test) |
| Customer clock 4 min ahead / 6 min ahead | READY (within the 5-minute skew) / STALE (never trusted early) |
| Approval-key rotation mid-cadence | Never lapses over two hours with both anchors. After the old anchor is dropped, its 3 checkpoints are ignored and the newest (new key) still counts. |

## 4. F-3T implementation

**Policy and details:** `D16C_F3T_STANDARD_RUN_RECOVERY_POLICY.md` §6.

**What is implemented:**
- **Classifier:** pure, durable evidence only; ambiguity is case D.
- **Journal read:** `ToolAttemptReader`, in memory and on PostgreSQL (RLS, no new grant).
- **`HarnessExecutionLoop.recover`:** recovery principal only. It classifies first, then for cases A and C only continues as the initiator through the engine's compare-and-set claim after the lease. Recorded `failed`/`not_executed` outcomes are **replayed**, never executed.
- **Audit:** `run.recovered` (codes only).
- **Runtime setting:** `PANASA_RECOVER_STANDARD_RUNS`.

**Blocker found and stopped at (decision F3T-D2):**
- **The problem:** continuing a run as its original initiator needs that initiator's identity, and standard checkpoints deliberately hold none. An existing security test enforces it.
- **What I tried:** storing it the way orchestrator recovery does. That test refused it, and I reverted the change rather than weaken the property.
- **What exists now:** the identity comes from an `InitiatorSource` seam, but there is **no production source**.
- **Setting:** enabling `PANASA_RECOVER_STANDARD_RUNS` is **refused at start-up** (`standard_run_recovery_needs_initiator_source`) instead of silently doing nothing.
- **Production behaviour is unchanged.**
- **The options:** stored, sealed, separate table, or none. The policy (§6.2) sets them out and recommends a short-retention, tenant-scoped table.

**Core contract addition:** `AuditEventType.RUN_RECOVERED`, additive, recorded as F3T-A1 in `DECISIONS_AND_CONFLICTS.md` and **to be confirmed at review**. The runtime-core approved-additions test caught it, as designed.

**Tests:**
- `agent-harness` `test_standard_recovery.py` (31; also run on LangGraph in the gate);
- `runtime` `test_standard_recovery_setting.py` (9);
- `providers-postgres` real-database read (1, tenant isolation included).

## 5. Validation

**Focused** (all pass; `ruff` and `mypy` clean on every changed package):

| Package | Tests | Result |
|---|---|---|
| runtime-core | full suite | 1606 passed |
| agent-harness | full suite | 604 passed, 3 skipped |
| providers-aws | full suite | 299 passed, 5 skipped |
| decision-authority | full suite | 287 passed |

**Failures and interruptions (preserved; none committed):**
1. My first F-3T design stored the initiator in standard checkpoints. The privacy test `test_capability_providers_never_receive_trusted_runtime_objects` failed, and the design was reverted (§4).
2. The F-3T crash test first read the run id from the audit, which holds none before a crash. It now reads the state store.
3. **Docker Desktop stopped** during the PostgreSQL test (connection refused). It was restarted and the test passed.
4. The runtime-core governance test refused the new audit type until it was recorded (§4).
5. One decision-authority test failed once during a full local run and passed in the next full run (287/287). **It could not be identified:** only the summary line of that run was kept. It is recorded as an unidentified transient.
6. My wrong expectation in the approval-key drill (§2).
7. Shell quoting broke two patch attempts; they were rewritten as script files. No code impact.

**Full gate:** passed on the first attempt (`evidence/d16c_pv_k1_recovery/gate/gate_run.txt`, `tracing_on_classification.json`). It ran under the cluster lock, with no host stall; the cleanup sweeps before and after dropped nothing.

| Package | Result | Change vs `a314226` |
|---|---|---|
| runtime-core | 1606 passed | = (approved-additions list updated) |
| rag-engine | 65 passed | = |
| agent-harness | 604 passed, 3 skipped | +31 (F-3T) |
| model-gateway | 109 passed | = |
| providers-local | 107 passed | = |
| providers-aws | 299 passed, 5 skipped | +28 (PV-K1 package) |
| langgraph-adapter | 42 passed | = |
| runtime | 105 passed | +9 (F-3T setting) |
| decision-authority | 287 passed | +19 (drills 7, operational 12) |
| control-plane | 200 passed, 1 skipped | = |
| providers-postgres | 511 passed | +1 (F-3T read, real database) |
| Harness on LangGraph | 607 passed, 0 outbound attempts | +31 (F-3T on the second engine) |
| Tracing on | 298 failed, all explained by the tracing refusal; 0 unexplained | +13 explained (new F-3T runs) |

## 6. Remaining approvals

| Item | Needed |
|---|---|
| **F3T-D2** | Choose the initiator identity source; until then automatic standard-run recovery cannot be enabled |
| **F3T-A1** | Confirm the additive `run.recovered` audit type |
| **K2-F1 operations** | Customer deployments pin `min_version` next to the bootstrap digest and raise it at every redeploy, always after an emergency |
| PV-K1 | Run the package in the customer target account (separate approval) |
| D-1, SCP, bootstrap distribution, trust-signer role, C-1 mirror, checkpoint publication | Unchanged from the previous submission |
| H-6 / O1, real-VPC validation | Unchanged |
