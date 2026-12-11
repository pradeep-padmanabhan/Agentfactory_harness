# P2-R1 — SEC-F03 Implemented Controls and Residual Compromised-Runtime Risk

Status: implemented locally under AR-20261210-P2R1-FINAL-IMPLEMENTATION-01 §2 (2026-12-10).
Local only. Not AWS-validated, not production-ready. The gated migrations 0029 and 0030 are
applied to **disposable databases only**; the persistent databases are unchanged.
Design proposal: `P2R1_SEC-F03_CHECKPOINT_INTEGRITY.md`.
Decisions: `P2R1_DECISIONS_F01_F03_FOR_APPROVAL.md`.

**Finding classification: SEC-F03 is PARTIALLY REMEDIATED.** The original history-injection
attack (S-005 T3) is refused in every tested configuration. A compromised runtime that holds
its own subject-key file can still inject history **on any store where 0030 is not
activated**. The independent grey-box check `p2r1_f03_residual_remaced_injection_without_0030`
reproduces this. Following the rule in §2 of the instruction, the finding is not closed.

## 1. What was implemented

| Control | Where | What it stops |
|---|---|---|
| **D-F03-1** — keyed payload integrity | `runtime-core` `contracts/checkpoint_integrity.py` (`HmacCheckpointSealer`); harness `checkpoint_integrity.py` (`CheckpointIntegrityGuard`) | Any payload that differs from the bytes the runtime sealed for this tenant, agent, run, sequence and reference. Covers database-credential tampering on every store (Postgres, SQLite, local). |
| **Gap 1** — distinct legacy refusal | `checkpoint_integrity_unverified_legacy` refusal; `panasa-db checkpoint-readiness --tenant` (read-only, exit 6 `DRAIN_REQUIRED`) | Silently trusting checkpoints written before D-F03-1. The report lists unfinished unsealed runs, so operators can drain them before upgrading. |
| **D-F03-2** — append-only payload rows (gated **0029**) | trigger `checkpoint_payloads_append_only`; `REVOKE DELETE` from runtime; content-addressed refs `payloads/{run}/{seq}/{sha256[:32]}` | In-place rewrite or deletion of an existing payload row by the runtime login. An UPDATE is accepted only if it leaves the row unchanged. |
| **Gap 2** — Decision-Authority binding (gated **0030**) | `reviews.checkpoint_sequence/digest/committed_at`; `commit_review_checkpoint` (SECURITY DEFINER, runtime-only, write-once, digest computed by the database); `review_commitment_holds`; guards on claim and decision (`PD004`); harness `_commit_pause` / `_check_commitment`; DA and runtime decide routes return 409 `checkpoint_commitment_mismatch` | Swapping the checkpoint of an approval-bound pause for a different (even validly re-MACed) one, before the decision or between approval and resume. |

Ordinary (non-review) checkpoint operations do **not** go through the Decision Authority.

## 2. Independent evidence (grey-box, `security-testing/tests/greybox/test_zz_p2r1_f03.py`)

| Check | Store | Result |
|---|---|---|
| Legitimate pause → approve → resume, exactly once, commitment recorded | 0029+0030 | secure (positive control) |
| Replay of a consumed approval | 0029+0030 | refused (409), one transfer |
| Original S-005 T3 in-place rewrite | 0029+0030 | refused at the database (`CheckViolation`) |
| Original S-005 T3 in-place rewrite | routine (no 0029) | write succeeds; HMAC refuses at resume (409); history never reaches the model |
| Compromised runtime (login + key file), re-MACed injection before the decision | 0029+0030 | decision 409; resume 409; zero transfers |
| The same after approval, before resume | 0029+0030 | resume 409; zero model calls |
| Re-MACed forged next sequence | 0029+0030 | refused |
| Runtime login rewrites or re-records the commitment | 0029+0030 | refused (privilege / `PD004`) |
| **Residual:** re-MACed injection | routine (no 0030) | **reproduced**: resume completed and the injected history reached the model |

Harness-level tests (`packages/agent-harness/tests/security/test_p2r1_f03_gap2_commitment.py`) and
database tests (`packages/providers-postgres/tests/test_p2r1_f03_commitment_db.py`) cover the
same properties, plus: concurrent resumes (exactly one claim), key revocation, audit failure,
the decider login being refused at decision, and the read-only readiness report.

## 3. Residual risks (accepted only by explicit architecture decision)

1. **Stores without 0030.** This includes the persistent databases, which cannot be upgraded
   without a separate approval, as well as SQLite and local stores. On these, Gap 2 is not
   enforced, and a runtime holding its key file can re-seal a forged checkpoint. D-F03-1 still
   stops an attacker who has only database credentials.
2. **Runtime compromised at the pause.** The commitment records whatever the runtime wrote when
   it paused. A runtime that is already compromised at that moment controls what gets committed.
   The reviewer sees the reviewed call (digest-bound by SEC-F25) but not the history.
3. **Non-review checkpoints** (ordinary step saves, timers, recovery) are protected only by
   D-F03-1, by design. Routing them through the Decision Authority was explicitly rejected.
4. **Consistent rollback.** If a compromised runtime restores both the checkpoint and the
   payload to the exact committed state, the restore is accepted. The check is state-based, and
   that state is the one that was approved.
5. **Upgrade boundary.** Reviews still pending when 0030 is activated have no commitment and
   can never be claimed. Unsealed checkpoints that predate D-F03-1 are refused with
   `checkpoint_integrity_unverified_legacy`. Operators must drain both first, using
   `panasa-db checkpoint-readiness`. Timed-out reviews that were never committed stay visible
   (the sweeper cannot claim them).
6. **Key custody.** Anyone who can read the subject-key file or secret can forge D-F03-1 MACs.
   The key must stay in customer-controlled secret storage with runtime-only read access.

## 4. What would close SEC-F03

- Approved activation of 0029 and 0030 on every persistent store, after a drain verified with
  the readiness report.
- An architecture decision accepting residuals 2–4, or a further control for them (for example,
  history digests shown to the reviewer). This is out of P2-R1 scope.
