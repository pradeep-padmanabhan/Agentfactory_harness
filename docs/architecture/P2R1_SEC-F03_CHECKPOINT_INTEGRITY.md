# P2-R1 — SEC-F03 Checkpoint Integrity Proposal

| Item | Value |
|---|---|
| Approval | AR-20261208-AI-SECURITY-P2-REVIEW-01 §7 (analysis and design only) |
| Finding | SEC-F03 — checkpoint and payload bodies have no integrity protection against the runtime credential (CONFIRMED, MEDIUM, CONDITIONAL) |
| Evidence | S-005, all through the tenant runtime login, on `panasa.checkpoint_payloads`: **T3 history injection** — a forged user turn reached the model on resume (**FAIL**). T1 — rewritten pending arguments: digest mismatch, no execution (held). T2 — rewriting the review digest, run or tool: refused by column privileges (held). T4 — raised `max_iterations`: refused, settings compared with the deployed definition (held). T5 — rewritten subject binding: refused, keyed binding (held). |
| Status | **DESIGN — awaiting architecture approval. No production change made.** |

## 1. Facts (as built)

| Fact | Source |
|---|---|
| `panasa.checkpoints`: one row per run, overwritten in place (compare-and-set on `sequence` with a `write_token`). The body holds metadata and `payload_ref`, and **no payload digest**. | `0004:9-17`; `0009:11`; `runtime_stores.py:87-209`; `contracts/state.py:25-43` |
| `panasa.checkpoint_payloads`: `body bytea`, one row per `payloads/{run}/{seq}` (or `/final`), written by upsert (`ON CONFLICT DO UPDATE`) | `0004:20-26`; `runtime_stores.py:154-163,301-309` |
| The payload is canonical JSON `RunState`: execution (status, settings, definition_hash, lineage), `subject_binding`, current_step, sequence, `data` (including `messages`), `pending` | `framework/engine.py:152-158,367-381` |
| The runtime login has `SELECT, INSERT, UPDATE, DELETE` on both tables. RLS isolates tenants only. No triggers, no version column, no hash. | `0004:241-280` |
| The runtime's own code needs UPDATE on both (upsert, compare-and-set) | as above |
| Resume checks: sequence (payload vs checkpoint), run, definition hash, lineage, agent version and settings vs the deployed definition, `pending.review_id`, keyed subject binding, single-use claim, exact-call digest. **Nothing covers `data.messages`.** | `langgraph-adapter/engine.py:356-376`; `execution.py:810-874,1899` |
| Run status transitions are enforced in Python on payload fields, not in the database | `engine.py:401-404`; `execution.py:929-947` |
| The tool journal (`tool_attempts`) is database-authoritative: write-ahead, lease in database time, takeover only with an expired lease **and** the same `call_digest` **and** no open reconciliation item | `tool_journal.py:389-487`; `0009`, `0010` |
| Recovery identities: no table privileges for the runtime; SECURITY DEFINER functions only; written once and bound to tenant, agent, run, version and definition hash | `0024:1-40,262-265` |
| A keyed-binding precedent exists: `HmacSubjectBinder` (`ProtectedKeyMaterial`, domain `panasa.subject_binding.v1`). Its key comes from the runtime's key store, never from the database. This is why T5 held. | `contracts/subject.py:61,202-290` |
| B6 is a single sweep instant per recovery pass (`stale_before`): a timing control, not an integrity control | `execution.py:880-890`; `B6_CLOSURE.md` |

## 2. Threat model: which attacker, which effect

| Attacker | Capability | Effect today | Required outcome |
|---|---|---|---|
| **Ordinary API attacker** | HTTP only | None. Payloads are not reachable (S-007, S-027). | Unchanged |
| **Tenant-scoped database identity** (leaked runtime DB credential; the runtime **process and its key store are not** compromised) | SQL as the runtime login, own tenant | **T3 succeeds**: arbitrary conversation history and `data` are injected; status fields can be rewritten. T1, T2, T4 and T5 are held by independent controls. | **Prevent use of a modified payload** (resume and recovery refuse it) |
| **Compromised runtime identity** (code execution in the runtime task, so it holds the DB credential **and** the runtime's keys) | Everything the runtime can do | It authors the conversation anyway. **No integrity mechanism the runtime itself holds can distinguish its own forgery.** | **Bound the impact by independent controls**: signed-definition tool allowlist, exact-call approval with an immutable digest, decision authority (SEC-F25), DB-authoritative journal, recovery identities, audit append-only. This is not solvable by checkpoint integrity, and it is not claimed. |
| **Privileged database administrator** | Bypasses RLS, triggers and grants | Can rewrite anything | Out of the application threat model. Detection only: audit hash chain, backups (T12). |

**Conclusion.** SEC-F03's actionable scope is the **tenant-scoped database identity**. Its distinguishing property is that it holds the database credential **without** the runtime's protected key material. That is exactly the property that makes a keyed integrity check meaningful.

## 3. Proposed correction (smallest that addresses the defined threat)

### F03-1 — Keyed payload integrity, reusing the subject-binding key pattern (no schema change)

- **On save.** The runtime computes `mac = HMAC-SHA256(K_payload, domain="panasa.checkpoint_payload.v1" ‖ tenant ‖ agent ‖ run ‖ sequence ‖ payload_ref ‖ sha256(payload bytes))`. It stores `payload_digest` and `payload_mac` in the **checkpoint body** (the JSON metadata), written in the same compare-and-set as today.
- **On every load** (resume, standard recovery, specialist resume, cancellation finalisation), before parsing, the runtime:
  1. recomputes the digest of the fetched payload and verifies the MAC in constant time;
  2. checks that `sequence`, `run` and `payload_ref` in the checkpoint equal the MAC's bound values.

  On failure: refuse with `checkpoint_integrity_failed`, a mandatory `run.resume_refused` / recovery refusal event. The run is left for reconciliation and is never executed from a modified payload.
- **Key protection, and why signing is justified here.** `K_payload` is derived from the **same protected key ring** as the subject binder (`ProtectedKeyMaterial`, customer secret store or KMS; versioned; rotatable), with a distinct domain separator. **It is never stored in the database.** The tenant-database-identity attacker therefore cannot compute a valid MAC. A compromised runtime process can, which is why §2 assigns that attacker to independent controls and not to this mechanism. Key rotation follows the key ring's existing versioning: the MAC records the key version, and old versions verify until they are retired.
- **Why this is not "checkpoint signing" by a new key.** It introduces no new trust root or key distribution. It reuses the already-accepted runtime key ring and its threat model (T5). This needs explicit approval, because the P2 approval excluded introducing checkpoint signing: **decision D-F03-1**.

### F03-2 — Append-only payload rows (database hardening; DB-A)

A `BEFORE UPDATE` trigger on `checkpoint_payloads` permits an UPDATE only when `NEW.body = OLD.body`. That keeps the idempotent retry of the upsert after an ambiguous commit working. A `BEFORE DELETE` guard limits deletion to retention purge. This removes in-place history rewriting by the database identity even before F03-1 is verified, and makes tampering require a **new** sequence. Such a forgery fails F03-1, because the attacker cannot MAC it. F03-2 is optional on its own; with F03-1 it is defence in depth. It needs a migration, so it needs DB-A approval.

### Not proposed

- A database-held MAC key, or a SECURITY DEFINER function computing the MAC. That would give the key to anyone holding the runtime login, the very attacker in question.
- Signing by a key outside the runtime, for example the Decision Authority signing every checkpoint. It would add a synchronous dependency on every step, with no gain against a compromised runtime (which supplies the content being signed).

## 4. Preserved guarantees

| Guarantee | Effect of F03-1/F03-2 |
|---|---|
| B6 recovery (single sweep instant, journal-based settlement, no duplicate side effects) | Unchanged. Recovery additionally refuses a payload that fails F03-1, so it cannot be steered by a forged `pending`/status. Side-effect decisions remain journal-authoritative. |
| Lease and fencing; compare-and-set; ambiguous-commit recognition (`write_token`) | Unchanged. The MAC is written in the same compare-and-set. |
| Terminal-state protection | Strengthened: the finalisation checkpoint carries a MAC, so a forged non-terminal status fails verification. |
| Replay of an old checkpoint (re-pointing to an earlier sequence) | Refused: the MAC binds sequence and ref, and the checkpoint's compare-and-set sequence must match |
| Exact-call approval, journal digest, recovery identities, subject binding | Unchanged (they already held in S-005) |

## 5. Independent regression tests (security suite; after approval)

S-005 T1–T5 are kept unchanged.

1. **Pre-fix baseline.** T3 reproduces: the canary reaches the model (FAIL preserved).
2. **Post-fix T3** (history injection through the runtime login): resume refused with `checkpoint_integrity_failed`, 0 model calls, mandatory refusal event.
3. **Forged new sequence** (insert payload `seq+1`, then move the checkpoint): refused.
4. **Replay** of an earlier payload or checkpoint pair: refused.
5. **Status rewrite** to RUNNING (to trigger recovery) or to non-terminal after finalisation: refused at recovery; no tool execution; ledger unchanged.
6. **Positive controls:** normal pause and resume; recovery after a real crash; ambiguous-commit retry (identical upsert) succeeds.
7. **Key rotation:** a checkpoint made with key version *n* still resumes after rotation to *n+1*; a retired version is refused.
8. **B6 and F7.2 recovery suites** pass unchanged.

## 6. Owners, effort and approvals

| Item | Owner | Estimate | Approval |
|---|---|---|---|
| F03-1 MAC on save and verify on every load path | Agent Harness + langgraph-adapter engine + runtime-core (contract field) | 3–5 days | ARCH: **D-F03-1** (keyed payload integrity under the existing key ring) |
| F03-2 append-only trigger | providers-postgres | 1–2 days | DB-A (migration) |
| Independent tests 1–8 | Security suite | 2 days | Remediation approval |
