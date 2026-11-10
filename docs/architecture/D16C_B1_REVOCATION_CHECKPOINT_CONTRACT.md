# D16-C B-1: Revocation checkpoint contract

**Status:** written **before** implementation (D16-C "Next Security Gate After Migration 0022", Priority 1). The implementation and its evidence are in `D16C_SECURITY_GATE_B1_E1_C1_D1.md`.

**Scope:** the customer approval system, the relay (writes), and the Decision Authority (reads and enforces).

## 1. Customer authority and signing keys

- Only the **customer's approval system** issues checkpoints, as it issues activation records and revocations. Panasa components never sign one: no Panasa component holds a customer private key.
- A checkpoint is signed with a key from the **customer activation trust anchors**: the same set the Decision Authority and the relay already load (`PANASA_DA_ACTIVATION_TRUST`; public keys only; one algorithm per key, Ed25519 or ECDSA P-256).
- The key id in a checkpoint is a selector, never a reason to trust.
- **Domain separation.** The signed bytes are `panasa.revocation-checkpoint.v1\n` followed by canonical JSON (sorted keys, no whitespace, UTF-8). They can never be confused with an activation record, a revocation or a delivery manifest.

## 2. Tenant and environment binding

- A checkpoint names exactly one `tenant_id` and one `environment` (`production` | `development` | `test`). It covers every agent and version of that tenant in that environment.
- The Decision Authority judges only checkpoints naming its own tenant and environment. Any other checkpoint is ignored as invalid.
- Storage (migration 0023, `activation_revocation_checkpoints`):
  - row-level security binds each row to the authenticated tenant login;
  - only the tenant's relay may insert;
  - only the tenant's decider may read.

## 3. Monotonic sequence

- `sequence` is a positive integer, strictly increasing per (tenant, environment), assigned by the customer.
- The Decision Authority uses the **highest verified sequence**. An older checkpoint, replayed or delivered late, can never replace a newer one.
- **Conflict.** Two verified checkpoints with the same sequence and different content are a conflict, and every decision is refused until resolved. The customer resolves it by issuing a higher sequence; nothing is ever deleted.

## 4. Cryptographic binding to the complete revocation state

- `revocation_digests` is the **complete** set of revocations in force for the tenant and environment at `issued_at`.
- Each entry is the `revocation_digest`: SHA-256 of the revocation's canonical signed payload. The list must be sorted and unique, and holds at most 10,000 entries.
- Because the list is inside the signed payload, the checkpoint signature commits the customer to exactly that set. Nothing can be added, removed or substituted without invalidating the signature.
- A checkpoint lists revocations, not activations: an empty list means "no activation is revoked".

## 5. Freshness and publication cadence

| Parameter | Value | Where |
|---|---|---|
| Maximum freshness interval (`max_age`) | **60 minutes** by default; configurable per deployment, up to 24 h | Decision Authority: `PANASA_DA_REVOCATION_MAX_AGE_SECONDS` |
| Validity window | `valid_until - issued_at` must be > 0 and ≤ `max_age` | Checked per checkpoint |
| Clock skew | 5 minutes (`CLOCK_SKEW`), the same as activation records | `issued_at` may be at most this far in the future |
| Publication cadence (customer obligation) | **At least every 15 minutes** (≤ `max_age` / 4), and **immediately** after any revocation is issued | Customer runbook |

A checkpoint is **stale** when any of these holds:
- `now >= valid_until`;
- `now - issued_at > max_age`;
- `issued_at > now + skew`.

## 6. Missing, stale, conflicting and incomplete state

Assessed at every decision and resolution, from the stored rows, after verification:

| State | Condition | Decision Authority |
|---|---|---|
| `no_checkpoint` | No verified checkpoint for the tenant and environment | `503 no_checkpoint`; nothing recorded |
| `revocation_state_stale` | The highest verified checkpoint is stale (§5) | `503 revocation_state_stale` |
| `checkpoint_conflict` | §3 | `503 checkpoint_conflict` |
| `revocation_state_incomplete` | The highest verified checkpoint lists a digest with no stored revocation of that tenant and environment whose canonical payload has that digest | `503 revocation_state_incomplete` |
| `ready` | Otherwise | Activations judged as before (§7) |

**What counts as invalid.** Anything forged or invalid (unparsable, another tenant or environment, a bad or untrusted signature, a validity window longer than `max_age`) is **ignored**. It can neither satisfy readiness nor mask a valid checkpoint.

**Why 503.** These responses are 503 (temporarily unable to decide; retry after the customer publishes), never 409. The Factory reports them as `decision_authority_unavailable`, and nothing is recorded.

The read-only preflight reports the state.

## 7. Historical effective-time semantics

- A revocation withdraws exactly one activation (by `activation_digest`) for work that ran at or after `effective_from`. The 5-minute clock skew is judged towards the revocation.
- Work that ran earlier stays authorised by that activation. This rule is unchanged from 0022.
- Readiness concerns the revocation **state at decision time**, not when the work ran. Unless the state is `ready`, every decision is refused, historical ones included: a revocation that has not arrived could reach back.
- Decisions already recorded are never reopened or changed.
- The effective revocations under `ready` are:
  - **every revocation listed in the checkpoint**, by digest, whatever the current state of its signing key (§8);
  - plus **revocations stored after the checkpoint** that verify with the current trust anchors. They can only narrow.

## 8. Key retirement versus key compromise

| | Ordinary retirement (key removed from `anchors`) | Compromise (key listed in `revoked_key_ids`) |
|---|---|---|
| New activation records, revocations, checkpoints signed by the key | Not accepted | Not accepted |
| Existing activation records signed by the key | Stop authorising new decisions. The customer re-signs approvals still in use with the new key **before** retiring. | Stop authorising immediately (intended: the key may have been misused) |
| Revocations signed by the key and **listed in the current checkpoint** | **Remain effective** (re-attested by the checkpoint's current key). Retirement can never undo a revocation. | **Remain effective.** A revocation can only narrow, so honouring one the attacker may have forged costs availability, never security. |
| Revocations signed by the key and **not** in any current checkpoint | No longer verify | No longer verify |
| Checkpoints signed by the key | Ignored. The customer issues a checkpoint with the new key first. | Ignored. A higher-sequence checkpoint forged before the compromise was revoked no longer counts, so the honest highest checkpoint decides. |

**Rotation order (customer runbook):**
1. add the new key to the trust anchors;
2. issue a checkpoint with the new key that lists every revocation in force;
3. re-sign activation records still in use;
4. only then retire the old key.

**Compromise response:**
1. list the key in `revoked_key_ids` at once;
2. issue a checkpoint with an uncompromised key;
3. re-sign or withdraw approvals as needed.

**Compromise window.** Before the key is revoked, an attacker holding it could:
- issue activations or a checkpoint;
- a forged checkpoint that omits a revocation does **not** un-revoke it: a stored revocation not in the checkpoint still counts while it verifies, as it does during that window.

The window is bounded by how fast the customer revokes the key, exactly as for activation records today.

## 9. Not covered by this contract

- the concrete delivery transport (C-1);
- trust-anchor distribution (K-2, D-1);
- how the customer's approval system stores its authoritative state.
