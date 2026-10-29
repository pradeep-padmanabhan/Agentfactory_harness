# D16-C D-1 Follow-up: Production Keys, Runtime Database Privileges, End-User Identity

**Date:** 2026-10-29. **Status:** DESIGN AND REVIEW ONLY. Nothing in this document is
implemented or deployed. Every decision in §4 needs architecture approval before
implementation.

**Scope.** These are three of the five follow-up items set when D-1 was conditionally
accepted:

- production signing and public-key distribution (§1);
- the runtime database role (§2);
- application API-key identity (§3).

The other two (the virtual-clock test loop and nonce retention) are implemented; see
`D16C_TOOL_IDEMPOTENCY_REMEDIATION.md` §8.

Constraints that apply throughout (CLAUDE.md F0, R03, R04, R15, R17):

- everything runs in the customer's account;
- Panasa never holds customer keys or credentials;
- every outbound endpoint is explicitly allowlisted;
- security controls fail closed.

---

## 1. Production signing keys and public-key distribution

### 1.1 Today (local and PET)

| Element | Local implementation |
|---|---|
| Signing key | `FileKeyRing`: an Ed25519 private key in an owner-only file in the Factory's data directory |
| Issuer | `panasa-factory:<random id>`, one per Factory deployment |
| Distribution | The supervisor writes `operator_assertion_trust.json` (issuer and public keys) into each runtime's data directory |
| Runtime refresh | Re-read on every verification; a missing or invalid document fails closed (`503 identity_trust_unavailable`) |
| Rotation | `rotate` (new current key; old keys stay accepted, at most 4) and `retire` (removed and its file deleted), republished to every managed runtime |

The seam for production is the Factory's `Signer` protocol (`issuer`, `current_kid`,
`sign`, `trust_document`).

### 1.2 Key storage (proposal)

- **Signing key in the customer's AWS KMS, as an asymmetric signing key, one per Factory deployment.** The private key never leaves KMS. The Factory signs with `kms:Sign` over the `pa1` signing input.
- **Algorithm (decision K-1).** `pa1` is Ed25519-only today.
  - Whether KMS in the customer's region offers an Ed25519 key spec must be **verified before implementation**. I have not confirmed it.
  - If it doesn't, the contract needs an `alg` field (for example `EdDSA` | `ES256`), and the runtime verifier must pin the algorithm per key id, never trust it from the token.
  - That is a Core contract change (`pa2` or a versioned `pa1` field).
- **IAM:**
  - Only the Factory task role may call `kms:Sign` on that key.
  - Only a separate key-administration role may create, rotate or disable it, or schedule its deletion.
  - Runtimes have no KMS permission at all.
  - Key policy conditions pin the signing algorithm and the calling role.
- **Fallback (not recommended):** a private key in Secrets Manager, read by the Factory task. The key material would then sit in process memory. It is acceptable only with documented risk acceptance.

### 1.3 Distribution of public keys (proposal)

The trust document is public but **integrity-critical**: whoever can write it can add a key and
mint assertions. The proposal:

- **Location:** one customer-owned SSM Parameter per deployment (`/panasa/<deployment>/operator-assertion-trust`), versioned.
- **Writers:** only a trust-publisher role (the key-administration process). The Factory task role can read it but not write it.
- **Readers:** each runtime task role, read-only (`ssm:GetParameter` on exactly that parameter). This needs a VPC endpoint for SSM, consistent with R17's default-deny egress.
- **Document format (decision K-2, a contract change):**

  ```json
  {"issuer": "...", "version": 7, "not_after": "<ISO>",
   "keys": {"<kid>": {"public_key_pem": "...", "alg": "...",
                      "not_before": "<ISO>", "not_after": "<ISO>"}}}
  ```

  - `version` is monotonic. A runtime never accepts a version lower than one it has seen, which blocks rollback to a document that still trusts a retired key.
  - Per-key validity windows bound how long a forgotten key could be trusted.
- **Alternative:** bake the trust document into the deployment (ECS task definition or secret). That is simpler, but every rotation needs a redeploy. It is acceptable for a first production release if rotation is rare.

### 1.4 Runtime refresh

- **Poll** the parameter every `R` seconds (proposed 60 s), and once, rate-limited, on an unknown `kid`. An unknown `kid` is never accepted without a successful refresh.
- **Cache** the last good document in memory only, never on disk.
- **Reject** a document with a lower `version`, a past `not_after`, a different issuer, more than 8 keys, or a non-allowlisted algorithm.

### 1.5 Rotation, retirement and emergency revocation

| Step | Action | Wait before the next step |
|---|---|---|
| 1 | Create the new key; publish a document with old and new keys (`version` + 1) | ≥ `R` + maximum staleness `S` (every runtime has it) |
| 2 | Switch the Factory signer to the new key | ≥ 60 s lifetime + 5 s skew (old assertions expire) |
| 3 | Publish a document without the old key (`version` + 1) | ≥ `R` + `S` |
| 4 | Disable the old KMS key; schedule deletion per the customer's policy | — |

**Emergency revocation** (key compromise): publish a document without the key at once, then
disable the KMS key. Exposure is bounded by `R`, plus `S` for runtimes that cannot refresh,
plus the 60 s assertion lifetime. Assertions also remain bound to one decision and one nonce
and pass the runtime's grant re-check, so a leaked key cannot act for a person who holds no
grant.

### 1.6 Failure behaviour

| Condition | Behaviour |
|---|---|
| Refresh fails; a cached document is younger than `S` (proposed 15 min) and its `not_after` has not passed | Keep verifying with the cached document; raise an alert |
| Refresh fails beyond `S`, or the cached `not_after` has passed | Fail closed: `503 identity_trust_unavailable`; no decisions are recorded |
| A document fails validation (lower version, wrong issuer, bad key) | Ignore it, keep the last good one (subject to `S`), raise a security alert |
| KMS unavailable at the Factory | The Factory cannot sign: the decision is refused (`503`), never sent unsigned |
| Unknown `kid` | One rate-limited refresh, then `401 identity_assertion_invalid` |

**Tests to add with the implementation:**

- rotation overlap with no refused valid assertion;
- retirement takes effect within `R`;
- version rollback is refused;
- staleness leads to fail-closed;
- KMS outage refuses;
- unknown-`kid` refresh is rate-limited.

All are possible against LocalStack (KMS, SSM), with a real-VPC check later (PV).

---

## 2. Runtime database role: direct writes that bypass verified decisions

### 2.1 Findings (privileges as granted by the migrations)

| Table | Runtime privileges | What a holder of the runtime credential can do directly | Needed by the runtime for |
|---|---|---|---|
| `reviews` | `SELECT, INSERT, UPDATE, DELETE`, all columns (0004) | Set `status = 'approved'`, write any `decided_by`, `requested_by` or `decision_token`, delete a review | INSERT (request); UPDATE of `claimed`, `claim_token`, `claimed_at` (claim); `status = 'timed_out'` with `decided_at` (expiry latch); the decision (`decide_verified`). **DELETE is never used.** |
| `reconciliation_items` | `SELECT, INSERT, UPDATE` (0009) | Write any `resolution` and `resolved_by` | INSERT (sweep, T5); UPDATE of `lookup_*` (lookups); the resolution |
| `business_operations` | `SELECT, INSERT, UPDATE` (0010) | Release a claim (`state = 'not_executed'`) | claim, settle |
| `duplicate_approvals` | `SELECT, INSERT, UPDATE` (0010) | Pre-insert or alter an approval row's binding (reference, arguments digest) for a review. Consumption still requires that review to be approved, claimed and decided, so this widens what an already-approved review covers rather than creating approval from nothing | creation from a decided review; consumption |
| `operator_assertion_nonces` | `SELECT, INSERT`; `DELETE` long-expired only (0012/0013) | Insert a nonce (harmless: it only blocks) | the decision transaction; retention |
| `review_grants` | `SELECT` of 4 columns (0012) | Nothing (read-only) | the grant re-check |

**Conclusion.** The verified-decision path is enforced by the runtime **application**. The
database itself does not stop a holder of the runtime credential from recording a decision,
a resolution or a duplicate approval directly. D-1 moved identity verification into the
runtime; the remaining trust boundary is the runtime's database credential.

### 2.2 Proposal (smallest practical; decision D-A)

**P1. Least privilege with no new dependency (recommended now):**

1. `REVOKE DELETE ON panasa.reviews FROM panasa_runtime` (unused).
2. Replace table-wide `UPDATE` on `reviews` with column-level `UPDATE (claimed, claim_token, claimed_at, status, decided_at)`. Add a **restrictive** `UPDATE` policy whose `WITH CHECK` refuses `status IN ('approved', 'rejected')` for the runtime role, so only `timed_out` and claims remain writable.
3. Move the three identity-bearing writes into **`SECURITY DEFINER` functions** owned by a dedicated `NOLOGIN` role (`panasa_decider`) with its own tenant RLS policies:
   - `panasa.record_review_decision(...)`;
   - `panasa.record_reconciliation_resolution(...)`;
   - `panasa.record_duplicate_approval(...)`.

   Each function, inside the caller's transaction, does what the stores do today: nonce, current grant, separation of duties, the write, the audit append. The runtime gets `EXECUTE` on the functions and loses direct `UPDATE` of `decided_by`, `decision_token`, `resolution` and `resolved_by`, and direct `INSERT` into `duplicate_approvals`.
4. **Store the full signed assertion** with each consumed nonce (a new `assertion` column), so every recorded decision can be re-verified after the fact.
5. **Detective control:** a scheduled verifier holds only public keys and runs as `panasa_ops` (read-only). It re-verifies, for every decision and resolution, the stored assertion's signature and bindings against the recorded row. Any decision without a valid assertion raises a security alarm.

**What P1 leaves open.** The functions cannot verify Ed25519 (`pgcrypto` has no Ed25519),
so a holder of the runtime credential could still call one with an invented subject who holds
a grant and is not the initiator. That is **detected** by step 5, not **prevented**.

**P2. Preventive (decision D-B, choose one or neither):**

- **(a) Database-side signature verification** inside the functions, using an extension (for example `pgsodium`) or a reviewed native function. This is a new database dependency and needs approval and supply-chain review.
- **(b) A separate decision credential:** a small decision service (or the Factory, in the customer account) records decisions with its own database role. The runtime role keeps no write path to decisions at all. This changes the component boundaries (F8), so it needs approval.

**Production controls (any option):**

- the runtime credential only in the runtime task's secret, rotated, or IAM database authentication;
- `pgaudit` (or the managed equivalent) logging writes by the runtime role to the four tables above, with an alarm on any write outside the functions.

---

## 3. Application API-key identity

### 3.1 The limitation

`reviews.requested_by` and `tool_attempts.initiated_by` record
`SecurityContext.principal_id`, the **authenticated** principal:

| Caller | Recorded initiator | End user |
|---|---|---|
| Factory playground (`fp1`) | the Factory user (`usr-…`) | the same person: verified |
| Application with an API key | the application (for example `backend-app`) | a **delegated** subject asserted by the application, not verified |
| Delegation from an orchestrator | the orchestrator's service principal | carried in the lineage, not verified at this runtime |

**Consequence.** For API-key callers, separation of duties compares the reviewer with the
*application*, not the end user. A reviewer who is also the end user behind an application's
request is not refused, and the same gap affects the duplicate-approval two-person rule.

**Where this matters:** agents whose end users can also hold review grants. Typical cases
are internal staff tools, finance or payments approvals, and any agent where a requester could
approve their own high-risk action. For customer-facing agents whose end users never hold
grants, the gap has no practical effect.

### 3.2 Proposal

**Step 1 (immediate, small; decision E-1).** Record the delegated subject too
(`requested_subject`, `initiated_subject`, with its `SubjectSource`). Refuse a reviewer equal
to **either** the authenticated principal **or** the delegated subject.

- This only ever refuses more, so it fails safe.
- It does not verify the end user: an application can name anyone or no one.
- It closes the honest-application case at almost no cost.

**Step 2 (where required; decision E-2).** A per-agent definition setting, signed with the
definition:

```
end_user_identity: none | delegated | verified
```

- With `verified`, the application must pass the end user's token from the **customer's** identity provider (OIDC/JWT) in a header with each `/chat`.
- The runtime verifies it against the customer's JWKS, using the existing, so far unused, `jwt_issuer`, `jwt_audience`, `jwt_jwks_url` and `jwt_tenant_claim` in `OperationalState`. It checks signature, issuer, audience, expiry and tenant claim.
- The verified `sub` becomes the run's subject, with source `AUTHENTICATED`.
- A missing or invalid token is refused (401); there is no fallback to the delegated subject.
- Separation of duties then compares the reviewer with a verified end user.
- Reaching the JWKS endpoint is outbound egress inside the customer's network, so it must be allowlisted (R17).
- This applies to **end users** only. Decision 6 (no IdP validation of operators by default) is unchanged.

**Tests (with implementation):**

- a missing, forged, expired, wrong-audience or wrong-tenant end-user token is refused;
- a reviewer equal to the verified end user is refused;
- JWKS rotation;
- a JWKS outage fails closed for `verified` agents and does not affect `none` and `delegated` agents.

---

## 4. Decisions requiring architecture approval

| Id | Decision | Recommendation |
|---|---|---|
| K-1 | Production signing algorithm and key store: KMS Ed25519 if available in the region (to be verified), otherwise an `alg` field (contract change) with ES256 | KMS; verify Ed25519 availability first |
| K-2 | Trust-document format v2 (`version`, `not_after`, per-key `alg` and validity) and SSM distribution, with refresh `R` = 60 s and staleness `S` = 15 min | Approve |
| D-A | Runtime role least privilege (P1: revocations, column grants, restrictive policy, `SECURITY DEFINER` decision functions, stored assertions, verifier job) | Approve; implement next |
| D-B | Preventive control beyond detection: (a) database-side Ed25519 extension or (b) a separate decision credential and service, or accept detection only | Decide; (b) is architecturally cleaner, (a) smaller |
| E-1 | Refuse reviewers equal to the delegated subject as well as the principal | Approve (fail-safe, small) |
| E-2 | Per-agent `end_user_identity: verified` with customer-IdP token verification at the runtime | Approve where required by the customer's risk assessment |

---

## 5. Decisions taken (2026-10-29) and what was done with each

| Id | Decision | Status after this step |
|---|---|---|
| K-1 | Keep Ed25519 on AWS KMS; validate the exact key spec and signing algorithm in the target account; no algorithm-contract change | **Not implemented.** Needs the target AWS account (validation item PV-K1). No contract change made. |
| K-2 | Versioned, write-protected trust documents; 60 s polling; 15 min maximum staleness for ordinary refresh failures; emergency revocation must fail closed promptly and not depend only on the 15 min timeout | **Not implemented.** The emergency-revocation mechanism (§5.1) is a new design element and is proposed for approval (K-2a). |
| D-A | P1 privilege tightening | **Implemented** as migration 0014 (`D16C_TOOL_IDEMPOTENCY_REMEDIATION.md` §9), with three corrections to §2.2 (§5.2). |
| D-B | Preventive isolation: a decision authority with its own database principal | **Design only:** `D16C_DB_DECISION_AUTHORITY_DESIGN.md` (decisions DB-1 to DB-5). |
| E-1 | Also refuse a reviewer equal to the end user the caller named; that name is not verified identity | **Implemented** (migration 0014, PostgreSQL stores). |
| E-2 | Opt-in customer-IdP verification for end-user-sensitive workflows; fail closed when required | **Not implemented in this step.** It changes the signed definition contract (`end_user_identity`) and adds a JWKS egress path (R17), so it is not independent of other work. Planned as its own change. |

### 5.1 K-2a: prompt emergency revocation (proposal)

A runtime (and, after D-B, the Decision Authority) already opens a database transaction for
every decision. Revocation can therefore be enforced there, independently of trust-document
refresh:

- A table `panasa.operator_key_revocations (issuer, key_id, revoked_at, reason)`, containing no tenant data:
  - **INSERT** only for the key-administration path (the Factory role may add a row; adding can only deny);
  - **no UPDATE or DELETE** for any application role (un-revoking is a reviewed migration);
  - **SELECT** for the runtime and decider roles.
- The decision transaction refuses (`401 identity_assertion_invalid`) when the assertion's `(issuer, kid)` is revoked. This is checked in the same transaction as the nonce, so it takes effect on the **next decision** after the revocation commits. It does not wait for the 60 s poll or the 15 min staleness, and needs no network path other than the database the decision already requires. If the database is unavailable, no decision can be recorded at all (fail closed).
- The Factory refuses to sign with a revoked key, and the detective verifier reports evidence signed with a key revoked before the decision was recorded.
- The trust document is still republished without the key (K-2), so the stale-cache path also converges.

### 5.2 Corrections to §2.2 made during implementation

1. **Evidence location.** §2.2 step 4 proposed storing the signed assertion with its nonce. Migration 0013 deletes nonces an hour after expiry, so the evidence would be lost. Instead it is a separate append-only table (`operator_decision_evidence`) kept permanently: the runtime may insert but not update or delete, and may not supply `recorded_at`.
2. **"Restrictive policy refusing approved or rejected".** §2.2 step 2 is not expressible as a policy: a `WITH CHECK` sees only the new row, so it cannot distinguish a claim on an approved review from a fresh approval. Implemented instead as triggers that see both rows:
   - a recorded decision, claim or resolution is final for every role;
   - rows are inserted undecided and unresolved.
3. **Gaps found while writing the D-B proof, fixed in 0014:**
   - **Pre-decided rows.** The runtime role could INSERT a review that was already approved, or an item that was already resolved, bypassing every UPDATE guard.
   - **Releasing an unknown outcome.** It could also move a business claim from `unknown` to released without any resolution. That frees the business reference for a duplicate execution and leaves no decision row for a verifier to see.

   Both are now refused by the database.
4. **SECURITY DEFINER decision functions (§2.2 step 3) not built.** Under D-B they would be replaced by the decider principal. Building them now would have given the runtime role an `EXECUTE` route that D-B must then remove.
