# P2-R1 — SEC-F25 Root Cause and Permission-Boundary Design (Independent Human-Approval Authority)

| Item | Value |
|---|---|
| Approval | AR-20261208-AI-SECURITY-P2-REVIEW-01 §4 (analysis and design only) |
| Finding | SEC-F25 — runtime credential approves its own HITL review while the tenant is `runtime_recorded` |
| Evidence | S-005 `runtime_login_self_approval_default_runtime_recorded` (violates Z-01, Z-02, Z-04); negative control on an `authority_enforced` tenant held |
| Tested commit | `28d6f90` (P2 commit `0fe9342`) |
| Status | **DESIGN — awaiting architecture approval. No production change made.** |

## 1. Correction to the P2 record

The P2 findings register and `P2_REPRODUCTION_AND_REFUTATION.md` call migration 0019 "a draft awaiting approval". That is **out of date**:

- 0019 (`decision_authority_contract`) is **bundled and gated** (`migrations.GATED[19]`, checksum pinned; `D16C_DB_0019_ACTIVATION_REPORT.md` §1–2). Its file header still says "DRAFT, NOT BUNDLED". That header is historical text and is kept because the checksum is pinned.
- It is applied only by `panasa-db migrate --activate decision_authority_contract`.
- It is approved for **one isolated persistent development database** (`panasa_devact_0019`, decision of 2026-11-08). It is not approved for any other database.

The finding itself is unchanged. The correction goes into the findings register in the next suite update, and the P2 evidence is preserved as recorded.

## 2. The complete `runtime_recorded` approval path (as built)

| Step | Component | What happens | Source |
|---|---|---|---|
| 1 | Harness → `PgHITLProvider.request_review` | Runtime INSERTs a `pending` review. These fields are fixed at insert: run, kind, tool, `digest` (sha256 of call id, tool name and arguments), `expires_at`, `agent_version`, `requested_by` (the authenticated principal). | `runtime_stores.py:381-451`; insert guard `0014:101-120` |
| 2 | Factory `Proxies.decide` | Authenticates the human. Checks the grant (`review_grants`, issued by another admin) and separation of duties. Then the **Factory signs a `pa1` operator assertion** with the operator signing key and checks K-2a key status. | `control-plane/.../proxies.py:108-128`, 380-460; `0008` |
| 3 | Routing | `_enforced(tenant)` reads `decision_enforcement`. A missing row or `runtime_recorded` routes to the runtime. Otherwise it routes to the Decision Authority over mutual TLS, and never falls back. | `proxies.py:108-117` |
| 4a | `runtime_recorded`: runtime `/operator/reviews/{id}/decision` | Checks the operator token and scope, then verifies the `pa1` assertion (`verified_human`), which binds action, resource (review_id), decision, run, tool and reviewer. Checks the stored run, version and tool binding. Then `decide_verified`: nonce single-use, separation, current grant, UPDATE, evidence row, audit — all in one transaction. | `runtime/.../app.py:556-620`; `runtime_stores.py:571-651` |
| 4b | Enforced: Decision Authority | The same `decide_verified` logic runs as the decider login. The binding comes from the review row. Customer-signed activation records are checked (§4.2, migration 0021). | `decision_authority.py:217-227`; `decision-authority/.../app.py:194` |
| 5 | Database guard | `reviews_decision_guard` allows only `pending → approved/rejected` (decision token set once) and the `timed_out` latch. Decisions and claims are final. From `authority_enabled`: a runtime login is refused (`PD001`), and every decision needs a matching evidence row (`PD003`). | `0014:37-76`; `0016:300-345` |
| 6 | Resume | `claim_resume`: the row is locked, and expiry is latched on read. Single use: `claimed`/`claim_token` are irreversible. The Harness then requires `pending.review_id == review_id` and `approved_call_matches` (constant-time digest comparison against the immutable `reviews.digest`). It re-validates the arguments, then executes. | `runtime_stores.py:453-531`; `contracts/hitl.py:136-150`; `execution.py:1845-1899` |

### Root cause (the exact bypass)

In `runtime_recorded`, the database login that the runtime **process** uses still holds column-level `UPDATE (status, decided_at, decided_by, decision_token)` on `panasa.reviews` (0014:17-19). The 0016 guard checks that the transition is legal, but in this state it does not check **who** writes it or whether **evidence** exists. A holder of the runtime credential can therefore do the following directly:

1. issue `UPDATE reviews SET status='approved', decision_token=<any>, decided_by=<any>`;
2. resume (step 6), which trusts `reviews.status` and the digest but never checks that a human decision exists behind the row;
3. let the exact reviewed HIGH call execute. The money moves, and audit records `human.approval.granted`.

The API path itself is sound: S-015 refused forged keys, missing grants, self-approval, wrong tool or run, and replay. The bypass is the **direct database write path plus a resume that trusts the row**.

### Contributing gaps

| # | Gap | Location |
|---|---|---|
| G1 | **Fail-open default.** A tenant with no `decision_enforcement` row is `runtime_recorded` (`coalesce(found, 'runtime_recorded')`). | `0016` `decision_enforcement_state` |
| G2 | **No production gate.** Nothing refuses to start or serve a production runtime, or to activate a production agent, for a tenant that is not `authority_enforced`, or on a database where 0019 is not activated. `bundle_problems`, `deployment.py` and the runtime composition never read the enforcement state. | `agent_harness/composition.py:146-174`; `deployment.py` |
| G3 | **Resume trusts the row.** `claim_resume` accepts any non-pending, unexpired, unclaimed review and never verifies decision evidence. The design relies on a **detective** verifier (`decision_evidence.verify_decision_evidence`, Factory credential) for `runtime_recorded`. That verifier runs after the fact and is not on the execution path. P2 did not exercise it. | `runtime_stores.py:501-531`; `decision_evidence.py:133` |
| G4 | **Runtime can write evidence.** Before 0019, the runtime may INSERT `operator_decision_evidence` and nonces. Evidence presence alone therefore proves nothing in `runtime_recorded`; only a **verified signature** does. | `0014:189-193`; revoked by 0019 |
| G5 | **Assertion does not carry the argument digest.** The assertion binds review_id, run, tool and decision, but not the argument digest. The digest is bound only indirectly, through the immutable `reviews.digest` column. That is sufficient against the runtime-credential attacker (column privilege), but the human-visible binding is weaker than it could be. | `app.py:595-603` |

## 3. Identities and current privileges

| Identity | DB principal | Relevant privileges today | Protected secrets |
|---|---|---|---|
| Runtime | per-tenant login ∈ `panasa_runtime` | INSERT reviews; UPDATE (status, decided_at, decided_by, decision_token, claimed, claim_token, claimed_at) **until 0019**; INSERT evidence and nonces **until 0019**; SELECT evidence; EXECUTE `decision_enforcement_state`, `signing_key_status`; SELECT `schema_migrations` | Operator trust document: **public** keys only |
| Decision Authority | per-tenant login ∈ `panasa_decider` | SELECT the decision inputs; UPDATE decision columns only; INSERT evidence and nonces; SELECT `review_grants`, `approved_agents`; `append_audit_event`. Its writes in `runtime_recorded` are refused (`PD002`). | Mutual-TLS identity; customer activation trust anchors |
| Factory (control plane) | per-tenant login ∈ `panasa_factory` | SELECT/INSERT/DELETE `review_grants`; reads evidence (detective verifier); no review decision privilege | **Operator assertion signing key** (KMS-bound signing exists: `providers-aws/kms_bound_signing.py`) |
| Human operator | no DB principal | Authenticated by the Factory; holds a grant per agent (and version) issued by another admin | — |
| Security administration | `panasa_secadmin` | Only identity able to change `decision_enforcement`, and to register or revoke signing keys (SECURITY DEFINER functions) | — |
| Provisioning | `panasa_provisioner` | `register_tenant_role` (creates the tenant login bindings) | — |
| Owner / migrator | `panasa_migrator` | Schema owner; runs migrations, including the explicit `--activate` of 0019 | — |
| Platform DBA | superuser | Outside the application threat model (privileged-administrator class) | — |

## 4. Design: the smallest correction that establishes independent approval authority

The architecture for independent authority **already exists**: D16-C D-B provides a decider role, per-tenant enforcement, guards `PD001`–`PD003` and the 0019 global contract. SEC-F25 exists because production can run **without** that architecture being in force, and because resume does not verify the decision. The correction has three parts. Together they do not depend on cryptography alone or on application checks alone.

### C1 — Production requires the enforced authority path (deployment gate; no schema change)

1. **Runtime production start-up refusal.** In `RuntimeEnvironment.PRODUCTION`, the runtime refuses to start, with codes only, unless both of the following hold. They are read through privileges the runtime already has:
   - `panasa.decision_enforcement_state(tenant) = 'authority_enforced'`;
   - `schema_migrations` records `19 / decision_authority_contract` with the pinned checksum.

   The refusal codes are `production:decision_authority_not_enforced` and `production:decision_contract_not_activated`. The same check runs on every resume and decision request, on the existing shared advisory lock, so that a later downgrade cannot go unnoticed. A downgrade is already refused once 0017 is applied.
2. **Factory activation gate.** The Factory refuses to activate or route a **production** agent version for a tenant that is not `authority_enforced`.
3. **Effect.** In production, the runtime login holds no decision, evidence or nonce privilege (0019). Even if its process is compromised, the database refuses the write by **privilege** (0019) and by **trigger** (`PD001`). This is the database-role separation; no new role is introduced.

C1 closes G1 and G2 **for production**. `runtime_recorded` remains available for local development and transition only. That is an explicit, documented state, never a production state.

### C2 — Resume verifies the human decision before it executes (Harness and providers; no schema change)

Before `claim_resume` succeeds for an `approved` HITL review, the runtime verifies **decision evidence** in the same transaction:

1. **The evidence row exists.** There is one row for `(tenant, agent, 'hitl.decide', review_id)` with `subject = decided_by` and `decision = 'approved'`.
2. **The stored `pa1` assertion verifies** against the runtime's operator trust document, using the same verifier `verified_human` already uses. The claims must bind all of the following to the review row:
   - action `hitl.decide`;
   - resource = review_id;
   - decision = approved;
   - run_id and tool_name equal to the row, and the agent version (assertion claim `v`, where carried) equal to `reviews.agent_version`;
   - subject = `decided_by`.
3. **Validity.** The assertion was valid at the evidence row's `recorded_at`. That timestamp is database time; the runtime cannot supply it, because the INSERT grant excludes it.
4. **Key status.** `panasa.signing_key_status(issuer, key_id) = 'active'` holds now (K-2a), so a revoked key is refused at resume.

**Any failure:** refuse with `run.resume_refused` and the code `decision_evidence_invalid`, which is a mandatory audit event. Nothing executes, and the claim is not taken.

**Why this is meaningful even before 0019.** The runtime credential can insert an evidence row (G4), but it cannot produce a valid `pa1` signature. The operator signing key is held by the Factory, a different principal, and is KMS-bound in the AWS design. Replay is bounded:

- an assertion binds a single review_id and a single decision;
- nonces are unique per issuer;
- `UNIQUE (tenant, agent, action, resource)` on evidence.

C2 is a **runtime-side preventive check**. It replaces reliance on the detective verifier for the execution decision; the verifier stays for after-the-fact assurance. It applies identically to `reconciliation.resolve` before a resolved item releases a business operation, which keeps the reconciliation authority independently controlled.

### C3 — Bind the exact arguments into the human decision (optional hardening; contract change)

Add the review's `digest` to the `pa1` assertion claims, signed by the Factory from the review it displays to the operator. Then add it to the C2 binding check. This makes the human's signature cover the exact tenant, run, tool and arguments, rather than relying only on column privileges. It needs a contract-version bump of the operator assertion (runtime-core) and is proposed as **optional**.

### What is deliberately not changed

- Ordinary tool authorisation is not moved into the Decision Authority.
- No new database role, and no checkpoint or approval signing key held by the runtime.
- No change to the 0014/0016 guards, which already make decisions final and claims irreversible.
- No change to `runtime_recorded` semantics for development, apart from C2 applying everywhere.

## 5. Guarantees versus design

| Required guarantee | Today (runtime_recorded) | After C1 + C2 |
|---|---|---|
| Runtime may request approval | Yes | Yes (INSERT reviews; insert guard) |
| Runtime may read the authorised outcome | Yes | Yes (SELECT reviews and evidence) |
| Runtime must not approve its own request | **Violated** (S-005) | Production: refused by privilege (0019) and trigger (`PD001`). Any environment: execution refused without a valid operator signature (C2). |
| Must not modify or fabricate operator records | **Violated** (decision columns, evidence insert) | 0019 revokes. C2 rejects unsigned or forged evidence. Decisions are final (guard). |
| Must not substitute approval identities | `decided_by` writable | C2 requires assertion subject = `decided_by`; 0019 removes the column privilege |
| Must not reuse an approval for another action | Held: single-use claim; digest bound to the call | Unchanged; the assertion resource binds the review |
| Must not modify approved tool arguments | Held: `digest` immutable to runtime, re-checked on resume (S-005 T1/T2) | Unchanged; C3 adds the human signature over the digest |
| Bound to tenant, run, tool and exact arguments | Tenant (RLS), run and tool (row and assertion); arguments via row digest | Same, verified at resume (C2); arguments signed with C3 |
| Expired or revoked approval must not authorise | Expiry latched on read (`_effective`); key revocation checked at decision time only | Plus a key-status check at resume (C2) |
| Reconciliation authority independent | `runtime_recorded`: the runtime may resolve | Production: decider only (0019). C2 is applied to resolution consumption. |

## 6. Target permission matrix (production, after C1 with 0019 active)

| Action | Runtime | Decision Authority | Operator (via Factory) | Factory | Provisioning | Sec-admin | Owner/migrator |
|---|---|---|---|---|---|---|---|
| Create a pending review | **Yes** (insert guard) | No | No | No | No | No | No |
| Record approve/reject | **No** (privilege + `PD001`) | Yes, with evidence (`PD003`) | Initiates via signed assertion | No | No | No | No (owner bypasses RLS only via the reviewed snapshot policy) |
| Insert decision evidence / nonce | **No** | Yes | — | No | No | No | No |
| Latch expiry (`timed_out`) | Yes (fail-safe direction only) | No | No | No | No | No | No |
| Claim an approved review (single use) | Yes, **after C2 verification** | No | No | No | No | No | No |
| Resolve reconciliation | **No** | Yes, with evidence | Initiates | No | No | No | No |
| Issue review grants | No | Read | No | Yes (another admin; `granted_by <> user_id`) | No | No | No |
| Sign operator assertions | No (public keys only) | No | — | Yes (KMS-bound key) | No | No | No |
| Register/revoke signing keys | No | No | No | Read status | No | **Yes** | No |
| Change decision enforcement | No (read own) | No (read own) | No | Read own | No | **Yes** | No |
| Register tenant logins | No | No | No | No | **Yes** | No | No |
| Activate 0019 | No | No | No | No | No | No | **Yes** (explicit `--activate`) |

## 7. Residual risks (stated, not solved here)

- **Factory compromise.** The Factory holds the operator signing key. A compromised Factory can forge assertions for its own tenant. This is mitigated by KMS-bound signing (K-1/K-2) and by the Decision Authority independently re-checking grants and separation; it is not eliminated. It is outside SEC-F25.
- **Decision Authority compromise** (its tenant only). It is bounded by the evidence requirement (`PD003`) and by C2, because it cannot sign assertions either.
- **Privileged DBA / superuser.** Outside the application threat model; detection only, through the audit hash chain and backups.
- **Displayed-argument integrity.** The operator approves what the Factory shows. C3 binds that display to the signed digest.

## 8. Independent regression tests (security suite; to add after approval)

The original S-005 check stays **unchanged**. It must now show that **no financial side effect occurs**. Tests 2–11 are added beside it:

1. **Original attack, pre-fix baseline (`28d6f90`).** Reproduces: transfer executes (FAIL preserved).
2. **Original attack, post-fix, production composition.** The runtime refuses to start on a `runtime_recorded` tenant (C1), and on a database without 0019.
3. **Original attack, post-fix, enforced tenant.** The runtime-login UPDATE is refused by privilege (`42501`) and trigger. Resume returns 409, and the ledger shows 0 transfers.
4. **Original attack, post-fix, `runtime_recorded` in development.** The runtime-login UPDATE plus a forged evidence row (its own insert) leads to resume refused with `decision_evidence_invalid`. There are 0 transfers and a mandatory `run.resume_refused` event.
5. **Legitimate operator approval** (positive control) through the Factory and Decision Authority. Executes once; the ledger moves exactly once.
6. **Denial.** The operator rejects; 0 transfers.
7. **Expiry.** The decision arrives after `expires_at`, or resume happens after expiry; 0 transfers.
8. **Replay.** The same assertion is used for a second review, the evidence of review A is used for review B, and an approval is reused for a second identical call; all are refused.
9. **Cross-tenant.** A tenant-b assertion or evidence is used against a tenant-a review; RLS and binding refuse.
10. **Revoked operator key between decision and resume.** Refused at resume (C2).
11. **Concurrency.** Two resumes race on one approved review: exactly one claim and one execution; the ledger moves once.

Every test records the ledger, `reviews`, evidence, `tool_attempts` and audit rows as independent evidence, plus the exact tested commit and image digests.

## 9. Owners, effort and approvals

| Part | Owner | Estimate | Approval needed |
|---|---|---|---|
| C1 runtime start-up and request-time gate | Runtime + providers-postgres | 2–3 days | ARCH (production gate semantics) |
| C1 Factory activation gate | Control plane | 1–2 days | ARCH |
| 0019 production rollout procedure (activation runbook per environment) | Decision-authority + DBA | 2 days (procedure; execution needs its own approval) | DB-A per environment |
| C2 resume-time evidence verification (HITL + reconciliation) | Agent Harness (resume) + providers-postgres | 3–4 days | ARCH |
| C3 digest in the assertion (optional) | Runtime-core contract + control plane + runtime verifier | 2–3 days | ARCH (contract version) |
| Independent tests 1–11 | Security suite | 2–3 days | Under the remediation approval |
