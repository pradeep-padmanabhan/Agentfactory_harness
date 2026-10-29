# D16-C D-B: Decision Authority (preventive isolation of operator decisions)

**Date:** 2026-10-29. **Status:** DESIGN FOR APPROVAL. Nothing in this document is
implemented. It follows decision D-B ("preventive isolation through a dedicated
decision-authority component and database principal; general runtime credentials must have
no direct route to create approvals or resolutions").

**Baseline:** migration 0014 (implemented; `D16C_TOOL_IDEMPOTENCY_REMEDIATION.md` §9).
0014 already makes the database refuse:

- changing a decision, resolution or claim once recorded;
- inserting a review already decided or an item already resolved;
- rewriting identity and binding columns;
- releasing an unknown business outcome without a resolution;
- altering or backdating evidence.

What 0014 cannot stop is the runtime credential recording a NEW decision or resolution,
because the runtime still writes them. D-B removes that route.

Constraints throughout (CLAUDE.md F0, R03, R04, R17, R39):

- everything runs in the customer's account;
- Panasa holds no customer credential;
- outbound traffic is default-deny;
- security controls fail closed.

---

## 1. Component choice: a separate private service

**Recommendation: a separate private service, the Decision Authority (DA), one per tenant
deployment, in the customer VPC.** An internal component cannot isolate the credential:

| Option | Credential isolated from the general runtime process? | Verdict |
|---|---|---|
| A module inside the runtime process | No. Same memory: a compromised runtime reads the decider password or connection. | Rejected |
| A sidecar container in each agent's ECS task | Partly. Per-container secret injection keeps it out of the runtime container. But the decider secret ARN would be in **every generated agent task definition**, and every agent's execution role would need `secretsmanager:GetSecretValue` on it. The per-agent IaC generator would join the trust boundary, and one mis-generated definition could hand the secret to an agent container. | Not recommended |
| **A separate ECS service** with its own task role, execution role, security group and secret | **Yes.** No agent task definition, role or generated IaC references the decider secret. | **Recommended** |

The DA is small and stateless:

- an HTTP API with two operations (record a review decision, record a resolution);
- the `pa1` verifier (public keys, K-2 trust document);
- the transaction logic that today lives in `decide_verified` and `PgReconciliation.resolve`, moved, not rewritten.

It is built from the same repository and image pipeline (signed, digest-pinned: F11), with a
separate entrypoint.

---

## 2. Credential boundary

| Principal | Holds | Can write decisions or resolutions | Cannot |
|---|---|---|---|
| **Agent runtime task** (per agent) | Tenant **runtime** login role password; operator service token; trust document (public keys) | **No** (after M2, §3.3) | Read the decider secret (no IAM grant); assume the decider role (no membership); reach the DA (security group; defence in depth only) |
| **Decision Authority task** (per tenant) | Tenant **decider** login role password (Secrets Manager, readable only by the DA execution role); trust document (public keys) | Yes, only for a `pa1` assertion it verified itself | Sign assertions (no KMS permission); read customer business payloads; act for another tenant (login role bound to one tenant, RLS) |
| **Factory task** | Tenant **factory** login role; `kms:Sign` on the signing key (K-1) | No (read-only on these tables) | Write decisions directly; read the decider secret |
| **Key administration** | Writes the trust document (K-2) | No | Sign decisions |
| **Verifier job** (detective; `decision_evidence`) | Factory credential (read-only use), public keys | No | n/a |

**The trust root is the signature, not the caller.** Anyone who can reach the DA still needs a
valid `pa1` assertion: signed by the Factory's KMS key, bound to one decision, single-use,
and for a human holding a current grant who is not the initiator. The security group is
defence in depth only.

---

## 3. PostgreSQL changes

Two migrations: additive (M1), then contractive (M2) after cut-over (§6).

### 3.1 Role and tenant binding (M1)

The `panasa_decider` group role (`NOLOGIN`) is created by the bootstrap provisioning script
(`deploy/local/postgres/initdb/20_provision_database.sql`, and the production bootstrap),
beside `panasa_runtime` and `panasa_factory`. Tenant login roles are
`pt_<digest>_decider`, created by `tenancy.provision(..., "decider")`.

```sql
-- 0015_decision_authority.sql (M1: additive; nothing is revoked)
GRANT CONNECT ON DATABASE <db> TO panasa_decider;              -- provisioning script
GRANT USAGE ON SCHEMA panasa TO panasa_decider;
GRANT SELECT ON panasa.schema_migrations TO panasa_decider;

ALTER TABLE panasa.tenant_roles DROP CONSTRAINT tenant_roles_kind_check;
ALTER TABLE panasa.tenant_roles ADD CONSTRAINT tenant_roles_kind_check
    CHECK (kind IN ('factory', 'runtime', 'decider'));
-- register_tenant_role: workload 'decider' -> group 'panasa_decider'; a role is refused if
-- it is a member of ANY other workload group (factory, runtime, decider), panasa_ops,
-- panasa_migrator or panasa_provisioner. Recreated with CREATE OR REPLACE.
GRANT EXECUTE ON FUNCTION panasa.session_tenant() TO panasa_decider;
GRANT EXECUTE ON FUNCTION panasa.append_audit_event(text) TO panasa_decider;

-- Read what a decision depends on; write ONLY the decision columns.
GRANT SELECT ON panasa.reviews, panasa.reconciliation_items, panasa.tool_attempts,
                panasa.business_operations, panasa.operator_assertion_nonces,
                panasa.operator_decision_evidence TO panasa_decider;
GRANT UPDATE (status, decided_at, decided_by, decision_token) ON panasa.reviews
    TO panasa_decider;
GRANT UPDATE (resolution, resolved_by, resolved_at) ON panasa.reconciliation_items
    TO panasa_decider;
GRANT UPDATE (state, failure_class, last_failure) ON panasa.tool_attempts
    TO panasa_decider;                                          -- the D-3 fence
GRANT UPDATE (state, settled_at) ON panasa.business_operations TO panasa_decider;
GRANT INSERT, DELETE ON panasa.operator_assertion_nonces TO panasa_decider;
GRANT INSERT (tenant_id, agent_id, issuer, nonce, action, resource, subject, decision,
              key_id, assertion) ON panasa.operator_decision_evidence TO panasa_decider;
GRANT SELECT (tenant_id, user_id, agent_id, version) ON panasa.review_grants
    TO panasa_decider;

-- Tenant isolation: the same FORCE'd policies, extended to the decider role.
ALTER POLICY tenant_isolation ON panasa.reviews
    TO panasa_factory, panasa_runtime, panasa_decider;
-- (likewise: reconciliation_items, tool_attempts, business_operations,
--  operator_decision_evidence; operator_assertion_nonces' policy gains panasa_decider)
CREATE POLICY decider_read ON panasa.review_grants FOR SELECT TO panasa_decider
    USING (tenant_id = (SELECT panasa.session_tenant())
           AND tenant_id = current_setting('app.tenant_id', true));
CREATE POLICY prune_only_long_expired_decider ON panasa.operator_assertion_nonces
    AS RESTRICTIVE FOR DELETE TO panasa_decider
    USING (expires_at < clock_timestamp() - interval '1 hour');
```

Session limits for the decider workload: `statement_timeout = 10s`,
`idle_in_transaction_session_timeout = 15s` (same as the runtime).

### 3.2 Database guards that require evidence (M2)

The 0014 guard functions are replaced (`CREATE OR REPLACE`) so that recording a decision
REQUIRES the matching evidence row, written earlier in the same transaction:

- `reviews_decision_guard`: a `pending -> approved | rejected` transition additionally requires an evidence row `(tenant, agent, 'hitl.decide', review_id)` with `subject = NEW.decided_by` and `decision = NEW.status`.
- `reconciliation_resolution_guard`: `NULL -> resolution` requires an evidence row `(tenant, agent, 'reconciliation.resolve', item_id)` with `subject = NEW.resolved_by` and `decision = NEW.resolution`.
- **New** `duplicate_approvals_insert_guard` (BEFORE INSERT):
  - the referenced review is `approved` and claimed;
  - `approved_by = review.decided_by`, `approved_at = review.decided_at`, `expires_at = review.expires_at`;
  - the review has evidence.

  The runtime keeps inserting the approval at consumption (its job), but can only copy a decision the DA recorded.

The guards are `SECURITY INVOKER` and read only tables both writers can already `SELECT`.
They complete the defence: they hold even against a defect in the DA's own code.

```sql
-- M2 also adds (validated after legacy rows are triaged, §6):
ALTER TABLE panasa.reviews ADD CONSTRAINT reviews_decision_complete CHECK (
    status NOT IN ('approved', 'rejected')
    OR (decision_token IS NOT NULL AND decided_by IS NOT NULL)) NOT VALID;
ALTER TABLE panasa.reviews VALIDATE CONSTRAINT reviews_decision_complete;
```

### 3.3 Runtime revocations (M2)

```sql
-- 0016_decision_authority_cutover.sql (M2: contractive)
REVOKE UPDATE ON panasa.reviews FROM panasa_runtime;
GRANT UPDATE (status, decided_at, claimed, claim_token, claimed_at)  -- latch and claim only
    ON panasa.reviews TO panasa_runtime;
REVOKE UPDATE ON panasa.reconciliation_items FROM panasa_runtime;
GRANT UPDATE (lookup_status, lookup_evidence, lookup_at)
    ON panasa.reconciliation_items TO panasa_runtime;
REVOKE INSERT ON panasa.operator_decision_evidence FROM panasa_runtime;
REVOKE INSERT, DELETE ON panasa.operator_assertion_nonces FROM panasa_runtime;
DROP POLICY prune_only_long_expired ON panasa.operator_assertion_nonces;  -- runtime's
REVOKE SELECT (tenant_id, user_id, agent_id, version) ON panasa.review_grants
    FROM panasa_runtime;
DROP POLICY runtime_read ON panasa.review_grants;
-- unchanged: runtime SELECT on reviews, items, evidence, nonces (reads its own state)
```

The runtime code loses:

- `decide_verified`;
- `PgReconciliation.resolve`;
- `prune_expired_nonces` (moves to the DA);
- the legacy unverified `PgHITLProvider.decide`.

The runtime's `/operator/reviews/{id}/decision` and `.../resolution` routes return
`410 decision_authority_required`.

---

## 4. Call flow

**Review decision (approve or reject):**

1. **Human → Factory Console → Factory API.** The Factory authenticates the human and checks the grant (as today). It mints a `pa1` assertion with KMS (K-1), bound to tenant, agent, version, action, review, decision, run and tool.
2. **Factory → DA** `POST /v1/tenants/{t}/agents/{a}/reviews/{review_id}/decision`, with header `Panasa-Operator-Assertion`, body `{decision}` and a Factory request id. Mutual TLS inside the VPC is defence in depth.
3. **DA**, before touching the database:
   - verifies signature, issuer, audience and lifetime against the K-2 trust document;
   - checks the assertion's tenant and agent against the path.
4. **DA, one transaction** (decider credential; `tenant_tx` sets `app.tenant_id`):
   1. own-commit or replay check;
   2. insert the nonce;
   3. insert the evidence;
   4. lock the review row;
   5. require it pending and unclaimed;
   6. **take run, tool and version from the review row, never from the caller**, and run `check_binding` against them;
   7. separation of duties (requester and named subject, E-1);
   8. current grant;
   9. `UPDATE ... decided_by = sub` (the M2 guard re-checks the evidence);
   10. `append_audit_event`;
   11. commit.
5. **DA → Factory** `200 {recorded: true}`, or the existing refusal codes (§5).
6. **Runtime:** unchanged. It reads the review on `/resume` (`get_decision`, `claim_resume`), exactly as it does for decisions recorded today.

**Reconciliation resolution:** the same flow at
`POST /v1/tenants/{t}/agents/{a}/reconciliations/{item_id}/resolution`. In its transaction,
the DA:

1. applies the D-3 fence (refuse while a live lease exists, else mark the attempt `unknown`);
2. records the resolution;
3. settles the business claim (the 0014 release guard is satisfied because the item is now resolved);
4. appends the audit event.

**Runtime still does** (unchanged):

- creating reviews;
- the expiry latch;
- claims;
- detection and lookups;
- duplicate-approval consumption;
- every business tool call.

The DA never sees business payloads: it reads ids, digests and statuses.

---

## 5. Failure handling

| Condition | Behaviour | Recorded? |
|---|---|---|
| DA unreachable or timed out | Factory returns `503 decision_authority_unavailable`. The review stays pending and times out under the existing expiry rules. | Nothing |
| Ambiguous commit (connection lost after COMMIT) | DA retries once; the request token recognises its own commit (existing `own_commit_or_replay`). Factory retries with the **same** assertion: replay of a committed nonce by another request is refused, and its own request id is recognised. | Exactly once |
| Database unavailable | `503`; nothing recorded | Nothing |
| Trust document unavailable or stale beyond the K-2 limit | `503 identity_trust_unavailable` | Nothing |
| Key revoked (K-2 emergency) | `401 identity_assertion_invalid` | Nothing |
| Assertion invalid, replayed or misbound; reviewer not authorised; self-approval | Existing `401` / `403` codes | Nothing; nonce unused (rollback) |
| Audit append fails | Transaction rolls back (F-10); `500`, retryable | Nothing |
| A live attempt lease (D-3) | `409 attempt_in_progress` | Nothing |
| A DA defect tries to record without evidence | The M2 guard raises `check_violation`; rollback | Nothing |
| DA compromised (its credential or process) | Can record decisions **only** for assertions it holds. It cannot sign, so it can only (a) refuse or delay decisions, or (b) replay an assertion it received, which nonce and evidence uniqueness refuse. Grants and separation are enforced again by the database guards and the detective verifier. | See §7 residual risks |

---

## 6. Migration and rollback plan

Migrations are forward-only. A "rollback" is a reviewed forward migration that restores the
previous grants.

| Phase | Change | Exit criterion | Rollback |
|---|---|---|---|
| **P1** (done) | 0014: guards, column narrowing, evidence, E-1 | Full gate green | Forward migration dropping the triggers and evidence requirement (evidence table kept: append-only data) |
| **M1** | 0015 (additive): decider role and grants; DA deployed; `tenancy` supports `decider`; Factory setting `decision_route = runtime \| authority`, default `runtime` | DA integration tests green on real PostgreSQL; both routes produce identical rows | Set `decision_route = runtime`; stop the DA; optionally a forward migration revoking decider grants |
| **Cut-over** | Factory `decision_route = authority` per tenant | Verifier reports zero findings for decisions after cut-over; `pgaudit` shows no runtime writes to decision columns | Flip the setting back (no schema change) |
| **Observation** | At least one full review-expiry cycle and one rotation (K-2) | No findings, no `503` spikes | As cut-over |
| **Legacy triage** | Decisions recorded before 0014 have no evidence: review the verifier's `missing_evidence` list; record the triage | Signed-off list | n/a |
| **M2** | 0016 (contractive, §3.2–3.3); runtime decision code and routes removed | Adversarial suite (§8) shows every direct route refused | Forward migration re-granting §3.3 and restoring the 0014 guard bodies; redeploy the previous runtime image (digest-pinned) with `decision_route = runtime` |

M2's rollback is the only one that re-opens a known bypass. It requires explicit approval and
is logged as a security exception.

---

## 7. Why the general runtime credential cannot bypass approval checks after M2

The claim: holding the runtime's database credential (and running arbitrary SQL with it) is
not enough to make the system treat a review as approved, a reconciliation item as resolved,
or an unknown business outcome as released, without a decision the DA recorded from a valid
assertion.

Every route by which a SQL session can change those facts is enumerated below. Each is
closed for the runtime role by the database, not by application code.

| Route | After M2, for `panasa_runtime` |
|---|---|
| `UPDATE reviews SET decided_by / decision_token` | **No privilege** (column grant revoked) |
| `UPDATE reviews SET status = 'approved' / 'rejected'` | Privilege on `status` only; the guard requires `OLD.status = 'pending'` **and** a new non-null `decision_token`, a column the runtime cannot write. **Refused.** |
| Flip an existing decision (rejected → approved, rewrite the decider) | Guard: a decision is final for every role (0014). **Refused.** |
| `INSERT INTO reviews` already decided | Insert guard: born pending and undecided (0014). **Refused.** |
| `UPDATE reconciliation_items SET resolution / resolved_by` | **No privilege** |
| `INSERT INTO reconciliation_items` already resolved | Insert guard (0014). **Refused.** |
| `UPDATE business_operations` from `unknown` to released | Guard requires the item to be resolved (0014), which the runtime cannot do. **Refused.** |
| `INSERT INTO duplicate_approvals` that widens an approval | Insert guard: must copy a DA-recorded, evidenced decision (M2). **Refused.** |
| Insert, alter or delete evidence or nonces | No INSERT (M2), no UPDATE or DELETE (0014 / M2). **Refused.** |
| Grant itself review authority | No privilege on `review_grants` at all (M2). **Refused.** |
| Disable a trigger, alter a policy or table | Requires ownership (`panasa_migrator`). **Refused.** |
| Become another role (`SET ROLE`, `SET SESSION AUTHORIZATION`) | No membership in `panasa_decider` (`register_tenant_role` refuses cross-workload membership); session authorization needs superuser. **Refused.** |
| Call a `SECURITY DEFINER` function that writes these tables | It can execute only `session_tenant()` (read) and `append_audit_event()` (audit only: forging an audit event changes no decision state, and the verifier relies on evidence, not audit). **No route.** |
| Act in another tenant | Login role bound to one tenant; FORCE RLS (0003). **Refused.** |
| Call the DA | Needs a valid Factory-signed, single-use, bound assertion for a granted, non-initiator human. The runtime holds no signing key. **No route** without one. |

The runtime's remaining writes can only **deny or delay**, never approve:

- time a review out;
- claim an already-decided review;
- create pending reviews or unresolved items;
- mark its own attempts unknown, which creates more work for humans.

These are fail-safe directions.

**Assumptions this proof rests on (each needs its own control):**

- the database superuser and `panasa_migrator` credentials are not available to the runtime;
- the decider secret is readable only by the DA execution role (IAM, verified in the real-VPC validation, PV);
- the Factory's KMS signing key is not compromised (K-1, K-2 emergency revocation).

Tests prove every row of the table; they do not replace review of the IAM policies in the
target account.

---

## 8. Tests to add with the implementation

- The three "still possible" tests in `test_runtime_credential_bypass.py` (direct approval, direct resolution, direct release after a direct resolution) flip to **refused** with the runtime credential, and the same statements succeed only through the DA with evidence.
- Decider role:
  - cannot touch identity or binding columns, grants, or another tenant;
  - cannot record a decision without evidence (guard);
  - cannot decide for a misbound or ungranted assertion (DA logic).
- `register_tenant_role` refuses a role that is a member of two workload groups.
- DA API: every refusal in §5, the ambiguous-commit retry, concurrent same-assertion requests across OS processes (as in `test_tool_idempotency_processes`), and the D-3 fence.
- End to end through real processes:
  - Factory → DA → runtime resume, on both execution engines;
  - S1–S30 unchanged;
  - the runtime's decision routes return `410`.
- M1/M2 migration tests:
  - forward from 0014 with legacy rows;
  - the rollback migrations restore the previous behaviour.

---

## 9. Decisions requested

| Id | Decision | Recommendation |
|---|---|---|
| DB-1 | Separate private DA service per tenant deployment (§1) rather than a sidecar | Approve |
| DB-2 | DB principal `panasa_decider`, tenant login roles, grants as in §3.1 | Approve |
| DB-3 | Evidence-requiring guards and the duplicate-approval insert guard (§3.2), and the runtime revocations (§3.3) | Approve |
| DB-4 | Factory calls the DA directly; the runtime's decision routes are retired (`410`) at M2 | Approve |
| DB-5 | Phased rollout with a per-tenant `decision_route` setting and the rollback rules of §6 | Approve |
