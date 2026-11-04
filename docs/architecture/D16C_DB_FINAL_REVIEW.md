# D16-C D-B and K-2a: Final Review Package

**Date:** 2026-10-29. **Status:** FOR FINAL REVIEW. Nothing here is implemented. D-B and
K-2a were approved in principle, subject to ten requirements (R1–R10 below). This document
answers them with the exact mapping, SQL, interfaces and rollout state machine. It does not
authorise any component-boundary change; that needs a separate approval of this document.

It refines `D16C_DB_DECISION_AUTHORITY_DESIGN.md` (DA design) and
`D16C_D1_FOLLOWUP_DESIGNS.md` §5.1 (K-2a). Where they differ, this document governs.

**Changes from the earlier designs, all found while answering R1–R10:**

1. **Revocation is serialised with decisions** (R7, R10). A revocation that commits while a decision is in flight could otherwise be missed. Each decision takes a shared lock on its key's status (as built: a transaction advisory lock, §0); a revocation takes the exclusive one.
2. **Legacy decisions are identified by a snapshot, not by date** (R9). A direct writer chooses `decided_at`, so "decided before 0014" is spoofable. The set of decisions without evidence is snapshotted at the tenant's cut-over.
3. **Per-tenant enforcement lives in the database** (R6). The guard triggers read a per-tenant state row owned by the security-administration identity. A tenant can be enforced before the global privilege revocation, and no application can lower it.
4. **A new security-administration identity** (R7): `panasa_secadmin`, separate from the Factory, the runtime and the DA. It writes only key status and enforcement state.

---

## 0. As built (2026-11-02)

FR-1 to FR-5 were approved on 2026-11-02. Phase 1 (the database foundation) is implemented
in migrations `0015_decision_authority.sql` and `0016_decision_enforcement.sql`, which are
the authoritative SQL. They differ from the sketch in §3 as follows.

1. **Serialisation uses transaction advisory locks, not row locks.**
   - `FOR SHARE` and `FOR UPDATE` need UPDATE privilege on the table. The runtime and decider must never hold UPDATE on the enforcement or key tables, and a row lock cannot cover a tenant that has no state row yet.
   - Readers therefore call owner-run `SECURITY DEFINER` functions (`panasa.decision_enforcement_state`, `panasa.signing_key_status`). These take a SHARED transaction advisory lock: namespace 72001 per tenant, 72002 per key.
   - The security-administration functions take the EXCLUSIVE lock on the same keys. A change waits for in-flight decisions, and every later decision reads it. Proven deterministically: `tests/test_decision_enforcement.py`, `test_a_revocation_waits_*` and `test_an_enforcement_change_waits_*`.
2. **The new tenant tables use FORCE RLS**, as every tenant table must (`tests/test_isolation_catalog.py`).
   - The Factory's read policy binds `session_tenant()` and `app.tenant_id`.
   - The owner (acting only inside the definer functions) reads all rows, and writes only in a security-administration session (`pg_has_role(session_user, 'panasa_secadmin', 'MEMBER')`).
   - The legacy-snapshot read policies on `reviews`, `reconciliation_items` and evidence are additionally limited to such a session; a transaction setting, which any session can set, is not sufficient on its own.
   - `operator_signing_keys`, which holds no tenant data, is a declared global table.
3. **Guard refusals use custom SQLSTATEs:** `PD001` `decision_authority_required`, `PD002` `tenant_not_enabled`, `PD003` `evidence_required`. The guards identify the writer by its tenant-role mapping (`panasa.session_workload()`), not by role membership, because a superuser is a member of every role.
4. **Not in Phase 1** (still as specified for Phase 2): the business-operations runtime transition guard beyond the 0014 release guard. The 0016 release guard already refuses a runtime release of an `unknown` outcome from `authority_enabled`.

### Phase 2 as built (2026-11-02): the Decision Authority, Factory routing, rollback

5. **Migration 0017 (`0017_decider_approved_versions.sql`).** The contract migration is therefore **0018**, not 0017.
   - A resolution's assertion carries a version a reconciliation item does not record. The Decision Authority binds it to a version the **Factory** approved (`approved_agents`; the decider gets read access only).
   - `set_decision_enforcement`'s downgrade refusal now keys on the contract migration's **name** (`decision_authority_contract`), not a version number.
6. **The Decision Authority service (`decision-authority/`).**
   - It reuses the runtime's transaction code (`decide_verified`, `PgReconciliation.resolve`) through its own decider login, with `consume_nonce(writer="decider")`, which requires an enabled tenant.
   - It verifies assertions with its own small trust-file verifier (same format), keeping the Harness, model gateway and RAG adapters out of its trust boundary.
   - Its 34 locked packages all already appear, at the same versions, in existing reviewed locks.
7. **Mutual TLS pinning is by CA, not by subject.** uvicorn does not expose the peer certificate to the application. The client CA must therefore be dedicated to the Factory and issue no other client certificate.
8. **Factory (`decision_authority_client.py`, `proxies.py`).**
   - It routes by the tenant's database enforcement state.
   - It retries once with the same `request_id`, which the DA recognises as the same request.
   - It returns `503 decision_authority_unavailable` with no runtime fallback.
   - It refuses to sign with a key the registry does not show active (`503 operator_signing_key_not_active`).
9. **Rollback of M1** is a reviewed script outside the migrations directory (`providers-postgres/src/panasa_providers_postgres/rollback/d16c_db_m1_rollback.sql`). It refuses while any tenant is enabled. `tests/test_decision_authority_migration.py` proves that migration, cut-over, downgrade and rollback preserve every pre-existing row, including pre-0014 decisions.
10. **Not built yet:**
    - **The global contract**, renumbered **0019** (0018 is the heartbeat). It is drafted and validated locally, and awaits final approval before activation (`D16C_DB_PHASE2_REVIEW_AND_CONTRACT.md` §8).
    - Removal of the runtime's decision code. The runtime refuses for enabled tenants today.
    - Production deployment (ECS service, ACM Private CA).
    - K-1 (KMS signing) and K-2 (SSM trust distribution).

## 1. Requirements → decisions → mechanisms

| Req | Requirement | Decision | Mechanism (section) |
|---|---|---|---|
| R1 | Private DA with its own workload identity and DB principal; no runtime credential reaches its privileges | DB-1, DB-2 | Separate ECS service; own task role, execution role, security group, secret; `panasa_decider` group with per-tenant login roles; cross-membership refused (§3.1, §5) |
| R2 | No direct or indirect approval or resolution write path for the runtime role | DB-3 | Per-tenant guard (S1) and then privilege revocation (M2); enumerated route closure, including functions, triggers and role escalation; privilege-inventory test (§3.3, §6) |
| R3 | Every decision bound to a valid, authorised, single-use signed assertion; decision, audit, evidence and nonce atomic | DB-2, DB-3 | DA transaction (§4.2); evidence-required guards (§3.2) |
| R4 | Tenant scope, grants, separation of duties and current resource state enforced in the trusted path | DB-2, DB-4 | DA reads bindings from the locked row; tenant-bound login and FORCE RLS; grant and separation in the same transaction (§4.2) |
| R5 | Factory → DA over an authenticated private interface; no fallback to the runtime route | DB-4 | mTLS (Factory client certificate) plus the signed assertion; the Factory routes by DB enforcement state, never by availability; the runtime route returns 410 and the DB refuses runtime writes (§4.1, §5) |
| R6 | Per-tenant migration with explicit enforcement state; no silent downgrade | DB-5 | `decision_enforcement` state machine; transitions only through `panasa_secadmin` functions with reason, history and alarm; outages never downgrade (§7) |
| R7 | K-2a: authoritative DB key-revocation check on every decision; separate security-admin writer; fail closed | K-2a | `operator_signing_keys` status registry; a shared lock in the decision transaction (§0); unknown, revoked or unreadable means refused (§3.4, §4.2) |
| R8 | Versioned trust documents with bounded refresh; a cache never overrides a revocation | K-2 | The trust document supplies key material; the registry supplies status, read inside every decision transaction (§3.4) |
| R9 | Migration and rollback preserve existing decisions and permanent evidence, including pre-0014 records | DB-5 | Additive migrations; no UPDATE or DELETE of decisions or evidence; legacy snapshot; row-for-row preservation tests (§8) |
| R10 | Direct-SQL, cross-tenant, compromised-runtime-credential, concurrent decision/revocation, replay and recovery tests | all | §9 |

DB-1 to DB-5 as previously proposed, restated against the requirements:

| Id | Decision | Requirements |
|---|---|---|
| DB-1 | Separate private DA service per tenant deployment | R1, R5 |
| DB-2 | `panasa_decider` principal and grants (§3.1) | R1, R3, R4 |
| DB-3 | Evidence-required guards, per-tenant enforcement, runtime revocations (§3.2, §3.3) | R2, R3 |
| DB-4 | Factory calls the DA only, over mTLS; runtime routes retired (§4) | R4, R5 |
| DB-5 | Per-tenant rollout state machine and rollback rules (§7, §8) | R6, R9 |
| K-2a | Key-status registry checked in every decision (§3.4) | R7, R8 |

---

## 2. Identities

| Identity | Workload (AWS) | Database login | Holds | May write |
|---|---|---|---|---|
| Agent runtime | Per-agent ECS task role | `pt_<tenant>_runtime` (group `panasa_runtime`) | Runtime DB password | Its own work rows; after S1 and M2, **no decision or resolution** |
| Decision Authority | DA ECS task role (one service per tenant deployment) | `pt_<tenant>_decider` (group `panasa_decider`) | Decider DB password (readable only by the DA execution role); mTLS server certificate; trust document | Decisions, resolutions, nonces, evidence, the decision audit event |
| Factory | Factory task role | `pt_<tenant>_factory` | `kms:Sign`; mTLS client certificate for the DA | Nothing in these tables (read-only) |
| Security administration | A separate administration role, used from an operator workstation or a break-glass pipeline, **not** a service | `panasa_secadmin_login` (group `panasa_secadmin`) | Its own DB password, MFA-gated retrieval | `operator_signing_keys` status, `decision_enforcement` state (through functions only) |
| Key administration (K-2) | Trust-document publisher role | none | SSM parameter write | The trust document |

Membership rule (enforced by `register_tenant_role`, and by a bootstrap check for
`panasa_secadmin`): a login role is a member of exactly one of `panasa_runtime`,
`panasa_factory`, `panasa_decider` and `panasa_secadmin`, and of none of `panasa_ops`,
`panasa_migrator` and `panasa_provisioner`.

---

## 3. SQL

### 3.1 Migration 0015: decision authority (M1, additive)

```sql
-- Group roles are created by the bootstrap provisioning script (needs CREATEROLE):
--   CREATE ROLE panasa_decider NOLOGIN;  CREATE ROLE panasa_secadmin NOLOGIN;
--   CREATE ROLE panasa_secadmin_login LOGIN PASSWORD '...' IN ROLE panasa_secadmin;
--   GRANT CONNECT ON DATABASE <db> TO panasa_decider, panasa_secadmin;

GRANT USAGE ON SCHEMA panasa TO panasa_decider, panasa_secadmin;
GRANT SELECT ON panasa.schema_migrations TO panasa_decider, panasa_secadmin;

-- Tenant binding: a third workload kind.
ALTER TABLE panasa.tenant_roles DROP CONSTRAINT tenant_roles_kind_check;
ALTER TABLE panasa.tenant_roles ADD CONSTRAINT tenant_roles_kind_check
    CHECK (kind IN ('factory', 'runtime', 'decider'));
-- CREATE OR REPLACE panasa.register_tenant_role: 'decider' -> panasa_decider; refuse a role
-- that is a member of any OTHER of panasa_factory, panasa_runtime, panasa_decider,
-- panasa_secadmin, or of panasa_ops, panasa_migrator, panasa_provisioner.
GRANT EXECUTE ON FUNCTION panasa.session_tenant() TO panasa_decider;
GRANT EXECUTE ON FUNCTION panasa.append_audit_event(text) TO panasa_decider;

-- The decider reads what a decision depends on and writes only the decision columns.
GRANT SELECT ON panasa.reviews, panasa.reconciliation_items, panasa.tool_attempts,
    panasa.business_operations, panasa.operator_assertion_nonces,
    panasa.operator_decision_evidence TO panasa_decider;
GRANT UPDATE (status, decided_at, decided_by, decision_token) ON panasa.reviews
    TO panasa_decider;
GRANT UPDATE (resolution, resolved_by, resolved_at) ON panasa.reconciliation_items
    TO panasa_decider;
GRANT UPDATE (state, failure_class, last_failure) ON panasa.tool_attempts
    TO panasa_decider;                                   -- D-3 fence
GRANT UPDATE (state, settled_at) ON panasa.business_operations TO panasa_decider;
GRANT INSERT, DELETE ON panasa.operator_assertion_nonces TO panasa_decider;
GRANT INSERT (tenant_id, agent_id, issuer, nonce, action, resource, subject, decision,
              key_id, assertion) ON panasa.operator_decision_evidence TO panasa_decider;
GRANT SELECT (tenant_id, user_id, agent_id, version) ON panasa.review_grants
    TO panasa_decider;

-- Tenant isolation extended to the decider (FORCE'd RLS already on every table).
ALTER POLICY tenant_isolation ON panasa.reviews
    TO panasa_factory, panasa_runtime, panasa_decider;
ALTER POLICY tenant_isolation ON panasa.reconciliation_items
    TO panasa_factory, panasa_runtime, panasa_decider;
ALTER POLICY tenant_isolation ON panasa.tool_attempts
    TO panasa_factory, panasa_runtime, panasa_decider;
ALTER POLICY tenant_isolation ON panasa.business_operations
    TO panasa_factory, panasa_runtime, panasa_decider;
ALTER POLICY tenant_isolation ON panasa.operator_decision_evidence
    TO panasa_factory, panasa_runtime, panasa_decider;
ALTER POLICY tenant_isolation ON panasa.operator_assertion_nonces
    TO panasa_runtime, panasa_decider;
CREATE POLICY prune_only_long_expired_decider ON panasa.operator_assertion_nonces
    AS RESTRICTIVE FOR DELETE TO panasa_decider
    USING (expires_at < clock_timestamp() - interval '1 hour');
CREATE POLICY decider_read ON panasa.review_grants FOR SELECT TO panasa_decider
    USING (tenant_id = (SELECT panasa.session_tenant())
           AND tenant_id = current_setting('app.tenant_id', true));
```

### 3.2 Migration 0016: enforcement state, key registry, legacy snapshot, guards (M1, additive)

```sql
-- Per-tenant enforcement state (R6). No tenant data; one row per tenant.
CREATE TABLE panasa.decision_enforcement (
    tenant_id text PRIMARY KEY CHECK (tenant_id <> ''),
    state text NOT NULL CHECK (state IN ('runtime_recorded', 'authority_enabled',
                                         'authority_enforced')),
    changed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    changed_by text NOT NULL DEFAULT session_user,
    reason text NOT NULL CHECK (length(reason) BETWEEN 10 AND 500)
);
CREATE TABLE panasa.decision_enforcement_history (     -- append-only
    tenant_id text NOT NULL, from_state text, to_state text NOT NULL,
    changed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    changed_by text NOT NULL DEFAULT session_user, reason text NOT NULL
);
-- K-2a key-status registry (R7). Public key material stays in the K-2 trust document.
CREATE TABLE panasa.operator_signing_keys (
    issuer text NOT NULL, key_id text NOT NULL,
    status text NOT NULL CHECK (status IN ('active', 'revoked')),
    registered_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    revoked_at timestamptz, revoked_reason text,
    PRIMARY KEY (issuer, key_id),
    CHECK ((status = 'revoked') = (revoked_at IS NOT NULL))
);
-- Legacy snapshot (R9): decisions without evidence at the tenant's cut-over.
CREATE TABLE panasa.legacy_unevidenced_decisions (
    tenant_id text NOT NULL, agent_id text NOT NULL, action text NOT NULL,
    resource text NOT NULL, snapshot_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, agent_id, action, resource)
);

REVOKE ALL ON panasa.decision_enforcement, panasa.decision_enforcement_history,
    panasa.operator_signing_keys, panasa.legacy_unevidenced_decisions FROM PUBLIC;
GRANT SELECT ON panasa.decision_enforcement, panasa.operator_signing_keys
    TO panasa_runtime, panasa_decider, panasa_factory, panasa_secadmin;
GRANT SELECT ON panasa.decision_enforcement_history, panasa.legacy_unevidenced_decisions
    TO panasa_factory, panasa_secadmin;
-- No role receives INSERT, UPDATE or DELETE on these tables: writes go only through the
-- SECURITY DEFINER functions below, executable only by panasa_secadmin.

CREATE FUNCTION panasa.set_decision_enforcement(tenant text, target text, why text)
    RETURNS void LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog AS $$
-- allowed: (none) -> runtime_recorded; runtime_recorded -> authority_enabled (snapshots
-- legacy_unevidenced_decisions for the tenant first, in this transaction);
-- authority_enabled -> authority_enforced; authority_enabled -> runtime_recorded (a
-- DOWNGRADE: allowed only while migration 0017 is not applied; writes history and
-- raises a NOTICE that the alerting pipeline turns into a security alarm).
-- Refused: any transition out of authority_enforced; any target after 0017 other than
-- authority_enforced. Locks the row FOR UPDATE (serialises with in-flight decisions,
-- which hold FOR SHARE).
...
$$;
CREATE FUNCTION panasa.register_signing_key(issuer text, kid text) RETURNS void ...;
CREATE FUNCTION panasa.revoke_signing_key(issuer text, kid text, why text) RETURNS void ...;
-- (all three: SECURITY DEFINER, owner panasa_migrator, search_path pinned, history kept)
REVOKE ALL ON FUNCTION panasa.set_decision_enforcement(text, text, text),
    panasa.register_signing_key(text, text), panasa.revoke_signing_key(text, text, text)
    FROM PUBLIC;
GRANT EXECUTE ON FUNCTION panasa.set_decision_enforcement(text, text, text),
    panasa.register_signing_key(text, text), panasa.revoke_signing_key(text, text, text)
    TO panasa_secadmin;
-- Revocation is one-way: no un-revoke function exists (a reviewed migration only).

-- Guards (CREATE OR REPLACE of the 0014 functions; SECURITY INVOKER):
-- reviews_decision_guard, on pending -> approved | rejected, additionally:
--   state := (SELECT state FROM panasa.decision_enforcement WHERE tenant_id =
--             NEW.tenant_id FOR SHARE)            -- no row = 'runtime_recorded'
--   IF pg_has_role(current_user, 'panasa_runtime', 'MEMBER')
--      AND state <> 'runtime_recorded' THEN RAISE ... 'decision_authority_required';
--   IF pg_has_role(current_user, 'panasa_decider', 'MEMBER')
--      AND state = 'runtime_recorded' THEN RAISE ... 'tenant_not_enabled';
--   IF state <> 'runtime_recorded' THEN require an evidence row (tenant, agent,
--      'hitl.decide', review_id) with subject = NEW.decided_by, decision = NEW.status.
-- reconciliation_resolution_guard: the same for NULL -> resolution.
-- duplicate_approvals_insert_guard (new, BEFORE INSERT): the review is approved and
--   claimed; approved_by = decided_by; approved_at = decided_at; expires_at = the
--   review's; and, when state <> 'runtime_recorded', the review has evidence.
-- business_operations_runtime_guard (new, BEFORE UPDATE): for a panasa_runtime member,
--   state changes only claimed -> executed | not_executed | unknown, or the retake of a
--   not_executed / expired executed row, and (only while the tenant is still
--   'runtime_recorded') unknown -> released by its own resolution. From
--   'authority_enabled', leaving 'unknown' is the decider's alone (with the 0014 release
--   guard, which still requires the item to be resolved).
-- The runtime and the decider receive SELECT on decision_enforcement for these reads.
```

### 3.3 Migration 0017: global contract (M2, after every tenant is `authority_enforced`)

```sql
-- Precondition, checked by the migration itself (it aborts otherwise):
--   every tenant in tenant_roles has decision_enforcement.state = 'authority_enforced'.
REVOKE UPDATE ON panasa.reviews FROM panasa_runtime;
GRANT UPDATE (status, decided_at, claimed, claim_token, claimed_at)
    ON panasa.reviews TO panasa_runtime;                 -- latch and claim only
REVOKE UPDATE ON panasa.reconciliation_items FROM panasa_runtime;
GRANT UPDATE (lookup_status, lookup_evidence, lookup_at)
    ON panasa.reconciliation_items TO panasa_runtime;
-- business_operations: the runtime keeps its 0014 column grant (it claims, retakes and
-- settles its own calls). From 0016, a guard limits a runtime-role state change to
-- claimed -> executed | not_executed | unknown and to the retake of a released row; only
-- the decider moves a row out of 'unknown' (with its resolution, 0014 release guard).
REVOKE INSERT ON panasa.operator_decision_evidence FROM panasa_runtime;
REVOKE INSERT, DELETE ON panasa.operator_assertion_nonces FROM panasa_runtime;
DROP POLICY prune_only_long_expired ON panasa.operator_assertion_nonces;
REVOKE SELECT (tenant_id, user_id, agent_id, version) ON panasa.review_grants
    FROM panasa_runtime;
DROP POLICY runtime_read ON panasa.review_grants;
ALTER TABLE panasa.reviews ADD CONSTRAINT reviews_decision_complete CHECK (
    status NOT IN ('approved', 'rejected')
    OR (decision_token IS NOT NULL AND decided_by IS NOT NULL)) NOT VALID;
-- VALIDATE only if no legacy row violates it; legacy rows are never rewritten (R9). If
-- some do, the constraint stays NOT VALID: it binds every NEW and UPDATED row.
```

### 3.4 K-2a check inside every decision transaction (R7, R8)

```sql
SELECT status FROM panasa.operator_signing_keys
 WHERE issuer = $iss AND key_id = $kid FOR SHARE;
-- no row     -> refused 401 identity_assertion_invalid (unknown key: fail closed)
-- 'revoked'  -> refused 401 identity_assertion_invalid
-- any error  -> the transaction aborts; 503; nothing recorded (fail closed)
```

- The `FOR SHARE` lock conflicts with `revoke_signing_key`'s `FOR UPDATE`. A decision that commits after a revocation commits therefore read the revoked status, and a revocation waits for in-flight decisions on that key, which are at most one statement timeout (10 s) long.
- The trust document (K-2: versioned, monotonic, 60 s poll, 15 min staleness bound) supplies only key **material**. A cached document can make a key **verifiable**, never **valid**: validity is the registry row, read in the transaction.
- A key's status row is registered by `panasa_secadmin` when the Factory key is created, before first use (rotation step 1, `D16C_D1_FOLLOWUP_DESIGNS.md` §1.5).
- The Factory reads the registry before signing and refuses a revoked key. The detective verifier reports evidence signed by a key revoked before `recorded_at`.

---

## 4. Service interfaces

### 4.1 Factory → DA (private, authenticated)

- **Transport:** HTTPS with mutual TLS inside the customer VPC.
  - The DA's server certificate and the Factory's client certificate are issued by the customer's private CA (for example ACM Private CA).
  - The DA accepts only the Factory client certificate's subject, which is pinned in DA configuration.
  - The DA security group admits only the Factory's security group.
  - No agent runtime has a client certificate or a network path.
- **Authorisation:** the signed `pa1` assertion in `Panasa-Operator-Assertion` (unchanged contract). mTLS authenticates the **caller**; the assertion authorises the **decision**. Neither suffices alone.

| Method and path | Body | Success | Idempotency |
|---|---|---|---|
| `POST /v1/decisions/reviews` | `{tenant_id, agent_id, review_id, decision: approved\|rejected, request_id}` | `200 {recorded: true, decided_by, decided_at}` | `request_id` (32 hex): a retry with the same assertion and `request_id` returns the committed result |
| `POST /v1/decisions/reconciliations` | `{tenant_id, agent_id, item_id, resolution: executed\|not_executed\|dismissed, request_id}` | `200 {recorded: true, resolved_by, resolved_at}` | as above |
| `GET /v1/health` | — | `200 {status, trust_version, db: ok}` | — |

**Refusals.** The bodies are fixed strings, with no internal detail.

| Status | Codes |
|---|---|
| `401` | `identity_assertion_required`, `identity_assertion_invalid` (including unknown or revoked key), `identity_assertion_replayed` |
| `403` | `identity_binding_mismatch`, `reviewer_not_authorised`, `self_approval_refused`, `tenant_not_enabled` (enforcement state `runtime_recorded`) |
| `404` | `not_found` |
| `409` | `already_decided`, `attempt_in_progress` (D-3) |
| `503` | `identity_trust_unavailable`, `decision_store_unavailable` |

**The Factory (R5):**

- The Factory reads `decision_enforcement` for the tenant. For `authority_enabled` or `authority_enforced` it calls the DA and **only** the DA. A DA error or outage returns `503 decision_authority_unavailable` to the console; it never retries through the runtime.
- In `runtime_recorded` it uses the existing runtime route (current behaviour).
- The route choice comes from the database state, never from configuration or availability.

### 4.2 The DA's decision transaction (R3, R4, R7)

One transaction with the tenant's decider login (`tenant_tx` sets `app.tenant_id`):

1. Own-commit or replay check on `(issuer, nonce)`, using `request_id`.
2. K-2a: `operator_signing_keys` `FOR SHARE`; must be `active`.
3. `decision_enforcement` `FOR SHARE`; must not be `runtime_recorded`.
4. Insert the nonce, then insert the evidence (append-only, database time).
5. Lock the review or item row `FOR UPDATE`. It must be pending or unresolved, and unclaimed (reviews).
6. **Bindings from the locked row**: run, tool, kind and agent version. The DA runs `check_binding(claims, ...)` against those values, never against caller-supplied ones. For resolutions it also applies the D-3 fence (a live lease refuses with 409; otherwise it marks the attempt unknown).
7. Separation of duties: the subject is not the recorded principal or the named subject (E-1); an unknown requester refuses.
8. The current grant (`review_grants`, tenant-scoped) for the agent and version.
9. Write the decision or resolution; settle the business claim (resolutions). The database guards re-check state, evidence and role.
10. `append_audit_event`; commit.

Any refusal rolls everything back, nonce included.

### 4.3 Security administration (not a network service)

`panasa-db security` CLI subcommands, run with the `panasa_secadmin` credential:

- `register-key --issuer --kid`
- `revoke-key --issuer --kid --reason`
- `set-enforcement --tenant --state --reason`
- `status`

Each calls exactly one function from §3.2. Every call is recorded in the function's history table and as an audit event.

---

## 5. Why no runtime credential can approve or resolve (R1, R2)

The route-by-route proof in `D16C_DB_DECISION_AUTHORITY_DESIGN.md` §7 still holds. With the
per-tenant state it applies **per tenant from `authority_enabled`**, because the guard
refuses a runtime-role decision write whatever privileges remain. After 0017 it applies
globally through privileges as well. R2 additionally names indirect routes:

| Indirect route | Closed by |
|---|---|
| Privileged functions | The runtime can execute only `session_tenant()` (read) and `append_audit_event()` (audit only). The new functions are `EXECUTE`-granted to `panasa_secadmin` only. **Test:** inventory of `has_function_privilege` for every function in schema `panasa`. |
| Trigger manipulation | `ALTER TABLE ... DISABLE TRIGGER`, `DROP TRIGGER` and `CREATE TRIGGER` need ownership or the `TRIGGER` privilege, and the runtime has neither. `session_replication_role = replica` (which skips triggers) needs superuser. **Test:** each statement refused; `has_table_privilege(..., 'TRIGGER')` false for every table. |
| Role escalation | No membership in `panasa_decider` or `panasa_secadmin` (`register_tenant_role`); `SET ROLE` to them refused; `SET SESSION AUTHORIZATION` needs superuser; the login has no `CREATEROLE`, `CREATEDB`, `BYPASSRLS` or `SUPERUSER`. **Test:** each refused; `pg_roles` attributes asserted. |
| Object creation | No `CREATE` on schema `panasa` or `public`, so no shadowing function or view. **Test:** `has_schema_privilege(..., 'CREATE')` false. |
| `TRUNCATE` or `REFERENCES` | Never granted. **Test:** inventory. |
| Enforcement state or key status | No privilege on those tables; functions are secadmin-only. **Test:** direct DML and function calls refused. |
| Reaching the DA | No client certificate, no network path, no signing key. **Test** (in-VPC validation, PV): connection refused from an agent task. |

---

## 6. What remains possible for a compromised runtime credential

It can only deny or delay:

- time a review out;
- claim an already-decided review;
- create pending reviews or unresolved items;
- mark its own attempts unknown.

It can still read, under its tenant's RLS, what it reads today. The residual risks
(superuser or migrator compromise, DA compromise, Factory signing-key compromise) are
unchanged from the DA design §7. Key compromise is now bounded by K-2a: the next decision
after the revocation commits.

---

## 7. Per-tenant rollout state machine (R6)

```
            set-enforcement (secadmin, reason)          set-enforcement (secadmin)
 runtime_recorded ───────────────────────────► authority_enabled ─────────────► authority_enforced
        ▲                                             │                               │
        └──────── DOWNGRADE: secadmin + reason ───────┘                         (terminal; only a
                  + history + security alarm;                                     reviewed forward
                  refused once 0017 is applied                                     migration may
                                                                                   change it)
```

| State | Who records decisions | Runtime decision write | Factory routes to | Detective verifier |
|---|---|---|---|---|
| `runtime_recorded` (after 0016; the default) | Runtime (P1, detect-only) | Allowed (0014 guards) | Runtime route | Required: reports findings |
| `authority_enabled` | DA only | **Refused by the DB guard** | DA only (503 on outage) | Required: zero findings expected |
| `authority_enforced` | DA only | Refused (guard; after 0017 also by privilege) | DA only | Continuous |

**Transition preconditions** (checked by the secadmin CLI before calling the function; the
function itself enforces the allowed edges):

- **`runtime_recorded → authority_enabled`:**
  - the tenant's decider login is provisioned;
  - DA health is green for the tenant;
  - the Factory client certificate is pinned;
  - the key is registered `active`;
  - the legacy snapshot is taken in the same transaction.
- **`authority_enabled → authority_enforced`:**
  - an observation period covering at least one review-expiry cycle and one key rotation;
  - verifier findings since the transition are zero, apart from legacy-snapshot rows.
- **`authority_enabled → runtime_recorded` (downgrade):** only before 0017; reason required; alarms.

**No silent downgrade:**

- No code path chooses the state from availability.
- A DA outage yields 503, not a fallback.
- The state row has no application writer.
- Every transition is in an append-only history.
- New tenants created after 0017 start at `authority_enforced`.

---

## 8. Migration and rollback preserving decisions and evidence (R9)

**Invariants for every migration in this plan:**

- No statement updates or deletes a row of `reviews` (decision columns), `reconciliation_items` (resolution columns), `operator_decision_evidence`, `duplicate_approvals` or `audit_events`.
- Constraints added over existing data are `NOT VALID`, validated only when no existing row violates them. A legacy row is never rewritten to satisfy a constraint.
- Pre-0014 decisions (no evidence) are listed in `legacy_unevidenced_decisions` at the tenant's cut-over, in the same transaction as the state change. The verifier then reports them as `legacy_unevidenced`, not `missing_evidence`. Any later decision without evidence is a finding: a backdated `decided_at` does not put it in the snapshot.

| Step | Forward | Rollback (a reviewed forward migration) | Preserved |
|---|---|---|---|
| 0015 | Decider role and grants | Revoke decider grants; drop decider policies | All rows: grants only |
| 0016 | State, registry, snapshot, guard updates | Restore the 0014 guard bodies. **Keep** the state history, registry, snapshot and evidence tables (append-only record). Leave tenants in their states: the restored guards ignore them | All rows; history kept |
| Tenant S0→S1 | `set-enforcement` | `set-enforcement` downgrade (pre-0017, alarmed) | All rows; history row added |
| 0017 | Runtime revocations; `NOT VALID` constraint | Re-grant the runtime privileges of §3.3. Security exception: re-opens direct runtime writes for tenants, but per-tenant guards still refuse in `authority_*` states, so a tenant stays protected unless it is downgraded, which 0017-rollback must re-enable explicitly | All rows |

**Tests:**

- Migrate a database seeded at 0013 with decided, timed-out and resolved rows, nonces and audit events, forward through 0017. Then apply each rollback. Assert row-for-row equality of every preserved table at every step (a hash of ordered rows).
- Assert the legacy snapshot equals exactly the decided-without-evidence set at the cut-over.

---

## 9. Tests (R10)

| Area | Tests (real PostgreSQL, real processes where marked) |
|---|---|
| **Direct SQL** (runtime credential) | The 0014 suite. Then, per tenant from `authority_enabled`: each of the three "still possible" writes (approval, resolution, release) is refused with `decision_authority_required`. After 0017 the same statements are refused by privilege. |
| **Compromised runtime credential** | The §5 inventory: functions, `TRIGGER`, `TRUNCATE`, `REFERENCES`, `CREATE`, role attributes, `SET ROLE`, `session_replication_role`, enforcement and registry DML and functions, DA reachability (PV). |
| **Cross-tenant** | Decider login of tenant A cannot read or decide B's reviews (RLS), even with an assertion for B; a B assertion at A's DA path is refused (`identity_binding_mismatch`); secadmin enforcement of A does not change B. |
| **Concurrent decision/revocation** (OS processes) | N processes decide with key K while another revokes K. Every decision that commits after the revocation's commit is refused; none after it succeeds. Checked by commit order (`xact_commit_timestamp` or a sequence written in the same transaction). Also concurrent enforcement transitions against runtime writes, and two DA instances deciding the same review. |
| **Replay** | Same assertion, second request (refused); same `request_id` retry (own commit); pruned nonce plus evidence uniqueness (refused); assertion replayed to the runtime route after `authority_enabled` (410 and DB refusal). |
| **Recovery** | DA killed mid-transaction (nothing recorded; retry succeeds); DB restart mid-decision (ambiguous commit resolved by `request_id`); DA restart with an unreadable trust document (503, no decision); Factory retry after a DA outage (no runtime fallback). |
| **Fail closed** | Registry unreadable (privilege revoked in the test), unknown key, revoked key, stale trust document: all refuse; nothing recorded. |
| **Migration and rollback** | §8 row-for-row preservation, including pre-0014 data and the legacy snapshot. |
| **End to end** | Factory → DA → runtime resume on both engines; S1–S30 unchanged. |

---

## 10. Decisions requested for final approval

| Id | Decision |
|---|---|
| FR-1 | The identities of §2, including the new `panasa_secadmin` security-administration identity and its non-service, MFA-gated use |
| FR-2 | The SQL of §3 (0015, 0016, 0017), including the key-status registry with lock serialisation (§0) and the legacy snapshot |
| FR-3 | The DA and secadmin interfaces of §4, with mTLS plus assertion, and Factory routing by database enforcement state |
| FR-4 | The rollout state machine of §7 and the rollback rules of §8 |
| FR-5 | Authorisation to change component boundaries: a new DA service; Factory decision routing; runtime routes retired per tenant |
