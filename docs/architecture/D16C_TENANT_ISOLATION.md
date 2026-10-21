# D16-C tenant isolation: threat model, role and credential architecture

**Status:** implemented and tested on the local production-equivalent database. **Awaiting review before ANN work** (D16-C decision 1). Not production-validated.

**Date:** 2026-10-19. **Migration:** `0003_tenant_roles`. **Tests:** `packages/providers-postgres/tests/test_tenant_isolation.py` plus the updated security suite.

## 1. Decision implemented

The tenant boundary is the **authenticated database login**, not a session variable.

| Element | Implementation |
|---|---|
| Tenant workload credential | One LOGIN role per (tenant, workload): `pt_<sha256(tenant)[:20]>_runtime` and `pt_…_factory`. Names are opaque hashes; the catalog never holds a tenant name |
| Privileges | Carried by NOLOGIN groups `panasa_runtime` / `panasa_factory`. Tenant roles are members `WITH INHERIT TRUE, SET FALSE`, so they have the table privileges but can never `SET ROLE` to the group |
| Tenant binding | `panasa.tenant_roles(role_name → tenant_id, kind)`. No application role has any privilege on it. It is written only by `panasa.register_tenant_role` (SECURITY DEFINER, executable by `panasa_provisioner` only). The function refuses superuser, BYPASSRLS, CREATEROLE, CREATEDB and REPLICATION roles, roles without the workload group, roles in another privileged group, and re-binding a role to another tenant or kind |
| Tenant resolution | `panasa.session_tenant()` (SECURITY DEFINER, `search_path` pinned) maps `session_user`. A non-superuser cannot change `session_user` (`SET SESSION AUTHORIZATION` needs superuser) |
| Row-level security | Every data table: `tenant_id = (SELECT panasa.session_tenant()) AND tenant_id = current_setting('app.tenant_id', true)`, in `USING` and `WITH CHECK`, enabled and FORCED. The application setting now only narrows access (defence in depth against application bugs). The runtime's restrictive document-ACL policy is unchanged |
| Database hardening | No `TEMPORARY` on the database for anyone; `USAGE` on `plpgsql` revoked from PUBLIC; no `CREATE` on `panasa`, `public` or `extensions`. Tenants cannot create objects, functions or temporary tables |
| Provisioner | `panasa_provisioner`: CREATEROLE (PostgreSQL 16+ semantics: it administers only the roles it creates and cannot grant BYPASSRLS, SUPERUSER or REPLICATION), ADMIN on the two groups without INHERIT or SET, EXECUTE on registration only, no table privileges. It is an administrative workload (IaC / tenant onboarding), never reachable from a runtime |

## 2. Threat model

**Assets:**
- tenant documents, chunks and embeddings;
- document ACLs;
- KB configuration;
- deletion state;
- future run state, approvals, budgets and audit (C1 uses the same model).

| # | Threat actor / scenario | Attack | Control | Evidence |
|---|---|---|---|---|
| T1 | **Compromised tenant runtime** (code execution, holds its own credential) | Arbitrary SQL with `app.tenant_id` set to another tenant, at transaction or session level | Policies bind to the login's mapped tenant; the setting can only narrow | `test_spoofing_the_tenant_setting_reveals_nothing`, `test_session_level_settings_do_not_help` |
| T2 | Same | `SET ROLE` to the group, ops, migrator, provisioner, superuser or another tenant's role; `SET SESSION AUTHORIZATION` | `SET FALSE` memberships; no other memberships; superuser-only commands | `test_privilege_escalation_routes_are_closed` (all refused with `InsufficientPrivilegeError`) |
| T3 | Same | Read or modify the mapping; call registration or unregistration; redefine `session_tenant()`; change ownership; drop or relax policies; `ALTER ROLE … BYPASSRLS`; `GRANT panasa_ops` | No privileges on the mapping or functions; not the owner | Same test |
| T4 | Same | Leaky-function or temporary-object tricks (pg_temp functions, temp tables, `DO` blocks) | No TEMPORARY, no `plpgsql` usage, no CREATE anywhere | Same test |
| T5 | Same | Side channels: `pg_stats` column statistics, `pg_stat_activity` of other sessions, `COPY`, `COPY TO PROGRAM`, `pg_read_file` | `pg_stats` hides RLS-protected columns from non-bypass roles (a control proves the statistics do contain tenant B); other roles' query text is hidden; `COPY` applies RLS; file and program access need superuser | `test_column_statistics_do_not_expose_other_tenants`, `test_other_tenants_sessions_are_opaque`, `test_copy_applies_row_level_security` |
| T6 | **Compromised tenant Factory credential** | Update, delete, insert or move rows into another tenant | `WITH CHECK` + `USING` on the mapped tenant | `test_the_factory_credential_cannot_change_or_insert_tenant_b_rows` |
| T7 | Credential misuse | Use tenant A's password with tenant B's role | Per-role SCRAM secrets | `test_a_tenant_credential_is_useless_for_another_tenants_role` |
| T8 | **Application bug** (wrong or missing tenant in the request) | Query without context or with the wrong tenant | Both conditions must hold, so zero rows | `test_no_tenant_context_sees_no_rows`; the pool test (a tenant A credential asking for B sees nothing) |
| T9 | **Pool contamination** | Context leaking between requests | Transaction-local settings, `RESET ALL` on release, and a pool per (tenant, workload) credential (pools are never shared across tenants) | `test_a_pooled_connection_never_carries_a_tenant_context` |
| T10 | **Mis-provisioning** | Binding a privileged or foreign role, or re-binding | Registration checks (§1) | `test_registration_refuses_unsafe_or_rebound_roles`, `test_tenant_roles_are_plain_and_cannot_set_their_group` |
| T11 | **Compromised provisioner** | Create a role and bind it to any tenant | Administrative workload only: IaC / onboarding pipeline, separate secret, never in runtime images or networks, audited | Operational control (not testable in code) |
| T12 | **Privileged DBA / superuser / ops (BYPASSRLS)** | Read everything | Out of scope for RLS by design. Mitigations: managed-service access controls, ops is read-only, independent WORM audit export (C1) | Documented |
| T13 | **Compromised multi-tenant Factory process** (Panasa VPC control plane) | Use every tenant's Factory credential it can fetch | Credentials are fetched per tenant from the secret manager per request; the Factory needs them to administer tenants. Compromising the control plane compromises administration of all its tenants. Customer VPCs run their own Factory and database | Residual (§4) |

## 3. Credential architecture

```text
            IaC / onboarding pipeline (panasa_provisioner, separate secret)
              │ CREATE ROLE pt_<h>_runtime / pt_<h>_factory, GRANT group WITH SET FALSE,
              │ register_tenant_role(role, tenant, kind)
              ▼
   Secret manager  /panasa/<env>/tenants/<tenant>/db/runtime   (read: that tenant's runtime only)
                   /panasa/<env>/tenants/<tenant>/db/factory   (read: the Factory control plane)
              │
   Runtime (tenant T, agent X) ── PANASA_DB_USER=pt_<h(T)>_runtime, PANASA_DB_PASSWORD_FILE ──► PostgreSQL
   Factory  ── per-tenant pool keyed by (tenant, workload), credential fetched per tenant ──────► PostgreSQL
```

| Property | Rule |
|---|---|
| Who holds what | A runtime receives exactly one credential: its own tenant's runtime role. The secret-manager IAM policy scopes the read to that path; the runtime image and environment hold no other secret |
| Rotation | `provision(…)` with a new password (`ALTER ROLE … PASSWORD`), the secret is updated, then services reconnect. The old password stops working immediately for new connections |
| Revocation | `deprovision(…)`: unbind, then `DROP ROLE`. Existing sessions are ended by the operator (`pg_terminate_backend`) |
| Pooling | One pool per (tenant, workload) credential. With PgBouncer: transaction mode, pool per user and database (default), `statement_cache_size=0` |
| Connection limits | Per tenant role (runtime 40, Factory 20) to contain a noisy or compromised tenant |
| Session limits | Per tenant role: statement and idle-in-transaction timeouts |
| Managed services | Same SQL. IAM database authentication can replace passwords where the provider supports it; the role model is unchanged |

**Deployment variants (same code, schema and migrations):**

| Environment | Isolation |
|---|---|
| Customer VPC | **Dedicated customer database**, dedicated workload credentials, tenant roles for the customer's tenant(s), RLS and document ACLs inside the database |
| Panasa shared VPC | Shared database, tenant-bound roles as above, RLS as defence in depth |
| Database per tenant (Panasa, optional) | Same roles and migrations per database; strongest separation for high-sensitivity tenants |
| Local | Same roles and model; the provisioner runs from the test fixtures or the local tooling |

## 3a. Exact role mapping and policies (review evidence, 2026-10-21)

Machine-readable dump from the catalogue of a database migrated to 0008: `evidence/d16c2/isolation_catalogue.json`. It is produced by `tests/test_isolation_catalog.py` with `PANASA_ISOLATION_EVIDENCE` set, and lists every table, policy, grant, function, role and membership found.

**Roles:**

| Role | Login | Attributes | Member of | Privileges |
|---|---|---|---|---|
| `postgres` | Local socket only (peer) | Superuser (bootstrap) | – | Everything; not used by any workload |
| `panasa_migrator` | Yes | NOBYPASSRLS | – | Owns the schema; runs migrations; RLS FORCED applies to it |
| `panasa_provisioner` | Yes | CREATEROLE, NOBYPASSRLS | ADMIN on both groups, INHERIT FALSE, SET FALSE | EXECUTE on `register_tenant_role` / `unregister_tenant_role` only; no table privilege |
| `panasa_ops` | Yes | BYPASSRLS, read-only | `pg_read_all_data` | SELECT only (checked: no write privilege on any table) |
| `panasa_factory` / `panasa_runtime` | **No** (NOLOGIN groups) | – | – | Table privileges per migration; never reachable with `SET ROLE` |
| `pt_<sha256(tenant)[:20]>_factory` | Yes | Plain; CONNECTION LIMIT 20; `statement_timeout=60s`, `idle_in_transaction_session_timeout=30s` | `panasa_factory` WITH INHERIT TRUE, SET FALSE, ADMIN FALSE | Inherited only. **Nothing is granted to a tenant login directly** (checked) |
| `pt_<sha256(tenant)[:20]>_runtime` | Yes | Plain; CONNECTION LIMIT 40; `statement_timeout=10s`, `idle_in_transaction_session_timeout=15s` | `panasa_runtime` WITH INHERIT TRUE, SET FALSE, ADMIN FALSE | Inherited only |

**Mapping:** `panasa.tenant_roles(role_name PK, tenant_id, kind)`. No application role holds any privilege on it (checked).

**Policy predicate.** The one form used for every tenant table, in USING and WITH CHECK, for the groups that may touch the table:

```sql
tenant_id = (SELECT panasa.session_tenant())            -- the AUTHENTICATED login's tenant
AND tenant_id = current_setting('app.tenant_id', true)  -- the request's tenant (can only narrow)
```

`connector_operations` uses the same predicate on `scope`.

The runtime additionally has a RESTRICTIVE document-ACL policy on `kb_chunks` and `kb_documents` (`app.principals` / `app.scopes`). The Factory reads KB metadata without that ACL, because it administers it.

**Catalogue invariants** (`test_isolation_catalog.py`; these fail if a future migration breaks them):
1. Every `panasa` table is either one of the three declared global tables (`schema_migrations`, `tenant_roles`, `connector_catalog_global`) or has RLS ENABLED and FORCED. The new `review_grants` (0008) is covered automatically.
2. Every permissive policy usable by an application group contains `session_tenant()` and `current_setting('app.tenant_id'` in USING and in WITH CHECK. Every table an application group has a privilege on has such a policy.
3. No privilege is granted to PUBLIC or directly to a `pt_*` login. `panasa_ops` holds no write privilege.
4. Every SECURITY DEFINER function pins `search_path` and is not executable by PUBLIC. There are four: `session_tenant`, `register_tenant_role`, `unregister_tenant_role` and `append_audit_event`. `append_audit_event` takes the tenant from `session_tenant()` and refuses when it differs from the request context.
5. Tenant logins are plain, connection-limited, carry session limits, and are members only of their workload group with SET FALSE.

## 3b. Every workload and the credential it uses

| Workload | Process | Credential | Tenants reachable | Notes |
|---|---|---|---|---|
| Generated agent runtime: chat, resume, operator API | One process per agent version | Its own tenant's `pt_…_runtime` (`SingleTenantPools`: any other tenant is refused as unknown) | Its own | Given only its own password file by the supervisor (C1c test: no other credential present) |
| Runtime recovery loop (orphaned runs, lease expiry), alerts, delegation receiver, G-O1 tree ledger | Same process | The same runtime credential | Its own | No separate "recovery" principal at the database |
| Factory API (CRUD, KB administration, decisions) | Factory control plane | Per-tenant `pt_…_factory`, one pool per tenant (`ResolvedTenantPools`) | Every tenant it administers (T13) | Each request uses only the authenticated user's tenant pool |
| Factory deployer (worker threads), restore on start, supervisor, retention and reclaim | Factory process | Same per-tenant Factory pools | Each tenant in turn | `restore` iterates tenants, each through that tenant's own credential |
| KB ingestion (scan, chunk, embed, index) | Factory process | Tenant's Factory credential | Its own | ClamAV and the object store are C2 (§ D16C2) |
| Migrations | Release pipeline | `panasa_migrator` | None (RLS FORCED applies to the owner) | Test: the migrator cannot read tenant data |
| Tenant onboarding and rotation | IaC / onboarding pipeline | `panasa_provisioner` | None (no table privilege) | T11 |
| Investigation | Operators | `panasa_ops` (read-only, BYPASSRLS) | All (read) | T12; audited, read-only |

## 3c. Credential lifecycle (tested)

| Stage | Mechanism | Evidence |
|---|---|---|
| Provision | `provision(tenant, workload)`: CREATE ROLE (plain, connection-limited, session limits), GRANT group WITH SET FALSE, `register_tenant_role` | `test_tenant_logins_are_plain_limited_and_cannot_assume_their_group` |
| Rotate | `provision(…)` again: `ALTER ROLE … PASSWORD` | `test_rotation_unbinding_and_deprovisioning`: the old password is refused at once; the new one logs in with the same binding |
| Existing sessions after rotation | They keep running until ended | Same test (asserted). Operational step: `pg_terminate_backend` for the role |
| Revoke | `deprovision`: unregister, then DROP ROLE | Same test: the login fails, and no role or mapping row remains |
| Misuse | Tenant A's password with B's role | `test_a_tenant_credential_is_useless_for_another_tenants_role` |
| Unsafe binding | Privileged, foreign or re-bound roles | `test_registration_refuses_unsafe_or_rebound_roles` |

## 3d. Negative tests: a tenant credential running arbitrary SQL

The tests below are database-level: real logins, raw SQL, no application code.

| Attack | Result |
|---|---|
| `set_config('app.tenant_id', 'tenant-b', …)` at transaction or session level | Zero rows of B; writes into B refused |
| `SET [LOCAL] row_security = off` (with a spoofed context) | **Error**: "query would be affected by row-level security policy". Never bypassed |
| `RESET ROLE`, `SET ROLE NONE`, `RESET SESSION AUTHORIZATION` | The bound tenant is unchanged |
| `SET ROLE` to the group, ops, migrator, provisioner, superuser or another tenant; `SET SESSION AUTHORIZATION` | `InsufficientPrivilegeError` |
| Read or modify the mapping; call the registration functions; redefine functions; alter, drop or relax policies; grant ops; `ALTER ROLE … BYPASSRLS` | `InsufficientPrivilegeError` |
| Temporary objects, `DO` blocks, pg_temp functions, `COPY TO PROGRAM`, `pg_read_file` | Refused |
| Column statistics, other sessions' query text, `COPY` | No content of B (with controls proving B's data exists) |
| Factory credential: UPDATE, DELETE or INSERT into B; move a row to B | Zero rows affected, or `WITH CHECK` violation |

Application-level tests (Factory API, runtime processes) are additional evidence. They are **not** relied on as the isolation proof.

## 4. Residual risks

| # | Residual | Assessment / plan |
|---|---|---|
| R1 | **Within-tenant user ACLs** depend on the runtime setting `app.principals`/`app.scopes`. A compromised runtime of tenant A can read ALL of tenant A's documents (not other tenants') | Per-user database roles are not practical. Bound by tenant. Mitigations: runtime per agent, least-privilege KB grants (`allowed_agents`), audit of retrievals. **Review item** |
| R2 | **Aggregate metadata:** `pg_class.reltuples` / table sizes and `EXPLAIN` estimates reveal total row counts across tenants; `pg_roles` reveals the number of tenant roles (names are hashes); timing | No content exposure. Database per tenant removes it where required |
| R3 | Multi-tenant Factory control plane (T13) | Inherent to a shared control plane; customer VPCs are single-customer |
| R4 | Provisioner and DBA compromise (T11, T12) | Operational controls; WORM audit export (C1) |
| R5 | Image findings (libxml2 Critical, local image only) | Decision 2: local only; managed or patched image for VPCs |
| R6 | **Role-level session limits are defaults, not caps.** A compromised tenant login can `SET statement_timeout = 0` for its own sessions | Bounded by CONNECTION LIMIT (20 / 40) and the server's resource limits. It cannot affect another tenant's data, only shared capacity (noisy neighbour). Shared VPC: managed-service resource governance, or a database per high-risk tenant |
| R7 | Sessions opened before a rotation stay valid until terminated | Rotation runbook: rotate, then terminate the role's backends. Tested and documented (§3c) |

## 5. Test summary

- `providers-postgres`: **130 passed** on the real container, including 64 adversarial isolation tests. Each privilege-escalation statement must fail with `InsufficientPrivilegeError`, never a syntax error.
- Controls prove the attacks would see data if a boundary were missing:
  - tenant B rows exist;
  - the statistics contain tenant B values;
  - the policy-drop negative control exists.
- `runtime` both-engine PostgreSQL tests now run with tenant credentials, and pass. The runtime process receives only its own tenant's runtime password.
