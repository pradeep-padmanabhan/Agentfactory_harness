# D16-C tenant isolation: threat model, role and credential architecture

**Status:** FINAL REVIEW PACKAGE for the C3 authorization, assembled 2026-10-22 and **regenerated 2026-10-23 for the schema as migrated to 0009**. Implemented and tested on the local production-equivalent database. Not production-validated. The only change since the 2026-10-22 package is migration 0009 (recovery): two new tenant tables, one owner policy and a replaced SECURITY DEFINER function, all under the existing policy forms and listed in §3a.1. There is no change to the isolation design; the review may require changes.

**Dates:** design 2026-10-19; evidence completed 2026-10-21. **Migrations:** `0003_tenant_roles` (binding), `0004`–`0009` (stores; each new table under the same policy form). **Commits:** `42235f0`, `9d4be89`, `daf71a4`, `2a19972`, `c71ba86` (0009).

**How to read this document:**

| Review question | Section |
|---|---|
| Role-to-tenant binding | §1, §3a |
| RLS SQL for tenant tables | §3a, Appendix A.1 |
| Global tables | §3e, Appendix A.1–A.2 |
| All grants and privileged-role boundaries | §3a, Appendix A.2–A.4 |
| Factory, runtime and recovery-worker credentials | §3b |
| Rotation, deprovisioning and session termination | §3c |
| Resource-exhaustion controls | §3f |
| Direct arbitrary-SQL attack evidence | §3d, §4a |
| Threats and residual risks | §2, §4 |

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
| T14 | **Leaked or departing credential** | Keep using an open session after the password is rotated or the tenant is removed | Security-sensitive rotation and deprovisioning end every session of the role; unbinding alone already blinds live sessions | §3c |
| T15 | **Resource exhaustion** by a compromised tenant | Long or expensive queries; idle open transactions holding locks; raising its own timeouts (session or role defaults); opening many connections | Per-role connection limit (unchangeable by the tenant), role session limits, the provisioner's watchdog (`enforce_limits`), Factory admission control | §3f |
| T16 | **Background worker or recovery job misconfiguration** | A worker of tenant A given tenant B's slot, or asked for B's data | Single-tenant runtime pools refuse other tenants; a misbound credential reads nothing and cannot write the audit chain (the login decides the tenant) | §3b, §4a item 8 |
| T17 | **Global tables** as a cross-tenant channel | Read the role mapping; write shared rows other tenants read | The mapping is unreadable by every application role; the shared catalogue is read-only and holds no tenant columns | §3e |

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
| Rotation | `rotate(…)`: new password and, for security-sensitive rotation, every existing session ended; services re-read the mounted secret (§3c) |
| Revocation | `deprovision(…)`: NOLOGIN, unbind, end every session, `DROP ROLE` (§3c) |
| Pooling | One pool per (tenant, workload) credential. With PgBouncer: transaction mode, pool per user and database (default), `statement_cache_size=0` |
| Connection limits | Per tenant role (runtime 40, Factory 20) to contain a noisy or compromised tenant |
| Session limits | Per tenant role: statement and idle-in-transaction timeouts, restored by the watchdog if a tenant changes them (§3f) |
| Managed services | Same SQL. IAM database authentication can replace passwords where the provider supports it; the role model is unchanged |

**Deployment variants (same code, schema and migrations):**

| Environment | Isolation |
|---|---|
| Customer VPC | **Dedicated customer database**, dedicated workload credentials, tenant roles for the customer's tenant(s), RLS and document ACLs inside the database |
| Panasa shared VPC | Shared database, tenant-bound roles as above, RLS as defence in depth |
| Database per tenant (Panasa, optional) | Same roles and migrations per database; strongest separation for high-sensitivity tenants |
| Local | Same roles and model; the provisioner runs from the test fixtures or the local tooling |

## 3a. Exact role mapping and policies (review evidence, 2026-10-21)

Machine-readable dump from the catalogue of a database migrated to 0009: `evidence/d16c5/isolation_catalogue.json` (supersedes `evidence/d16c3pre`, taken at 0008; the earlier `evidence/d16c2` dump was already superseded because its grant list came from a filtered view, see §4a). It is produced by `tests/test_isolation_catalog.py` with `PANASA_ISOLATION_EVIDENCE` set, and lists every table, policy, grant, function, role and membership found.

**Roles:**

| Role | Login | Attributes | Member of | Privileges |
|---|---|---|---|---|
| `postgres` | Local socket only (peer) | Superuser (bootstrap) | – | Everything; not used by any workload |
| `panasa_migrator` | Yes | NOBYPASSRLS | – | Owns the schema; runs migrations; RLS FORCED applies to it |
| `panasa_provisioner` | Yes | CREATEROLE, NOBYPASSRLS | ADMIN on both groups (INHERIT FALSE, SET FALSE); `pg_signal_backend` and `pg_read_all_stats` (rotation, deprovisioning and the watchdog end tenant sessions) | EXECUTE on `register_tenant_role` / `unregister_tenant_role` only; no table privilege (tested) |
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

The runtime additionally has a RESTRICTIVE document-ACL policy on `kb_chunks` (`app.principals` / `app.scopes`); the runtime has no privilege on `kb_documents` at all. The Factory reads KB metadata without that ACL, because it administers it.

**The `audit_append` policies (`TO panasa_migrator`)** are the SECURITY DEFINER path of `panasa.append_audit_event`. The function runs as the schema owner, which RLS FORCED still constrains. The owner's policies allow only rows of `session_tenant()`, which is the CALLER's login, because `session_user` is unchanged inside a SECURITY DEFINER function. Workloads themselves have SELECT only on `audit_events` (no INSERT, UPDATE or DELETE), so the chain is append-only through the function.

**Catalogue invariants** (`test_isolation_catalog.py`; these fail if a future migration breaks them):
1. Every `panasa` table is either one of the three declared global tables (`schema_migrations`, `tenant_roles`, `connector_catalog_global`) or has RLS ENABLED and FORCED. The newer tables, `review_grants` (0008) and `tool_attempts` / `reconciliation_items` (0009), are covered automatically.
2. Every permissive policy usable by an application group contains `session_tenant()` and `current_setting('app.tenant_id'` in USING and in WITH CHECK. Every table an application group has a privilege on has such a policy.
3. No privilege is granted to PUBLIC or directly to a `pt_*` login. `panasa_ops` holds no write privilege.
4. Every SECURITY DEFINER function pins `search_path` and is not executable by PUBLIC. There are four: `session_tenant`, `register_tenant_role`, `unregister_tenant_role` and `append_audit_event`. `append_audit_event` takes the tenant from `session_tenant()` and refuses when it differs from the request context.
5. Tenant logins are plain, connection-limited, carry session limits, and are members only of their workload group with SET FALSE.

## 3a.1 Changes in migration 0009 (since the 2026-10-22 package)

| Object | Change | Isolation effect |
|---|---|---|
| `tool_attempts`, `reconciliation_items` | New tenant tables (write-ahead tool journal; unknown-outcome items) | RLS ENABLED and FORCED; the standard `tenant_isolation` policy for `panasa_factory, panasa_runtime` (USING and WITH CHECK, Appendix A.1). Runtime: INSERT, SELECT, UPDATE; Factory: SELECT only. No DELETE for anyone but the owner |
| `audit_dedupe` | New policy `FOR SELECT TO panasa_migrator` on `audit_events`: `tenant_id = session_tenant()` | Lets the SECURITY DEFINER `append_audit_event` (running as the owner) look up an existing `event_id` so a retried append is not chained twice. It is bound to the CALLER's login tenant, like `audit_append`, so a tenant cannot learn whether another tenant's event exists. No workload gains a privilege |
| `append_audit_event(event text)` | Replaced (same signature): returns the existing sequence for a repeated `event_id`, checked before and after the chain lock | Still `search_path=pg_catalog`, no PUBLIC execute, tenant still taken from `session_tenant()` and refused if it differs from the request context (A.4; invariant 4) |
| `checkpoints.write_token`, `reviews.claim_token` / `decision_token` / `claimed_at`, `delegation_nonces.claim_token` | New columns on existing tenant tables | No grant or policy change; same RLS |
| `audit_events_by_event_id` | New expression index `(tenant_id, event->>'event_id')` | None (an index; leading column is the tenant) |

The catalogue invariants (§3a) passed on the 0009 database with no change to the tests (`test_isolation_catalog.py`, 12 passed).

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
| Rotate (security-sensitive) | `rotate(…)`: `ALTER ROLE … PASSWORD`, then **every session of the role is terminated** (`pg_terminate_backend`; the provisioner holds `pg_signal_backend`, which can never signal a superuser) | `test_rotation_ends_sessions_opened_with_the_old_password`: the old session is ended at once; the old password is refused; the tenant's data is intact |
| Services after a rotation | Pools re-read the mounted secret for every new connection (`DatabaseSettings.password_file`). A pooled connection the server ended is discarded and one fresh connection is tried before any statement runs (`connection.begin`), so nothing is executed twice | `test_pools_reconnect_with_the_rotated_secret_without_a_failed_request` (four requests after rotation, none failed) |
| Rotate without ending sessions | `rotate(…, terminate=False)` for routine rotation; old sessions keep working until they close | `test_rotation_unbinding_and_deprovisioning` (asserted) |
| Revoke | `deprovision`: `ALTER ROLE … NOLOGIN`, unbind, **terminate every session**, `DROP ROLE` | `test_deprovisioning_ends_active_sessions_and_blocks_logins` (three live sessions ended; login refused; no role or mapping left) |
| Between unbinding and termination | Unbinding alone already blinds a live session: `session_tenant()` no longer maps it, so it reads zero rows and every write (including audit) is refused | `test_unbinding_blinds_an_active_session_at_once` |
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

## 3e. Global tables

| Table | Contents | Application access | Evidence |
|---|---|---|---|
| `tenant_roles` | Role-name hash → tenant, workload | **None** for any application role (only the SECURITY DEFINER functions and the owner) | `test_global_tables_are_unreadable_or_read_only`, `test_registration_refuses_unsafe_or_rebound_roles` |
| `schema_migrations` | Migration version, name, checksum | SELECT for the workload groups and ops (schema-version check); writes by the owner only | Same test (DELETE refused) |
| `connector_catalog_global` | Panasa connector templates | SELECT for the Factory group only; writes by the owner (migrations) only; no tenant, scope or user columns | `test_global_tables_are_never_writable_by_applications`, `test_the_global_catalogue_has_no_tenant_columns` |

Every other table holds tenant rows under forced RLS (§3a, invariant 1).

## 3f. Resource-exhaustion controls

| Control | Bound | Can a compromised tenant change it? | Evidence |
|---|---|---|---|
| Per-role CONNECTION LIMIT | Runtime 40, Factory 20 | **No** (ALTER ROLE refused) | `test_the_connection_limit_caps_a_tenant_that_raises_its_own_timeouts`, `test_a_tenant_cannot_change_its_connection_limit_attributes_or_database` |
| Role session defaults | Runtime statement 10 s, idle in transaction 15 s; Factory 60 s and 30 s | **Yes**: per session, or for its own role (PostgreSQL rule; finding R6) | `test_an_expensive_query_is_cancelled_by_the_role_default` |
| Watchdog `tenancy.enforce_limits` (provisioner, scheduled) | Restores role defaults; cancels statements past the limit; ends idle transactions past the limit | No (runs as the provisioner) | `test_self_altered_defaults_and_runaway_queries_are_reverted_by_the_watchdog`, `test_an_abandoned_open_transaction_is_ended_by_the_watchdog` |
| Database defaults | – | **No** (ALTER DATABASE refused) | `test_a_tenant_cannot_change_its_connection_limit_attributes_or_database` |
| Factory client limits | Statement 30 s, lock wait 10 s, idle 30 s; never looser than the role | Not from the database (application configuration) | `test_factory_sessions_never_loosen_the_factory_role_timeouts`, `test_runtime_pools_keep_the_runtime_role_timeouts` |
| Factory admission | 16 of 48 workers per tenant; 30 s queue, then 503 | Not from the database | `test_a_tenant_flood_is_bounded_and_other_tenants_are_unaffected` |

The **watchdog schedule is a deployment item**: it must run at an interval no longer than the shortest limit (10 s) to keep the window small. The local tests call it directly.

## 4. Residual risks

| # | Residual | Assessment / plan |
|---|---|---|
| R1 | **Within-tenant user ACLs** depend on the runtime setting `app.principals`/`app.scopes`. A compromised runtime of tenant A can read ALL of tenant A's documents (not other tenants') | Per-user database roles are not practical. Bound by tenant. Mitigations: runtime per agent, least-privilege KB grants (`allowed_agents`), audit of retrievals. **Review item** |
| R2 | **Aggregate metadata:** `pg_class.reltuples` / table sizes and `EXPLAIN` estimates reveal total row counts across tenants; `pg_roles` reveals the number of tenant roles (names are hashes); timing | No content exposure. Database per tenant removes it where required |
| R3 | Multi-tenant Factory control plane (T13) | Inherent to a shared control plane; customer VPCs are single-customer |
| R4 | Provisioner and DBA compromise (T11, T12) | Operational controls; WORM audit export (C1) |
| R5 | Image findings (libxml2 Critical, local image only) | Decision 2: local only; managed or patched image for VPCs |
| R6 | **Role-level session limits are defaults, not caps. Finding (2026-10-21):** PostgreSQL lets a role change its OWN defaults (`ALTER ROLE <self> SET statement_timeout = 0`, `RESET ALL`), not only per session | **Mitigated:** the scheduled watchdog `tenancy.enforce_limits` (provisioner, needs `pg_read_all_stats` for session state) restores every tenant role's canonical defaults, cancels statements past the workload limit and ends sessions idle in a transaction past the limit (tested). A tenant **cannot** change its CONNECTION LIMIT, attributes or the database defaults (tested), so the connection limit (20 / 40) is the hard cap. Residual: capacity use (noisy neighbour) between watchdog runs; shared VPC: managed-service governance or a database per high-risk tenant |
| R7 | Sessions opened before a ROUTINE rotation stay valid until they close | Security-sensitive rotation and deprovisioning terminate them (§3c, tested) |
| R8 | A role can change its OWN password (PostgreSQL) | It cannot widen access (the binding is the role); the next rotation replaces it and ends the sessions (tested). Recommend `log_statement = 'ddl'` to detect it |
| R9 | The provisioner holds `pg_read_all_stats` (sees other sessions' statement text) and `pg_signal_backend` (ends non-superuser sessions) | Administrative workload only (IaC/onboarding, separate secret). Panasa statements are parameterised: values never appear in statement text. Holds no table privilege (tested) |

## 4a. Review evidence for the final C3 authorization (decision 1, items 1-8)

All database-level: real tenant logins and raw SQL against the real container. Files are in `packages/providers-postgres/tests/`.

| # | Requirement | Tests |
|---|---|---|
| 1 | Compromised tenant runtime querying another tenant | `test_tenant_isolation.py` (spoofed context at transaction and session level, Factory-credential writes into B, COPY, statistics, sessions); `test_isolation_catalog.py` (every policy binds to the login) |
| 2 | Arbitrary session settings | `test_spoofing_…`, `test_session_level_settings_do_not_help`, `test_turning_row_security_off_is_refused_not_bypassed` (SET and SET LOCAL) |
| 3 | Role switching and privilege escalation | `test_privilege_escalation_routes_are_closed` (all `InsufficientPrivilegeError`), `test_role_and_identity_resets_do_not_change_the_bound_tenant`, `test_tenant_logins_are_plain_limited_and_cannot_assume_their_group`, `test_a_tenant_cannot_change_its_connection_limit_attributes_or_database` |
| 4 | Deprovisioning with active sessions | `test_unbinding_blinds_an_active_session_at_once`, `test_deprovisioning_ends_active_sessions_and_blocks_logins` |
| 5 | Immediate termination after security-sensitive rotation | `test_rotation_ends_sessions_opened_with_the_old_password`, `test_pools_reconnect_with_the_rotated_secret_without_a_failed_request`, `test_a_self_changed_password_is_overwritten_by_rotation` |
| 6 | Expensive queries and altered role defaults | `test_an_expensive_query_is_cancelled_by_the_role_default`, `test_self_altered_defaults_and_runaway_queries_are_reverted_by_the_watchdog`, `test_an_abandoned_open_transaction_is_ended_by_the_watchdog`, `test_the_connection_limit_caps_a_tenant_that_raises_its_own_timeouts`, `test_runtime_pools_keep_the_runtime_role_timeouts` |
| 7 | Global-table exposure | `test_global_tables_are_unreadable_or_read_only` (tenant_roles unreadable; schema_migrations and the catalogue read-only), `test_the_global_catalogue_has_no_tenant_columns`, `test_global_tables_are_never_writable_by_applications` |
| 8 | Background workers and recovery | `test_a_runtime_pool_refuses_any_other_tenant` (the runtime's recovery loop, alerts and receiver share its single-tenant pools), `test_a_misbound_credential_in_a_background_worker_sees_nothing` (runtime and Factory credentials wired to another tenant's slot read nothing and cannot write the audit chain) |

**Evidence-quality correction:** the first catalogue tests read grants from `information_schema.table_privileges`. That view shows only grants the reading role takes part in, so from `panasa_ops` it hid almost all of them, and those grant checks passed vacuously. They now read the ACLs themselves (`aclexplode(pg_class.relacl)`), and a guard test fails if the grant list is implausibly small.

Exact SQL of every policy and the full grant and membership lists: Appendix A (generated from the catalogue dump, `evidence/d16c5/isolation_catalogue.json`).

## 5. Test summary (gates of 2026-10-23, `evidence/d16c5/gate_run.txt`, and 2026-10-24, `evidence/d16d/gate_run.txt`; same counts)

`providers-postgres`: **216 passed** on the real container (207 at 0008, plus the 9 ambiguous-commit tests of 0009). Of these, the isolation suites are (unchanged by 0009):

| File | Tests | Focus |
|---|---|---|
| `test_tenant_isolation.py` | 72 | Attacker: arbitrary SQL with a tenant's own credential (each escalation must fail with `InsufficientPrivilegeError`, never a syntax error) |
| `test_isolation_catalog.py` | 12 | Catalogue invariants from the ACLs |
| `test_isolation_lifecycle.py` | 21 | Rotation, deprovisioning, resource exhaustion, global tables, background workers |
| `test_security.py` | 42 | Forced RLS, document ACLs (database alone and application alone), pooling, revocation |

Controls prove the attacks would see data if a boundary were missing:
- tenant B rows exist;
- the statistics contain tenant B values;
- a policy-drop negative control exists.

The `runtime` both-engine PostgreSQL tests run with tenant credentials, and the runtime process receives only its own tenant's runtime password.

## Appendix A. Catalogue dump (generated)

Generated from `evidence/d16c5/isolation_catalogue.json`, a database migrated to 0009, read with `panasa_ops` from `pg_policies`, the table ACLs (`aclexplode`), `pg_auth_members` and `pg_proc`.

**Tables:** 41. RLS ENABLED and FORCED on 38.
Without RLS (the declared global tables): `connector_catalog_global`, `schema_migrations`, `tenant_roles`.

### A.1 Policies (exact SQL as stored)

**`audit_append` FOR ALL** (PERMISSIVE, `TO panasa_migrator`), on: `audit_chain_heads`

```sql
USING ((tenant_id = ( SELECT session_tenant() AS session_tenant)))
WITH CHECK ((tenant_id = ( SELECT session_tenant() AS session_tenant)))
```

**`audit_append` FOR INSERT** (PERMISSIVE, `TO panasa_migrator`), on: `audit_events`

```sql
WITH CHECK ((tenant_id = ( SELECT session_tenant() AS session_tenant)))
```

**`audit_dedupe` FOR SELECT** (PERMISSIVE, `TO panasa_migrator`), on: `audit_events`

```sql
USING ((tenant_id = ( SELECT session_tenant() AS session_tenant)))
```

**`runtime_document_access` FOR SELECT** (RESTRICTIVE, `TO panasa_runtime`), on: `kb_chunks`

```sql
USING ((active AND (acl_open OR (acl_principals && (NULLIF(current_setting('app.principals'::text, true), ''::text))::text[]) OR (acl_scopes && (NULLIF(current_setting('app.scopes'::text, true), ''::text))::text[]))))
```

**`tenant_isolation` FOR ALL** (PERMISSIVE, `TO panasa_factory`), on: `connector_operations`

```sql
USING (((scope = ( SELECT session_tenant() AS session_tenant)) AND (scope = current_setting('app.tenant_id'::text, true))))
WITH CHECK (((scope = ( SELECT session_tenant() AS session_tenant)) AND (scope = current_setting('app.tenant_id'::text, true))))
```

**`tenant_isolation` FOR ALL** (PERMISSIVE, `TO panasa_factory`), on: `agent_versions`, `agents`, `deployments`, `hitl_decisions`, `kb_documents`, `kb_object_tombstones`, `knowledge_base_meta`, `parent_waits`, `playground_runs`, `review_grants`, `runtimes`, `specialist_pins`

```sql
USING (((tenant_id = ( SELECT session_tenant() AS session_tenant)) AND (tenant_id = current_setting('app.tenant_id'::text, true))))
WITH CHECK (((tenant_id = ( SELECT session_tenant() AS session_tenant)) AND (tenant_id = current_setting('app.tenant_id'::text, true))))
```

**`tenant_isolation` FOR ALL** (PERMISSIVE, `TO panasa_factory,panasa_runtime`), on: `alerts`, `approved_agents`, `audit_chain_heads`, `audit_events`, `checkpoint_payloads`, `checkpoints`, `delegation_ledger`, `delegation_nonces`, `kb_chunks`, `knowledge_bases`, `memory_items`, `pending_reconciliations`, `quota_requests`, `quota_reservations`, `quota_spend`, `reconciliation_items`, `reviews`, `round_robin_cursors`, `round_robin_runs`, `run_tree_slices`, `run_trees`, `specialist_waits`, `tool_attempts`

```sql
USING (((tenant_id = ( SELECT session_tenant() AS session_tenant)) AND (tenant_id = current_setting('app.tenant_id'::text, true))))
WITH CHECK (((tenant_id = ( SELECT session_tenant() AS session_tenant)) AND (tenant_id = current_setting('app.tenant_id'::text, true))))
```

**`tenant_isolation` FOR ALL** (PERMISSIVE, `TO panasa_runtime`), on: `model_tree_attempts`, `model_trees`

```sql
USING (((tenant_id = ( SELECT session_tenant() AS session_tenant)) AND (tenant_id = current_setting('app.tenant_id'::text, true))))
WITH CHECK (((tenant_id = ( SELECT session_tenant() AS session_tenant)) AND (tenant_id = current_setting('app.tenant_id'::text, true))))
```

### A.2 Table privileges by grantee

- `panasa_factory`:
  - DELETE,INSERT,SELECT: `review_grants`
  - DELETE,INSERT,SELECT,UPDATE: `agent_versions`, `agents`, `connector_operations`, `deployments`, `hitl_decisions`, `kb_chunks`, `kb_documents`, `kb_object_tombstones`, `knowledge_base_meta`, `knowledge_bases`, `parent_waits`, `playground_runs`, `runtimes`, `specialist_pins`
  - INSERT,SELECT,UPDATE: `approved_agents`
  - SELECT: `alerts`, `audit_events`, `connector_catalog_global`, `pending_reconciliations`, `reconciliation_items`, `reviews`, `schema_migrations`, `tool_attempts`
- `panasa_migrator`: owner, all privileges on every table (RLS FORCED applies).
- `panasa_ops`:
  - SELECT: `schema_migrations`
- `panasa_runtime`:
  - DELETE,INSERT,SELECT,UPDATE: `checkpoint_payloads`, `checkpoints`, `delegation_ledger`, `delegation_nonces`, `memory_items`, `quota_requests`, `quota_reservations`, `quota_spend`, `reviews`, `round_robin_cursors`, `round_robin_runs`, `run_tree_slices`, `run_trees`, `specialist_waits`
  - INSERT,SELECT: `alerts`, `pending_reconciliations`
  - INSERT,SELECT,UPDATE: `model_tree_attempts`, `model_trees`, `reconciliation_items`, `tool_attempts`
  - SELECT: `approved_agents`, `audit_events`, `kb_chunks`, `knowledge_bases`, `schema_migrations`
- PUBLIC and tenant logins (`pt_*`): **none** (asserted).

### A.3 Role memberships

| Member | Group | INHERIT | SET | ADMIN |
|---|---|---|---|---|
| `panasa_ops` | `pg_read_all_data` | True | True | False |
| `panasa_provisioner` | `panasa_factory` | False | False | True |
| `panasa_provisioner` | `panasa_runtime` | False | False | True |
| `panasa_provisioner` | `pg_read_all_stats` | True | True | False |
| `panasa_provisioner` | `pg_signal_backend` | True | True | False |
| `panasa_provisioner` | `pt_80a707af7dc77ee1228f_factory` | False | False | True |
| `panasa_provisioner` | `pt_80a707af7dc77ee1228f_runtime` | False | False | True |
| `panasa_provisioner` | `pt_df6b6a5f230ea55af66f_factory` | False | False | True |
| `panasa_provisioner` | `pt_df6b6a5f230ea55af66f_runtime` | False | False | True |
| `pt_…_factory` | `panasa_factory` | True | False | False |
| `pt_…_runtime` | `panasa_runtime` | True | False | False |

### A.4 SECURITY DEFINER functions

- `panasa.append_audit_event(event text)`: `search_path=pg_catalog`; PUBLIC execute: False
- `panasa.register_tenant_role(role_name name, tenant text, workload text)`: `search_path=pg_catalog`; PUBLIC execute: False
- `panasa.session_tenant()`: `search_path=pg_catalog`; PUBLIC execute: False
- `panasa.unregister_tenant_role(role_name name)`: `search_path=pg_catalog`; PUBLIC execute: False
