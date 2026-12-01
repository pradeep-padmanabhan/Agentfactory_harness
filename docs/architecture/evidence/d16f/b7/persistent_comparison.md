# Persistent cluster: before vs after B7 validation (2026-12-01)

Read-only. Fingerprint `deploy/local/persistent_db_fingerprint.py`, catalog snapshot
`deploy/local/rotate_local_secrets.py` dry run (default mode, no `--execute`).

| Check | Before | After | Result |
|---|---|---|---|
| `panasa` data fingerprint | `e3b0c442…b855` (0 tables) | same | **identical** |
| `panasa_devact_0019` data fingerprint | `5cead44c…2052` (23 migrations, 55 tables, 89 rows) | same | **identical** |
| Schema and object ACL digest per database (`panasa`, `panasa_devact_0019`, `postgres`) | recorded | same | **identical** |
| Database privileges digest (`pg_database.datacl`) | `f5330da7…` | same | **identical** |
| Administrative logins (5) authenticate with the current local secrets | yes | yes | unchanged |
| Role attributes digest (`pg_roles`, cluster-wide) | `fa9f391f…` | different | explained below |
| Memberships digest (`pg_auth_members`, cluster-wide) | `f459e642…` | different | explained below |
| Tenant logins | 1086 (decider 273, factory 273, relay 244, runtime 296) | 1166 (293, 293, 264, 316) | +20 per workload |

**Explanation of the two cluster-wide digests.** The complete gate (attempt 4) provisions test
tenants with `tenancy.provision`, creating `pt_<digest>_<workload>` logins and their group
memberships. Roles are cluster-wide objects, so they survive the drop of each disposable test
database. That is how the count had already reached 1086 through earlier gates. Exactly 20 new
tenants appear in each workload. The schema and object ACL digests of every database, and the
database privilege digest, are unchanged, so none of the new roles has any grant in `panasa` or
`panasa_devact_0019`. No existing role, persistent table, row, schema object or privilege
was changed.

**Consequences (no action taken):**
- the rotation scope is inventoried at execution time; the script does this, so the role count
  in the approval request is a snapshot, not a constant;
- these leftover test logins use locally derived passwords (report §3). Dropping leftover
  `pt_*` test logins from the shared local cluster would reduce the rotation scope, but it is a
  separate change to the persistent cluster and needs its own approval.
