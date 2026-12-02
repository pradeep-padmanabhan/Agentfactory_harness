# B7 credential inventory reconciliation (AR-20261202-B7-TEST-01 §4)

Read-only. This record uses counts and opaque role identifiers only. No password, password
hash or verifier was read out or recorded. The credentials were not rotated again.

Queries ran on 2026-12-02 over local peer authentication against `panasa-local-postgres-1`
on port 55532. The pre-rotation list is `../role_inventory_before_rotation.txt`, taken
2026-12-01 at 15:55 UTC.

## 1. Why one document says 1,066 and the rotation covered 1,166

| Source | Taken | Tenant logins | By workload (decider, factory, relay, runtime) |
|---|---|---|---|
| `D16F_B7_REMEDIATION_PLAN.md` line 74 (text only) | 2026-11-30 | "1,066" | not given |
| `../persistent_comparison.md` (measured) | 2026-11-30 | **1,086** | 273, 273, 244, 296 |
| `../role_inventory_before_rotation.txt` (measured) | 2026-12-01 15:55 UTC | **1,166** | 293, 293, 264, 316 |
| `../rotation_execution/rotation.json` scope, re-inventoried at execution | 2026-12-01 17:55 UTC | **1,166** | 293, 293, 264, 316 |

- **"1,066" was never a measured inventory.** No evidence file records it, and it does not
  match the 1,086 measured the same day. The figure is a transcription error in the plan's
  prose. The plan itself is left unchanged as a historical record; this note corrects it.
- **1,086 → 1,166 (+80, that is +20 per workload)** comes from one full gate run between the two
  measurements. The tests provision tenants in disposable databases. Roles are cluster-wide
  objects, so the tenant logins outlive the dropped databases (`../persistent_comparison.md`).
- The rotation script does not rely on any document's figure. It re-inventories at execution;
  that inventory matched the reviewed one exactly, and that inventory is the scope it rotated.

## 2. Why the hash inventory has 1,211 entries and 1,171 logins were rotated

`pg_authid` on 2026-12-02, grouped by class:

| Class | Login | Has password (SCRAM-SHA-256, 4,096 iterations) | Count |
|---|---|---|---|
| Administrative (`panasa_migrator`, `panasa_ops`, `panasa_provisioner`, `panasa_secadmin_login`, `postgres`) | yes | yes | 5 |
| Tenant `decider` | yes | yes | 303 |
| Tenant `factory` | yes | yes | 303 |
| Tenant `relay` | yes | yes | 274 |
| Tenant `runtime` | yes | yes | 326 |
| Other: 6 Panasa group roles and 15 PostgreSQL built-in `pg_*` roles | no | **no** | 21 |
| **Entries with a password** | | | **1,211** = 5 + 1,206 |

Set comparison of the tenant logins (opaque names, sorted):

| | Count |
|---|---|
| Tenant logins now | 1,206 |
| Tenant logins in the pre-rotation inventory | 1,166 |
| Pre-rotation tenant logins **missing** now | **0** |
| Tenant logins **added since** the rotation | **40**: 10 tenant digests × 4 workloads (10 decider, 10 factory, 10 relay, 10 runtime) |

**The 40 are outside the affected scope.**
- They were absent from the inventory at 15:55 UTC and from the script's own inventory at
  17:55 UTC, so they did not exist when the provisioner secret was exposed.
- The post-rotation gate runs created them (attempt 1, interrupted by host sleep, and
  attempt 2). The provisioner created them using the rotated `pg_provisioner` secret, so their
  derived credentials come from the new seed. A compromised value was never derived for them.
- §3 shows that every one of the 1,206 tenant logins authenticates with the new derived
  credential.

## 3. Are all affected credentials replaced, and are old ones rejected?

| Question | Evidence | Result |
|---|---|---|
| All 5 administrative credentials replaced | `rotation.json`: `committed.administrative_logins = 5`, `secret_files_rewritten_in_place` = the 5 files, `verifiers_changed_exactly_in_scope = true` | yes |
| Old administrative credentials rejected | `rotation.json`: `after_old_credentials` is false for all 5 logins (tested with the old values, before the staging material was destroyed) | yes, 5 of 5 rejected |
| New administrative credentials accepted | `rotation.json`: `after_new_credentials` is true for all 5; it also holds after the container restart | yes |
| All 1,166 affected tenant credentials replaced | `rotation.json`: `committed.tenant_logins = 1166` in the same transaction; `verifiers_changed_exactly_in_scope = true` | yes |
| Old tenant credentials rejected | sample of 11 refused (`tenant_sample_old_refused`); for the rest, the verifier of every in-scope role changed (`verifiers_changed_exactly_in_scope`) | yes (see the report §4.7 erratum on the sample size) |
| Every tenant login authenticates with the **new** derived credential | `tenant_auth_after_remediation.txt` (re-run of `../rotation_execution/verify_all_tenants.py`) | see that file |
| Any affected credential left unrotated | none of the 1,166 pre-rotation tenant logins and none of the 5 administrative logins lack a new verifier | **none** |

## 4. Were pre-rotation sessions and pools terminated or refreshed?

| Check | Result |
|---|---|
| Sessions of rotated roles terminated at rotation | `rotation.json`: `sessions_terminated = 1`, `old_sessions_of_rotated_roles_remaining = 0`, termination instant 2026-12-01 17:56:01 UTC |
| Container restarted after rotation | `rotation.json`: `after_restart_new_bootstrap = true`, `health_after_restart = healthy` |
| Client sessions now whose `backend_start` is before the termination instant | **0** |
| Postmaster start time now | 2026-12-02 09:54:19 UTC, later than the rotation, so every backend is post-rotation |
| Long-lived pools | No local service holds a pool across the rotation. The test suites and the gate build pools at start, from the rotated secret files. |

**Conclusion:** every affected credential (5 administrative, 1,166 derived tenant) was
replaced, and nothing in scope remains unrotated. No separate approval is needed.
