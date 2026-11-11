# D16-C approval round: credential rotation, A-1 (0023), E-1, gate cleanup

**Date:** 2026-11-11. **Base:** `2b7534b`. **Branch:** `p0/runtime-delegation-slice` (local commits only).

**Instruction implemented:** "D16-C — Approval to Proceed", items 1–4, in the isolated local development environment only.

**Not done, as instructed:**
- nothing pushed, merged or released;
- no AWS deployment or production migration;
- no customer, shared or production credentials (none exist here);
- no protected UI changes;
- customer checkpoint publication and trust v2 integration not activated.

**Still open:** K-1, K-2, F-3, H-6, O1, PV-K1 and real-VPC validation.

**Not claimed:** production readiness.

---

## 1. Credential rotation (first priority)

**Procedure.** `deploy/local/rotate_local_secrets.py`.

**Evidence.** `evidence/d16c_db/secret_rotation/rotation.json`. It contains no secret values (`secret_values_recorded: false`).

**Scope.**
- The exposed value was the local bootstrap (superuser) password.
- A superuser can set any role's password, so **every** local database credential was treated as exposed:
  - the 5 administrative logins (`postgres`, `panasa_migrator`, `panasa_provisioner`, `panasa_ops`, `panasa_secadmin_login`);
  - all **261 tenant logins** (`pt_*`). Their local passwords derive from the provisioner secret, so rotating that secret alone would otherwise have left them on derivations from the old one.
- Dependent local services:
  - the local PostgreSQL container: its health check reads the mounted bootstrap secret;
  - every test harness and dev script: they derive tenant passwords from the provisioner secret.
- ClamAV and the clamd gateway use no database credential.

**Method (no credential on a command line, in a log or in an evidence file):**
1. **Recovery path, verified first and used for every change:** local peer authentication inside the container (`docker exec -u postgres psql`). It needs no password.
2. New values were generated in memory.
3. Each role received a SCRAM-SHA-256 **verifier** computed client-side (PostgreSQL's format). The SQL went over psql's stdin, in one transaction, and contained no plaintext.
4. The secret files were rewritten **in place**, keeping the same inode so the compose bind mounts follow. They live in `deploy/local/secrets/`, which git ignores.

**Verification:**

| Check | Result |
|---|---|
| Old credentials authenticated before rotation | 5/5 administrative; 6/6 persistent dev tenant logins |
| New administrative credentials authenticate | 5/5 |
| Old administrative credentials refused | 5/5 |
| Dev tenant logins (`panasa_devact_0019`): new derivation authenticates, old refused | 6/6 and 6/6 |
| Sample of other tenant logins: old derivation refused | all |
| Container health check reading the mounted secret | passes |
| After a container restart | healthy; new bootstrap authenticates |
| Exposed value in the repository or any commit (`git log --all -S`) | **0** |
| New values anywhere outside `secrets/` (evidence, scripts, `node_modules` included) | **0** files |

**Correction.** A first scan reported 5 matches. My command put grep's exclusion flags after the `--` separator, so they were read as file names: the scan searched the secrets directory and found each value in its own file. With the flags placed correctly, the result is 0.

**Code hardening, same mechanism.** Every local script that passed a password as `docker exec -e PGPASSWORD=<value>` now passes the variable **by name** with the value in the subprocess environment:
- `e1_maintenance_hardening.py`
- `devact_0021_apply.py` (and therefore `devact_0022_apply.py` and `devact_0023_apply.py`)
- `recovery_rehearsal_0021.py`
- `decision-authority/scripts/isolated_dev_activation.py`

The remaining `PGPASSWORD="$(cat /run/secrets/…)"` uses (the compose health check, `test_operations.py`) read the mounted file inside the container. No value is on a host command line.

---

## 2. A-1: migration 0023 on `panasa_devact_0019`

**Procedure.** `deploy/local/devact_0023_apply.py`: the 0022 procedure with 0023's allowlist.

**Evidence.** `evidence/d16c_db/devact_0023/apply.json`.

**First run stopped before applying.** A precheck inherited from 0022 expected the relay group to hold no rights. It now correctly holds exactly its six 0022 grants. The check now requires that exact set. No change was made by that run.

| Step | Result |
|---|---|
| Schema 22 and checksums | Ledger 1–22 matches the release; pending `[23]`; 0023 file byte-identical; 0019 pinned checksum unchanged |
| No unresolved historical work | 0 reviews, 0 items, both tenants (read-only preflight, decider login) |
| Release compatibility before | This release (`2b7534b`+) refuses schema 22; `86fe1b1` starts |
| Inventory | Effective (including inherited), direct ACLs, policies, default privileges; relay group exactly its 0022 set; no rights on any Panasa database |
| Backup | `deploy/local/devact_0019/snapshots/panasa_devact_0019_before_0023.dump` (sha256 `a02eeb76…`; git-ignored). Restored and compared: ledger, records, counts, inventory, default privileges all identical. |
| Rehearsal on the restored copy | `applied [23]`; **no change outside the allowlist**; records and default privileges unchanged; no runtime decision privilege |
| Apply | `panasa-db migrate` → `applied=[23]` |
| Diff after | **Identical to the rehearsal.** The relay group gains `INSERT` on `activation_revocation_checkpoints`; each decider gains `SELECT`; operations gains its implicit read; the migrator owns the table. Nothing removed from anyone. |
| History, records | 1–23; records and counts unchanged (0 activation records, 5 agent versions, 6 tenant roles, 8 audit events) |
| Runtime decision-writing privileges | Still revoked; the runtime's privileges are identical |
| Tenant isolation | 0 other-tenant rows (Factory: records; decider: checkpoints); inserts by the Factory and the decider refused, for their own tenant and the other |
| Start-up | This release starts (schema 23); `86fe1b1` and `8dec158` refuse |
| Fail-closed | The Decision Authority without customer trust refuses to start. The preflight reports `revocation_readiness: no_checkpoint`, `ready: false`. The decision path, with the decider login and an ephemeral trust anchor, refuses **every** stored version of both tenants with `no_checkpoint` (0 checkpoints, 0 records). No checkpoint or approval was created. |

**Not run:**
- the M1 rollback;
- the emergency privilege restore;
- relay login provisioning or a relay CONNECT grant;
- checkpoint publication.

---

## 3. E-1: maintenance-database hardening of the persistent local cluster

**Procedure.** `deploy/local/e1_persistent_apply.py`. It runs `postgres/harden_maintenance_databases.sql` over peer authentication.

**Evidence** (in `evidence/d16c_db/e1_maintenance/`):
- `persistent_apply_run1_interrupted_traceback.txt`
- `persistent_verify_after_apply.json`
- `persistent_apply.json` (final verification)
- `bootstrap_initdb.json`

**Runs:**

1. **Run 1** applied the hardening. Its in-memory privilege comparison and access checks passed: it reaches the restart step only when they pass. A connection then timed out right after the container restart, and the run crashed before writing evidence, so its "before" inventory was lost.
   - The "before" state is evidenced elsewhere: the 0022 and 0023 procedures recorded `CONNECT,TEMPORARY` on `postgres` for the relay and decider groups (PUBLIC-derived), and the disposable-cluster run recorded it for every role.
   - The script now writes evidence after every stage and retries connections after a restart.
2. **A second execution at 10:54 UTC** found the cluster already hardened. It recorded **0 changes** and passed every access and restart check. Most likely the backgrounded command re-ran after the tool's 600-second limit; I cannot fully account for it from my command history.
3. **Final verification** with the improved script: **PASS**.

**Result:**

| Check | Result |
|---|---|
| Roles inventoried | 271, by effective rights (`has_database_privilege`: inherited grants and PUBLIC included) on every database that allows connections |
| Non-superuser roles with any right on `postgres` / `template1` | **none** |
| ACLs | `postgres` and `template1`: `{postgres=CTc/postgres}`. `panasa` and `panasa_devact_0019`: unchanged |
| Authorised roles on the application databases | Migrator (schema check: 23), provisioner, operations, security administration, all 6 dev tenant logins: **connected**. On the maintenance databases: refused. |
| Superuser | Still connects to `postgres` (administration) |
| Restart | Healthy; inventory and access identical after restart |

**Repeatable bootstrap.**
- `deploy/local/postgres/initdb/30_harden_maintenance_databases.sql` applies the same statements on every **new** cluster. Existing clusters use `harden_maintenance_databases.sql`; it is idempotent.
- Verified on a fresh disposable cluster (`bootstrap_initdb.json`): **hardened from bootstrap** (`hardened_at_bootstrap: true`). Database creation, provisioning, migration 1..23, tenant logins, operations, `pg_dump`/`pg_restore` and a restart all worked.
- The disposable cluster was removed (`down -v`).

---

## 4. Local-only follow-ups: cleanup after interrupted or killed runs

**Implementation.** `panasa_providers_postgres.disposable` (test support only).

**Positive identification: a database is dropped only when ALL hold:**
1. **Marked at creation** by a test harness: the database comment starts with `panasa-disposable-test-database:v1`. Only the creating superuser can set it.
2. **Generated test name:** `panasa_(test|rt|da|f)_<12 hex>`.
3. **Not protected:** never `postgres`, `template*`, `panasa` or any `panasa_devact_*`, whatever its comment says. `mark_disposable` itself refuses such names.
4. **Idle.** The server re-checks at `DROP`; a database that became busy is kept.

**Wiring:**
- All five harnesses mark their databases: providers-postgres, control-plane, runtime (two creators) and decision-authority.
- `run_gate.py` sweeps before and after every gate, while it holds the cluster lock and no test runs, and logs dropped and kept databases with reasons. A sweep error is logged and never fails the gate.
- Databases left before marking existed are never removed automatically.

**Regression tests.** `providers-postgres/tests/test_disposable_cleanup.py`, 10. Each scopes its sweep to its own databases, so it can never touch another test's database:

| Case | Result |
|---|---|
| A subprocess creates and marks a database, then is **killed** (`os._exit(9)`) before its own cleanup | Dropped by the sweep |
| Unmarked database with a test-like name | Kept (`unmarked`) |
| `panasa_devact_*` name with a **forged** marker | Kept (`name_not_disposable, protected`) |
| Marked database with a live session | Kept (`in_use`); dropped once idle |
| Persistent databases on the live cluster | Never candidates for dropping |
| Marking a protected or non-generated name | Refused |

---

## 5. Gate

**Runner.** `deploy/local/run_gate.py`, holding the shared-cluster lock. One attempt; no host stall.

**Evidence.**
- `evidence/d16c_db/approval_round/gate/gate_run.txt`
- `evidence/d16c_db/approval_round/gate/tracing_on_classification.json`

**Result: ALL GATES PASSED (including tracing-on), with the rotated credentials.**

| Package | Result | Change vs `2b7534b` |
|---|---|---|
| runtime-core | 1606 passed | = |
| rag-engine | 65 passed | = |
| agent-harness | 573 passed, 3 skipped | = |
| model-gateway | 109 passed | = |
| providers-local | 107 passed | = |
| providers-aws | 170 passed, 3 skipped | = |
| langgraph-adapter | 42 passed | = |
| runtime | 96 passed | = |
| decision-authority | 230 passed | = |
| control-plane | 198 passed, 1 skipped | = |
| providers-postgres | 510 passed | +10 (cleanup regression tests) |
| harness on LangGraph | 576 passed; **0 outbound attempts** | = |
| tracing-on | 285 failed, all explained by the production tracing refusal; 0 unexplained | = |

- **Cleanup sweeps:** `cleanup before: dropped 0; kept []` and `cleanup after: dropped 0; kept []`. Every test removed its own databases.
- **Failures:** 0 outside the classified tracing-on stage.

**Focused runs before the gate:**
- providers-postgres (cleanup, activation records, F-4 rollback, isolation catalogue, migrations): 79 passed;
- decision-authority (relay, B-1 database tests, preflight): 29 passed.

---

## 6. Remaining risks

| Item | Status |
|---|---|
| Customer checkpoint publication | Not activated (as instructed). `panasa_devact_0019` refuses every decision (`no_checkpoint`), which is fail-closed. |
| Relay ingestion on `panasa_devact_0019` | No relay login and no CONNECT (not part of this approval) |
| Orphaned test databases from before marking | Not removed automatically (by design) |
| Leftover tenant test logins (261) | Rotated and harmless, but they accumulate. Dropping test logins is not part of this cleanup. |
| C-1, D-1 | Open, as in the previous submission |
| K-1, K-2, F-3, H-6, O1, PV-K1, real-VPC validation | Open |
