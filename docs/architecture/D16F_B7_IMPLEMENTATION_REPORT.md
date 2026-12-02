# D16F B7: implementation report (for architecture review)

> **ACCEPTED AND CLOSED for local development (2026-12-03, AR-20261203-B7-CLOSURE-01)** on
> commits `d97f4f9` and `aa0cff2` (committed code tree `30f9b3ff…`, identical to the tested
> tree). Not to be reopened, and the credentials not rotated again, unless a genuine new
> regression or security finding is identified. Accepted evidence: confirmed test-setup root
> cause; focused test correction with no production change; unchanged timeouts and assertions
> under test; 24/24 corrected-test runs under moderate and extreme load; 3/3 negative controls;
> complete providers-postgres suite; complete repository gate; local credential rotation;
> inventory reconciliation; unchanged persistent data, schemas, role inventory, memberships and
> privileges; clean local credential pattern scan; Terraform provider alignment; final
> committed-tree digest. The findings in §7 are carried into the observation register
> (`D16F_AWS_NONPROD_READINESS_PLAN.md` §17). Local acceptance only: not AWS acceptance, not
> production readiness; the container gate stays FAILED (B1).

Approved scope:
- the B7 Remediation Approval (2026-11-30): local code corrections, local validation, a
  disposable-database rotation rehearsal and a narrowly scoped Terraform provider alignment;
- the B7 Local Credential Rotation Execution Approval, **AR-20261201-B7-ROTATION-01**: rotation
  of the local cluster on port 55532 only, executed on 2026-12-01 (§4.7);
- the B7 Controlled Test Setup Remediation Approval, **AR-20261202-B7-TEST-01**: a narrowly
  scoped correction of one test, local validation and B7 documentation closure (§4.8).

**Not done (still on hold):**
- additional credential rotation;
- unrelated production code changes;
- AWS deployment or AWS credential changes;
- external downloads;
- persistent database migrations;
- container base refresh;
- CI activation;
- vulnerability exceptions;
- Git push and merge.

This is local evidence only. It is not AWS acceptance or production readiness. The container
gate stays FAILED (B1).

Evidence: `evidence/d16f/b7/`. No real credential appears in this report or in the evidence.
Tests use synthetic canary values, and the rotation rehearsal uses synthetic secrets.

## 1. Status

| Item | Status |
|---|---|
| B7-A credential exposure prevention | implemented; 16 regression tests, each with a negative control where applicable; full gate: see §6 |
| B7-B credential architecture review | done (§3); no production weakness requiring a separate proposal; two production recommendations |
| B7-C controlled rotation | procedure hardened and rehearsed on a disposable cluster: 7 of 7 scenarios pass, 0 secret occurrences in 36 outputs. **Executed 2026-12-01 (AR-20261201-B7-ROTATION-01): 5 administrative + 1,166 tenant logins rotated, PASS (§4.7). Inventory reconciled (§4.8).** |
| B7 test-setup remediation | `test_mandatory_audit_raises_when_it_cannot_be_committed`: setup and cleanup no longer depend on its 0.3 s and 0.1 s budgets; behaviour, timeouts and assertions unchanged; 24/24 under controlled load; negative controls 3/3 detected (§4.8) |
| B7-D Terraform provider consistency | `security-trust` and `k2_trust` aligned to 6.73.0 (the existing locked version); equivalence shown; no download |
| ClamAV maintenance design | updated with the six requested items (design only) |

## 2. B7-A: credential exposure prevention

### 2.1 Root cause (confirmed)

- pytest's default traceback style prints the **argument values** of the reported frames.
- A connection failure therefore printed:
  - the plaintext `password=` argument to `asyncpg.connect` / `create_pool`;
  - asyncpg's own `ConnectionParameters(..., password='…')`.
- The application's own `DatabaseSettings` already hid the password from its repr. That did
  not help, because the value was passed on to the driver as a plain argument.
- Two local passwords were exposed this way (`panasa_provisioner` 2026-11-27, `panasa_ops`
  2026-11-28). Neither was ever committed (read-only scan of all 4,503 git objects, the
  working tree, the test temp area and the Claude Code transcripts: 0 matches).

Two further paths found during implementation, both fixed:
1. **Tenant provisioning sent the plaintext password inside DDL.**
   `CREATE ROLE … PASSWORD '<plaintext>'` would reach a traceback of a failing statement, and
   the server log for slow (`log_min_duration_statement`) or failed statements.
2. **`DatabaseSettings`' repr showed `host`, `database` and `user` unscrubbed.** A
   misconfigured host holding a URL with credentials would have been printed. The regression
   test caught this.

### 2.2 Remediation (structural first; known-string replacement only as the last layer)

All in `packages/providers-postgres` (the only code that opens database connections; the three
services already depend on it, so there is no new dependency):

| Layer | Change | File |
|---|---|---|
| 1. Boundary sanitisation | `connect` and `create_pool` catch every connection-establishment error. They re-raise the **same exception object** (type and `sqlstate` unchanged, so every existing classification and retry rule is untouched: `CLUSTER_REFUSED`, `NOT_ACCEPTING`, `DatabaseUnavailableError`). The traceback below the boundary is cut, the cause and context chain dropped, the message and string attributes scrubbed. Pools pass asyncpg's `connect=` hook, so a pool's **later, lazy** connections are sanitised too. | `connection.py`, `redaction.py` |
| 2. Safe diagnostics | Every sanitised error carries a note and a `DbErrorInfo` attribute: operation, category, SQLSTATE, a 16-hex correlation ID, error class, host, port, database, role. No credential. | `redaction.py` |
| 3. No plaintext in arguments | `DatabaseSettings.password_source()` always returns a callable, so a frame shows a function object. `DatabaseSettings.__repr__` omits the password and scrubs the other fields. | `settings.py` |
| 4. Provisioning | `tenancy.provision` computes the SCRAM-SHA-256 verifier client-side and sends only that. The plaintext is still returned once to the caller, as before. | `tenancy.py` |
| 5. Pattern scrubbing (value not known) | `scrub_text` redacts `password=` / `password:` (quoted or bare, including `PGPASSWORD`, JSON, repr and DSN keyword forms), SQL `PASSWORD '…'`, URL user-info `scheme://user:secret@`, and SCRAM verifiers. | `redaction.py` |
| 6. Known values | `register_secret` is used by provisioning, the test helpers that derive tenant passwords, and the local secret files. Values are replaced anywhere. | `redaction.py` |
| Logs | `install_log_redaction()` scrubs every log record of the process at creation: message, arguments, formatted exception, stack. It is installed at start-up by the Runtime, the Factory control plane and the Decision Authority, so the web server's own "Exception in ASGI application" log is covered. | services' `app.py` |
| pytest output | Hooks scrub every failure report and captured section. They are loaded by the four database test suites (`providers-postgres`, `runtime`, `control-plane`, `decision-authority`; the latter gets a new minimal `conftest.py`). | `pytest_redaction.py`, the four `conftest.py` |
| Subprocess output, gate reports, evidence | The gate runner scrubs every child's stdout and stderr before printing or writing a report line, a `failure_*.txt`, or the tracing classification file. The rotation script scrubs its own errors and evidence. | `deploy/local/run_gate.py`, `rotate_local_secrets.py` |

**Paths covered.** Every database connection in the repository goes through
`connection.connect` / `create_pool`; nothing else calls the asyncpg connect functions.

| Path | How it is covered |
|---|---|
| Asynchronous services | Runtime stores, recovery workers and sweeps all use pools from `providers-postgres` |
| Synchronous path | The control plane's synchronous bridge (`pgdb.py`) runs over those pools |
| Provisioning, migrations, preflight | The migration CLI, tenant provisioning and the Decision Authority preflight use `connect` |
| Administrative scripts | The rotation script and the local admin scripts use `connect` |

**Classification, retry and recovery are not weakened.** Exception types are preserved (asserted
by the tests). No retry count, timeout or recovery rule was changed. The full gate's recovery
and pool-exhaustion suites run unchanged (§6).

### 2.3 Regression tests (`packages/providers-postgres/tests/test_b7_credential_redaction.py`, 16)

All use synthetic canaries (`b7canary_<random>`), held so that the test's own frames never show
them. Each check uses the strongest rendering available: pytest's long traceback with
**arguments and locals**, the full chain, `traceback.format_exception`, `str` and `repr`.

| Requirement | Test(s) |
|---|---|
| Connection refusal | `test_a_refused_connection_carries_no_password` + **negative control** `test_old_behaviour_a_refused_unsanitised_connect_exposes_the_password` (the same rendering of a raw asyncpg failure DOES show the canary) |
| Authentication failure | `test_an_authentication_failure_carries_no_password` (type `InvalidPasswordError` and SQLSTATE 28P01 preserved) |
| Pool exhaustion | `test_connection_limit_exhaustion_keeps_its_type_and_carries_no_password`: server-side 53300, for a single connection, a pool created while the limit is used up, and a lazy pool refusing inside `acquire`; type stays in `pools.CLUSTER_REFUSED`. `test_client_side_pool_exhaustion_shows_no_password`: acquire timeout. |
| Malformed connection string | `test_a_malformed_host_with_embedded_credentials_is_scrubbed_by_pattern` (canary **not** registered: structural and pattern layers only); `test_scrub_text_covers_the_known_shapes_without_registered_values` (8 shapes, plus no false positive on ordinary text) |
| Nested exceptions | `test_nested_application_errors_around_a_connection_failure_stay_clean` (two application layers chained on top; diagnostics survive); `test_sanitising_twice_keeps_one_note` |
| Subprocess failures | `test_the_gate_runner_scrubs_child_output` (stdout and stderr; two pattern-only canaries, one registered) + negative control `test_old_behaviour_an_unscrubbed_child_shows_its_output` |
| pytest output | `test_the_pytest_plugin_scrubs_failure_reports`: a child pytest run with `--tb=long -l`. Negative control first (without the plugin the canary IS printed), then with the plugin it is not. |
| Logs | `test_log_records_are_scrubbed_including_exceptions` |
| Provisioning, arguments | `test_provisioning_ddl_carries_a_scram_verifier_not_the_password`, `test_the_password_is_never_handed_over_as_plaintext`; every tenant login provisioned anywhere in the gate now goes through the verifier path and then logs in, which proves the server accepts it |
| Registered values | `test_registered_values_are_scrubbed_anywhere` |

Local run before the gate: 16 passed. Gate result: §6.

## 3. B7-B: tenant credential architecture assessment

| Question | Finding |
|---|---|
| Exact derivation mechanism | Tenant login names are deterministic: `pt_<first 20 hex of sha256(tenant_id)>_<workload>`. **Locally only**, four test-suite helpers (`providers-postgres`, `runtime`, `control-plane`, `decision-authority`) and three local scripts (`devact_0021_apply.py`, `e1_persistent_apply.py`, `rotate_local_secrets.py`) set each tenant login's password to a truncated SHA-256 of the local provisioner secret combined with the role name. This lets independent test suites reach the same shared test tenants. The derivation input is a local secret; it is not reproduced here. |
| Can the provisioner password be used to calculate tenant passwords? | **Yes, locally.** Role names can be listed by any login, and the formula is in the repository, so anyone holding the local provisioner password can compute every derived local tenant password. Every local tenant login counts as exposed: 1,086 on 2026-11-30, 1,166 at the latest inventory (§4.3). |
| Is it limited to local development? | **Yes.** Production code never derives: `tenancy.provision` generates `secrets.token_urlsafe(32)` (256-bit, independent per login) unless a caller passes a password. Only tests and the local scripts above pass derived values. The migration CLI's `provision` command also generates random values, or keeps the existing per-tenant file. |
| Does AWS provisioning use independent credentials? | **Yes, by design.** The `database` module creates one empty Secrets Manager container per login (`panasa/<env>/database/<login>`, customer KMS key); Terraform never holds a value. Each tenant task mounts only its own tenant's secret (`tenant_runtime`: "THIS tenant's own credentials only"), read through `password_file`. **Gap:** the job that writes the values is not automated yet ("written by the DBA"). See recommendation R-1. |
| Is any exposed local credential reused elsewhere? | **No evidence of reuse.** No other environment exists. Exact-value scans of the repository, all git objects, Terraform files and examples, CI workflow files, the test temp area and the transcripts found 0 matches. AWS values are generated separately at provisioning. |
| Do active sessions survive a rotation? | **Yes, in PostgreSQL**: `ALTER ROLE … PASSWORD` does not end existing sessions. `tenancy.rotate` already terminates them for tenant logins. The old local rotation script did **not**; the B7-C version does (§4.5), and the rehearsal shows sessions ended. |
| Are administrative privileges broader than required? | `panasa_ops`: BYPASSRLS + `pg_read_all_data` (read-only by default) is a standing all-tenant read capability. That is acceptable for a local operator, but too broad as a standing production credential (R-2). `panasa_provisioner`: CREATEROLE with ADMIN only over the workload groups, `pg_signal_backend`, `pg_read_all_stats`; it cannot grant SUPERUSER, BYPASSRLS or REPLICATION. That is appropriate for its job. `postgres` (bootstrap superuser): local only; RDS uses `manage_master_user_password`. |

**Summary: local versus AWS.**

| Aspect | Local (this workstation) | AWS (design; not deployed) |
|---|---|---|
| Administrative credentials | 5 git-ignored files in `deploy/local/secrets/`; 2 exposed in local pytest output, never committed | RDS master password managed by AWS (`manage_master_user_password`); other administrative logins in Secrets Manager under the customer KMS key |
| Tenant credentials | derived from the provisioner secret by test helpers and local scripts, so all are computable from it | independent random values (`tenancy.provision`, 256-bit), one Secrets Manager container per login, value written at onboarding (automation is R-1) |
| Access to a tenant credential | anyone holding the local secrets folder | only that tenant's task role (`tenant_runtime` pattern; extend to every workload, R-1) |
| Reuse of the exposed values | none found (exact-value scans, §6) | none: AWS values are generated separately; no AWS stack or pipeline references the local values |
| Sessions on rotation | ended by the B7-C script (§4.5) | ended by `tenancy.rotate` |
| Standing broad privilege | `panasa_ops` (BYPASSRLS + read all), acceptable locally | must not be standing (R-2) |

**Recommendations for production** (no production code weakness found, so no separate remediation
proposal is required; these close gaps):
- **R-1:** an automated tenant-onboarding job that calls `tenancy.provision` (independent random
  value), writes each value directly to that tenant's own Secrets Manager container, and never
  prints or returns it. Tenant-scoped IAM: each tenant task role gets
  `secretsmanager:GetSecretValue` on its own tenant's secret ARN only. That is already the
  `tenant_runtime` pattern; extend it to every workload login, with rotation by
  `tenancy.rotate` (which terminates sessions).
- **R-2:** no standing `panasa_ops` credential in production. Use break-glass or time-bound
  access, audited, with the secret in Secrets Manager behind the break-glass role.
- **R-3:** the local derivation scheme must never be used outside local tests. A test helper
  could refuse to run when the target is not the loopback local cluster.

## 4. B7-C: controlled credential rotation (rehearsed; executed 2026-12-01 under AR-20261201-B7-ROTATION-01, results in §4.7)

### 4.1 Changes to `deploy/local/rotate_local_secrets.py`

- **Dry run by default.** Rotating the persistent cluster needs `--execute` **and**
  `--approval-ref`. Fault injection (`--fail-at`) is refused against the persistent cluster.
- **Targets are parameters**: container, port, secret folder, evidence path, dev-activation
  database. This makes the disposable rehearsal possible with the same code.
- **Inventory fixed**: the old tenant pattern omitted `exporter` logins; they are now included.
  Unknown login roles are reported, never changed.
- **Interruption safety**: new values are staged (owner-only, fsynced) **before** the single
  database transaction, and `--recover` decides from the database itself (see §4.4).
- **Sessions**: every session of every rotated role that started before the termination step
  is terminated, and verification confirms none remain.
- **Nothing changes except passwords**: before and after, a catalog snapshot compares role
  attributes, memberships, database privileges, and per database the schema, column
  definitions, relation privileges and RLS policies. Verifier digests, kept in memory only,
  show that exactly the logins in scope changed.
- **No secret output**: errors and evidence go through `scrub_text`; the database receives
  only SCRAM verifiers, over stdin.

### 4.2 Rehearsal on a disposable cluster

Driver: `deploy/local/rotation_rehearsal/rehearse.py`, with `compose.yaml` (own project, port
55632, own volume, the same pinned image and init scripts). It used synthetic secrets and
seeded:
- 25 tenant logins, all five workloads including `exporter`;
- a database with RLS and 500 rows;
- one unrelated login;
- held administrative and tenant sessions.

The cluster was removed afterwards. Evidence:
`evidence/d16f/b7/rotation_rehearsal/rehearsal_summary.json` plus per-step JSON and console.

| Scenario | Result |
|---|---|
| s0 dry run | PASS: scope 5 administrative + 25 tenant logins (5 per workload); the unrelated login reported, not in scope |
| s1 error **inside** the transaction | PASS: rolled back; `--recover` discards the staging; nothing changed; held sessions kept |
| s2 crash after staging, before commit | PASS: as s1 |
| s3 crash **after commit**, before the files | PASS: `--recover` detects the commit (the staged value authenticates), rewrites the files, terminates the old sessions; old credentials refused |
| s4 crash in the middle of the file rewrite | PASS: as s3 |
| s5 crash after the files, before sessions ended | PASS: as s3 |
| s6 full rotation with container restart | PASS: 3 old sessions terminated, 0 remaining; verifiers changed for exactly the logins in scope; catalog unchanged; data unchanged; health check and post-restart login with the new value pass |
| Secret exposure | **0** occurrences of 910 distinct old, new, staged and derived values in 36 outputs (all console output and evidence) |

Every scenario also checked: the data digest unchanged, the catalog unchanged, the unrelated
login's verifier untouched, no staging left behind.

#### 4.2.1 Old-credential rejection and new-credential authentication

Recorded per scenario in `rotation_rehearsal/*.json`, by real login attempts against the
disposable cluster. No value is recorded, only the boolean outcome.

| Check | s1, s2 (never committed) | s3, s4, s5 (committed, then interrupted) | s6 (full rotation) |
|---|---|---|---|
| Current credentials still authenticate after recovery | yes (nothing changed) | n/a | n/a |
| Old administrative credentials **refused** after recovery | n/a (unchanged) | **yes** (`old_admin_refused`) | **yes**, all 5 (`after_old_credentials`: all false) |
| New administrative credentials authenticate | n/a | yes (`current_files_authenticate`) | **yes**, all 5 (`after_new_credentials`: all true) |
| Old tenant credentials **refused** (sample of 13 of 25, all workloads) | n/a | – | **yes** (`tenant_sample_old_refused`) |
| New tenant credentials authenticate (same sample) | n/a | – | **yes** (`tenant_sample_new_authenticates`) |
| All rotated verifiers changed, nothing else (every login, in memory) | unchanged | changed exactly in scope | **yes** (`verifiers_changed_exactly_in_scope`) |
| Dev-activation tenant authenticates with the new derived value | – | – | yes (`devact_new_authenticates`) |
| Container health check with the mounted, rewritten bootstrap secret | – | – | healthy, also after restart (`after_restart_new_bootstrap`) |
| Old sessions of rotated roles remaining | held sessions kept (correct: nothing rotated) | 0 (`held_sessions_ended`) | 0; 3 terminated |

The same refusal and acceptance behaviour is covered for tenant logins by two
providers-postgres tests that ran in the complete gate (§6, 727 passed, 0 failed):
`test_rotation_ends_sessions_opened_with_the_old_password` (old session ended at once, old
password refused with `InvalidPasswordError`, new password authenticates, data intact) and
`test_a_self_changed_password_is_overwritten_by_rotation`.

Rehearsal history (kept as evidence):
- The first run was cut off by a host reboot after s1: `rotation_rehearsal_interrupted_by_host_reboot/`.
- The second run exposed a **defect in the session check itself**. It counted the container
  health check's *new* post-rotation login as a surviving old session:
  `rotation_rehearsal_run1_session_check_defect/`.
- The check now counts only sessions that started before termination, the only ones that
  could hold an old credential. The complete rehearsal was rerun from scratch and passed.

### 4.3 Exact affected database-role inventory (persistent cluster, read-only)

Latest snapshot: `evidence/d16f/b7/role_inventory_before_rotation.txt` (2026-12-01 15:55 UTC,
peer authentication, names only). It lists every affected login by name. Earlier dry runs:
`persistent_dry_run_before.json` (2026-11-30) and `persistent_dry_run_after.json`
(2026-12-01).

| Class | Logins | Rotated | Why |
|---|---|---|---|
| Administrative | 5: `postgres` (bootstrap superuser), `panasa_migrator`, `panasa_provisioner`, `panasa_ops` (BYPASSRLS), `panasa_secadmin_login` | **yes** | `panasa_provisioner` and `panasa_ops` were exposed; the other three are rotated as a precaution, because they live in the same folder and were present in the same environment |
| Tenant `decider` | 293 | **yes** | derived from the exposed provisioner secret (§3) |
| Tenant `factory` | 293 | **yes** | same |
| Tenant `relay` | 264 | **yes** | same |
| Tenant `runtime` | 316 | **yes** | same |
| Tenant `exporter` | 0 | (yes, if any appear) | same |
| **Total login roles** | **1,171** (5 + 1,166) | all | |
| Other login roles | **none** | – | none outside the patterns, so nothing is left unrotated |
| Group roles (no login, no password) | 6: `panasa_audit_exporter`, `panasa_decider`, `panasa_factory`, `panasa_record_relay`, `panasa_runtime`, `panasa_secadmin` | no | they cannot authenticate |

- **All tenant credentials must be rotated.** Every one is computable from the exposed
  provisioner secret.
- The tenant count was 1,086 on 2026-11-30 and 1,166 after the B7 gate: the gate's test
  tenants add 20 per workload (`persistent_comparison.md`). The script re-inventories at
  execution, so the executed scope is recorded in the execution evidence, not taken from this
  snapshot.
- **Secret files (5):** `deploy/local/secrets/pg_{bootstrap,migrator,provisioner,ops,secadmin}`
  (git-ignored), rewritten in place.
- **Dependents:** the compose health check (reads the mounted bootstrap secret); the test
  suites and the gate (read the files at start, so they must not run during rotation); the
  persistent dev-activation tenants in `panasa_devact_0019` (derived; rotated with the
  provisioner). No long-running service holds connections; the dry run saw one session, its
  own.
- **Not changed:** table data, schema, privileges, RLS policies, role attributes and
  memberships (verified by catalog snapshot), migrations, and every non-local credential.

### 4.4 Recovery procedure

1. **Any interruption:** run the script with `--recover` (same arguments, no `--execute`).
   - The staged bootstrap value authenticates, so the transaction committed: finish the files,
     terminate sessions, clear the staging, verify.
   - The current file authenticates, so it never committed: discard the staging; nothing
     changed.
2. **Neither authenticates** (not seen in rehearsal): the peer path needs no password. Use
   `docker exec -u postgres <container> psql`, and set the verifiers from the staged values
   with the same script.
3. **Old sessions:** terminated by the script; none may remain (verified).
4. **Rollback is not offered.** The old values are compromised, so going back is never the
   goal. A failed rotation is completed forward with `--recover`.

### 4.5 Existing-session termination and connection-pool refresh

PostgreSQL does not end existing sessions when a password changes (§3). The procedure:

1. **Termination instant.** Right after the single committing transaction, the script reads
   the server's `now()` as the termination instant.
2. **Terminate.** It calls `pg_terminate_backend` (peer superuser) on every client session
   whose role is in scope (administrative or tenant) and whose `backend_start` is at or before
   that instant. Its own peer session is excluded.
3. **Verify.** It counts the in-scope sessions that started at or before the instant; the
   count must be **0**. Sessions that start later, such as the container health check using
   the new secret, are by definition new-credential sessions and are not counted. This is
   the defect fixed during the rehearsal, §4.2.
4. **Container restart (default; `--no-restart` disables it).** One `docker restart`, then
   the health check must report healthy using the mounted, rewritten bootstrap secret, and
   the new bootstrap value must authenticate.

**Connection pools.**
- Every pool in this repository is created by `providers-postgres` `create_pool`. When
  configured with a password **file** (`PANASA_DB_PASSWORD_FILE`, the production and compose
  pattern), asyncpg reads the file **on every new connection** (`password_source()`, §2.2).
- After termination, a pool discards the ended connection on its next acquire and opens a
  new one, which reads the rewritten file. No restart is needed and no request fails. This
  is tested by `test_pools_reconnect_with_the_rotated_secret_without_a_failed_request`: four
  requests across a rotation, all succeed. It ran in the complete gate.
- A process given the password **in memory** (`PANASA_DB_PASSWORD`) cannot pick up a new value
  and must be restarted. Locally that means test processes. The plan therefore requires that
  no gate, test, service or notebook is running during rotation, and the gate is rerun
  afterwards.
- At the latest snapshot there were **no active client sessions** on the persistent cluster
  (`role_inventory_before_rotation.txt`).

### 4.6 Exact active credential rotation execution plan (as approved)

**Approved** as AR-20261201-B7-ROTATION-01 and **executed** on 2026-12-01; results in §4.7.
The plan below is kept as submitted, except for the correction marked "Erratum".

The plan: rotate every local credential of the persistent cluster
`panasa-local-postgres-1` (scope §4.3). Run as the local operator on this workstation, from
`packages/providers-postgres`, with `PANASA_PG_PORT=55532`. No AWS, no download, no migration.

**Preconditions (abort if any fails):**
1. Mains power; Docker Desktop running; `panasa-local-postgres-1` healthy.
2. No gate, test, service or other client running: `pg_stat_activity` shows no client session
   other than the operator's own.
3. Working tree clean at commit `82d4946` (plus the documentation commit); git-ignored
   `deploy/local/secrets/` present with 5 files.
4. A written approval reference `<APPROVAL-ID>` from architecture.

**Steps:**

| # | Command (from `packages/providers-postgres`) | Expected | Evidence (under `evidence/d16f/b7/rotation_execution/`) |
|---|---|---|---|
| 1 | `.venv/Scripts/python.exe ../../deploy/local/persistent_db_fingerprint.py` | same as `db_fingerprint_after.txt` | `fingerprint_before.txt` |
| 2 | `.venv/Scripts/python.exe ../../deploy/local/rotate_local_secrets.py --port 55532 --evidence <dir>/dry_run_before.json` | `result: PASS`; scope as §4.3 (count may differ); 0 other logins; current credentials authenticate; no staged rotation | `dry_run_before.json` |
| 3 | `.venv/Scripts/python.exe ../../deploy/local/rotate_local_secrets.py --execute --approval-ref <APPROVAL-ID> --port 55532 --evidence <dir>/rotation.json` | `result: PASS`; one transaction (SCRAM verifiers over peer stdin); 5 files rewritten in place; in-scope sessions terminated, 0 remaining; restart healthy; old credentials refused, new authenticate (all 5 administrative by login; tenants by login for a sample, see Erratum); verifier change confirmed for **every** in-scope login and no other; catalog unchanged | `rotation.json`, console |
| 3a | **Only if step 3 is interrupted or fails:** the same command with `--recover` instead of `--execute` | `--recover` decides from the database (§4.4): completes a committed rotation, or discards an uncommitted staging | `recover.json` |
| 4 | `.venv/Scripts/python.exe ../../deploy/local/persistent_db_fingerprint.py` | identical to step 1 | `fingerprint_after.txt` |
| 5 | Dry run again, as step 2 | catalog digests equal to step 2 (no other process may create roles in between); current (new) credentials authenticate | `dry_run_after.json` |
| 6 | `python -I ../../deploy/local/secret_exposure_scan.py --derived-tenants E:\pgt` (from the repository root) | **CLEAN**. Old values are no longer in the files, so this checks the **new** values in the tree, git and temp area | `secret_scan_after.txt` |
| 7 | Complete gate, `run_gate.py` on mains power | ALL GATES PASSED, using the new credentials | `gate/` |
| 8 | Documentation commit of the evidence (local only, no push) | – | – |

**Abort and recovery rules:**
- Any precondition fails: stop before step 3; nothing has changed.
- Step 3 fails or is interrupted: run step 3a. Rollback to the old values is **never** done,
  because they are compromised (§4.4).
- Step 4 or 5 shows a data or catalog difference: stop, keep the cluster as it is, report. The
  script changes passwords only, so a difference would come from another process.
- Step 7 fails: diagnose and report as for any gate run. Test files, timeouts and assertions are
  not changed.

**Expected effect:** all 1,171 (or the then-current number of) local login credentials
replaced; old sessions ended; the container restarted once; no data, schema, privilege,
membership or role-attribute change; no migration; nothing outside the local cluster touched.

**Exposure controls during execution:** no value on the command line, in the environment
(except the existing file-based mounts), in logs or in evidence. The database receives only
verifiers. All evidence goes through `scrub_text` and is checked in step 6.

**Until execution:**
- The exposed credentials stay restricted to the local loopback cluster.
- They are not used for AWS or for any external deployment. No AWS stack or pipeline
  references them.

**Erratum (found during execution, 2026-12-01).** The submitted step 3 said tenants are
checked by login "for every 10th, about 117 of 1,166". That described the code wrongly. The
script samples `tenants[:: len(tenants) // 10]`, a stride of 116, which gives **11** logins.
The code was not changed. The gap was closed after the rotation by a broader read-only check
that authenticated **every** tenant login with its new credential (§4.7).

### 4.7 Execution results (AR-20261201-B7-ROTATION-01)

Executed on 2026-12-01 against `panasa-local-postgres-1` (loopback `127.0.0.1:55532` only).
Evidence: `evidence/d16f/b7/rotation_execution/`. No credential value, verifier or password
hash appears in this section or in that evidence.

**Pre-execution safeguards (all met before step 3):**

| Safeguard | Result |
|---|---|
| Target exclusively local | container `panasa-local-postgres-1`, port bound to `127.0.0.1:55532`; no AWS endpoint involved |
| Rehearsals passed | `rotation_rehearsal/`: s0 and s6 PASS; s1–s5 each interrupted or failed, and each recovered to PASS |
| Scope equals the reviewed inventory (§4.3) | 5 administrative logins, none missing; 1,166 tenant logins (decider 293, factory 293, relay 264, runtime 316); 0 other logins |
| Fingerprints captured | `fingerprint_before.txt` identical to the reviewed `db_fingerprint_after.txt`; catalog digests in `dry_run_before.json` |
| Read-only dry run | `dry_run_before.json`: PASS; current credentials authenticate; no staged rotation |
| No concurrent activity | no client session other than the operator's own; no gate, test, service or worker process running; mains power |
| Recovery material protected | staging directory `deploy/local/secrets/.rotation-pending/` is git-ignored; the script never prints or records values (`secret_values_recorded: false`) |

**Rotation (step 3): `result: PASS`, exit 0, no interruption, `--recover` not needed.**

| Check | Result |
|---|---|
| Committed in one transaction | 5 administrative + 1,166 tenant logins; SCRAM-SHA-256 verifiers over peer `psql` stdin |
| Secret files | all 5 rewritten in place (`pg_bootstrap`, `pg_migrator`, `pg_ops`, `pg_provisioner`, `pg_secadmin`); staging cleared |
| Existing sessions | 1 terminated (sessions started at or before the termination instant); 0 remaining for rotated roles |
| Container restart | restarted once; healthy; health check with the mounted secret passes; new bootstrap credential authenticates after restart |
| Administrative logins | before: old authenticates 5/5. After: **old refused 5/5, new authenticates 5/5** |
| Tenant sample (script) | 11 logins covering **all four workloads** (decider 4, factory 2, relay 1, runtime 4): old refused, new authenticates |
| Every in-scope login | password verifier changed for **every** in-scope login and for no other role (`verifiers_changed_exactly_in_scope`) |
| `panasa_devact_0019` | new credential authenticates |
| Catalog | unchanged (roles, memberships, database privileges, schema) |

**Supplementary verification of every tenant login** (`verify_all_tenants.py`, read-only; it uses
the rotation script's own `derived` and `authenticates` functions and prints counts only):
**1,166 of 1,166** tenant logins authenticate with their new credential (decider 293, factory
293, relay 264, runtime 316); 0 refused. This covers the gap described in the §4.6 Erratum.
Old-credential rejection cannot be retested beyond the script's sample, by design: the old
provisioner value no longer exists anywhere. Rejection for every login rests on the verifier
change confirmed for every in-scope login.

**Interruption safety (approval §3).** No interruption happened during the rotation, so
recovery was not used. Each interruption class the approval names was rehearsed on the
disposable cluster, and each recovered forward without restoring the old values:

| Interruption class | Rehearsal | Recovery outcome |
|---|---|---|
| Database committed, secret files not fully updated | s3 (after commit), s4 (mid file rewrite) | completed forward from the staged new values |
| Values staged, database transaction not committed | s1 (failure inside the transaction), s2 (after staging) | staging discarded; the then-current credentials stay valid; nothing changed |
| Partial secret-file replacement | s4 | files completed from staging; all five consistent |
| Session termination or container restart interrupted | s5 (after file rewrite) | sessions terminated and restart completed |

The secret files are rewritten only **after** the transaction commits, so "files updated but
database not committed" cannot arise in the live files. The closest real case is
staged-but-uncommitted (s1, s2). Recovery never restores compromised values. If neither
credential set authenticated, the script stops and asks for manual resolution over the peer
path; that state did not occur.

**Post-rotation validation:**

| Step | Result |
|---|---|
| 4. Data fingerprint | `fingerprint_after.txt` **identical** to step 1 (`panasa`: 0 migrations, 0 tables; `panasa_devact_0019`: 23 migrations, 55 tables, 89 rows, same fingerprint) |
| 5. Dry run | PASS; catalog digests **equal** to step 2 (roles, memberships, database privileges, all three schemas); scope equal; new credentials authenticate; nothing staged. Only password verifiers changed, and they are outside the digests. |
| 6. Exposure scan for the new values | **CLEAN**: working tree 3,358 files, git objects 4,643 (including unreachable ones and commit messages), temp area `E:\pgt` 1,830 files; 5 administrative and 1,166 derived tenant values checked. The old values were checked by the pre-rotation scans (CLEAN, §6) and no longer exist in the secret files. This is local exact-value matching, not a formal Gitleaks or TruffleHog scan. |
| 7. Complete gate | **FAILED (not met).** Attempt 2: 10 of 11 suites passed; providers-postgres had 726 passed and 1 failed, `test_mandatory_audit_raises_when_it_cannot_be_committed`, in its setup line (100 ms connection-open budget). This is the same timing failure as the pre-rotation run on 2026-12-01. The test passed 5 of 5 times in isolation on the new credentials, and the SCRAM iteration count is unchanged at 4096. The test was not modified for that run. See `rotation_execution/gate_attempt2/ANALYSIS.md`. **Superseded by §4.8:** the test setup was corrected under AR-20261202-B7-TEST-01 and the complete gate was rerun from the beginning. |

**Gate attempt 1 was interrupted by the environment, not by a test.** It started at 23:42 IST
on the new credentials and passed 10 suites:
- runtime-core 1,615; rag-engine 65; agent-harness 735 (3 skipped); model-gateway 109;
- providers-local 108; providers-aws 735 (42 skipped); langgraph-adapter 42;
- runtime 399 (1 skipped); decision-authority 312.

At 00:34 IST the laptop entered system sleep (Windows Kernel-Power event 42), and Docker Desktop
was no longer running on wake. No test failed and no failure file was produced.

After restarting Docker Desktop:
- the persistent databases were identical to step 1 (`fingerprint_after_interruption.txt`);
- the new credentials still authenticated, and nothing was staged (`dry_run_after_interruption.json`).

The interrupted run left one disposable test database (`panasa_f_78a0cfa7e58a`) and 27 test
tenants. Those tenants were created after the rotation, from the new provisioner credential.
Attempt 2 ran the same gate command under a Windows keep-awake request
(`SetThreadExecutionState`; the gate command and environment are unchanged). Its start-up
cleanup dropped exactly that disposable database. Evidence:
`gate_attempt1_interrupted_by_sleep/`, `gate_attempt2/`.

### 4.8 Test-setup remediation and inventory reconciliation (AR-20261202-B7-TEST-01)

Evidence: `evidence/d16f/b7/test_remediation/`. Full analysis: `ANALYSIS.md`. Exact change:
`test_change.diff`. The failed gate evidence is preserved unchanged:
- `gate_attempt2_failed_timing_test/` (pre-rotation);
- `rotation_execution/gate_attempt2/` (post-rotation).

**Root cause, confirmed.**
- The failure was in **setup**. The pool opened only one connection at creation (`min_size=1`).
  The reserve connection was opened lazily inside `acquire(critical=True)`, within the same
  0.1 s `critical_wait` that governs the behaviour under test.
- Under controlled CPU load the original test failed at that line 3/3 (16 host + 16 container
  workers) and 6/6 (8 + 4).
- It is independent of the rotation: it also failed before the rotation; all 1,211 SCRAM
  verifiers use 4,096 iterations; and it passed 5/5 in isolation on the new credentials.
- No product defect. The pool fails closed by design, and `write_required` maps any failure
  to `AuditUnavailableError`. Production budgets default to 2 s (normal) and 5 s (critical).
- The test owner confirmed the original intent before the change: with budget and reserve
  full, a mandatory audit write raises the typed `audit_unavailable`, is counted, and claims
  no persistence.

**Second sensitivity found during validation (cleanup).**
- With the setup-only correction, the test failed 3/12 (extreme load) and 1/12 (moderate load),
  always after every assertion had passed.
- The failure was in the cleanup `pool.release()`. asyncpg resets the connection (`RESET ALL`
  and so on) within the acquire's timeout, here 0.3 s, and so does the final "nothing claimed"
  read.
- The test owner confirmed extending the correction to cleanup.
- This is recorded as an observation, not a product defect (production timeouts are 2 s and
  5 s).

**Change (test code only, `packages/providers-postgres/tests/test_f72_reserve_and_finalize.py`).**
1. `_reserved_pools` gains an optional `min_size` (default 1, so the other tests are unchanged).
2. This test creates its budget pool with `min_size=2`, so both connections are opened when
   the pool is created and not timed.
3. The asserted section is wrapped in `try`/`finally`, so the held connections are always
   released.
4. Those releases use `_CLEANUP_TIMEOUT = 10.0`, used only for cleanup and verification reads.
5. "Nothing claimed" is read after the budget pool is closed, on a separate one-connection
   verification pool.

Unchanged:
- budget 2 with reserve 1;
- `critical_wait=0.1` and the normal acquire timeout of 0.3 s;
- the exception and its code, and every assertion;
- no retries, skips, xfail markers or exception suppression;
- no production file.

**Validation.**

| Step | Result |
|---|---|
| Original setup failure reproduced under controlled load | yes: 3/3 and 6/6 |
| Corrected test reaches the intended behaviour | yes: the typed-exception, code and counter assertions run and pass |
| Negative controls (in memory, command-line plugin): failure swallowed / raw pool error leaked / failure not counted | **3/3 detected** (`DID NOT RAISE`; `PoolExhaustedError` escapes; `assert 0 == 1`). No hang, so connections are released on failure. |
| Final test, moderate load (8 host + 4 container busy workers, 8 CPUs) | **12/12 passed** |
| Final test, extreme load (16 + 16, about 4× oversubscribed) | **12/12 passed** |
| Focused F7.2 tests: providers-postgres (mandatory audit, journal settlement, migration 0028, ambiguous commit, recovery identity and floor, run audit export) | **73 passed** |
| Focused F7.2 tests: agent-harness (run integrity, run interruption, standard recovery, tool journal, tool idempotency, resume, expired pauses) | **187 passed** |
| Complete providers-postgres suite | **727 passed**, 0 failed |
| Complete repository gate, from the beginning (`test_remediation/gate/`), 2026-12-02 17:15 UTC, on mains power | **ALL GATES PASSED (including tracing-on).** runtime-core 1615; rag-engine 65; agent-harness 735 (3 skipped); model-gateway 109; providers-local 108; providers-aws 735 (42 skipped); langgraph-adapter 42; runtime 399 (1 skipped); decision-authority 312; control-plane 362 (1 skipped); **providers-postgres 727, 0 failed**; harness-on-LangGraph 737 (1 skipped), outbound attempts 0; tracing-on 372 failures, all explained by refusal, 0 unexplained. Cleanup dropped 0 before and after. |
| Code tree under test | `30f9b3ff67ab11a704291a4384d9c9997762a541aea0dbf34517f5882a1640f0`, 1,415 files, excludes `docs/` (`test_remediation/tree_digest_after_gate.txt`). The only code difference from `82d4946` is the test file. No code changed after the gate started. |
| Persistent databases after the gate | fingerprints **identical** to the pre-rotation baseline: `panasa` `e3b0c442…` (empty), `panasa_devact_0019` `5cead44c…` (23 migrations, 55 tables, 89 rows) (`fingerprint_after_gate.txt`) |
| Roles, grants and schemas after the gate (`catalog_unchanged_check.py`) | roles `f90b5f04…`, database privileges `f5330da7…`, schema and object privileges of `panasa` `0b99b4b0…` and `panasa_devact_0019` `c337adaa…`: all **identical** to the pre-rotation baseline. 0 pre-rotation tenant logins missing. 60 test-tenant logins were added by post-rotation gate runs (excluded; 60 memberships, all to the workload group roles). (`catalog_check_after_gate.txt`) |
| Tenant memberships after the gate | The rotation script's membership digest is order-sensitive. Its `ORDER BY 1` is a constant inside the aggregate, so rows are read in heap order. The digest differs (`2eca597c…` vs `4d6764bf…`) because the f72 test re-provisioned one existing test tenant, rewriting its 2 membership rows. Restoring those 2 rows to position 2334 reproduces the baseline digest exactly, so the **membership set is unchanged** and only the physical order differs (`membership_order_check.py`, `membership_order_after_gate.txt`, PASS). |
| Final credential scan (local exact-value matching, not Gitleaks or TruffleHog) | First scan: working tree 0, git objects 0, and 7 matches in `E:\pgt`, all inside this gate's pytest `tmp_path` directories (`pytest-504`). They are password files that unchanged decision-authority tests write by design (`world.py:541`, `test_relay.py:231`), copying the production secret-file mount for the CLI under test. Output preserved (`secret_scan_after_gate_with_pytest_tmp.txt`). After removing that gate's three pytest temp directories: **CLEAN**: working tree 3,395, git objects 4,643, `E:\pgt` 1,967 files; 5 administrative and 1,226 derived tenant values checked (`secret_scan_final.txt`). |

**Credential inventory reconciliation** (`test_remediation/credential_reconciliation.md`,
counts and opaque identifiers only).

- **1,066 vs 1,166.**
  - "1,066" appears only in the prose of `D16F_B7_REMEDIATION_PLAN.md` and was never measured.
    The measured count on 2026-11-30 was 1,086 (`persistent_comparison.md`).
  - One gate run then added 20 tenants per workload: roles are cluster-wide and outlive the
    disposable databases. That gives 1,166, which matched both the pre-rotation inventory and
    the script's own inventory at execution.
- **1,211 hashes vs 1,171 rotated.**
  - The 1,211 entries are 5 administrative plus 1,206 tenant logins (decider 303, factory 303,
    relay 274, runtime 326). The other 21 roles (6 Panasa group roles and 15 PostgreSQL
    built-ins) have no password.
  - All 1,166 pre-rotation tenant logins are still present, and **40 were added** after the
    rotation: 10 tenants × 4 workloads, created by the post-rotation gate runs.
  - Those 40 are outside the affected scope. They did not exist when the provisioner secret was
    exposed, and they were derived from the rotated secret.
- **New credential authenticates for every tenant login: 1,206 of 1,206, 0 refused**
  (`tenant_auth_after_remediation.txt`).
- **Administrative logins.** All 5 were replaced, the old values were rejected 5/5 and the new
  ones accepted 5/5 (`rotation.json`).
- **Sessions.** None remains from before the termination instant (0), and the postmaster was
  last started on 2026-12-02 09:54 UTC.
- **Nothing in scope remains unrotated.** No further approval is needed.
- After the final gate, 60 logins (15 tenants × 4) post-date the rotation, because the gate
  added 20 more. They are outside scope for the same reason.

## 5. B7-D: Terraform provider consistency

### 5.1 Root cause

- `deploy/aws/k2_trust` (D16-C, 2026-11-10) pinned `hashicorp/aws ~> 5.0` and read
  `data.aws_region.current.name`.
- AWS provider 6 deprecated `name` in favour of `region`. The module was therefore kept on 5.x
  inside its own root stack, `security-trust`, locked to 5.100.0.
- Every other stack and module is on `~> 6.0`, locked to 6.73.0.

### 5.2 Change

| File | Change |
|---|---|
| `deploy/aws/k2_trust/main.tf` | `~> 6.0`; `data.aws_region.current.region` replaces the deprecated `.name` (same value: the provider's region) |
| `deploy/aws/environments/nonprod/security-trust/versions.tf` | `~> 6.0` |
| `deploy/aws/environments/nonprod/security-trust/main.tf` | comment updated (the 5.x reason no longer applies) |
| `deploy/aws/environments/nonprod/security-trust/.terraform.lock.hcl`, `deploy/aws/k2_trust/.terraform.lock.hcl` | replaced by the repository's existing 6.73.0 lock entry, byte-identical to the `platform` stack's (same 16 `zh:` and 1 `h1:` checksums) |
| `deploy/aws/k2_trust/tests/k2_trust.tftest.hcl` | new mocked test (the module had none) |

- No upgrade beyond 6.73.0, no other provider or dependency touched, no download.
- The provider binaries came from the existing local installations (SHA-256 recorded).
- `terraform init` ran from that local folder (`-plugin-dir`, no registry access). It accepted
  the binary against the copied checksums and left the lock file unchanged.

### 5.3 Equivalence

- The mocked test pins:
  - the SSM parameter: name, type `String`, tier, placeholder;
  - the exact parameter ARN in every policy;
  - the publisher policy (allow write/read; read public keys; deny sign, grant, key policy)
    and its trust policy;
  - the publisher role;
  - the workload read policy (allow read; deny every write; deny sign and key operations);
  - one attachment per workload role.
- It **passed under 5.100.0 on the unchanged module** and **under 6.73.0 on the changed module**.
  The only input difference is the region attribute name, `name` (v5) versus `region` (v6),
  which is the replacement itself.
- The full verbose plan renders differ by one line: provider 6 adds an optional per-resource
  `region` argument to `aws_ssm_parameter`, computed from the provider's region. IAM resources
  are global and unchanged.
- **Encryption:** the parameter is `String` (public keys only; integrity from IAM and the signed
  document's version rules), unchanged. No KMS configuration exists in this module.
- Evidence: `evidence/d16f/b7/terraform/`.

### 5.4 Validation across all stacks

| Check | Result |
|---|---|
| `terraform fmt -check -recursive deploy/aws` | clean |
| `terraform validate`, all 11 non-production stacks | all valid, no deprecation warning |
| Mocked tests, every module with tests (14) | 114 passed, 0 failed |
| Python IaC static tests (`providers-aws`) | part of the gate (§6) |

**Separate finding, not changed:** `deploy/aws/k1_signing/.terraform.lock.hcl` locks 6.72.0
(constraint `~> 6.0`, unaffected by this change). Aligning it to 6.73.0 is outside "the affected
lock files only" and is left for a decision.

## 6. Validation

| Check | Result |
|---|---|
| B7-A focused tests (local run) | 16 passed |
| Rotation rehearsal (disposable cluster) | 7/7 scenarios PASS; 0 secret occurrences |
| Terraform | as §5.4 |
| Complete repository gate (attempt 4, 2026-12-01 12:19–13:42 UTC, on mains power) | **ALL GATES PASSED (including tracing-on)**. runtime-core 1615; rag-engine 65; agent-harness 735 (3 skipped); model-gateway 109; providers-local 108; providers-aws 735 (42 skipped); langgraph-adapter 42; runtime 399 (1 skipped); decision-authority 312; control-plane 362 (1 skipped); providers-postgres 727 (includes the 16 B7 tests); harness-on-LangGraph 737 (1 skipped), outbound attempts 0; tracing-on 372 failures, all 372 explained by refusal, 0 unexplained. `evidence/d16f/b7/gate/` |
| Code tree under test | `52a6b09ce45a6541c448c9b6fdeb2b4d4f872b78493350c2cb6e3b1282251841`, 1,415 files, excludes `docs/` (`tree_digest_after_gate.txt`); no code file changed after the gate started |
| AWS emulator suite (emulator only, not real AWS) | **753 passed, 24 skipped**; runtime F5 suite **24 passed** (`evidence/d16f/b7/emulator/`). This does not show real IAM, KMS, Object Lock or network behaviour. |
| Recovery regression (B6 tests + recovery file) | passed inside the gate's runtime, decision-authority and control-plane stages above |
| Persistent databases, data | **identical** before and after (`db_fingerprint_before.txt`, `db_fingerprint_after.txt`) |
| Persistent databases, schema/catalog | per-database schema and object ACL digests and the database privilege digest **identical**. The cluster-wide role and membership digests differ only by 80 new `pt_*` test-tenant logins from the gate, with no grant in any persistent database (`persistent_comparison.md`) |
| Credential scan (local) | **CLEAN**: 0 matches for 5 secret files plus 1,166 derived tenant passwords in 3,347 working-tree files, 4,518 git objects and 1,830 files in `E:\pgt` (`secret_exposure_scan_final.txt`); the positive control detected a value planted inside a longer hex string |

**Credential scanning: local, not formal.** Two scans were run:
- **Exact-value:** `deploy/local/secret_exposure_scan.py --derived-tenants`.
  - Values: the 5 local secret files, plus the locally derived password of every current
    `pt_*` tenant login (1,166), computed in memory.
  - Searched: the working tree, every git object including unreachable ones, and the test
    temp area `E:\pgt`.
  - Output: names and counts only.
  - A positive control with one planted derived value was detected
    (`secret_scan_derived_positive_control.txt`).
- **Pattern:** a pattern scan of the diff (`pattern_scan_diff.txt`). Its only matches are
  synthetic canary templates.

Neither is a Gitleaks or TruffleHog scan. Those remain CI items (B2).

**Tree note.** After the gate, the evidence tool `deploy/local/secret_exposure_scan.py` gained
the `--derived-tenants` option and a one-pass matcher for the 48-hex-character derived values (equivalent to substring search in 300 randomised cases). It sits outside every gated package and is not imported by any
of them, but it is inside the tree digest. The committed tree therefore differs from the tested
`52a6b09c…` by that one file only.

**Earlier gate attempts (all retained, none counted):**
- **Attempt 1: invalid.** Docker Desktop was closed during the run.
- **Attempt 2: failed.** One timing-sensitive test failed in its setup: a 100 ms budget to
  open a connection. A later standalone providers-postgres run failed a different test: a
  zero-margin assertion comparing the host and container clocks. B7 does not affect either
  (measured), and both pass in isolation. Neither test was modified. Test-design notes for the
  owners: `gate_attempt2_failed_timing_test/ANALYSIS.md`.
- **Attempt 3: invalid.** The machine was on battery with the CPU throttled: decision-authority
  took 518 s instead of 145–172 s, and one 30 s start timeout expired.

Attempt 4 is the valid, complete gate for the original B7 change. No test, timeout or assertion
was changed between attempts.

**Gates after the rotation:**
- Post-rotation attempt 2 (2026-12-02) failed on the same timing test. It is preserved in
  `rotation_execution/gate_attempt2/`.
- After the approved test-setup correction (§4.8), the complete gate was rerun from the
  beginning and **passed** (§4.8). That run is the current valid gate for B7.

## 7. Commit and remaining blockers

**Commit.**
- Original B7 change: local commit `82d4946` on top of `66d50ad`, followed by documentation
  commits `b55a1fa` and `a77eca3`.
- B7 closure (AR-20261202-B7-TEST-01): one further local commit with the test correction, this
  report, the F7 acceptance and readiness-plan updates and the rotation and remediation
  evidence.
- Not pushed, not merged.
- A commit cannot contain its own ID. The ID, together with the `tree_digest.py head` result on
  the commit, is recorded in the review submission and in the uncommitted file
  `evidence/d16f/b7/commit_record.txt`.

**Remaining blockers (readiness plan §1):**

| # | State |
|---|---|
| B1 | Container gate **FAILED** (`libzstd1` HIGH fixable; 82 HIGH without fix). Container base refresh on hold. The release is not production-ready. |
| B2 | CI review items open; CI activation on hold |
| B3 | Evaluation-only `filelock` HIGH open |
| B4 | Registry signing not exercised |
| B5 | K-1, K-2, C-1, PV-K1, O1, DB-A, H-6, TS-1 open |
| B7 | **ACCEPTED AND CLOSED for local development (2026-12-03, AR-20261203-B7-CLOSURE-01).** All closure requirements met. Rotation executed (§4.7); test setup corrected; complete gate passed; inventory reconciled; fingerprints, roles, grants and memberships unchanged; final credential scan clean (§4.8) |

**Findings for decision (nothing changed):**
- `deploy/aws/k1_signing/.terraform.lock.hcl` locks provider 6.72.0 (constraint `~> 6.0`).
  Aligning it to 6.73.0 was outside "only the affected lock files".
- The 100 ms setup sensitivity of `test_mandatory_audit_raises_when_it_cannot_be_committed`
  is remediated (§4.8).
- One sensitivity remains, not changed: a zero-margin cross-clock timestamp assertion in
  providers-postgres. It is not in B7's approved scope. Notes:
  `evidence/d16f/b7/gate_attempt2_failed_timing_test/ANALYSIS.md`.
- Observation (§4.8): asyncpg bounds a connection's release-time reset by the timeout of the
  acquire that obtained it. Production budgets (2 s / 5 s) leave margin, but any caller using
  very small acquire budgets inherits the same exposure.
- Pytest `tmp_path` directories keep tenant password files written by decision-authority tests
  until pytest rotates them out. They are local only, but should be considered in the CI
  secret-scan design (B2).
- Leftover `pt_*` test-tenant logins accumulate in the shared local cluster (+80 per gate
  run). Cleaning them up would shrink the rotation scope; it needs its own approval
  (`persistent_comparison.md`).
- Distributed recovery and multi-host clock skew remain AWS acceptance items (readiness plan
  §5).
- Credential scanning here is **local**: exact-value matching of the five local secret files,
  plus pattern matching. It is **not** a formal Gitleaks or TruffleHog scan; those belong to
  the CI work (B2).
