# D16F B7: implementation report (for architecture review)

Approved scope: the B7 Remediation Approval (2026-11-30). Local code corrections, local
validation, a disposable-database rotation rehearsal and a narrowly scoped Terraform provider
alignment.

**Not done (still on hold):**
- active rotation of any database credential (§4.6 asks for that approval);
- external downloads;
- persistent database migrations;
- container base refresh;
- CI activation;
- AWS deployment;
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
| B7-C controlled rotation | procedure hardened and rehearsed on a disposable cluster: 7 of 7 scenarios pass, 0 secret occurrences in 36 outputs. **Execution not performed; approval requested (§4.6).** |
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

## 4. B7-C: controlled credential rotation (prepared and rehearsed; NOT executed)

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

### 4.6 Exact active credential rotation execution plan (approval requested)

**Not executed.** Approval requested to rotate every local credential of the persistent cluster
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
| 3 | `.venv/Scripts/python.exe ../../deploy/local/rotate_local_secrets.py --execute --approval-ref <APPROVAL-ID> --port 55532 --evidence <dir>/rotation.json` | `result: PASS`; one transaction (SCRAM verifiers over peer stdin); 5 files rewritten in place; in-scope sessions terminated, 0 remaining; restart healthy; old credentials refused, new authenticate (all 5 administrative by login; tenants by login for every 10th, about 117 of 1,166); verifier change confirmed for **every** in-scope login and no other; catalog unchanged | `rotation.json`, console |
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

Attempt 4 is the valid, complete gate. No test, timeout or assertion was changed between
attempts.

## 7. Commit and remaining blockers

**Commit.**
- One local commit on top of `66d50ad`. Not pushed, not merged.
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
| B7 | Code, test, design and Terraform parts done; **active rotation of all local credentials awaits execution approval (§4.6)** |

**Findings for decision (nothing changed):**
- `deploy/aws/k1_signing/.terraform.lock.hcl` locks provider 6.72.0 (constraint `~> 6.0`).
  Aligning it to 6.73.0 was outside "only the affected lock files".
- Two tests in providers-postgres have host-load or clock-skew sensitivity in their own design:
  a 100 ms setup budget to open a connection, and a zero-margin cross-clock timestamp.
  Notes for the test owners are in `evidence/d16f/b7/gate_attempt2_failed_timing_test/ANALYSIS.md`.
- Leftover `pt_*` test-tenant logins accumulate in the shared local cluster (+80 per gate
  run). Cleaning them up would shrink the rotation scope; it needs its own approval
  (`persistent_comparison.md`).
- Distributed recovery and multi-host clock skew remain AWS acceptance items (readiness plan
  §5).
- Credential scanning here is **local**: exact-value matching of the five local secret files,
  plus pattern matching. It is **not** a formal Gitleaks or TruffleHog scan; those belong to
  the CI work (B2).
