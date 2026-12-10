# P2-R1 — Continuation 02 Report (restoration, isolation, ClamAV, F01/F03 decisions)

| Item | Value |
|---|---|
| Request | AR-20261209-P2R1-CONTINUATION-02 |
| Branch / commits | `p2r1/remediation`, local only. `7287ae4` (isolation safeguards + restoration evidence), plus the evidence/report commit that adds this file |
| Overall platform security acceptance | **NOT ACCEPTED** (unchanged) |
| F25, F02 | **Locally remediated, pending final P2-R1 acceptance** (§8) |
| F01, F03 | **Not implemented.** Exact decisions returned for approval (§7) |
| Validation scope | Local Docker only. No AWS, no CI, no production validation. Nothing here is a production certification. |

## 1. Restoration report (§2)

The persistent PostgreSQL container was restored with the approved command, run from the main
checkout (`deploy/local`):

```
COMPOSE_PROJECT_NAME=panasa-local PANASA_PG_PORT=55532 docker compose -f compose.yaml up -d --wait --no-build --pull never postgres
```

Preconditions checked before running it:

| Precondition | Result |
|---|---|
| Project name | Confirmed `panasa-local` from the compose file's `name:` and the container labels. Not taken from the instruction alone. |
| Original volume | `panasa-local_pgdata` present, created 2026-10-19T11:20:40Z, unchanged identity |
| Image | `sha256:7a7e9f22015b…48a84`, already local, no pull |
| Credential sources | Bind mounts of `deploy/local/secrets/pg_*` in the main checkout (files dated 2026-12-01, B7 rotation; contents not read) |
| No initialisation | Entrypoint log: "Database directory appears to contain a database; Skipping initialization" |
| No migration | No migration tool was run. Migration counts unchanged (below). |
| Evidence and backup | The before-fingerprint was taken from a copy of the data before restoration (`restoration/before_fingerprint_from_backup_copy.txt`) |

After the command:

- State: running, healthy, `127.0.0.1:55532`.
- Container `64af6325…`, created 2026-12-09T16:10:20Z.
- Volume `panasa-local_pgdata`.
- Mounts point at the main checkout again, no longer at `E:\p2r1-regress`.

Evidence: `evidence/p2r1/restoration/after_container_state.txt`.

**Not done** (as instructed): no volume deletion or recreation, no new database, no password
change, no credential rotation, no migration, no upgrade, no role or privilege change, no
unrelated service start, no download.

## 2. Before/after fingerprint comparison (§2)

Tools, both read-only through `docker exec -u postgres` with peer authentication:

- `deploy/local/persistent_db_fingerprint.py` covers migrations, tables, rows and data digest.
- `deploy/local/persistent_db_catalog_fingerprint.py` is new. It covers roles, a credential digest, memberships, schema and privileges.

Only digests are printed. No password hash leaves the container.

| Fingerprint | Before (backup copy) | After (restored) |
|---|---|---|
| `panasa`: migrations / data digest | 0 / `e3b0c442…b855` | identical |
| `panasa_devact_0019`: migrations / tables / rows / data digest | 23 / 55 / 89 / `5cead44c…2052` | identical |
| Roles (`pg_dumpall --roles-only --no-role-passwords`) | 7631 lines, `a0974ebe…3e32` | identical |
| Credentials (sha256 over `rolname:rolpassword`) | 1292 roles, `7452b6a8…6b02` | identical |
| Memberships | 2544, `10c36f87…37e9` | identical |
| `panasa_devact_0019` schema | 1872 lines, `6425ecb1…5c75c` | identical |
| `panasa_devact_0019` privileges | 206 lines, `fe42ba24…cbb6` | identical |

Login checks with the persistent credential files succeed. They are read-only connection
probes, not regression testing (`restoration/credential_login_check.txt`).

## 3. Incident root cause and prevention (§3)

**Root cause.**

- `deploy/local/compose.yaml` declares `name: panasa-local`.
- In gate attempt 3, `runtime/tests/test_processes_pg_stores.py::_restart_database` ran `docker compose -f <worktree>/deploy/local/compose.yaml restart|up postgres`. It passed no `-p` and no `COMPOSE_PROJECT_NAME`.
- Compose therefore resolved the **persistent** project and recreated `panasa-local-postgres-1` with the worktree's mounts and port.
- Three other test files used the same unguarded pattern:
  - `control-plane/tests/test_bridge_production.py`;
  - `packages/providers-postgres/tests/test_operations.py`;
  - `control-plane/tests/test_kb_clamav.py` (`exec`).
- Nothing forced a test to prove that it owned the stack it was operating on.

Full timeline: `evidence/p2r1/environment/INCIDENT_2026-12-09_persistent_container_recreated_by_runtime_test.md`.

**Prevention**, committed in `7287ae4` and detailed in §4. Every Docker/Compose lifecycle call in the
tests and the gate now goes through one guard. The guard:

- refuses before any Docker call when the run identity, disposable project, explicit ports, explicit volume or this run's credentials are missing or point at the persistent stack;
- runs lifecycle commands only after proving, read-only, that the target containers carry this run's label.

## 4. Isolation safeguard evidence (§3)

`deploy/local/compose_isolation.py` (stdlib only) and `compose.test-isolation.yaml` (labels and explicit
volume names; `compose.yaml` is unchanged).

| Requirement | Implementation |
|---|---|
| Unique disposable project per run | `panasa-test-<run id>`; the run id is random, `^[a-z0-9]{8,32}$` |
| Ownership id | Label `panasa.test.run=<run id>` on every container and the volume |
| Explicit disposable ports | `PANASA_PG_PORT` and `PANASA_CLAMD_PORT` required. 55532, 55432, 5432 and 3310 are refused. |
| Explicit volume names | `panasa-test-<run>_pgdata`; persistent volume names are refused |
| Temporary credentials | Generated per run in a worktree, with a `.panasa-test-run` marker. Unmarked (persistent) credentials are refused. |
| Ownership verified before lifecycle operations | `docker ps` filtered by project label, and `docker volume inspect` of the run label, before any `up/restart/exec/down` |
| Refuse persistent project / volume / port 55532 | Yes: the compose file's `name:` plus known persistent names |
| Refuse missing configuration; no implicit project | `COMPOSE_PROJECT_NAME` must equal the run project; `COMPOSE_FILE` is refused; `-p` is always passed |
| No global cleanup | `down -v --remove-orphans` for this run's project only; no `prune` |
| Gate | `run_gate.py` refuses without an owned stack. It records the persistent containers and volume before the run, after every package and after the run, and stops on any change. |

Evidence:

- **Negative controls (mocks; no real Docker calls).** `packages/providers-postgres/tests/test_compose_isolation.py` has 57 tests, all passing:
  - 11 misconfigurations × 4 commands are refused with zero Docker calls;
  - persistent credentials refused;
  - another run's marker refused;
  - persistent volume names refused;
  - unowned stacks get no lifecycle call;
  - `down` touches only its own project;
  - the snapshot detects a recreated container.
- **Real refusals in the main checkout.** The persistent container was not targeted:
  - `compose_isolation.py check` gives "PANASA_TEST_RUN_ID missing or malformed" (exit 3);
  - `up` gives "deploy/local/secrets holds non-test credentials" (exit 3);
  - `run_gate.py` gives "GATE REFUSED" (exit 5).
- **Persistent snapshot.** The gate output records it before, during and after the run (§6).

Known cosmetic issue: the gate's secret scrubber registers the whole `deploy/local/secrets` directory,
including the run-id marker. The run id therefore appears as `[REDACTED]` in gate logs. The project and
ports are still shown. This is not a security weakness, and it was left unchanged.

## 5. ClamAV signature refresh evidence (§4)

Mechanism: exactly the one approved for the B6 closure (`D16F_CLAMAV_SIGNATURE_MAINTENANCE_DESIGN.md` §8,
`evidence/d16f/b6_closure/clamav_refresh/`):

- `freshclam` ran in a separate container from the same pinned image digest;
- it used the same `freshclam.conf` (`DatabaseMirror database.clamav.net`, `ScriptedUpdates no`);
- the files were verified offline with `sigtool` (`--network none`);
- they were then copied into the **disposable** test-run clamav only.

| Item | Value |
|---|---|
| Image | `clamav/clamav:1.5.4@sha256:7054e3f3…214e` (unchanged; `--pull never`) |
| Destinations contacted | DNS `current.cvd.clamav.net`; HTTPS `database.clamav.net` (cert CN `database.clamav.net`, OpenSSL verify 0). The same as B6; no new destination, no executable download. |
| Previous | daily **28184**, built 2026-11-15 06:27 UTC; main 63; bytecode 339 |
| Updated | daily **28206**, built 2026-12-09 06:24 UTC, 355835 signatures, builder `svc.clamav-publisher`; main 63 and bytecode 339 already current |
| Integrity | `daily.cvd` sha256 `3dc6b8e2…49b8`; `sigtool --info` Verification OK; `sigtool --verify` "signed by ClamAV_datafiles_release" (offline, and again inside the target container) |
| Installed into | `panasa-test-b9c5c8927741-clamav-1` only. Reloaded: "Database correctly reloaded (3628211 signatures)". Network `…_scan` internal=true. |
| Persistent clamav | Not touched: same container and start time, still at its earlier B6 set (28197) |
| Policy | 14-day limit (336 h) and fail-closed behaviour unchanged |
| Tests | `control-plane/tests/test_kb_clamav.py`: **11 passed**. This includes the 2 that previously failed with `malware_signatures_stale`. |

The freshclam UUID is redacted in the log. The superseded `daily-28184.cvd.sign` was renamed, not
deleted. The refreshed set lives in the container's writable layer, so recreating the container
brings the stale bundled set back (as in B6). No production signature-update service was built.

Evidence: `evidence/p2r1/clamav_refresh/01…06`.

## 6. Updated control-plane and regression gate results

The full regression gate (`deploy/local/run_gate.py`) ran on a fresh worktree `E:\p2r1-gate` at `7287ae4`.

- **Stack:** the disposable isolated stack `panasa-test-b9c5c8927741`, PG on 55642, clamd on 33910, `PANASA_CLAMD_TESTS=required`.
- **Venvs:** all 12 package venvs were verified identical to the main checkout (0 package differences).
- **Run time:** started 2026-12-09T16:30:34Z.
- **Result:** **exit 0, "ALL GATES PASSED (including tracing-on)"**.

Evidence: `evidence/p2r1/regression_gate_7287ae4/`.

| Package | Result |
|---|---|
| runtime-core | 1615 passed |
| rag-engine | 65 passed |
| agent-harness | 751 passed, 3 skipped |
| model-gateway | 109 passed |
| providers-local | 108 passed |
| providers-aws | 741 passed, 45 skipped |
| langgraph-adapter | 42 passed |
| runtime | 401 passed, 1 skipped (`test_tenant_s3_signed_pg.py:590`, emulator-only KMS-state test). This includes the database-restart test, now routed through the guard. |
| decision-authority | 312 passed |
| **control-plane** | **362 passed, 1 skipped** (`test_bridge_production.py:425`, opt-in benchmark). This includes all 11 ClamAV scanner tests, which were **required**, not skippable. |
| providers-postgres | 784 passed (includes the 57 isolation-guard tests) |
| harness-on-langgraph | 753 passed, 1 skipped; 655 graph invocations, 0 outbound attempts |
| harness-on-langgraph, tracing on | Expected fail-closed: 379 failed, all 379 explained by the tracing refusal, 0 unexplained |

The skips in agent-harness, providers-aws and harness-on-langgraph are the same opt-in or emulator-only skips as in earlier gates. No ClamAV or other test failed.

**Persistent environment.** It was checked by the gate after every package.

- **Containers and volume:** `persistent_before.txt` and `persistent_after.txt` are identical (postgres `64af6325…`, clamav `483c875f…`, clamd-gateway `2cff28fa…`, volume `panasa-local_pgdata`). They are also identical to the snapshot taken before the disposable stack was started.
- **Database fingerprints after the gate:** identical to the post-restoration values in §2, covering data, roles, credentials digest, memberships, schema and privileges.

**Not part of this gate.** The F01 and F03 regression tests are not run, because they are not implemented. The final §10 gate follows their approval and implementation.

**Not re-run this round:** the security-testing grey-box suite. Its last full result is at `13e8ee4` (§8).

## 7. Exact F01/F03 decisions (§6, §7, §8)

The five definitions below are quoted verbatim from `P2R1_DECISIONS_F01_F03_FOR_APPROVAL.md`. That file
is unchanged.

### D-F01-1 — A missing or empty schema never permits arguments

> At definition validation, an exposable binding whose `input_schema` is absent (`None`, "not configured") or the empty mapping `{}` is **refused** (`schema_not_configured` / `schema_empty_ambiguous`). The run-time validator treats `{}` as invalid, not as "accept anything". A tool that takes no arguments declares `{"type":"object","properties":{},"additionalProperties":false}` and then accepts only `{}`.

### D-F01-2 — Object schemas are closed by default; malformed schemas fail closed

> An object schema without `additionalProperties` is treated as `additionalProperties: false` at every nesting level. A non-list `required` returns `UNSUPPORTED_SCHEMA`. Unknown keywords, malformed types and non-mapping schemas keep failing closed. Validation also runs at definition validation, Factory publish and signed activation; the run-time check stays as defence in depth.

### D-F01-4 — Unrestricted arguments only through an explicit, reviewed, signed policy

> `{"type":"object","additionalProperties":true}` is accepted only with an `unrestricted_arguments` policy marker on the binding (reason, reviewer, risk ceiling) inside the **signed** definition, and only when every operation of the binding is LOW risk. Without the marker, or with a HIGH/DESTRUCTIVE operation, the definition is refused.

### D-F03-1 — Keyed payload integrity under the existing runtime key ring

> On every checkpoint save, the runtime stores `payload_digest` and `payload_mac` in the checkpoint body, inside the existing compare-and-set:
> `mac = HMAC-SHA256(K_payload, "panasa.checkpoint_payload.v1" ‖ tenant ‖ agent ‖ run ‖ sequence ‖ payload_ref ‖ sha256(payload))`, together with the key version.
> On every load path (resume, standard recovery, specialist resume, cancellation finalisation) it verifies the MAC before parsing. A failure refuses the load with `checkpoint_integrity_failed` and writes the mandatory refusal event. The run goes to reconciliation and is never executed.

### D-F03-2 — Append-only payload rows (optional; migration)

> A `BEFORE UPDATE` trigger on `panasa.checkpoint_payloads` allows an update only when `NEW.body = OLD.body`, so the idempotent upsert retry still works. A `BEFORE DELETE` guard limits deletion to retention purge.

### Compatibility assessment — F01 (§6)

This is the existing table from the decisions document, with rows added by a re-scan of the repository
on 2026-12-09. The added rows are marked *new*.

| Source | Kind | Effect of D-F01-1 / D-F01-2 |
|---|---|---|
| Control-plane seed registry (`registry.py` `LOCAL_EXECUTORS`) | Tool registrations (2) | None: already closed |
| Local runner definition (`providers-local/runner.py`) | Agent definition (2 schemas) | None: already closed |
| Orchestration route schema (`orchestration.py` `_ROUTE_SCHEMA`) | Runtime schema (1) | None: already closed |
| *new:* H-6NP specialist definitions (`evidence/d16e/h6np/h6np_specialist_orders.json`, `…_payer.json`) | Signed evidence artifacts | None: every schema already declares `additionalProperties` |
| Legacy adapter (`legacy_adapter.py:633`, `tool.get("input_schema") or {}`) | Definition conversion | **Changes:** a schema-less legacy tool is refused (D-F01-1) |
| *new:* Core contract `ConnectorSpec.input_schema` (`runtime-core/config/catalog.py:117`, default `{}`) | Catalog contract | **Changes:** a connector without a schema resolves to `{}` and is refused (D-F01-1). `OperationSpec.input_schema` (default `None`) is already required for approval. |
| Legacy reference catalog, skills, task planner (`legacy-reference/agent-factory-api`) | 8 schemas; connector and skill APIs default `{}` | **Changes:** all 8 become closed (D-F01-2); schema-less tenant connectors and skills are refused (D-F01-1) |
| *new:* Legacy fixture `runtime-core/tests/fixtures/legacy_configurations/pre_wizard_kyc.json` (`"input_schema": {}`) | Legacy-parity fixture | **Changes:** its tool becomes "not configured" and is refused; the legacy-parity expectation must be updated |
| *new:* Test fixtures with open schemas: `agent-harness/tests/idempotency_fixtures.py`, `runtime-core/tests/legacy_parity/fake_catalog.py` | Test-only definitions | **Changes:** the schemas become closed. The arguments the tests send are all declared, so no behaviour change is expected. To be confirmed by the suite. |
| Product unit test `test_phase5_mgb1.py:385` `({}, {}, VALID)` | Unit test | Updated to the approved semantics |
| **Stored tenant agent definitions, tool registrations (control-plane tool registry table) and signed activations in the persistent databases** | Deployment data | **Not assessed.** Reading them is outside the approved read-only fingerprinting. A separate, approved scan is needed before rollout. |
| Deployment configurations (`deploy/local/compose.yaml`, generated Terraform) | Configuration | None: they carry no tool schemas |

No existing signed definition is reinterpreted silently. A definition affected by D-F01-1 or D-F01-2 is
refused at validation, publish or activation; it is not run under new semantics. There is no
backward-compatibility fallback. The migration path is the explicit one recorded in the decisions
document: declare the properties, or use the reviewed D-F01-4 form.

### F03 — details requested by §7

These are taken from `P2R1_SEC-F03_CHECKPOINT_INTEGRITY.md` §2–§5. Two gaps are flagged, not resolved.

| §7 item | D-F03-1 | D-F03-2 |
|---|---|---|
| **Attacker identity and permissions** | Tenant-scoped database identity: a leaked runtime DB login with SQL on its own tenant's rows, **without** the runtime's protected key material | The same attacker. The trigger also stops in-place rewrites before MAC verification. |
| **Mechanism** | HMAC-SHA256 over the domain, tenant, agent, run, sequence, payload ref and payload digest; stored in the checkpoint body; verified before parsing on every load path | `BEFORE UPDATE` allows only an identical body; `BEFORE DELETE` allows only retention purge |
| **Trust boundary** | Between the database (untrusted for integrity) and the runtime's key store | Inside the database: the trigger runs regardless of the runtime login |
| **Key ownership** | `K_payload` is derived (own domain separator) from the existing `ProtectedKeyMaterial` ring, held in the customer secret store / KMS. It is never stored in the database, and no DB function computes it. Versioned; old versions verify until retired. | No key |
| **Database privilege changes** | None | None to grants. Adds a trigger and its function, owned by the migrator role. |
| **State-transition enforcement** | A load that fails verification is refused (`checkpoint_integrity_failed`), with a mandatory refusal event. The run goes to reconciliation and is never executed. The finalisation checkpoint carries a MAC, so a forged non-terminal status fails. | Rewrites need a new sequence, which D-F03-1 then refuses |
| **Recovery and reconciliation impact** | Recovery also refuses unverifiable payloads. Side-effect settlement stays journal-authoritative. | None |
| **Checkpoint compatibility** | **Gap 1 (not defined in D-F03-1).** Checkpoints written before the change carry no MAC. Under the definition as written they fail verification, so in-flight paused runs at upgrade time go to reconciliation and are not resumed. A decision is needed: accept that, or define a bounded, explicit drain step before upgrade. No silent "unsigned is fine" fallback is proposed. | Existing rows are unaffected (no rewrite needed) |
| **Migration requirements** | None (the field sits in the JSON body) | A new migration. Built and tested on **disposable databases only**; never applied to the persistent databases without separate approval. |
| **B6 risks** | B6 single sweep instant, journal settlement, lease/fencing, compare-and-set and ambiguous-commit retry are all preserved; the MAC is written in the same compare-and-set. B6 and F7.2 suites must pass unchanged (test 8). | The identical-body retry is preserved; there is a risk if any recovery path rewrites a payload body in place. That would surface in the B6 suite. |
| **§7: "A compromised runtime identity must not be able to fabricate trusted checkpoint integrity evidence using the same permissions available to that attacker."** | **Gap 2: not met as defined.** The existing definition states that a compromised runtime process holds both the DB login and the key ring, so it can produce a valid MAC. That attacker is assigned to independent controls: signed tool allowlist, exact-call approval, decision authority (F25), DB-authoritative journal, recovery identities. Meeting this requirement would need integrity evidence produced by a principal outside the runtime. The existing design rejected that option (a Decision Authority signature on every checkpoint, as a synchronous dependency). A decision is needed: accept the bounded scope as written, or request a revised D-F03-1. This report does not redesign it. | Not applicable: the runtime login cannot bypass the trigger, but a compromised runtime can still append a new sequence |

No F01 or F03 implementation has been made. They wait for approval of the five decisions and for
resolution of gaps 1 and 2.

## 8. F25/F02 local remediation acceptance record (§1, §5)

| Finding | Status | Product commit | Independent tests |
|---|---|---|---|
| SEC-F25 | Locally remediated, pending final P2-R1 acceptance | `503cb1a` | `13e8ee4` |
| SEC-F02 | Locally remediated, pending final P2-R1 acceptance | `503cb1a` | `13e8ee4` |

The full grey-box suite at `13e8ee4` gave **53 passed and 1 failed** (`evidence/p2r1/greybox_final_13e8ee4/pytest.log`).
The §5 acceptance scenarios are among the 53 that passed:

- **Revoked key:**
  - `revoked_key_cannot_authorize_new_approval`;
  - `revoked_during_pause_resume_refused`;
  - `revoked_new_run_refused`;
  - `revoked_orchestrator_pin_refused_by_specialists`.
- **Approval integrity:**
  - `tampered_resume_executes_reviewed_call`;
  - `replay_and_tamper_refused`;
  - `replayed_onto_another_review_refused`.
- **Concurrency:**
  - `concurrent_resumes_consume_approval_once`;
  - `race_totally_ordered`.
- **Mandatory-audit failure:** `exhaustion_on_mandatory_audit_fails_closed`, plus the v2 S-003 executor.

**Failed, blocked or not executed. These are not described as passed:**

- **Historical S-003 reproduction.** `test_sec_s_003_mandatory_audit_downgrade` **fails** at composition with `HarnessStartupError: provider:audit_not_confirmable`, so its 3 checks are **not executed**.
  - The refusal is the corrected behaviour. The test is kept unchanged, as the historical reproduction.
  - The coverage comes from the v2 executor, not from this check. This is the "9 → 7" reconciliation.
- **Connection-exhaustion audit failure** (`exhaustion_on_mandatory_audit_fails_closed`). The exhaustion is injected at the audit sink. It is not real database connection-pool exhaustion.
- **SEC-F01 and SEC-F03.** Their regression tests are not executed, because the implementation is not approved.
- **H-6.** BLOCKED. B1–B5 are tracked separately.

## 9. Exact local commits and changes

All local commits are on `p2r1/remediation`. Nothing was pushed or merged. `0fe9342` is preserved.

| Commit | Content |
|---|---|
| `503cb1a` | F25, F02 product corrections (earlier) |
| `13e8ee4` | Independent security regression tests (earlier) |
| `889eafe` | Evidence, findings, incident reports, decision requests (earlier) |
| `7287ae4` | **Isolation safeguards and restoration evidence.** New: `deploy/local/compose_isolation.py`, `compose.test-isolation.yaml`, `persistent_db_catalog_fingerprint.py`, `packages/providers-postgres/tests/test_compose_isolation.py`, `evidence/p2r1/restoration/`, `evidence/p2r1/isolation/` secret scans. Modified: `run_gate.py`; the test loaders `runtime/tests/pg_support.py`, `control-plane/tests/pg.py`, `packages/providers-postgres/tests/conftest.py`; the call sites `runtime/tests/test_processes_pg_stores.py`, `control-plane/tests/test_bridge_production.py`, `control-plane/tests/test_kb_clamav.py`, `packages/providers-postgres/tests/test_operations.py`. `compose.yaml` and the product source are unchanged. |
| next commit | This report, `evidence/p2r1/clamav_refresh/`, `evidence/p2r1/regression_gate_7287ae4/` and the `E:\sectest-tmp` inventory. Documentation and evidence only. |

Checks on `7287ae4`'s changes:

- ruff check and format: clean (runtime, control-plane, providers-postgres).
- TruffleHog 3.100.1 (`--no-update --no-verification`): 0 findings.
- gitleaks: no leaks.

## 10. Housekeeping (§2, §9)

- **`E:\sectest-tmp`.**
  - Inventory: an empty `pytest-of-panasa156user/` directory and a zero-byte `uv-daf09d8b7659eaa2.lock`.
  - Both were created 2026-12-09 15:12 +0530 by this session's providers-aws `test_secret_files.py` rerun, with `TMP` on E:.
  - No credentials or sensitive artifacts. Nothing references it.
  - The non-recursive removal (one file delete, then `rmdir` of the two empty directories) was **blocked by the local tool safety check**, which does not allow removing a top-level directory without a person's approval. It is left for manual removal.
- **`E:\p2r1-regress`.**
  - The persistent container no longer references it; its mounts point at the main checkout.
  - It is no longer used by any gate.
  - Its removal (`git worktree remove`) is pending your confirmation.
- **Disposable stack `panasa-test-b9c5c8927741`** and worktree `E:\p2r1-gate`: kept until the final gate after F01/F03; removed with `compose_isolation.py down` (own project only).

## 11. Addendum, 2026-12-10: Docker engine stopped; snapshot hardened

**Grey-box re-run at `9b8b2f6`: environment-blocked, not executed.**

- The run started at about 13:50 IST and errored in setup for all 54 tests: `DisposableDatabaseError: docker run failed`.
- The cause is that Docker Desktop's engine was not running. The `dockerDesktopLinuxEngine` pipe was absent and no Docker process existed.
- This is not a product or test result. It is recorded as **not executed**.
- The last valid grey-box result is still the one at `13e8ee4` (§8).
- No Docker engine was started by this work. Starting it restarts the persistent stack through its `restart: unless-stopped` policy (see the earlier daemon-start incident). That decision is left to the user.

**Safeguard weakness found and fixed.**

- With the engine down, `persistent_snapshot()` returned an empty list, so the "before" and "after" snapshots compared equal. The ad-hoc grey-box wrapper therefore printed "persistent unchanged" without having verified anything.
- The regression gate itself was not affected: it refuses without an owned stack, which needs a working engine.
- Fixed in `deploy/local/compose_isolation.py`. A failed Docker query in the snapshot now raises `IsolationError` ("persistent state unknown") instead of returning empty.
- Fixed in `run_gate.py`:
  - an unreadable snapshot during the run stops the gate;
  - the end-of-run comparison now **fails** the gate when the state changed or cannot be verified. Before, it was only logged.
- 5 new mock-based negative controls; 62 isolation tests pass.
- Verified against the stopped engine: "refused: docker ps failed; persistent state unknown".

**Other checks on 2026-12-10:**

- `uv lock --check --offline`: consistent in all 12 projects.
- security-testing:
  - self-tests: 61 passed;
  - ruff and format: clean;
  - mypy: no issues;
  - `panasa-security-test validate`: inventory OK (15 categories, 26 findings, 38 scenarios).
- `deploy/local`: 112 ruff findings under a default configuration, because `deploy/` has no ruff configuration. All but one are in pre-existing scripts. The new `persistent_db_catalog_fingerprint.py` has one RUF100 (`# noqa: S603`), the same pattern as the existing `persistent_db_fingerprint.py`. The 2 findings in `run_gate.py` (I001, PLR1704) exist at `889eafe`.
