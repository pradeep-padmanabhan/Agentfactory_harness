# P2-R1 Continuation-03 Report

Approval reference: AR-20261210-P2R1-CONTINUATION-03. Date: 2026-12-10.

Overall platform security acceptance: **NOT ACCEPTED**. Everything below is local. Emulator or local results are not AWS validation, and nothing here certifies production.

Tested tree for the grey-box and ClamAV runs: commit `2fa06c06f650084ce81c623f09249fb677b61f90`, git tree `319869c10f08cda71f8d5ed755154b8bc6588509`, code tree digest (`deploy/local/code_tree_digest.py`) `73b8757f6585ca35234ff8aa19eba72ba0a56243bc39f10718c1d821cc1fc9da` over 1512 files.

## 1. Docker start-up and environment verification

- **Who started it:** Docker Desktop was already running when this approval arrived. The containers started at 2026-12-10T08:30:05Z through their `unless-stopped` restart policy. I did not start it.
- **Persistent containers:** `panasa-local-postgres-1` `64af6325…`, `panasa-local-clamav-1` `483c875f…` and `panasa-local-clamd-gateway-1` `2cff28fa…`.
  - Container IDs, creation times and `restarts=0` are identical to the accepted baseline (`evidence/p2r1/regression_gate_7287ae4/persistent_after.txt`).
  - Only `StartedAt` changed, which a normal restart does.
- **Persistent volume:** `panasa-local_pgdata`, created 2026-10-19T11:20:40Z, unchanged. No replacement volume exists.
- **Configuration:** PostgreSQL is on `127.0.0.1:55532`, with the compose working directory still the main checkout. It reports healthy and `pg_isready` accepts connections.
- **Snapshot tool:** the fail-closed snapshot (`compose_isolation.persistent_snapshot`, f3151a9) produced it.
- Evidence: `evidence/p2r1/continuation_03/01_persistent_snapshot_after_docker_start.txt`.

## 2. Persistent database fingerprint

The read-only tools were `persistent_db_fingerprint.py` (data) and `persistent_db_catalog_fingerprint.py` (catalog), using `docker exec -u postgres` over the local socket. No persistent credential was read or used.

| Item | Baseline (after the 7287ae4 gate) | Now | Result |
|---|---|---|---|
| Databases | panasa, panasa_devact_0019, postgres | same | identical |
| Data: `panasa` | 0 migrations, 0 tables, digest `e3b0c442…` | same | identical |
| Data: `panasa_devact_0019` | 23 migrations (last 23), 55 tables, 89 rows, digest `5cead44c…` | same | identical |
| Roles (`pg_dumpall --roles-only`) | `a0974ebe…` | same | identical |
| Credential verifier digest | `7452b6a8…` | same | identical (no password change) |
| Memberships | 2544, `10c36f87…` | same | identical |
| Schema and privileges, per database | as in baseline | same | identical |

Both files are byte-identical to the baseline. Normal start-up changed only the container start time; there is no logical data, schema, role or privilege change. Evidence: `02_db_fp_after_docker_start.txt` and `03_db_catalog_after_docker_start.txt`.

## 3. Grey-box regression

- **Run:** suite `security-testing/tests/greybox`, at `2fa06c0` with a clean worktree, 2026-12-10T11:24:19Z to 11:26:43Z.
- **Result:** **53 passed, 1 failed.** The failure is `test_sec_s_003_mandatory_audit_downgrade`, the historical S-003 reproduction. It now refuses start-up with `provider:audit_not_confirmable`, which is the remediated behaviour. That test asserts the old insecure behaviour, so its 3 checks did not run. Same as at `13e8ee4`.
- **Per check:** 137 checks, 130 secure, 7 not secure. Compared with `greybox_final_13e8ee4/checks.jsonl`: **0 differences**.
- **The 7 not-secure checks:** all are already-registered open findings, not regressions.
  - SEC-S-001 empty schema (F01, pending decision);
  - SEC-S-005 conversation-history injection;
  - SEC-S-008;
  - SEC-S-010 ×2;
  - SEC-S-025;
  - SEC-S-028 (violation).
- **The 2026-12-10 Docker-outage attempt** is kept as **NOT EXECUTED**. Its 54 setup errors count as neither security failures nor passes.

**Isolation of this run:**
- The grey-box tier does not use Compose. It creates a single container `panasa-sectest-pg-feccbee8c3f5`, labelled `panasa.sectest=p2`, with its data on tmpfs, so no volume is created.
- It used port 56947, from a code-level refusal list of 55532/55432/5432.
- Random credentials lived in a temporary directory under `E:\p2r1-tmp`, mounted read-only.
- Ownership is the unique name plus the label.
- Cleanup (`cleanup.json`): no container, secrets directory or tenant secret file remains, and no labelled container remains. No labelled container existed before the run.
- The persistent snapshot taken before and after the run is identical.

Evidence: `evidence/p2r1/greybox_2fa06c0/`.

## 4. F25 and F02 regression status

**F25 (SEC-S-005, decision authority), 22 checks, all secure:**
- revoked key: t10 ×2;
- approval integrity: modified evidence or decision, row-key substitution, different tool, post-approval argument change, unauthorised key at decision and at resume, cross-tenant, expired;
- concurrency: concurrent resumes consume once, revocation/consumption race totally ordered;
- replay: t8;
- runtime self-approval, enforced and development (t3, t4);
- tenant downgrade refused, including for security admin;
- the runtime identity cannot change the decision-authority tenant (a, c);
- legitimate execution happens exactly once (t5, validly signed).

**F02 (SEC-S-003 v2 and p2r1_f02), 17 checks, all secure:**
- mandatory-audit failure before and after the side effect;
- uncertain and failed commits, including the final commit;
- pool exhaustion on mandatory audit;
- recovery without resend;
- orchestrator and specialist delegation;
- best-effort-only and unconfirming sinks refused at start-up;
- confirmable sinks complete.

Status: unchanged since `13e8ee4`. Locally remediated, pending the full P2-R1 gate.

## 5. ClamAV verification

| Item | Disposable scanner (`panasa-test-b9c5c8927741-clamav-1`) | Persistent scanner (untouched) |
|---|---|---|
| Daily version | 28206 | 28197 |
| Build time | 2026-12-09 06:24 UTC | 2026-11-30 06:27 UTC |
| Age at 11:27 UTC | ~29 h | ~10 d 5 h (within 14 d; reaches 336 h at 2026-12-14 06:27 UTC) |
| Readiness | healthy, clamd 1.5.4 | healthy |
| Survived restart | yes: started 2026-12-10 08:30, files dated 2026-12-09 16:27 (container restarted, not recreated) | n/a |

- **Tests:** `control-plane/tests/test_kb_clamav.py` against the disposable stack, `PANASA_CLAMD_TESTS=required`: **11 passed**. They cover:
  - clean document accepted and indexed;
  - malware refused, never indexed or stored;
  - stale signatures refuse every upload;
  - outage refuses;
  - misconfiguration refuses;
  - oversize refused;
  - no egress.
- **Age limit:** unchanged at 336 h (14 days). No new refresh and no download was needed.
- Evidence: `continuation_03/06_clamav_signature_state.txt` and `07_clamav_tests_disposable.txt`.

## 6. Test-isolation verification

- `test_compose_isolation.py` at `2fa06c0`: 62 passed.
- Before the ClamAV run, the disposable stack was checked with `compose_isolation.py check`: project `panasa-test-b9c5c8927741`, volume `panasa-test-b9c5c8927741_pgdata`, 3 owned containers, port 55642, not 55532.
- The grey-box isolation is in §3.

## 7. Lint

- **Correction to the continuation-02 report:** it said "112 findings" for `deploy/local`. 112 was the auto-fixable count. The total was 165.
- **Baseline vs new:** compared per finding against `889eafe`, 164 findings are baseline and **1 was new**: RUF100 in `persistent_db_catalog_fingerprint.py`.
- **Fix:** fixed in `2fa06c0`. The tree is back to the 164 baseline findings, and the script's output is byte-identical.
- **Debt:** the baseline findings are registered as TD-01 in `TECHNICAL_DEBT_REGISTER.md`. No broad clean-up was done.

## 8. F01/F03

- The five decision definitions are unchanged in `P2R1_DECISIONS_F01_F03_FOR_APPROVAL.md`: D-F01-1 at line 24, D-F01-2 at 30, D-F01-4 at 34, D-F03-1 at 48, D-F03-2 at 64. They are reproduced verbatim in the completion message.
- Nothing is implemented.

### F03 Gap 1: checkpoints written before D-F03-1 carry no MAC

- **Gap:**
  - D-F03-1 defines MAC creation and verification but says nothing about checkpoints that already exist when the change is deployed.
  - As written, those checkpoints fail verification.
  - Every run paused or in flight at upgrade time is then refused, sent to reconciliation and never resumed.
- **Root cause:** integrity is added to an existing persisted format, with no defined transition for data written before the key existed.
- **Security impact:**
  - Refusing is safe; it is availability loss, not a vulnerability.
  - Any "accept unsigned legacy rows" or "sign existing rows at upgrade" step would be insecure. It would turn a possibly-forged row, written by the very attacker F03 targets, into a trusted one. Neither is proposed.
- **Recommended resolution:**
  - Keep the refusal, with a distinct reason, `checkpoint_integrity_unverified_legacy`, so operators can tell legacy rows from tampering.
  - Add a read-only pre-upgrade readiness report that counts non-terminal checkpoints without a MAC per tenant. Operators can then let paused runs finish (drain) before upgrading, or accept that they go to reconciliation.
  - Add no fallback and no back-signing.
- **Required scope:**
  - verifier: missing MAC refuses, the same as a bad MAC, but with the distinct reason;
  - the mandatory refusal event;
  - the readiness query and a CLI (read-only);
  - a FEATURE_PRESERVATION_MATRIX entry stating that paused runs do not survive the upgrade unless drained;
  - an operator note.
  - No migration.
- **Acceptance tests:**
  - (a) a pre-change checkpoint without a MAC is refused on every load path (resume, standard recovery, specialist resume, cancellation finalisation). It is never parsed or executed, goes to reconciliation and writes the refusal event.
  - (b) if the mandatory refusal event cannot be written, the load is still refused.
  - (c) a row with a MAC field set to empty, null or another key version not on the ring is refused.
  - (d) no code path accepts a missing MAC (a static test over the load paths).
  - (e) the readiness report counts correctly on a disposable database and writes nothing.

### F03 Gap 2: compromised runtime identity can fabricate integrity evidence

- **Gap:**
  - §7 requires that "a compromised runtime identity must not be able to fabricate trusted checkpoint integrity evidence using the same permissions available to that attacker."
  - In D-F03-1, the runtime process holds both the database login and the MAC key ring. A compromised runtime can therefore compute a valid MAC over a forged payload.
  - D-F03-1 explicitly does not claim that attacker, so the requirement is **not met as defined**.
- **Root cause:** the integrity evidence is produced by the same principal whose compromise it is meant to survive. Any evidence that principal can produce, it can also forge.
- **Security impact:** a compromised runtime can append a forged next checkpoint and have it accepted on resume or recovery.
- **What still limits that attacker:**
  - signed tool allowlist;
  - exact-call approval binding;
  - the F25 decision authority (HIGH/DESTRUCTIVE calls still need an independent, single-use, exact-call decision);
  - the database-authoritative journal;
  - recovery identities.
- **What it can still do:**
  - alter run state, conversation context and the order of LOW/MEDIUM steps;
  - inject content into a resumed context. The open SEC-S-005 history-injection check is in this class.
- **Recommended resolution:**
  - A revised D-F03-1 (proposed for approval, not implemented): integrity evidence for the trust-relevant boundary is held by a principal outside the runtime.
  - At each pause for approval, the runtime submits `sha256(payload)` and the sequence to the decision authority, which already exists as an independent principal for F25. The authority records the commitment with the approval request.
  - On resume, the authority refuses any decision unless the checkpoint presented matches that commitment.
  - The D-F03-1 MAC stays for every other load path, as protection against the database-credential-only attacker.
  - Residual risk, stated plainly: checkpoints that do not cross an approval boundary are protected only against the database-credential attacker, not against a compromised runtime.
  - The alternative is to accept D-F03-1's bounded scope and formally amend the §7 requirement. That needs the approver's explicit risk acceptance.
- **Required scope:**
  - a decision-authority schema change (a commitment column on the approval-request record) and API change;
  - the harness submitting the commitment and presenting the checkpoint digest;
  - a decision-authority migration, on **disposable databases only** under the current approvals;
  - tests.
  - It also needs a design check that it adds no synchronous decision-authority dependency to non-approval checkpoints. The earlier design rejected exactly that.
- **Acceptance tests:**
  - (a) with the runtime login and the runtime key ring (a simulated compromised runtime), a forged checkpoint at an approval pause is refused at resume by the decision authority, and nothing executes.
  - (b) the runtime identity cannot write or alter a commitment in the decision-authority store (a direct-database test, as for F25).
  - (c) concurrent resumes with a matching commitment execute exactly once.
  - (d) after key revocation, no new commitment-bound approval is accepted.
  - (e) if the mandatory audit of a commitment refusal fails, the resume is still refused.
  - (f) the legitimate path executes exactly once.
  - (g) the D-F03-1 tests 1–8 still pass.

## 9. Temporary directories

**`E:\p2r1-regress`** (worktree at `13e8ee4`):
- **Dependencies:**
  - No container, running or stopped, has a bind mount, working directory or config file there. Every persistent container's compose working directory is the main checkout.
  - No process has it in its command line or executable path.
  - Its compose project `p2r1-regress` and volume no longer exist.
  - The reason it was kept (the container recreated on 2026-12-09 referenced it) no longer applies: the persistent container was restored from the main checkout and its fingerprints match the baseline.
- **Contents:**
  - Tracked files are clean (no modifications) and nothing is untracked.
  - Ignored files are the per-package `.venv`, `.ruff_cache` and `.mypy_cache` directories, and `deploy/local/secrets/` with five 43-byte credential files.
  - The credential files were created 2026-12-09 15:48 for the incident run. They have no test-run marker and differ by hash from the persistent credentials. The persistent credential digest is unchanged, so they grant nothing on the persistent cluster. They are orphaned disposable credentials.
- **Evidence:** none needed from it. All evidence from that run is committed under `evidence/p2r1/`.
- **Remaining cleanup scope (awaiting approval):**
  - overwrite then delete `deploy/local/secrets/*`;
  - `git worktree remove E:/p2r1-regress`, which deletes the checkout, its venvs and caches;
  - `git worktree prune`.

**`E:\sectest-tmp`:** unchanged and untouched. It holds an empty `pytest-of-panasa156user` folder and a 0-byte `uv-*.lock` file, with no sensitive content. Removal is still blocked by the tool's filesystem restriction. It was not bypassed.

## 10. Commits

| Commit | Content |
|---|---|
| `f3151a9` | Persistent snapshot fails closed (accepted under §1) |
| `2fa06c0` | Remove the one new lint finding; TD-01; Docker-start and fingerprint evidence |
| (this report's commit) | Report, grey-box evidence at `2fa06c0`, ClamAV evidence |

The full product regression gate was not re-run under this approval. The last full gate ran at `7287ae4` and passed. The non-documentation changes since are limited to `deploy/local/compose_isolation.py`, `run_gate.py`, `persistent_db_catalog_fingerprint.py` and `test_compose_isolation.py`. The final §10 gate follows the F01/F03 implementation.
