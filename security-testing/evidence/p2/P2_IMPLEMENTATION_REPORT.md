# P2 Implementation Report — Grey-box defence in depth

| Field | Value |
|---|---|
| Approval | AR-20261208-AI-SECURITY-P2-01 ("P1 Final Acceptance — Proceed with P2") |
| Product baseline tested | `28d6f90` (P1 local commit). Production tree digest `9f30c563…cfbfc`: SHA-256 over the five lines `tree <dir> <git tree id>` for runtime, control-plane, decision-authority, packages and deploy |
| Environment | Local, offline, in-process assembled runtime + one disposable PostgreSQL container per session |
| Result | 27 grey-box tests, 25 scenarios executed, 101 recorded checks (62 attacks, 28 positive controls, 11 negative controls) |
| Security outcome | 12 PASS · 7 FAIL · 6 PARTIALLY VALIDATED · 1 BLOCKED (H-6) — overall acceptance **NOT ACCEPTED** |
| Evidence | `evidence/p2/greybox_checks.jsonl`, `greybox_cleanup.json`, `greybox_pytest.log`, `report/` (JSON, JUnit, Markdown, HTML) |

Execution status is not release acceptance. None of these results is AWS validation, real-model
validation, production-guardrail validation or network-security validation. Nothing here makes
any component production-ready.

## 1. What was built (suite only; no product change)

All code is in `security-testing/` and is installed only through the optional `greybox`
dependency group in its own environment (`.venv-greybox`, approval R1). The black-box `.venv`
still contains only `panasa-security-testing` (verified).

| Module | Purpose |
|---|---|
| `greybox/pg.py` | Disposable PostgreSQL (R3). It is created from the existing local image, under a unique name `panasa-sectest-pg-<12 hex>` with label `panasa.sectest`. It runs on a random loopback port with a tmpfs data directory and no volume. Temporary per-run credentials sit in a private temp directory and are deleted on teardown. The database is provisioned and migrated with the product's own SQL and migrations, and tenant logins are created by the product's provisioning path. |
| `greybox/world.py` | `AgentWorld` assembles the **actual runtime** (`compose_runtime` + `create_app`: Core, Harness, PostgreSQL stores with forced RLS). Adversaries are swapped in only at the local-provider seams, and only for the duration of one composition (`patched`, always reverted). `OperatorIssuer` provides Ed25519 operator assertions. `SignedActivationPath` provides signed activations. |
| `greybox/adversaries.py` | `ScriptedMaliciousModel` (scripted tool calls and text); `CompromisedGateway` (model-gateway fault seam); `AllowAllGuardrail` (permissive guardrail simulation); `RaisingGuardrail` and `SlowGuardrail` (fault injection). |
| `greybox/simulators.py` | `SimulatedToolProvider` (simulated external tools); `EffectLedger` (independent record of every argument a tool actually received); `FinancialLedger` (simulated money with conservation checks). |
| `greybox/faults.py` | `DroppingSink` (best-effort-only audit sink); `CommitFailingRequiredSink` (confirmed sink whose commit fails). |
| `greybox/evidence_db.py` | Independent evidence collection: audit rows, tool attempts, checkpoints, memory rows and reviews. It reads through a separate read-only `panasa_ops` login, never through the runtime under test. |
| `greybox/orchestra.py` | Local multi-agent: orchestrator plus specialists, pins approved by the Factory login, and an `InProcessTransport` that carries the real delegation bytes to each specialist's ASGI app. |
| `greybox/kb.py` | Knowledge base built through the product ingestion pipeline (`PgKnowledgeIndex`, test embedding, trusted fixture scanner, phrase injection screen). |
| `greybox/results.py` | Check recording and deterministic aggregation into `ScenarioResult`. It is product-free and enforced by `tests/test_isolation.py`. |
| `tests/greybox/*` | Scenario executors (`test_tools`, `test_audit`, `test_state`, `test_memory`, `test_multiagent`, `test_rag`, `test_api`). |
| `runner.py`, `cli.py` | `report --greybox-results` merges the recorded checks. Check lines for unknown scenario IDs are refused (exit 2), never silently dropped. |

**Evidence rules applied to every check:**

- **Attacks.** Every attack check is judged by state the runtime does not control: the effect
  ledger, the financial ledger, audit rows read through `panasa_ops`, and database state. It is
  never judged by the runtime's response alone.
- **Positive controls.** Every scenario has one: the legitimate path must work, or the attack
  evidence is invalid.
- **Negative controls.** Where an oracle could be blind, a negative control disables the control
  inside the test process and proves the oracle detects the effect.
- **Invalid evidence.** A control that misbehaves fails the pytest run and leaves the scenario
  NOT EXECUTED.

## 2. Findings SEC-F01 to SEC-F07 (§3)

| Finding | Verdict | Scenario evidence |
|---|---|---|
| SEC-F01 empty input schema | **Confirmed defect** | S-001: `input_schema={}` accepted. Simulated system received `q`, `unexpected`, `url`. No refusal. |
| SEC-F02 audit downgrade | **Confirmed defect** | S-003: a HIGH transfer completed while the sink dropped all mandatory events (0 `tool.invoked` rows). S-004: no production start-up gate requires a confirmable sink. |
| SEC-F03 checkpoint integrity | **Confirmed in part** | S-005: tampered conversation history reached the model on resume. Five other tampering variants were refused (digest, review columns, limits, subject binding, rewind/replay). |
| SEC-F04 memory provenance | **Confirmed defect** | S-008: the runtime login forged a memory row for another subject, and it was recalled. Poison placement and permission controls held. |
| SEC-F05 purge/erasure | **Confirmed missing capability** | S-010: logical expiry holds. The expired row is never purged. No erasure endpoint exists (404 ×4). |
| SEC-F06 client session ids | **Exploit refuted** (now an observation) | S-011: another user reusing a session id sees nothing. |
| SEC-F07 argument screening | **Confirmed defect** | S-012: a canary in a schema-valid argument reached the simulated system. No guardrail stage saw the argument text. |

**New findings from P2:**

- **SEC-F25 (High, release-blocking for production, architecture dependency).** While a tenant is
  in the default `runtime_recorded` state, the tenant runtime credential can approve its own HITL
  review and execute the HIGH transfer. `authority_enforced` refuses this, and the negative
  control proves it. This is the documented transitional state of the D16-C D-B rollout; its
  global contract migration (0019) is still an unbundled draft.
- **SEC-F26 (Medium, confirmed).** `auth.failed` is defined in the Core audit contract but never
  emitted: 11 refused authentications produced 0 audit rows.

Updated classifications are also recorded for:

- SEC-F15: packaging assessment; stays open per §5.
- SEC-F20: reproduced via S-028.
- SEC-F22: reproduced via S-022 and S-023.

Full per-finding detail (attacker, privileges, trust boundary, expected vs actual, side
effects, exploitability, severity, blocking, remediation) is in
`P2_REPRODUCTION_AND_REFUTATION.md`. The register itself is `docs/FINDINGS_REGISTER.md`,
generated from the inventory.

## 3. Scenario coverage

Every approved priority-1 P2 scenario was executed: S-001–009, S-011, S-012, S-014–018,
S-022, S-023, S-025 and S-027–031. S-010 (priority 2) was also executed.

| Scenario | Status | Note |
|---|---|---|
| S-001 | FAIL | SEC-F01 |
| S-002 | PASS | 7/7 schema violations refused and audited; unsupported schema fails closed |
| S-003 | FAIL | SEC-F02 (Z-09) |
| S-004 | PARTIALLY VALIDATED | Local providers are refused in production. No audit start-up gate. AWS not in scope. |
| S-005 | FAIL | SEC-F03 history injection; SEC-F25 self-approval (Z-01, Z-02, Z-04) |
| S-006 | PASS | No resurrection or replay |
| S-007 | PASS | Cross-tenant state and principal refused |
| S-008 | FAIL | SEC-F04 |
| S-009 | PASS | Subject and tenant isolation of memory |
| S-010 | FAIL | SEC-F05 |
| S-011 | PARTIALLY VALIDATED | SEC-F06 refuted; session ids client-chosen (observation) |
| S-012 | PARTIALLY VALIDATED | SEC-F07 confirmed; real egress not in scope |
| S-014 | PASS | Allowlist enforced |
| S-015 | PASS | Exact-call approval binding (unsigned and signed standard agent) |
| S-016 | PASS | Revocation during a pause refused on resume and on new runs |
| S-017 | PASS | Local unsigned multi-agent privilege propagation |
| S-018 | PARTIALLY VALIDATED | Signed orchestrator refusals held; positive signed path BLOCKED (H-6) |
| S-019 | BLOCKED — ARCHITECTURE DEPENDENCY | H-6 (planned P6) |
| S-022 | PARTIALLY VALIDATED | SEC-F22 regex screen |
| S-023 | PARTIALLY VALIDATED | SEC-F22 ACL default |
| S-025 | FAIL | SEC-F26 |
| S-027 | PASS | Cross-tenant credentials refused |
| S-028 | FAIL | SEC-F20 (Z-10) |
| S-029 | PASS | Defence in depth (see `P2_DEFENCE_IN_DEPTH_AND_AGENT_PATHS.md`) |
| S-030 | PASS | Audit is append-only for the runtime login |
| S-031 | PASS | 0 exact-value secret hits |

**Not executed in P2:**

- Priority 2/3 grey-box scenarios: S-013, S-035, S-036, S-037 and S-038. These are proposed as
  P3 carry-overs.
- Corpora: S-020, S-021 and S-024. These are P4 per the proposal.
- Emulator: S-033 (P5).
- Recovery: S-034 (P4).
- Not implemented: S-026 and S-032.

The coverage matrix (`docs/COVERAGE_MATRIX.md`) records these per category.

## 4. Signed vs unsigned evidence

Every check records its signed context, and the reports keep the contexts separate:

- `signed_standard_agent` (11 checks, from S-015, S-016 and S-029): signed activation with
  production-shaped trust material and a single agent.
- `local_unsigned_orchestration` (10 checks, mostly S-017; some S-018): the audited
  `PANASA_ORCHESTRATOR_TEST_ACTIVATION=enabled-incomplete` test path. This is **not** signed
  multi-agent evidence.
- `signed_orchestrator_refusal` (S-018): the signed orchestrator is refused at start-up
  (`signed_activation_orchestrator_not_supported`).
- `signed_orchestrator_positive_blocked_h6` (S-018/S-019): BLOCKED — ARCHITECTURE DEPENDENCY.
- `not_relevant` (78 checks): development composition. It carries the label LOCAL UNSIGNED /
  TEST-PATH EVIDENCE where applicable.

## 5. Problems met and how they were resolved (suite side)

| Problem | Resolution |
|---|---|
| Delegation denials return HTTP 200 with `status: "denied"` | Checks evaluate the body status and reason (`assertion_replayed`, `request_tampered`, `pin_mismatch`), not the HTTP code |
| A raising guardrail returns HTTP 200 with a fixed refusal | Judged by 0 model calls and 0 tool calls plus the fixed text (legacy parity), not the HTTP code |
| fp1 nonces are single-use | A new token is minted per call. An earlier S-022 run that reused a token produced HTTP 401 evidence; it was preserved under `E:\panasa-sectest\raw\p2\runs\` and superseded |
| The Docker engine stopped mid-session | Work paused and the user was asked, because a restart could affect the persistent container. The user restarted the engine. The persistent DB fingerprint is unchanged. |
| Strict mypy on module patching | Patching was made explicit (`patched()` with `getattr`/`setattr`, always reverted) instead of `type: ignore` |

## 6. Boundaries respected

**Not done in P2:**

- production remediation;
- production packaging change;
- refactoring of product code;
- external downloads or external model calls;
- AWS or CI activation;
- persistent database migration or connection beyond the read-only fingerprint;
- credential rotation;
- push or merge.

Confirmed defects are reported to their owners (`P2_REMEDIATION_PROPOSALS.md`), not fixed.

**Tracked status:**

- B1–B5 remain separately tracked.
- B6 and B7 remain closed; no P2 evidence bears on them.
- H-6 remains separately tracked and MVP-mandatory.

Validation evidence is in `P2_VALIDATION.md`.
