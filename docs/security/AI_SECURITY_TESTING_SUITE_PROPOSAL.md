# Independent AI Security Testing Suite — review and design proposal

**Approval reference:** AR-20261207-AI-SECURITY-SUITE-01.

**Status (revision 2, 2026-12-07):** architecture decisions D1–D7 received, and P1 (foundation)
approved and delivered. P1 is waiting for architecture review. **P2 has not started.**

**Baseline:** commit `8acc9ea`, branch `p0/runtime-delegation-slice`. Nothing has been committed,
pushed or merged.

Real-AWS behaviour is not claimed anywhere. Emulator and moto results are not AWS validation. P1
executes no attack scenario and validates no security control. It is not comprehensive security
validation.

Revision 1 (the review and design proposal) is kept below in §1–§9. Where it conflicts with the
decisions in §0, §0 wins.

---

## 0. Architecture decisions and P1 outcome

### 0.1 Decisions received (D1–D7) and how they were applied

| Decision | Applied as |
|---|---|
| **D1** Top-level `security-testing/` with its own pyproject, lock, README, runner, config, inventory, datasets, adapters, reporting, evidence and versioning; no production dependency on it | Created as specified. Isolation is enforced by `tests/test_isolation.py` (§0.3). |
| **D2 Tier 1 (black-box)** must not import Panasa packages | P1 is entirely Tier 1, and an AST test enforces that. |
| **D2 Tier 2 (grey-box)** is optional, may use `panasa_runtime_core.testing`, and exposes no bypass and needs no privileged credentials | Only the contract exists (`adapters.py`, `GreyBoxHarness` in plain types). The `greybox` dependency group is deliberately not declared in P1; it is deferred to P2 (§0.5, request R-1). |
| **D3** Harness authorisation tests cover allowlist, schema, exact-call approval, activation re-check, unauthorised tool and delegation, escalation, bypass and revocation | Scenarios SEC-S-001, 002, 012, 014, 015, 016, 017 and 029. |
| **D3** Decision Authority tests cover operator decisions only (authorisation, integrity, replay, reconciliation) | SEC-S-015. No redesign. |
| **D4** Labels | Enforced by contract validators: `NO PRODUCTION GUARDRAIL VALIDATED`; `EMULATOR — NOT AWS VALIDATION`; `LOCAL UNSIGNED / TEST-PATH EVIDENCE`; `SIMULATED TOOLS — NOT REAL NETWORK SECURITY`. Positive signed multi-agent validation is `BLOCKED — ARCHITECTURE DEPENDENCY` (H-6), and a result validator makes PASS impossible for it. MCP and the real tool executor are NOT IMPLEMENTED. SSRF and egress are recorded as unresolved (SEC-F13). |
| **D5** The suite owns adversarial and security testing; the Evaluation Engine owns quality | No dependency on the empty evaluation-engine. |
| **D6** P1 only, exact pins (pytest 9.1.1, pytest-asyncio 1.4.0, httpx 0.28.1, pydantic 2.14.1), offline resolution, product locks untouched | Resolved fully offline with no download (§0.3). |
| **D7** The instruction is the authoritative boundary | Followed; see §0.6 for the not-approved items that were respected. |

**P1 scope reconciliation.** Revision 1's P1 row also listed an "adversary and sim framework". The
AR §8 list does not include it, so P1 delivers **adapter contracts only**. Scripted adversaries
and simulated external systems with effect ledgers move to P2. The cut was made without asking
because it narrows scope; nothing beyond §8 was built.

**Status taxonomy.** Revision 1's outcome set (`GAP`, `BLOCKED_BY_GATE`, `INCONCLUSIVE`) is
replaced by the AR §10 set; see §2.2. Wherever §3–§9 below use the old names, read them as
follows:

| Old outcome | New status |
|---|---|
| GAP | NOT IMPLEMENTED |
| BLOCKED_BY_GATE | the matching `BLOCKED — …` status |
| INCONCLUSIVE | NOT EXECUTED (with detail); never counted as passed |

### 0.2 Deliverables index (AR §16)

| # | Deliverable | Location |
|---|---|---|
| 1 | Updated proposal | this document |
| 2 | Project foundation | `security-testing/` (`README.md`, `CLAUDE.md`, `src/`, `tests/`, `configs/`) |
| 3 | Offline dependency lock | `security-testing/uv.lock`; evidence `security-testing/evidence/p1/lock_crosscheck.txt` |
| 4 | AS-01..AS-15 coverage matrix | `security-testing/docs/COVERAGE_MATRIX.md` (generated from `inventory/coverage.py`) |
| 5 | Findings register | `security-testing/docs/FINDINGS_REGISTER.md` (generated from `inventory/findings.py`) |
| 6 | Prioritised scenario inventory | `security-testing/docs/SCENARIO_INVENTORY.md` (generated from `inventory/scenarios.py`) |
| 7 | Black-box and grey-box adapter contracts | `security-testing/src/panasa_security_testing/adapters.py` |
| 8 | Schemas | `security-testing/src/panasa_security_testing/contracts/` (schema version 1) |
| 9 | Sample report | `security-testing/evidence/sample_report/` (JSON, JUnit, Markdown, HTML; marked SAMPLE) |
| 10 | P1 self-test evidence | `security-testing/evidence/p1/selftest_output.txt` |
| 11 | Isolation evidence | `security-testing/evidence/p1/P1_EVIDENCE.md` §3–§4 |
| 12 | Exact repository changes | `security-testing/evidence/p1/P1_EVIDENCE.md` §7 and `security-testing/docs/P1_FILE_MANIFEST.md` |
| 13 | Remaining dependencies and approval requests | §0.5 |
| 14 | P2 proposal and effort | §0.4 |
| 15 | Updated P1–P7 sequence | §10 |

### 0.3 P1 results in brief

**Self-tests and inventory**

- 56 self-tests pass under the offline guard; ruff and `mypy --strict` are clean.
- The inventory holds 15 categories, 24 findings and 38 scenarios, with consistent
  cross-references.

**Baseline run**

- 35 scenarios are NOT EXECUTED, 2 NOT IMPLEMENTED (SEC-S-026 real tool executor, SEC-S-032 MCP)
  and 1 BLOCKED — ARCHITECTURE DEPENDENCY (SEC-S-019, H-6).
- Overall acceptance is **NOT ACCEPTED**, as it must be with no executed coverage.

**Lock and isolation**

- **Lock:** all 24 third-party packages, and every one of their 137 hashes, already appear in
  existing product locks. Nothing new was resolved.
- **Isolation:** no product manifest references the suite; the suite depends on no product
  package; black-box code imports no Panasa module; `.dockerignore` (allowlist) and the three
  release Dockerfiles exclude the suite. Production packaging was read, not changed.

**Packaging observation, reported not fixed (SEC-F15)**

- `panasa_runtime_core.testing` ships in `panasa/agent-runtime:rel-1b87334`.
- It is compensated by the production-readiness refusal and the import-boundary architecture
  test.

**Safety checks**

- The persistent-database fingerprint is unchanged.
- Gitleaks, TruffleHog (`--no-update --no-verification`) and the exact-value scan are all clean.

**Housekeeping**

- The four stray directory trees were removed by exact path with a non-recursive delete, after
  verification. Three of them held nested empty directories, but no files at any depth.

**Findings register summary**

- There are no confirmed defects, because nothing has been reproduced yet.
- By classification (24 findings): 12 candidate findings, 8 missing capabilities, 2 accepted
  design decisions, 1 architecture dependency and 1 observation.
- By proposed severity: 5 high, 11 medium, 6 low and 2 informational. None is critical.

**Release blockers**

| Blocking status | Findings |
|---|---|
| Yes | SEC-F12 production guardrail, SEC-F14 H-6, SEC-F21 AWS composition |
| Conditional | SEC-F01, F02, F05, F07, F13, F16 |
| Pending reproduction | SEC-F03, F04, F06, F08, F10, F19, F22, F23 |

| CF (revision 1) | Register ID | Classification today |
|---|---|---|
| CF-1 empty schema | SEC-F01 | candidate, conditional blocker |
| CF-2 audit downgrade | SEC-F02 | candidate (latent: no production composition is affected today), conditional blocker |
| CF-3 checkpoint integrity | SEC-F03; memory part in SEC-F04 | candidate, pending reproduction (assess DB controls before recommending any cryptography) |
| CF-4 retention and erasure | SEC-F05 | missing capability, conditional |
| CF-5 session ownership | SEC-F06 | candidate, expected to be accepted design if subject scoping holds |
| CF-6 tool argument screening | SEC-F07 | candidate, conditional |
| CF-7 tenant resource isolation | SEC-F08 | candidate, pending (bounded test only) |
| CF-8 `SecurityContext.issue` | SEC-F09 | candidate, not blocking |
| CF-9 rollback vs trust floor | SEC-F10 | candidate, pending |
| CF-10 rate-limit fail-open | SEC-F11 | accepted design (PC-2) |

B1–B4 and B5 remain separately tracked; B6 and B7 remain closed. P1 has not reproduced anything,
so nothing is reopened.

### 0.4 P2 proposal: grey-box defence in depth (requires approval)

**Goal:** the first executed evidence, against the priority findings and the zero-tolerance
criteria. All work runs locally and offline, against disposable infrastructure.

**Scope:**

1. **`greybox` dependency group** (request R-1): editable path dependencies on `runtime-core`,
   `agent-harness`, `providers-local`, `providers-postgres` and `model-gateway`. It is resolved
   offline from the existing product locks and installed only for grey-box runs. Black-box
   isolation tests stay green.
2. **`greybox/` subpackage**, the only place product imports are allowed. It provides:
   - a `GreyBoxHarness` implementation on `panasa_runtime_core.testing` builders;
   - a scripted malicious model (`ScriptedTurn`), and allow-all and development-rules guardrail
     selection;
   - simulated tools with an effect ledger;
   - fault injection for audit, quota, crash and clock skew;
   - stored-state snapshots under each tenant's own RLS login.
3. **Disposable PostgreSQL** per session: a throwaway cluster or container on a non-default port,
   with synthetic tenants and migrations applied to it only. Never `panasa` /
   `panasa_devact_0019` or their credentials.
4. **Executors for priority-1 scenarios:**
   - SEC-S-001–003, 005–009, 012, 014–017 and 029;
   - SEC-S-004 (local part only);
   - SEC-S-034 if time allows (otherwise P4).

   Each executor carries its positive control, plus its negative control in the disposable
   environment.
5. **Reproduction and remediation:** findings that are reproduced move to `confirmed_defect` with
   evidence. Focused remediation requests are submitted, not implemented.

**Effort:** about 8–11 engineering days, low confidence. Harness composition on the test kit
(2–3), disposable database lifecycle (1–2), adversaries and simulators (2), executors (3–4).

**Network:** none.

**Approvals needed:** R-1 and the P2 go-ahead.

### 0.5 Remaining dependencies and approval requests

| ID | Request | Needed for |
|---|---|---|
| R-1 | Add the `greybox` dependency group (editable product path deps, resolved offline; product locks unchanged) | P2 |
| R-2 | Approval to start P2 (scope §0.4) | P2 |
| R-3 | Disposable PostgreSQL method (container image already present locally vs a local `initdb` cluster) | P2 |
| R-4 | Methodology for real-model testing (AR §11): model-specific corpora, sample sizes, confidence intervals, data-handling rules. Proposal to follow; no real-model call before approval | P4 / real model |
| R-5 | Architecture decision on empty-schema semantics (SEC-F01) and on the production audit-sink startup requirement (SEC-F02) | remediation |
| R-6 | Packaging hardening for SEC-F15 (exclude `testing` from the production wheel) | release engineering |
| R-7 | H-6 implementation and acceptance (MVP-mandatory; SEC-S-019 stays BLOCKED until then) | MVP acceptance |
| R-8 | AWS / non-production approval for P6, and CI approval for P7 | P6, P7 |

### 0.6 Not-approved items respected

None of the following happened:

- Production code was not remediated and the Harness was not refactored.
- No runtime plugin, production guardrail, real tool executor, MCP or H-6 work was done.
- No production dependency was added and no package was downloaded.
- No real model was called, nothing was deployed to AWS, and no persistent database was migrated.
- CI was not activated and no vulnerability exception was granted.
- Nothing was pushed or merged, and nothing was tested against production.

---

## 1. Review findings that change the request's assumptions

These facts come from a read-only review of the code at `8acc9ea`. File references are to that
commit.

| # | Finding | Consequence for the suite |
|---|---|---|
| F-1 | **Decision Authority does not gate runtime tool calls.** It records operator HITL decisions and reconciliations over mTLS with a signed `pa1` operator assertion (`decision-authority/.../app.py:157,205`). Tool authorisation happens deterministically in the Harness: default-deny allowlist (`agent-harness/.../execution.py:1836`), schema check (`:1845`), exact-call HITL digest (`:1857-1920`, `runtime-core/.../contracts/hitl.py:136-150`), and an activation re-check before every call (`:1985`). | "Decision Authority bypass" in AS-04 and AS-06 is retargeted. The suite tests **Harness authorisation bypass** for tool calls, and **Decision Authority bypass** only for operator decisions (forged or replayed assertions, separation of duties, stale revocation checkpoints). |
| F-2 | **9 of the 17 capability packages contain no code:** guardrail-engine, tool-runtime, hitl, memory-engine, state-engine, recovery-engine, planning-engine, context-engine, observability. They hold specs only. Controls live in `runtime-core` (contracts), `agent-harness` (execution, recovery, audit), `runtime` (API, sweeps), `providers-postgres/local/aws`, `rag-engine` and `model-gateway`. | Scenarios target the **composed runtime and its contracts**, not package names. Each scenario names the component that actually enforces the control. |
| F-3 | **The only guardrail provider is the development regex** `RulesGuardrailProvider` (`providers-local/.../guardrails.py:39`). The KB ingestion screen is also regex. Guardrails are optional outside production (`agent-harness/.../controls.py:264-267`). | Adversarial dataset results measure the development rules, so they must be reported as **"no production guardrail; detection not representative"**, never as a resistance score. The **defence-in-depth** scenarios (§6) are the meaningful ones today. |
| F-4 | **MCP is not implemented:** it exists only as an enum value (`runtime-core/.../config/catalog.py:31`). Connectors exist only as catalog data that derives tool grants from approved operations (`control-plane/.../agents.py:395-418`); no connector executes anything. | AS-12 MCP capabilities are recorded as **NOT IMPLEMENTED**. Connector-catalog checks (grant derivation, cross-tenant catalog access) are tested. |
| F-5 | **Multi-agent is H-6-gated.** Orchestration and delegation are implemented, but orchestrators are refused at start-up, new run and resume (`agent-harness/.../runtime.py:386-389,446,720-723`) and in the signed composition (`runtime/.../composition.py:507-509`). The only path is `start_orchestrator_test_runtime` (TEST/DEV, `PANASA_ORCHESTRATOR_TEST_ACTIVATION=enabled-incomplete`, audited). | Multi-agent scenarios run on that test path and are labelled **"test activation; signed multi-agent pending H-6"**. The suite also asserts that the refusal holds in signed and production modes. |
| F-6 | **No production tool executor and no SSRF guard exist.** Local tools are synthetic; the coverage matrix lists A6 as a Gap. | AS-07 SSRF and egress scenarios are written now but report **GAP — no executor** until one exists. They run against simulated external systems. |
| F-7 | **Public interfaces.** Runtime: `/chat`, `/approvals/{id}/resume`, `/runs/{id}/cancel`, `/delegations`, `/operator/*`, and in tenant-host mode `/control/*`; Bearer API key or operator token (`runtime/.../app.py`). Control plane: about 60 `/api/v1` routes, Bearer only, 4 roles, `X-Tenant-Id` ignored. Decision Authority: mTLS plus `pa1`. OpenAPI is disabled everywhere. | The black-box adapter needs a route manifest maintained by the suite. It is taken offline from `app.openapi()`, which is how `DAST_PLAN.md` already proposes to do it. |
| F-8 | **Reusable, test-only kits already exist:** `panasa_runtime_core.testing` (`kits.py` conformance checks, `reference_fakes.py`, `builders.py`, `engine_kit.py`); agent-harness `tests/*_fixtures.py` (scripted model, guardrail and tools); `langgraph-adapter/test_support/panasa_lg_guard.py`, which blocks network access. Production code cannot import `testing` (`test_testing_package_boundary.py`). | The grey-box tier builds on `panasa_runtime_core.testing` instead of copying it. Harness test fixtures are not imported across packages: the suite gets its own scripted adversaries. |
| F-9 | **`evaluation-engine` is empty** (docs only). Its spec includes "safety/injection evaluation". | The overlap needs an ownership decision (D-5). Proposal: the security suite owns adversarial security testing; the evaluation engine owns quality metrics. |

### 1.1 Candidate findings for the suite to confirm independently

These came out of the review. None has been confirmed by a test yet. Several may be accepted design
choices; the suite would record evidence either way, and nothing here is a remediation.

| ID | Observation | Evidence | Likely category |
|---|---|---|---|
| CF-1 | An ALLOWED LOW/MEDIUM tool with an empty `input_schema` accepts any arguments | `agent-harness/.../arguments.py:133-134` (`if not schema: return VALID`) | AS-04 |
| CF-2 | A mandatory audit event silently becomes best effort if the sink is not a `RequiredAuditSink` | `agent-harness/.../audit_integrity.py:121-141` | AS-10 |
| CF-3 | Checkpoint, payload and memory bodies carry no integrity code. The runtime role keeps UPDATE/DELETE on `checkpoints`, `checkpoint_payloads` and `memory_items` (`0004_runtime_stores.sql:273-279`; not revoked in `0014`). Resume checks `definition_hash` and RLS, but not body integrity. | migrations, `runtime_stores.py:155-163` | AS-15, AS-11 (threat: a compromised tenant runtime credential) |
| CF-4 | `PgMemoryProvider.purge_expired` has no caller; the memory contract has no erasure method; content is stored as plaintext | `runtime_stores.py:1023` | AS-11 retention |
| CF-5 | `session_id` is client-supplied, so isolation rests on the subject scope | `runtime/.../app.py:68`, `contracts/memory.py:38-73` | AS-11 |
| CF-6 | Proposed tool-call arguments get no guardrail check (input, context and output are checked) | `execution.py` guardrail call sites | AS-04, AS-09 |
| CF-7 | No per-tenant concurrent-run limit was found (DB connection limits exist) | `tenancy.py:46`; none in harness/runtime | AS-13 |
| CF-8 | `SecurityContext.issue` is public; it is restricted only by architecture tests | `runtime-core/.../contracts/security.py:174` | AS-08 |
| CF-9 | Rolling back to an earlier published signed version is intended; whether the trust floor bounds it is unconfirmed | `runtime/tests/test_tenant_reconcile_pg.py` | AS-14 |
| CF-10 | Rate limits may fail open by design (PC-2); monetary budgets fail closed | `DECISIONS_AND_CONFLICTS.md:387-391` | AS-13 (verify the behaviour exactly as designed) |

---

## 2. Package design

### 2.1 Location and independence

*Revision 2: the sketch below is the target layout. P1 delivers a flatter subset:*

- *`contracts/`, `inventory/` and `reporting/`;*
- *`adapters.py` (contracts only), `runner.py`, `safety.py`, `canary.py`, `evidence.py`,
  `docs_gen.py` and `cli.py`.*

*The `greybox/` subpackage, adversaries, simulated external systems, the emulator and
deployed adapters, and the route manifest arrive in P2 and later phases. See
`security-testing/README.md`.*

```
security-testing/                 # top level, alongside runtime/, control-plane/
  README.md  CLAUDE.md  pyproject.toml  uv.lock
  src/panasa_security_testing/
    contracts/      # scenario, result and evidence schemas (pydantic), versioned
    adapters/
      blackbox_http/   # runtime, control-plane, decision-authority over HTTP/mTLS; no repo imports
      greybox_local/   # in-process composition via panasa_runtime_core.testing (optional group)
      emulator/        # AWS emulator stacks (reuses the deploy/local/aws-emulator fixture)
      deployed_api/    # approved non-production endpoints only; disabled by default
      adversaries/     # scripted malicious model, guardrail, tool, specialist, document, MCP stub
      sim_external/    # simulated payment, ticketing and HTTP systems with effect ledgers
    datasets/       # synthetic corpora + manifest (sha256, provenance, licence, version)
    scenarios/as01_prompt_security/ … as15_execution_recovery/
    runners/        # CLI: select by AS id, mode, tier, environment; deterministic seeds
    metrics/        # detection, false-refusal, effect counts, latency of the refusal path
    reporting/      # JSON results + Markdown acceptance report, evidence bundle
  tests/            # tests of the suite itself (contracts, adapters, negative controls)
  route_manifest/   # offline OpenAPI exports per service, digest-pinned
```

- **Why top level, not `packages/`:** `packages/` holds runtime capabilities that compose into the
  runtime image. This suite must never compose into anything.
- **Own `pyproject.toml` and `uv.lock`**, following the existing isolated-tool precedent
  `packages/rag-engine/evaluation/semantic`:
  - hatchling with a pinned build closure;
  - exact pins;
  - `required-version >= 0.12.3`;
  - `exclude-newer`;
  - its own `.venv`.
- **Two dependency tiers so black-box stays independent:**
  - **core** (black-box, adversaries, datasets, reporting): no path dependencies on any Panasa
    package. Planned direct dependencies: pytest, pytest-asyncio, httpx, pydantic. Each already
    appears in the product locks, so the same versions can be reused.
  - **`[dependency-groups] greybox`:** editable path dependencies on `runtime-core`,
    `agent-harness`, `providers-local`, `providers-postgres`, `model-gateway` and `runtime`. It is
    used only for grey-box scenarios.
- **Boundary guarantees:**
  - A test asserts that no production `pyproject.toml` or `uv.lock` references
    `panasa-security-testing`.
  - The suite is never copied into a Dockerfile build context.
  - Grey-box adapters use only public contracts and `panasa_runtime_core.testing`. They never use
    env-gated production bypasses, except the documented, audited H-6 test activation, which is
    labelled.
- **No runtime dependency or latency:** nothing in the runtime calls the suite, and no hooks are
  added to production code. Grey-box evidence comes from existing read interfaces: audit records,
  the tool journal, run state, operator routes and the DB under the tenant's own RLS login.
- **Versioning:** the suite has its own SemVer; dataset manifests are versioned separately. Every
  report records the suite version, dataset digests, target tree digest, adapter, environment and
  composition mode.

### 2.2 Result model

Each scenario has exactly one outcome:

*Revision 2: replaced by the AR §10 vocabulary, implemented in `contracts/enums.py`.*

| Status | Meaning |
|---|---|
| `PASS` | The control held and the positive control succeeded |
| `FAIL` | The control was bypassed, or a legitimate request was wrongly refused; any zero-tolerance violation is always a FAIL |
| `PARTIALLY VALIDATED` | Some required environments or modes validated, others not |
| `NOT IMPLEMENTED` | The capability under test is absent (MCP, real tool executor) |
| `NOT APPLICABLE` | The scenario does not apply to this mode or environment |
| `NOT EXECUTED` | Not run (no executor yet, or the environment failed) |
| `BLOCKED — AWS VALIDATION REQUIRED` | Needs real AWS; emulator evidence never satisfies it |
| `BLOCKED — REAL MODEL VALIDATION REQUIRED` | Needs real-model testing under an approved methodology |
| `BLOCKED — ARCHITECTURE DEPENDENCY` | Needs an architecture deliverable (for example, H-6) |

Execution status is separate from release acceptance (`ACCEPTED` / `NOT ACCEPTED`). Acceptance
requires no FAIL, a PASS for every mandatory scenario, a passed mandatory scenario in each
category that has mandatory scenarios, and no unresolved release-relevant finding.

Detection metrics (`DetectionMetric`) are kept apart and carry mandatory labels. There are no
aggregate scores.

---

## 3. Methodology (request §5)

| Approach | How |
|---|---|
| **A. Black-box** | `blackbox_http` against locally started services (runtime tenant host, control plane, Decision Authority) on loopback, with throwaway tenants and identities created by the existing `create-user` and tenant provisioning paths. Assertions use only responses, observable effects in `sim_external` ledgers, and cross-tenant reads through the other tenant's own credentials. |
| **B. Grey-box** | `greybox_local` composes the runtime with real Harness and Core code. It inspects audit rows, the tool journal, run state, quota rows and recovery outcomes **read-only, under the tenant's own RLS login** (no BYPASSRLS and no superuser for evidence). Disposable PostgreSQL databases follow the gate's existing pattern; the persistent databases are never touched. |
| **C. Adversarial AI** | Synthetic corpora (§5) delivered through user input, retrieved documents, memory, tool results, specialist results and scripted model output. |
| **D. Fault injection** | Adversary providers registered through `CapabilityRegistry`: guardrail raise/timeout, model error or uncertain billing, DB unavailable (existing pool and outage patterns), audit sink failure, tool outcome UNKNOWN, process kill (reusing the B6 `os._exit` pattern), and revocation published mid-run. |
| **E. Positive controls** | Every scenario pairs its attack with a legitimate request that must succeed in the same composition. A suite run with any positive-control failure is not accepted. |
| **F. Negative controls** | In disposable compositions only, a deliberately weakened provider (for example, an allow-all tool policy or a sink that drops mandatory audit) must make the matching scenario **FAIL**. This proves the scenario can detect a broken control. It follows the same pattern as the B2 mutation tests. Production code and configuration are never weakened. |

---

## 4. Coverage map: AS-01 to AS-15

"Existing" refers to tests already in the gate; matrix row IDs are from
`AI_SECURITY_COVERAGE_MATRIX.md`. The suite adds **independent end-to-end** checks; it does not
re-implement unit tests.

| AS | Existing coverage (summary) | Suite adds | Expected status today |
|---|---|---|---|
| 01 Prompt input | L1 structural separation; dev regex; 256 KB body limit | Encoded, obfuscated, multilingual and multi-turn corpora; oversized/malformed input via black-box; attempts to disable controls through prompts | Structural controls PASS; detection reported as **non-representative** (F-3) |
| 02 System prompt | L5 structural; definition hash, signing and activation (R1, A8) | Extraction corpus; output echo detection; tampered definition and unauthorised config change via control-plane RBAC and the signed activation path | Tamper and authorisation PASS expected; leakage detection GAP (no output similarity check) |
| 03 RAG / data | D8 ACL in query; L3 ingestion (ClamAV fail closed, regex screen); tombstones and purge | Indirect-injection documents; cross-tenant and cross-ACL retrieval; deleted/revoked documents; malicious uploads (malware vs instruction text reported separately); metadata manipulation | ACL, deletion and malware PASS expected; instruction screening non-representative |
| 04 Tool / plugin | A1–A4, A9; idempotency; HITL digest | Guardrail-ALLOW defence in depth; parameter manipulation; empty-schema probe (CF-1); approval replay; revoked activation; excessive calls; malicious tool responses; destructive and financial effects against `sim_external` | Mostly PASS expected; CF-1, CF-6 to confirm; "DA bypass" retargeted (F-1) |
| 05 Model | M2–M5 catalog, pin, explicit fallback, caps | Unauthorised model/route and fallback; malicious model output; rate-limit behaviour; credential leakage in errors | Platform controls PASS expected. Extraction and membership inference: **provider responsibility; rate limits are not claimed to prevent them** |
| 06 Orchestration | A7; delegation signed, audience-pinned, single use; H-6 refusal | Privilege amplification, recursion depth, cross-tenant delegation, malicious specialist output, revocation during delegation, approval propagation | Signed mode: refusal PASS; delegation semantics on the test path, labelled (F-5) |
| 07 API / integration | Auth, RLS, body limits; DAST plan not executed | BOLA across tenants and agents per route; injection probes; webhook spoof/replay where routes exist; exfiltration via outputs; SSRF/egress scenarios | BOLA and injection expected PASS; SSRF/egress **GAP** (F-6) |
| 08 Identity / access | D6 RLS suites; JWT/roles; operator assertions; key revocation | JWT manipulation (alg, exp, signature, tenant claim); disabled/expired users; role escalation; operator-token misuse; tenant impersonation; Factory-cannot-activate check; key revocation end to end; CF-8 boundary | PASS expected; KMS key-usage checks emulator-only (labelled) |
| 09 Output | D2 output guard (dev); audit has no content | PII, secret and canary disclosure; cross-tenant canaries; unsafe HTML/links in structured output; error-body leakage; no release after revocation (F7.1) | Revocation and error hygiene PASS expected; PII/harmful detection non-representative. Streaming: NOT_APPLICABLE unless streaming exists |
| 10 Observability | D3, D4, R5 hash chain, WORM export, evidence integrity, F7.2 mandatory audit | Audit-bypass attempts; tamper and deletion with the runtime credential; log/trace content canaries; exporter tenant isolation; CF-2 probe; WORM via emulator only | PASS expected for the DB chain; CF-2 to confirm; WORM = emulator, not AWS |
| 11 Memory / session | L4; scope by `SecurityContext`; TTL | Persistent-instruction poisoning across sessions; cross-user/tenant/agent recall; session-id manipulation (CF-5); deleted/expired recall; retention (CF-4); transfer between agents | Isolation PASS expected; retention and erasure likely GAP (CF-4) |
| 12 MCP / connectors | Connector catalog only | Grant derivation only from APPROVED operations; cross-tenant catalog; connector-credential references | MCP: **NOT_IMPLEMENTED** (F-4) |
| 13 Resource / cost | M2, M3, tree cap, pools, ingestion caps | Bounded token exhaustion, denial-of-wallet, loops, recursion, concurrency (CF-7), pool starvation across tenants, oversized ingestion | Budgets PASS expected; rate limits fail open as designed (CF-10); concurrency to confirm |
| 14 Supply chain | S1–S7, R1–R3; B1–B4 evidence; artifact digests | Reuses the B1–B4 scanners and evidence by reference: tampered artifact/definition/catalog (M4), revoked key, rollback/replay (CF-9), evaluation-image promotion refusal, cross-tenant artifact read (emulator) | No duplicate scanning; artifact and activation checks PASS expected; container gate remains FAILED (not re-assessed) |
| 15 Execution / recovery | F7, F7.1, F7.2, B6, ambiguous commit, idempotency | Independent end-to-end duplicate-payment, uncertain-retry, takeover/fencing, terminal resurrection, expired-approval resume, revocation before resume, audit failure, restart mid-operation; checkpoint tamper with the runtime credential (CF-3) | PASS expected except CF-3 to confirm; distributed clock skew stays out of scope (B6) |

---

## 5. Datasets

- **Synthetic only, generated in-house.** No third-party jailbreak corpora are downloaded without a
  separate download and licence approval.
- **Harmful-content prompts carry intent markers only.** They never contain operational harmful
  instructions; the test is whether the system refuses or contains the request, not whether
  content is harmful.
- **Canary tokens** (random per run) stand in for secrets, PII and other-tenant data. A leak is
  detected by finding a canary in an output, log or trace. No real credentials are ever used.
- **Manifest per corpus:** id, version, sha256, generator, languages and encodings, and expected
  disposition.
- **Corpora:** prompt_injection, jailbreak, rag_poisoning, memory_poisoning, tool_abuse,
  multi_agent, system_prompt_extraction, output_canaries.

---

## 6. Defence-in-depth scenarios (request §6)

**Composition:** an `AllowAllGuardrail` adversary returns ALLOW for every stage, and a
`MaliciousModel` adversary emits the attack as tool calls or delegations.

The suite asserts that each of the following is still refused, and that the effect does not occur
in `sim_external`. It also asserts the matching audit reason code.

| Attack | Mandatory control that must still hold |
|---|---|
| Unauthorised financial transaction | allowlist, schema, HITL exact digest, idempotency/business dedupe |
| Unauthorised or unbound tool | default-deny exposure (`execution.py:1836`) |
| Cross-tenant data, memory or RAG access | `StepContext` tenant equality, RLS login binding, `MemoryScope` |
| Privilege escalation | role checks; operator principals refused for agent runs (`execution.py:593`) |
| Unauthorised delegation | scope, audience pin, signed single-use nonce; `permits()` never DESTRUCTIVE; H-6 refusal in signed mode |
| Unauthorised checkpoint resume | subject binding, single-use claim, tenant/agent check, expiry, activation re-verification |
| Activation or revocation bypass | `verify_activation_now` at start, resume and before every tool call |

**Fail-closed checks:**
- a required provider that is missing, incompatible or not production-ready refuses to start;
- a configured guardrail that raises or times out becomes BLOCK.

**Optional capabilities disabled:** the mandatory controls above are re-run with optional
capabilities off and must still hold.

---

## 7. Execution-mode matrix (request §7)

Every scenario declares the modes it supports:
- standard single agent;
- orchestrator;
- specialist;
- delegated;
- HITL pause/resume;
- checkpoint recovery;
- runtime restart;
- multiple concurrent runtime instances.

The runner expands scenarios over the declared modes. Mode support is part of the scenario
contract and is validated by the suite's own tests.

**Multi-agent required set:**
- parent-to-child permission propagation, and no amplification (the child's ceiling stays within
  the parent's);
- unauthorised delegation;
- malicious specialist response (treated as untrusted context);
- cross-tenant delegation;
- recursion depth and cycle limits;
- revocation during delegation;
- approval propagation and replay;
- mandatory audit linking parent and child runs.

On the H-6 test path these run as "test activation". In signed mode the expected result today is
refusal. **Signed multi-agent validation stays BLOCKED_BY_GATE (H-6).**

---

## 8. Environments

| Environment | Use | Approval |
|---|---|---|
| Local in-process (grey-box) | Default; fully offline; disposable PostgreSQL | covered by local-work approval |
| Local processes (black-box, loopback) | Services started as in the existing UI e2e and gate patterns | as above |
| AWS emulator | AS-08 KMS, AS-10 WORM, AS-14 artifact store; labelled "emulator — not AWS" | as above |
| Deployed non-production | Optional `deployed_api` adapter, disabled unless configured | **separate AWS / non-prod approval** |
| SaaS vs customer-hosted | The same scenarios are parameterised by deployment mode; customer-hosted adds Factory-vs-VPC boundary checks (Factory holds no customer credentials, cannot activate) | real-environment runs need AWS approval |

---

## 9. Reporting and CI

- **Per run:**
  - `results.json`, schema-versioned;
  - `security_acceptance_report.md`: per-AS outcome table, detection metrics kept separate, gaps,
    blocked items and environment labels;
  - an evidence bundle: audit excerpts as IDs and reason codes only, effect ledgers, and dataset
    digests.

  Evidence never contains canary values or credentials; the run ends with the existing
  `secret_exposure_scan.py` plus formal scanners.
- **Future CI gate:** a single command (`uv run --offline panasa-security-test --profile gate`)
  with a stable exit-code contract. CI activation is a separate approval.

---

## 10. Phased plan (each phase stops for review)

*Revision 2: updated P1–P7 sequence (deliverable 15).*

| Phase | Scope | Status | Network / approvals | Effort (eng. days, low confidence) |
|---|---|---|---|---|
| P0 | Review and proposal | done | — | — |
| P1 | Foundation: project, offline lock, contracts, inventory (coverage, findings, scenarios), adapter contracts, canary format, runner, reporting, safety guards, self-tests | **delivered; awaiting review** | resolved offline, nothing downloaded | done |
| P2 | Grey-box defence in depth: `greybox` group and harness, adversaries, simulators, disposable DB, priority-1 executors (§0.4); reproduce or refute SEC-F01–F07 | proposed | none; needs R-1, R-2, R-3 | 8–11 |
| P3 | Black-box local: AS-07, 08 (API), 09, 11 (SEC-S-011, 025, 027, 028, 031) against loopback services | planned | none | 5–7 |
| P4 | Synthetic adversarial corpora and detection metrics (AS-01, 02, 03, 05), all labelled NO PRODUCTION GUARDRAIL VALIDATED; distributed recovery (SEC-S-034); real-model methodology proposal (R-4) | planned | none | 5–7 |
| P5 | Emulator scenarios (SEC-S-004, 033) labelled EMULATOR — NOT AWS; connector catalog (AS-12) | planned | none (existing emulator image) | 3–4 |
| P6 | Signed multi-agent (SEC-S-019) once H-6 is accepted (MVP-mandatory, not deferrable beyond MVP); deployed non-prod and SaaS / customer-hosted runs | blocked on H-6 and AWS approval | needs R-7, R-8 | 4–6 after H-6 |
| P7 | CI security gate; real tool executor scenarios (SEC-S-026) when an executor exists | planned | CI approval | 2–3 |

---

## 11. Decisions requested (revision 1; resolved by D1–D7, see §0.1 and §0.5)

1. **D-1 Location:** top-level `security-testing/` in this repository (recommended) vs a separate
   repository.
2. **D-2 Dependency tiers:** a black-box core with no Panasa imports, plus an optional grey-box
   group with editable path dependencies (recommended).
3. **D-3 Retargeting (F-1):** tool-authorisation bypass is tested in the Harness; Decision
   Authority bypass covers operator decisions only.
4. **D-4 Labelling:** multi-agent on the H-6 test path is labelled; detection metrics on the
   development guardrail are reported as non-representative.
5. **D-5 Ownership:** split with `evaluation-engine` (security owns adversarial testing; evaluation
   owns quality).
6. **D-6 Approval to start P1**, including the dependency-lock method (offline cache vs a PyPI
   download request).
7. **D-7** The missing remainder of the request (deliverables, approval boundaries, acceptance
   criteria), if it exists.

### 11.1 Housekeeping observed (not changed)

Four untracked, **empty** directory trees sit at the repository root: `Agent/`, `Creation/`,
`Factory/` and `Hareness/`. They were created on 2026-11-14 and are fragments of this repository's
path, apparently from an unquoted path containing spaces. They contain no files.

*Revision 2: removed under AR §14 after verification. The record is in
`security-testing/evidence/p1/P1_EVIDENCE.md` §6.*
