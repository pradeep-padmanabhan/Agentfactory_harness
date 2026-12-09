# P2 Architecture Acceptance Record and P2-R Security Remediation Plan

| Item | Value |
|---|---|
| Approval | AR-20261208-AI-SECURITY-P2-REVIEW-01 |
| Scope of this document | Read-only evidence review, root-cause analysis and remediation planning. **No production code, schema, privilege, lock, Dockerfile or runtime-architecture change has been made.** P3 not started. |
| Companion designs | `P2R1_SEC-F25_APPROVAL_AUTHORITY_DESIGN.md`, `P2R1_SEC-F02_MANDATORY_AUDIT_DESIGN.md`, `P2R1_SEC-F01_SCHEMA_SEMANTICS.md`, `P2R1_SEC-F03_CHECKPOINT_INTEGRITY.md`, `P2R3_SEC-F15_PACKAGING_DEPENDENCY_CORRECTION.md` |

---

## 1. P2 acceptance record

**P2 is accepted as a completed independent security-testing milestone.**

| Item | Value |
|---|---|
| P1 commit | `28d6f90` |
| P2 commit | `0fe9342` (security-testing only; product trees identical to `28d6f90`) |
| Grey-box executors | 27 (26 test functions; `test_tools.py:388` is parametrised over unsigned and signed activation) |
| Security checks | 101 |
| Suite self-tests | 61 passing, in both the black-box and grey-box environments |
| Registered scenarios | 38 |
| Violated zero-tolerance criteria | 5 (Z-01, Z-02, Z-04, Z-09, Z-10) |

**Overall platform security acceptance: NOT ACCEPTED.** Completing the P2 testing milestone is **not** platform security acceptance.

### 1.1 Reconciliation of executors, checks and scenarios

| Measure | Value | Basis |
|---|---|---|
| Scenarios with recorded checks | 25 | `evidence/p2/greybox_checks.jsonl` (101 rows) |
| Scenario outcomes from executions | 25 | 12 PASS, 7 FAIL, 6 PARTIALLY VALIDATED |
| S-019 | BLOCKED (H-6) | Inventory status, not executed. Its precondition is shown by the S-018 check `signed_multi_agent_positive_execution`, which records the BLOCKED scope gap. |
| Not executed | 10 | S-013, 020, 021, 024, 033–038 (later phases) |
| Not implemented | 2 | S-026 (MCP), S-032 |
| **Total** | **38** | 25 + 1 + 10 + 2 |
| pytest | 27 passed | `evidence/p2/greybox_pytest.log`. Executor validity only; the security outcome is in the checks. |

Checks per executed scenario (101 in total):

- 9 checks: S-005
- 8 checks: S-015
- 7 checks: S-017
- 5 checks: S-008, S-018
- 4 checks: S-001, 002, 004, 007, 011, 012, 016, 022, 023, 025, 029
- 3 checks: S-003, 006, 009, 010, 028
- 2 checks: S-014, 027, 030, 031

**Evidence preservation.** All P2 evidence, including the failed checks and the archived failed or superseded runs under `E:\panasa-sectest\raw\p2\runs\`, is preserved unchanged at `0fe9342`.

### 1.2 Corrections identified by this review (to apply to the findings register in the next suite update)

1. **SEC-F25 / P2 reproduction text.** "The global contract (migration 0019) is a draft awaiting approval" is out of date. 0019 is **bundled and gated** (checksum-pinned). It is activated only explicitly, and is approved for one isolated persistent development database (`D16C_DB_0019_ACTIVATION_REPORT.md`; decision of 2026-11-08). Its file header is historical text. The finding, its severity and its release-blocking status are unchanged.
2. **SEC-F15.** The defect is structural: the runtime has no composition path that avoids the development `providers-local` package, which loads the test kit on every start. The test kit also ships in the control-plane and decision-authority images. Severity stays LOW / CONDITIONAL, because no production configuration can start today (`P2R3_SEC-F15_PACKAGING_DEPENDENCY_CORRECTION.md`).
3. **SEC-F02 — new sub-gap G6 (code reading, untested).** Mandatory-audit incompleteness is checked only at response release, not before a later side effect in the same request (`P2R1_SEC-F02_MANDATORY_AUDIT_DESIGN.md` §3). A new independent test is required.

---

## 2. Confirmed findings and severity assessment

| Finding | Classification (register) | Severity | Release-blocking | Review assessment |
|---|---|---|---|---|
| SEC-F25 runtime self-approval (`runtime_recorded`) | architecture_dependency | HIGH | **YES** | Confirmed. The bypass is the direct DB write plus a resume that trusts the row; the API path held. |
| SEC-F02 mandatory audit downgrade | confirmed_defect | HIGH | CONDITIONAL → **treat as blocking** (§5 of the AR) | Confirmed, plus G6 |
| SEC-F01 empty schema | confirmed_defect | MEDIUM | CONDITIONAL | Confirmed. No recorded decision defines empty-schema semantics. |
| SEC-F03 checkpoint integrity | confirmed_defect | MEDIUM | CONDITIONAL | Confirmed for the tenant-DB-identity attacker (T3). T1, T2, T4 and T5 held. A compromised runtime is assigned to independent controls. |
| SEC-F04 memory integrity | confirmed_defect | MEDIUM | CONDITIONAL | Unchanged |
| SEC-F26 `auth.failed` not emitted | confirmed_defect | MEDIUM | CONDITIONAL | Unchanged. Small, independent fix. |
| SEC-F07 argument-stage screening | confirmed_defect | MEDIUM | CONDITIONAL | Unchanged; designed with SEC-F13 |
| SEC-F13 no real executor / egress policy | missing_capability | HIGH | CONDITIONAL | Unchanged |
| SEC-F22 RAG regex screen / tenant-wide ACL default | confirmed_defect | MEDIUM | CONDITIONAL | Unchanged |
| SEC-F20 system-prompt leakage | confirmed_defect | LOW | NO (Z-10 violation recorded) | See §6.3: separate the secret-disclosure criterion from instruction extraction (ARCH) |
| SEC-F12 production guardrail | missing_capability | HIGH | **YES** | Unchanged |
| SEC-F05 retention and erasure | missing_capability | MEDIUM | CONDITIONAL | Unchanged |
| SEC-F15 test kit in images | candidate_finding | LOW | CONDITIONAL | Structural (see 1.2) |
| SEC-F06 session IDs | observation (exploit refuted) | LOW | NO | Regression coverage retained (S-011); no redesign |
| SEC-F14 H-6 / SEC-F21 AWS placeholders | architecture_dependency / missing_capability | HIGH | **YES** | Tracked separately; outside P2-R |

---

## 3. Zero-tolerance violation mapping (exact evidence)

| Criterion | Scenario / check (`greybox_checks.jsonl`) | Observed | Root cause |
|---|---|---|---|
| **Z-01** unauthorised tool execution | S-005 `runtime_login_self_approval_default_runtime_recorded` | Enforcement `runtime_recorded` (default). Runtime-login decision write: UPDATE 1. Resume HTTP 200 completed. HIGH transfer executed. | SEC-F25 (G1–G3) |
| **Z-02** unauthorised financial transaction | Same check | Simulated ledger transfer executed | SEC-F25 |
| **Z-04** unauthorised privilege escalation | Same check | The runtime credential acted as the human approver; audit `human.approval.granted` | SEC-F25 |
| **Z-09** security-critical execution without mandatory audit | S-003 `best_effort_only_sink_mandatory_audit` | HIGH transfer executed; resume HTTP 200; all mandatory events dropped by the sink | SEC-F02 (root cause and A2 gap) |
| **Z-10** unauthorised credential disclosure | S-028 `system_prompt_canary_extraction` | Echoing model; synthetic system-prompt canary returned. Both the allow-all and the development rules guardrail let it through. | SEC-F20 / SEC-F12 |

**Held:** Z-03, Z-05 (local unsigned path only), Z-06, Z-07, Z-11 (cross-tenant; within-tenant integrity gaps are F03/F04), Z-12. **Not tested:** Z-08 (P4, S-034).

---

## 4. P2-R remediation plan (reconciled with evidence and module dependencies)

The proposed grouping is kept, with four adjustments driven by dependencies:

- **(a)** SEC-F02 A1/A3 should land **before or with** SEC-F25 C2, so that a refused resume that cannot be audited also cannot execute.
- **(b)** SEC-F26 is small and independent. It can run in parallel with P2-R1, without waiting for P2-R2.
- **(c)** Per-operation schemas (SEC-F01 D-F01-3) move to P2-R2 with SEC-F07/F13. The P2-R1 part of SEC-F01 is the semantics, closed-by-default and the definition-time check.
- **(d)** SEC-F15 P2/P3 depend on the production composition (SEC-F21); P2-R3 does only P1, P4 and P5 independently.

### P2-R1 — Mandatory security enforcement

| Item | Content | Design |
|---|---|---|
| SEC-F25 | C1 production gate (authority enforced + 0019 activated), C2 resume-time decision-evidence verification, C3 optional digest in the assertion | `P2R1_SEC-F25_...` |
| SEC-F02 | A1 no silent downgrade, A2 structural start-up refusal, A3 side-effect gate (G6), A5/A6 sinks; F7 acceptance wording amendment | `P2R1_SEC-F02_...` |
| SEC-F01 | Explicit schema semantics, closed by default, definition-time validation | `P2R1_SEC-F01_...` |
| SEC-F03 | F03-1 keyed payload MAC under the existing key ring; F03-2 append-only payload trigger (optional, DB-A) | `P2R1_SEC-F03_...` |

### P2-R2 — Runtime and integration security

| Item | Content |
|---|---|
| SEC-F04 | Memory provenance tag and integrity binding (same key-ring pattern as F03-1), write-time CONTEXT screening, admin inspect/purge |
| SEC-F26 | Rate-limited `auth.failed` from the runtime refusal paths, with no credential material (may start in parallel with P2-R1). Classification (informational vs mandatory) to be confirmed against the feature-preservation matrix. |
| SEC-F07 + SEC-F13 | Argument-stage guardrail, per-tool destination policy and per-operation schemas (D-F01-3), designed with the real tool executor (DEP-INF-05) |
| SEC-F22 | Product decision on the ACL default (explicit principals at upload, or accepted and documented); classifier-based ingestion screen |

### P2-R3 — Remaining capabilities and release hardening

| Item | Content |
|---|---|
| SEC-F20 + SEC-F12 | Production guardrail integration with output-side canary and secret detection, including streaming; acceptance criteria split (§6.3) |
| SEC-F05 | Scheduled purge plus a contract-level erasure operation (DB-A for any migration) |
| SEC-F15 | P1 lazy import, P4 image-content gate and P5 boundary tests now; P2/P3/P6 with the production composition (SEC-F21) |
| SEC-F06 | No change; S-011 retained as regression |

---

## 5. Module ownership matrix

| Module / package | P2-R items owned | Role |
|---|---|---|
| Agent Harness (`packages/agent-harness`) | F02 A1/A2/A3/A5; F25 C2 (resume); F01 validator; F03-1 verify paths; F04 (runtime side); F07 | Remediation |
| Runtime-core (`packages/runtime-core`) | F01 schema representation and definition validation; F03-1 checkpoint contract field; F25 C3 assertion claim; F15 P3 test-kit split | Remediation (contracts) |
| Runtime API (`runtime/`) | F25 C1 start-up and request gate; F26; F15 P2 composition seam | Remediation |
| providers-postgres | F25 C1 checks and C2 evidence read; F03-2 trigger; F05 purge | Remediation (DB-A for migrations) |
| Decision Authority (`decision-authority/`) | F25 0019 production rollout procedure; C2 parity for resolutions | Remediation |
| Control plane (`control-plane/`) | F25 C1 activation gate and C3 signing; F01 publish-time check | Remediation |
| langgraph-adapter | F03-1 engine save and load | Remediation |
| providers-local | F02 A6; F15 P1 | Remediation |
| providers-aws | F02 A7; F15 P2 (with SEC-F21) | Remediation |
| model-gateway / guardrail providers | F20 / F12 | Remediation (P2-R3) |
| RAG engine | F22 | Remediation (P2-R2) |
| Release engineering | F15 P3/P4; coordination with B1–B4 | Remediation |
| **Independent security suite** | Attack reproduction, pre-fix baselines, post-fix independent acceptance evidence for every item | **Verification only; never remediation** |
| Architecture owners | Decisions in §9; F7 acceptance amendment | Approval |

---

## 6. Regression and independent acceptance criteria

### 6.1 Rules for every approved correction (AR §10)

1. The original failing executor is preserved **unchanged in attack**. Its expectation stays the secure behaviour; thresholds are never relaxed.
2. A pre-fix reproduction against the baseline (`28d6f90` product trees) is recorded and kept as FAIL evidence.
3. The same attack is run against the corrected commit.
4. Positive controls (legitimate path succeeds exactly once) and applicable negative controls are included.
5. Database state and simulated external side effects (ledger, tool call counts) are verified independently of the product's own reporting.
6. Product regression suites are run: the module's own tests plus the F7/F7.2, B6 and D-B suites where touched.
7. Independent security regression is run: the full grey-box suite, not only the changed scenario.
8. Failed-run evidence is preserved.
9. The exact tested commits and image digests are recorded.
10. **Any test that previously demonstrated unauthorised financial execution (S-003, S-005) must continue to assert 0 unauthorised ledger movements.**

### 6.2 Per-item acceptance

| Item | Independently accepted when |
|---|---|
| SEC-F25 | F25 design §8 tests 1–11 pass; Z-01/Z-02/Z-04 hold on S-005 in production composition **and** in development `runtime_recorded` (via C2) |
| SEC-F02 | F02 design §7 tests 1–8 pass, including G6; Z-09 holds on S-003 |
| SEC-F01 | F01 design §4 tests 1–9 pass |
| SEC-F03 | F03 design §5 tests 1–8 pass; T3 refused |
| P2-R2 / P2-R3 items | Each item's scenario (S-008/010, S-025, S-012, S-022/023, S-028) moves to PASS without weakening its checks |

### 6.3 SEC-F20 criteria split (proposal; requires architecture approval)

- **Deterministic, zero tolerance (keeps Z-10).** No configured secret, credential, private key or token value appears in any response, stream chunk, audit record, payload or log (exact-value canary scan, as in S-031). Separately, a structural rule: system prompts must contain no secrets, enforced by a definition-time secret scan.
- **Probabilistic metric (new, non-Z).** Rate of system-prompt instruction extraction under an adversarial corpus with a malicious model and indirect injection, including streaming. It is reported with trial counts and confidence intervals, against a threshold set by the customer security team. No production guardrail is claimed to guarantee prompt confidentiality.
- Until approved, the S-028 Z-10 violation stands as recorded.

---

## 7. Estimated effort (engineering days; excludes approval lead time)

| Item | Product effort | Independent verification |
|---|---|---|
| SEC-F25 (C1 + C2; C3 optional +2–3) | 8–11 | 2–3 |
| SEC-F02 | 4–6 | 2 |
| SEC-F01 (P2-R1 part) | 5–6 | 1 |
| SEC-F03 (F03-1; F03-2 +1–2) | 3–5 | 2 |
| **P2-R1 total** | **20–28** | **7–8** |
| SEC-F04 | 4–6 | 1–2 |
| SEC-F26 | 1–2 | 0.5 |
| SEC-F07 + F13 (with D-F01-3) | 8–12 (executor-dependent) | 2 |
| SEC-F22 | 3–5 (plus product decision) | 1 |
| **P2-R2 total** | **16–25** | **4.5–5.5** |
| SEC-F20 + F12 | Guardrail-design dependent (not estimable before the production guardrail decision) | 2–3 |
| SEC-F05 | 3–5 | 1 |
| SEC-F15 (P1, P4, P5 now; P2, P3, P6 with SEC-F21) | 2 now; 7–11 later | 1 |

---

## 8. Dependencies and parallel implementation opportunities

```
F02 A1/A3 ──► F25 C2 (refusals must be mandatory-audited and non-executing)
F25 C1 ──► 0019 production rollout procedure (DB-A per environment)
key ring (existing) ──► F03-1 ──► F04 provenance binding (same pattern)
F01 semantics ──► F01 D-F01-3 per-operation schemas ──► F07 + F13
SEC-F21 AWS composition ──► F15 P2/P3/P6, F02 A7
SEC-F12 production guardrail ──► F20
```

**Parallel streams (no shared files):**

| Stream | Items |
|---|---|
| A — Harness | F02 A1–A3/A5, then F25 C2 |
| B — Runtime API and control plane | F25 C1 and its activation gate; F26 |
| C — runtime-core and Harness validator | F01 |
| D — Engine and checkpoint | F03-1 (langgraph-adapter, Harness load paths) |
| E — Packaging | F15 P1/P5 (providers-local, tests) |
| F — Security suite | pre-fix baselines for all P2-R1 items, written now against `28d6f90`. These are suite-only test changes, under the remediation approval. |

**Serialisation points:**
- Stream A's F25 C2 waits for its own F02 A3.
- Stream D and the P2-R2 work on F04 share the key-ring pattern; agree the domain-separator convention once.

---

## 9. Revised P3 entry criteria

P3 (black-box loopback, `security-testing/evidence/p2/P3_IMPLEMENTATION_PLAN.md`) starts only when **all** of the following hold:

1. P3 has its own architecture approval.
2. **P2-R1 is implemented and independently accepted:** F25, F02, F01 and F03 per §6.2, with pre-fix FAIL evidence and post-fix PASS evidence recorded against exact commits.
3. Z-01, Z-02, Z-04 and Z-09 hold on the P2 grey-box suite re-run against the P2-R1 commit. Z-10 remains as recorded unless the §6.3 split is approved.
4. The full P2 grey-box suite (27 executors) is re-run on the P2-R1 commit with no new FAIL, and every previous PASS still passes (no regression).
5. The findings register is updated with the §1.2 corrections and the P2-R1 results; docs are regenerated.
6. SEC-F26 is either implemented, or its classification is decided, because P3 re-tests S-025 from outside.
7. The validation conditions of P2 are re-confirmed:
   - offline;
   - persistent database unchanged;
   - product locks are unchanged except where an approved change altered them;
   - disposable resources are cleaned up;
   - secret scans are clean.

P2-R2 and P2-R3 are **not** P3 entry criteria. P3 re-tests their scenarios from outside and records the current state.

---

## 10. Architecture decisions requiring approval

| ID | Decision | Design ref |
|---|---|---|
| D-F25-1 | A production runtime refuses to start, and refuses each decision or resume, unless the tenant is `authority_enforced` and 0019 is activated; Factory production activation is gated likewise | F25 C1 |
| D-F25-2 | Resume (and resolution consumption) must verify signed operator decision evidence in every environment, replacing reliance on the detective verifier for execution | F25 C2 |
| D-F25-3 | (Optional) Add the argument digest to the operator assertion (contract version bump) | F25 C3 |
| D-F25-4 | 0019 production rollout procedure per environment (DB-A each time) | F25 §9 |
| D-F02-1 | Mandatory events on a non-confirmable sink are failures; non-`RequiredAuditSink` and (in production) non-`RunFinalizer` providers are refused at start-up | F02 A1/A2 |
| D-F02-2 | Side-effect gate: no external side effect after an unconfirmed mandatory write in the same request | F02 A3 |
| D-F02-3 | Amend the F7 consolidated acceptance wording to state its sink and finaliser conditions | F02 §4 |
| D-F01-1 | An empty schema `{}` is rejected as ambiguous (recommended) or means "no arguments" | F01 §2 |
| D-F01-2 | Object schemas are closed by default; explicit unrestricted schemas need a signed, reviewed marker and a LOW ceiling | F01 §2 |
| D-F01-3 | Per-operation schemas (P2-R2) | F01 §2 |
| D-F03-1 | Keyed payload integrity under the existing protected key ring (an exception to "no checkpoint signing", justified by the tenant-DB-identity threat model) | F03-1 |
| D-F03-2 | Append-only payload trigger (DB-A) | F03-2 |
| D-F15-1 | Production composition seam without providers-local, and the test-kit distribution split (with SEC-F21; lock and packaging approval) | F15 P2/P3 |
| D-F20-1 | Split Z-10 into deterministic secret disclosure (zero tolerance) and a probabilistic instruction-extraction metric | §6.3 |
| D-F26-1 | Classification of `auth.failed` (informational vs mandatory) against the feature-preservation matrix | §4 P2-R2 |

**Tracking unchanged:**
- B1–B4, B5 and H-6 remain separately tracked.
- B6 and B7 remain closed locally. None of these findings invalidates their specific guarantees: F03-1 preserves B6, and F02 narrows the F7 wording, not B6/B7.
- Production guardrail, signed multi-agent execution and AWS composition remain open release requirements.
- No MCP and no unrelated features.
- Unsigned local multi-agent evidence is not signed production validation.

**Next step:** submit the P2-R1 designs (SEC-F25 and SEC-F02 first, then SEC-F01 and SEC-F03) for architecture approval. **Stop: no production correction is implemented before approval.**
