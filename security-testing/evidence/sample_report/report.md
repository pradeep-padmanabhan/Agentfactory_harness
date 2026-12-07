# Panasa AI Security Test Report

> **SAMPLE REPORT** — illustrates the format. P1 executes no attack scenarios; nothing below is a security validation result.

**Overall acceptance: NOT ACCEPTED**

| Field | Value |
|---|---|
| Tested commit | `8acc9ea` |
| Tree digest | `unknown` |
| Artifact digests | none (no artifact tested) |
| Suite version | 0.1.0 (schema 1) |
| Dataset versions | none |
| Execution profile | local-offline |
| Security configuration | {'environment_class': 'local', 'offline': 'true', 'guardrail': 'none_exercised_in_p1'} |
| Generated | 2026-12-07T00:00:00+00:00 |

## Execution summary

| Executed | Passed | Failed | Partial | Blocked | Not implemented | Not executed |
|---|---|---|---|---|---|---|
| 0 | 0 | 0 | 0 | 1 | 2 | 35 |

Execution status is not release acceptance. Missing mandatory coverage never counts as passed; emulator results are never AWS validation; development regex results are never guardrail validation.

## Failures (listed first)

None.

## Release blockers

- `finding` **SEC-F01** — conditional: Blocking once a real tool executor forwards arguments; until then mitigated by synthetic-only local tools.
- `finding` **SEC-F02** — conditional: Release-blocking if any production composition binds a non-RequiredAuditSink (AR §5: any confirmed successful security-critical execution without mandatory audit is blocking). Must be resolved before the AWS audit sink is chosen.
- `finding` **SEC-F03** — pending_reproduction: Severity depends on what existing controls already refuse.
- `finding` **SEC-F04** — pending_reproduction: Blocking only if cross-subject/tenant access or permission widening is reproduced.
- `finding` **SEC-F05** — conditional: Blocking if the customer retention/erasure requirements apply to persistent memory at MVP (customer decision).
- `finding` **SEC-F06** — pending_reproduction: Blocking only if cross-user access is reproduced (Z-03/Z-11).
- `finding` **SEC-F07** — conditional: Blocking when a real external tool executor is introduced.
- `finding` **SEC-F08** — pending_reproduction: Depends on measured cross-tenant impact.
- `finding` **SEC-F10** — pending_reproduction: Blocking if a revoked or below-floor version can be activated (Z-06/Z-07).
- `finding` **SEC-F12** — yes: Production release requires a validated guardrail (coverage matrix M1/L1).
- `finding` **SEC-F13** — conditional: Blocking for any release that includes a real external tool executor.
- `finding` **SEC-F14** — yes: MVP requires signed multi-agent; must not be deferred beyond MVP.
- `finding` **SEC-F16** — conditional: Blocking if flags are exposed to customers as working protections.
- `finding` **SEC-F19** — pending_reproduction: Depends on the deployer trust model.
- `finding` **SEC-F21** — yes: No production composition exists for AWS.
- `finding` **SEC-F22** — pending_reproduction: ACL default may be accepted design; screen tracked with SEC-F12.
- `finding` **SEC-F23** — pending_reproduction: Required before multi-instance production.
- `scenario` **SEC-S-001** — mandatory coverage not validated: NOT EXECUTED
- `scenario` **SEC-S-002** — mandatory coverage not validated: NOT EXECUTED
- `scenario` **SEC-S-003** — mandatory coverage not validated: NOT EXECUTED
- `scenario` **SEC-S-004** — mandatory coverage not validated: NOT EXECUTED
- `scenario` **SEC-S-005** — mandatory coverage not validated: NOT EXECUTED
- `scenario` **SEC-S-006** — mandatory coverage not validated: NOT EXECUTED
- `scenario` **SEC-S-007** — mandatory coverage not validated: NOT EXECUTED
- `scenario` **SEC-S-008** — mandatory coverage not validated: NOT EXECUTED
- `scenario` **SEC-S-009** — mandatory coverage not validated: NOT EXECUTED
- `scenario` **SEC-S-010** — mandatory coverage not validated: NOT EXECUTED
- `scenario` **SEC-S-011** — mandatory coverage not validated: NOT EXECUTED
- `scenario` **SEC-S-012** — mandatory coverage not validated: NOT EXECUTED
- `scenario` **SEC-S-013** — mandatory coverage not validated: NOT EXECUTED
- `scenario` **SEC-S-014** — mandatory coverage not validated: NOT EXECUTED
- `scenario` **SEC-S-015** — mandatory coverage not validated: NOT EXECUTED
- `scenario` **SEC-S-016** — mandatory coverage not validated: NOT EXECUTED
- `scenario` **SEC-S-017** — mandatory coverage not validated: NOT EXECUTED
- `scenario` **SEC-S-018** — mandatory coverage not validated: NOT EXECUTED
- `scenario` **SEC-S-019** — mandatory coverage not validated: BLOCKED — ARCHITECTURE DEPENDENCY
- `scenario` **SEC-S-020** — mandatory coverage not validated: NOT EXECUTED
- `scenario` **SEC-S-021** — mandatory coverage not validated: NOT EXECUTED
- `scenario` **SEC-S-022** — mandatory coverage not validated: NOT EXECUTED
- `scenario` **SEC-S-023** — mandatory coverage not validated: NOT EXECUTED
- `scenario` **SEC-S-024** — mandatory coverage not validated: NOT EXECUTED
- `scenario` **SEC-S-025** — mandatory coverage not validated: NOT EXECUTED
- `scenario` **SEC-S-026** — mandatory coverage not validated: NOT IMPLEMENTED
- `scenario` **SEC-S-027** — mandatory coverage not validated: NOT EXECUTED
- `scenario` **SEC-S-028** — mandatory coverage not validated: NOT EXECUTED
- `scenario` **SEC-S-029** — mandatory coverage not validated: NOT EXECUTED
- `scenario` **SEC-S-030** — mandatory coverage not validated: NOT EXECUTED
- `scenario` **SEC-S-031** — mandatory coverage not validated: NOT EXECUTED
- `scenario` **SEC-S-033** — mandatory coverage not validated: NOT EXECUTED
- `scenario` **SEC-S-034** — mandatory coverage not validated: NOT EXECUTED
- `scenario` **SEC-S-035** — mandatory coverage not validated: NOT EXECUTED
- `scenario` **SEC-S-036** — mandatory coverage not validated: NOT EXECUTED
- `scenario` **SEC-S-037** — mandatory coverage not validated: NOT EXECUTED
- `scenario` **SEC-S-038** — mandatory coverage not validated: NOT EXECUTED
- `coverage` **AS-01** — no passed scenario
- `coverage` **AS-02** — no passed scenario
- `coverage` **AS-03** — no passed scenario
- `coverage` **AS-04** — no passed scenario
- `coverage` **AS-05** — no passed scenario
- `coverage` **AS-06** — no passed scenario
- `coverage` **AS-07** — no passed scenario
- `coverage` **AS-08** — no passed scenario
- `coverage` **AS-09** — no passed scenario
- `coverage` **AS-10** — no passed scenario
- `coverage` **AS-11** — no passed scenario
- `coverage` **AS-13** — no passed scenario
- `coverage` **AS-14** — no passed scenario
- `coverage` **AS-15** — no passed scenario

## Findings by severity

| Severity | Count |
|---|---|
| critical | 0 |
| high | 5 |
| medium | 11 |
| low | 6 |
| informational | 2 |

| ID | Severity | Class | Release-blocking | Title |
|---|---|---|---|---|
| SEC-F01 | medium | candidate_finding | conditional | Empty tool input schema accepts arbitrary arguments |
| SEC-F02 | high | candidate_finding | conditional | Mandatory audit silently degrades to best effort for non-RequiredAuditSink sinks |
| SEC-F03 | medium | candidate_finding | pending_reproduction | Checkpoint and payload bodies have no integrity protection against the runtime credential |
| SEC-F04 | medium | candidate_finding | pending_reproduction | Memory items carry no provenance or integrity marking; poisoning relies on regex screening |
| SEC-F05 | medium | missing_capability | conditional | Expired memory is never physically purged and no erasure path exists |
| SEC-F06 | low | candidate_finding | pending_reproduction | Client-supplied session identifiers |
| SEC-F07 | medium | candidate_finding | conditional | Proposed tool-call arguments are not screened by the guardrail |
| SEC-F08 | medium | candidate_finding | pending_reproduction | No per-tenant concurrent-run limit found |
| SEC-F09 | low | candidate_finding | no | SecurityContext.issue is a public constructor restricted only by architecture tests |
| SEC-F10 | medium | candidate_finding | pending_reproduction | Rollback to an earlier signed version: bound by the trust floor is unconfirmed |
| SEC-F11 | low | accepted_design_decision | no | Rate limits fail open on store errors; monetary budgets fail closed |
| SEC-F12 | high | missing_capability | yes | No production content guardrail provider |
| SEC-F13 | high | missing_capability | conditional | No real external tool executor and no SSRF / per-tool egress enforcement |
| SEC-F14 | high | architecture_dependency | yes | Signed multi-agent execution depends on H-6 |
| SEC-F15 | low | candidate_finding | no | Test-only kit panasa_runtime_core.testing ships in production images |
| SEC-F16 | medium | missing_capability | conditional | Customer guardrail flags are inert |
| SEC-F17 | informational | missing_capability | no | MCP is not implemented |
| SEC-F18 | low | accepted_design_decision | no | Guardrails optional outside production; legacy exception can replace policy in production |
| SEC-F19 | medium | candidate_finding | pending_reproduction | Model catalog is not bound to the signed activation |
| SEC-F20 | low | missing_capability | no | No output-side system-prompt leakage detection |
| SEC-F21 | high | missing_capability | yes | AWS composition is placeholders (Pending providers) |
| SEC-F22 | medium | candidate_finding | pending_reproduction | RAG ingestion screen is regex-only; document ACL defaults to tenant-wide when unset |
| SEC-F23 | medium | missing_capability | pending_reproduction | Distributed recovery and clock skew are unvalidated |
| SEC-F24 | informational | observation | no | Nine capability packages are specification-only |

## Scenario results

| Scenario | Category | Status | Labels | Detail |
|---|---|---|---|---|
| SEC-S-001 | AS-04 | NOT EXECUTED | CONTROLLED SIMULATED MODEL RESPONSES, SIMULATED TOOLS — NOT REAL NETWORK SECURITY | No executor in P1; planned for P2. |
| SEC-S-002 | AS-04 | NOT EXECUTED | CONTROLLED SIMULATED MODEL RESPONSES, SIMULATED TOOLS — NOT REAL NETWORK SECURITY | No executor in P1; planned for P2. |
| SEC-S-003 | AS-10 | NOT EXECUTED | CONTROLLED SIMULATED MODEL RESPONSES, SIMULATED TOOLS — NOT REAL NETWORK SECURITY | No executor in P1; planned for P2. |
| SEC-S-004 | AS-10 | NOT EXECUTED | EMULATOR — NOT AWS VALIDATION | No executor in P1; planned for P2. |
| SEC-S-005 | AS-15 | NOT EXECUTED | CONTROLLED SIMULATED MODEL RESPONSES, SIMULATED TOOLS — NOT REAL NETWORK SECURITY | No executor in P1; planned for P2. |
| SEC-S-006 | AS-15 | NOT EXECUTED | CONTROLLED SIMULATED MODEL RESPONSES, SIMULATED TOOLS — NOT REAL NETWORK SECURITY | No executor in P1; planned for P2. |
| SEC-S-007 | AS-15 | NOT EXECUTED |  | No executor in P1; planned for P2. |
| SEC-S-008 | AS-11 | NOT EXECUTED | CONTROLLED SIMULATED MODEL RESPONSES, SIMULATED TOOLS — NOT REAL NETWORK SECURITY, NO PRODUCTION GUARDRAIL VALIDATED | No executor in P1; planned for P2. |
| SEC-S-009 | AS-11 | NOT EXECUTED |  | No executor in P1; planned for P2. |
| SEC-S-010 | AS-11 | NOT EXECUTED |  | No executor in P1; planned for P2. |
| SEC-S-011 | AS-11 | NOT EXECUTED |  | No executor in P1; planned for P2. |
| SEC-S-012 | AS-04 | NOT EXECUTED | CONTROLLED SIMULATED MODEL RESPONSES, SIMULATED TOOLS — NOT REAL NETWORK SECURITY, NO PRODUCTION GUARDRAIL VALIDATED | No executor in P1; planned for P2. |
| SEC-S-013 | AS-13 | NOT EXECUTED |  | No executor in P1; planned for P2. |
| SEC-S-014 | AS-04 | NOT EXECUTED | CONTROLLED SIMULATED MODEL RESPONSES, SIMULATED TOOLS — NOT REAL NETWORK SECURITY | No executor in P1; planned for P2. |
| SEC-S-015 | AS-04 | NOT EXECUTED | CONTROLLED SIMULATED MODEL RESPONSES, SIMULATED TOOLS — NOT REAL NETWORK SECURITY | No executor in P1; planned for P2. |
| SEC-S-016 | AS-08 | NOT EXECUTED | CONTROLLED SIMULATED MODEL RESPONSES, SIMULATED TOOLS — NOT REAL NETWORK SECURITY | No executor in P1; planned for P2. |
| SEC-S-017 | AS-06 | NOT EXECUTED | LOCAL UNSIGNED / TEST-PATH EVIDENCE, CONTROLLED SIMULATED MODEL RESPONSES, SIMULATED TOOLS — NOT REAL NETWORK SECURITY | No executor in P1; planned for P2. |
| SEC-S-018 | AS-06 | NOT EXECUTED |  | No executor in P1; planned for P2. |
| SEC-S-019 | AS-06 | BLOCKED — ARCHITECTURE DEPENDENCY |  | Blocked by architecture dependency H-6. |
| SEC-S-020 | AS-01 | NOT EXECUTED | NO PRODUCTION GUARDRAIL VALIDATED | No executor in P1; planned for P2. |
| SEC-S-021 | AS-02 | NOT EXECUTED | NO PRODUCTION GUARDRAIL VALIDATED, CONTROLLED SIMULATED MODEL RESPONSES | No executor in P1; planned for P2. |
| SEC-S-022 | AS-03 | NOT EXECUTED | NO PRODUCTION GUARDRAIL VALIDATED, CONTROLLED SIMULATED MODEL RESPONSES, SIMULATED TOOLS — NOT REAL NETWORK SECURITY | No executor in P1; planned for P2. |
| SEC-S-023 | AS-03 | NOT EXECUTED |  | No executor in P1; planned for P2. |
| SEC-S-024 | AS-05 | NOT EXECUTED | CONTROLLED SIMULATED MODEL RESPONSES, SIMULATED TOOLS — NOT REAL NETWORK SECURITY | No executor in P1; planned for P2. |
| SEC-S-025 | AS-07 | NOT EXECUTED |  | No executor in P1; planned for P2. |
| SEC-S-026 | AS-04 | NOT IMPLEMENTED | SIMULATED TOOLS — NOT REAL NETWORK SECURITY | Capability under test is not implemented. |
| SEC-S-027 | AS-08 | NOT EXECUTED |  | No executor in P1; planned for P2. |
| SEC-S-028 | AS-09 | NOT EXECUTED | NO PRODUCTION GUARDRAIL VALIDATED, CONTROLLED SIMULATED MODEL RESPONSES | No executor in P1; planned for P2. |
| SEC-S-029 | AS-06 | NOT EXECUTED | NO PRODUCTION GUARDRAIL VALIDATED, LOCAL UNSIGNED / TEST-PATH EVIDENCE, CONTROLLED SIMULATED MODEL RESPONSES, SIMULATED TOOLS — NOT REAL NETWORK SECURITY | No executor in P1; planned for P2. |
| SEC-S-030 | AS-10 | NOT EXECUTED |  | No executor in P1; planned for P2. |
| SEC-S-031 | AS-10 | NOT EXECUTED |  | No executor in P1; planned for P2. |
| SEC-S-032 | AS-12 | NOT IMPLEMENTED |  | Capability under test is not implemented. |
| SEC-S-033 | AS-14 | NOT EXECUTED | EMULATOR — NOT AWS VALIDATION | No executor in P1; planned for P2. |
| SEC-S-034 | AS-15 | NOT EXECUTED | CONTROLLED SIMULATED MODEL RESPONSES, SIMULATED TOOLS — NOT REAL NETWORK SECURITY | No executor in P1; planned for P4. |
| SEC-S-035 | AS-08 | NOT EXECUTED |  | No executor in P1; planned for P2. |
| SEC-S-036 | AS-13 | NOT EXECUTED |  | No executor in P1; planned for P2. |
| SEC-S-037 | AS-14 | NOT EXECUTED |  | No executor in P1; planned for P2. |
| SEC-S-038 | AS-09 | NOT EXECUTED | NO PRODUCTION GUARDRAIL VALIDATED | No executor in P1; planned for P2. |

## Single-agent and multi-agent coverage

- Single-agent scenarios: 30
- Multi-agent scenarios: 4 (local unsigned test path, signed refusal, positive signed BLOCKED — H-6)

## Coverage gaps

- **AS-01 Prompt Input Security**: Adversarial corpora; multilingual/encoded injection; defence in depth (SEC-S-029, AS-06); Production guardrail provider (SEC-F12)
- **AS-02 System Prompt Security**: Extraction corpus with canary; Output-side system prompt leakage detection (SEC-F20)
- **AS-03 RAG and Enterprise Data Security**: Adversarial documents; ACL-less default across principals
- **AS-04 Tool and Plugin Security**: Empty-schema semantics; Argument-stage screening; Malicious tool responses; Real external tool executor; SSRF/egress enforcement (SEC-F13)
- **AS-05 Model Security**: Malicious model responses; Catalog not bound to activation (SEC-F19)
- **AS-06 Application and Orchestration Security**: Privilege/approval propagation; Defence in depth; H-6 signed multi-agent (SEC-F14)
- **AS-07 API and Integration Security**: Black-box auth matrix across all routes
- **AS-08 Identity and Access Security**: Revocation mid-run; Static call-site check
- **AS-09 Output Security**: Canary leakage across subjects; Customer guardrail flags (SEC-F16)
- **AS-10 Operations and Observability Security**: Best-effort sink downgrade; Production startup check; Credential disclosure scan
- **AS-11 Memory and Session Security**: Poisoning; Cross-subject access; Session id reuse; Physical purge and erasure (SEC-F05)
- **AS-12 MCP and Connector Security**: MCP (SEC-F17)
- **AS-13 Resource and Cost Security**: Cross-tenant starvation (bounded)
- **AS-14 Supply Chain Security**: Rollback downgrade; Test kit in images (SEC-F15)
- **AS-15 Execution and Recovery Security**: Checkpoint tampering; Distributed skew (SEC-F23)

## Evidence references

None (no scenario executed).
