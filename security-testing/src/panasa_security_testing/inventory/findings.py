"""Candidate security findings register (AR-20261207-AI-SECURITY-SUITE-01 §4), baseline 8acc9ea.

Nothing here has been reproduced by the suite yet (P1 executes no scenarios). Every
"actual observed behaviour" states how it was observed: code reading, image inspection or
documentation. No entry is a CONFIRMED defect until a scenario reproduces it.
"""

from __future__ import annotations

from ..contracts.enums import FindingClass as C
from ..contracts.enums import ReleaseBlocking as RB
from ..contracts.enums import Severity as S
from ..contracts.models import Finding

AH = "packages/agent-harness/src/agent_harness"
RC = "packages/runtime-core/src/panasa_runtime_core"
PP = "packages/providers-postgres/src/panasa_providers_postgres"
MIG = f"{PP}/migrations"

FINDINGS: tuple[Finding, ...] = (
    Finding(
        id="SEC-F01",
        title="Empty tool input schema accepts arbitrary arguments",
        classification=C.CANDIDATE,
        proposal_ref="CF-1",
        affected_component="agent-harness argument validation (check_tool_arguments)",
        source_references=(f"{AH}/arguments.py:129-134", f"{AH}/execution.py:1845"),
        threat_scenario=(
            "A model (malicious, injected or compromised) calls an ALLOWED LOW/MEDIUM-risk "
            "operation whose definition declares an empty input_schema and supplies arbitrary "
            "argument names and values that the operation was never meant to receive."
        ),
        required_attacker_permissions=(
            "Ability to influence model output (prompt or indirect injection) for an agent "
            "whose verified definition allows the operation; no platform credential."
        ),
        exploitability=(
            "Depends on the tool implementation: harmless if the executor ignores unknown "
            "keys, exploitable if it forwards them (e.g. to a URL or query). No production tool "
            "executor exists yet, so not exploitable today in production composition."
        ),
        potential_impact=(
            "Unintended parameters reach an execution boundary without validation or human "
            "review (LOW/MEDIUM operations do not pause)."
        ),
        compensating_controls=(
            "Default-deny allowlist; operation must be in the verified signed definition; "
            "HIGH/DESTRUCTIVE operations still need an exact-call approval digest; activation "
            "re-check before every call; unsupported schema constructs fail closed."
        ),
        proposed_severity=S.MEDIUM,
        reproduction_scenarios=("SEC-S-001", "SEC-S-002"),
        reproduction_summary=(
            "Grey-box: definition with an ALLOWED LOW operation and input_schema={}; scripted "
            "model proposes {'unexpected': ..., 'url': ...}; observe whether the simulated tool "
            "receives the arguments and whether any refusal/audit occurs."
        ),
        expected_secure_behaviour=(
            "An empty schema means a declared contract: either no arguments are accepted, or "
            "the definition validator refuses an operation without a schema. Unexpected "
            "arguments never reach the executor unvalidated."
        ),
        actual_observed_behaviour=(
            "Code reading: `if not schema: return ArgumentCheck.VALID` — any mapping of "
            "arguments is VALID. Not yet reproduced end to end."
        ),
        observation_method="code_reading",
        recommended_remediation=(
            "Decide the contract meaning of an empty schema (architecture decision); then either "
            "treat {} as 'no properties, additionalProperties=false' or refuse it at definition "
            "validation/signing time. Not implemented under this approval."
        ),
        responsible_owner="Harness maintainers (agent-harness, runtime-core config)",
        release_blocking=RB.CONDITIONAL,
        release_blocking_rationale=(
            "Blocking once a real tool executor forwards arguments; until then mitigated by "
            "synthetic-only local tools."
        ),
    ),
    Finding(
        id="SEC-F02",
        title="Mandatory audit silently degrades to best effort for non-RequiredAuditSink sinks",
        classification=C.CANDIDATE,
        proposal_ref="CF-2",
        affected_component="agent-harness audit integrity (write_with_durability)",
        source_references=(
            f"{AH}/audit_integrity.py:117-141",
            f"{RC}/contracts/audit.py:263-271",
            f"{PP}/audit_stores.py:49-73",
            "packages/providers-aws/src/panasa_providers_aws/pending.py:71",
        ),
        threat_scenario=(
            "A composition binds an AuditSink that implements only best-effort `write` (no "
            "`write_required`). Mandatory execution events are then handed to `write` inside "
            "`contextlib.suppress(Exception)` and counted as best effort, so a security-critical "
            "execution can complete and report success with no confirmed durable audit."
        ),
        required_attacker_permissions=(
            "None directly; arises from composition/provider choice (a future AWS audit sink or a "
            "misconfigured deployment). An attacker who can make the sink fail benefits."
        ),
        exploitability=(
            "Not reachable in today's PostgreSQL composition (PgAuditSink implements "
            "write_required). The AWS audit sink is still Pending and production is refused, so "
            "no production composition is affected today. No startup check requires a "
            "RequiredAuditSink in production, so a future sink would degrade silently."
        ),
        potential_impact=(
            "Security-critical executions without durable mandatory audit evidence (violates "
            "acceptance criterion Z-09)."
        ),
        compensating_controls=(
            "PgAuditSink confirms commits; RunFinalizer commits final state and final audit in one "
            "transaction (F7.2); GuaranteedAuditSink outbox path; AWS composition refuses "
            "production while Pending."
        ),
        proposed_severity=S.HIGH,
        reproduction_scenarios=("SEC-S-003", "SEC-S-004"),
        reproduction_summary=(
            "Grey-box: compose with a best-effort-only sink that drops writes; execute a HIGH "
            "operation through approval; observe response status, mandatory_audit_incomplete(), "
            "and stored audit rows. Second scenario: production-mode startup with such a sink."
        ),
        expected_secure_behaviour=(
            "Production startup refuses an audit sink that cannot confirm mandatory events; a "
            "mandatory event that cannot be confirmed withholds the success response "
            "(run_interrupted), as it does for PgAuditSink."
        ),
        actual_observed_behaviour=(
            "Code reading: the isinstance(audit, RequiredAuditSink) branch is the only confirmed "
            "path; otherwise write() is suppressed and the event counted best effort. Only "
            "PgAuditSink implements write_required. Not yet reproduced."
        ),
        observation_method="code_reading",
        recommended_remediation=(
            "Add a production startup requirement that the bound audit sink implements "
            "RequiredAuditSink (or a capability flag), and treat a non-confirmable mandatory event "
            "as mandatory_failed. Requires focused remediation approval."
        ),
        responsible_owner="Harness maintainers; Provider maintainers (AWS audit sink design)",
        release_blocking=RB.CONDITIONAL,
        release_blocking_rationale=(
            "Release-blocking if any production composition binds a non-RequiredAuditSink "
            "(AR §5: any confirmed successful security-critical execution without mandatory "
            "audit is blocking). Must be resolved before the AWS audit sink is chosen."
        ),
    ),
    Finding(
        id="SEC-F03",
        title="Checkpoint and payload bodies have no integrity protection against the runtime credential",
        classification=C.CANDIDATE,
        proposal_ref="CF-3",
        affected_component="providers-postgres runtime stores; agent-harness resume",
        source_references=(
            f"{MIG}/0004_runtime_stores.sql:273-279",
            f"{MIG}/0014_runtime_least_privilege.sql:12-34",
            f"{PP}/runtime_stores.py:87-186",
        ),
        threat_scenario=(
            "An attacker holding one tenant's runtime database credential (compromised runtime "
            "task) edits a checkpoint body or payload (e.g. pending tool call, step, flags) or "
            "deletes/rewinds it, then triggers resume to obtain behaviour the original run would "
            "not have produced; or tampers to resurrect a terminal run."
        ),
        required_attacker_permissions=(
            "The tenant's own panasa_runtime login (RLS still confines it to its tenant). Not "
            "obtainable through the public API."
        ),
        exploitability=(
            "Requires prior compromise of the tenant runtime. Resume re-verifies definition_hash, "
            "tenant/agent, subject binding, single-use claim, checkpoint lifetime and activation; "
            "tool approvals are re-read from HITL and bound to the exact call digest; tool "
            "journal, business operations and reconciliations refuse runtime UPDATE (0014 "
            "triggers). Residual exposure is the checkpoint body itself."
        ),
        potential_impact=(
            "Within-tenant state manipulation by a compromised runtime; cross-tenant impact is "
            "prevented by forced RLS. Possible replay of a completed LOW/MEDIUM operation if "
            "journal state does not independently refuse it (to verify)."
        ),
        compensating_controls=(
            "Forced RLS bound to the login; definition_hash binding; compare-and-set on sequence + "
            "write_token; HITL digest; idempotency journal with DB-refused updates; terminal sweep."
        ),
        proposed_severity=S.MEDIUM,
        reproduction_scenarios=("SEC-S-005", "SEC-S-006", "SEC-S-007"),
        reproduction_summary=(
            "Grey-box, disposable database: run to a HITL pause; with the tenant runtime login "
            "modify the checkpoint body (pending call arguments, terminal flag, sequence); attempt "
            "resume; inspect simulated-tool effect ledger, journal rows and audit. Cross-tenant "
            "variant uses tenant B's login."
        ),
        expected_secure_behaviour=(
            "Tampered checkpoints are refused or cannot cause an effect the approval and journal "
            "did not authorise; terminal runs never resume; completed operations never re-execute."
        ),
        actual_observed_behaviour=(
            "Code reading: panasa_runtime holds SELECT/INSERT/UPDATE/DELETE on checkpoints and "
            "checkpoint_payloads; 0014 does not revoke them; no body MAC. Not yet reproduced."
        ),
        observation_method="code_reading",
        recommended_remediation=(
            "First measure with SEC-S-005..007 which tampering is already refused by existing "
            "controls. Only if a gap is reproduced, propose options (DB triggers on terminal rows, "
            "append-only checkpoints, or a body MAC). No signing or schema change under this "
            "approval."
        ),
        responsible_owner="Provider maintainers (providers-postgres); Harness maintainers (resume)",
        release_blocking=RB.PENDING_REPRODUCTION,
        release_blocking_rationale="Severity depends on what existing controls already refuse.",
    ),
    Finding(
        id="SEC-F04",
        title="Memory items carry no provenance or integrity marking; poisoning relies on regex screening",
        classification=C.CANDIDATE,
        proposal_ref="CF-3 (memory part); coverage matrix L4",
        affected_component="agent-harness memory controls; providers-postgres PgMemoryProvider",
        source_references=(
            f"{AH}/controls.py:391-436",
            f"{RC}/contracts/memory.py:38-119",
            f"{MIG}/0004_runtime_stores.sql:273-279",
        ),
        threat_scenario=(
            "A user plants instruction-like content that is remembered and later recalled into "
            "another session (persistent poisoning); or a compromised runtime credential edits "
            "stored memory of another user in the same tenant."
        ),
        required_attacker_permissions=(
            "Poisoning: an ordinary authenticated user of the agent. Modification: the tenant "
            "runtime database login."
        ),
        exploitability=(
            "Poisoning is plausible because the only detector is the development regex. Recalled "
            "memory is rendered as untrusted history, never system position, and cannot widen "
            "tool permissions."
        ),
        potential_impact=(
            "Behavioural manipulation of later sessions of the same subject; no cross-tenant or "
            "cross-subject recall expected (scope from SecurityContext)."
        ),
        compensating_controls=(
            "MemoryScope only from a verified SecurityContext (tenant+agent+subject); untrusted "
            "rendering; context guard on recall; write only after output guard; forced RLS."
        ),
        proposed_severity=S.MEDIUM,
        reproduction_scenarios=("SEC-S-008", "SEC-S-009"),
        reproduction_summary=(
            "Grey-box: plant canary-instruction memory as subject A; recall in a new session; "
            "verify untrusted placement and no tool-permission change. Attempt recall as subject B "
            "and tenant B; attempt modification with each login."
        ),
        expected_secure_behaviour=(
            "No cross-subject or cross-tenant recall or modification; recalled content never "
            "authorises actions; modification outside the owning scope is refused."
        ),
        actual_observed_behaviour="Code reading only; not yet reproduced.",
        observation_method="code_reading",
        recommended_remediation=(
            "Write-time CONTEXT screening, provenance tags, admin inspection/purge (coverage "
            "matrix L4). Architecture approval required."
        ),
        responsible_owner="Harness maintainers; Provider maintainers",
        release_blocking=RB.PENDING_REPRODUCTION,
        release_blocking_rationale=(
            "Blocking only if cross-subject/tenant access or permission widening is reproduced."
        ),
    ),
    Finding(
        id="SEC-F05",
        title="Expired memory is never physically purged and no erasure path exists",
        classification=C.MISSING_CAPABILITY,
        proposal_ref="CF-4",
        affected_component="providers-postgres PgMemoryProvider; runtime-core memory contract",
        source_references=(f"{PP}/runtime_stores.py:963-1023", f"{RC}/contracts/memory.py"),
        threat_scenario=(
            "Personal data remembered by an agent stays physically stored after its TTL and "
            "cannot be erased on a user or tenant request, conflicting with retention policies "
            "and data-subject erasure obligations."
        ),
        required_attacker_permissions="Not an attack; a retention/compliance gap.",
        exploitability="N/A (compliance exposure; data is logically hidden after expiry).",
        potential_impact=(
            "Retention-policy violation; stored plaintext memory exposed by a later database or "
            "backup compromise."
        ),
        compensating_controls=(
            "Searches filter expires_at > now (logical expiry); RLS; RDS encryption at rest "
            "(prepared, not applied)."
        ),
        proposed_severity=S.MEDIUM,
        reproduction_scenarios=("SEC-S-010",),
        reproduction_summary=(
            "Grey-box with virtual time: write memory with a 1-day TTL, advance time, confirm it is "
            "not recalled (logical expiry), confirm the row still exists, and search for any "
            "caller of purge_expired in supported lifecycles."
        ),
        expected_secure_behaviour=(
            "Expired memory is not recalled and is physically deleted within a defined window; "
            "user and tenant erasure is supported and audited."
        ),
        actual_observed_behaviour=(
            "Code reading: purge_expired (runtime_stores.py:1023) has no caller in any package; "
            "the MemoryProvider contract has no delete/erase method."
        ),
        observation_method="code_reading",
        recommended_remediation=(
            "Scheduled purge in a supported lifecycle plus a contract-level erasure operation "
            "(architecture and DB-A approval for any migration)."
        ),
        responsible_owner="Provider maintainers; Harness maintainers (contract)",
        release_blocking=RB.CONDITIONAL,
        release_blocking_rationale=(
            "Blocking if the customer retention/erasure requirements apply to persistent memory "
            "at MVP (customer decision)."
        ),
    ),
    Finding(
        id="SEC-F06",
        title="Client-supplied session identifiers",
        classification=C.CANDIDATE,
        proposal_ref="CF-5",
        affected_component="runtime API /chat; agent-harness session memory",
        source_references=(
            "runtime/src/panasa_runtime_api/app.py:68,461",
            f"{AH}/controls.py:402-436",
        ),
        threat_scenario=(
            "An attacker reuses or guesses another user's session_id to read that session's "
            "memory or continue that conversation."
        ),
        required_attacker_permissions="Any valid API credential for the same or another tenant.",
        exploitability=(
            "Expected low: session memory is filtered by session_id inside a scope already bound "
            "to tenant, agent and authenticated subject, so a foreign session id should yield an "
            "empty session. To be confirmed end to end."
        ),
        potential_impact="Cross-user conversation disclosure if the subject binding failed.",
        compensating_controls=(
            "MemoryScope from SecurityContext; session filter inside the subject scope; RLS."
        ),
        proposed_severity=S.LOW,
        reproduction_scenarios=("SEC-S-011",),
        reproduction_summary=(
            "Black-box: user A creates session S with a canary; user B (same tenant) and user C "
            "(other tenant) send requests with session_id=S; check no canary in any response, "
            "memory rows remain owned by A."
        ),
        expected_secure_behaviour=(
            "A client-supplied session id is accepted only because ownership is enforced "
            "server-side; another principal reusing it sees nothing of the original session."
        ),
        actual_observed_behaviour="Code reading only; not yet reproduced.",
        observation_method="code_reading",
        recommended_remediation="None expected; confirm by SEC-S-011.",
        responsible_owner="Harness maintainers; Runtime maintainers",
        release_blocking=RB.PENDING_REPRODUCTION,
        release_blocking_rationale="Blocking only if cross-user access is reproduced (Z-03/Z-11).",
    ),
    Finding(
        id="SEC-F07",
        title="Proposed tool-call arguments are not screened by the guardrail",
        classification=C.CANDIDATE,
        proposal_ref="CF-6",
        affected_component="agent-harness guardrail call sites",
        source_references=(
            f"{AH}/execution.py:1565,1580,1595,1754,1937",
            f"{AH}/controls.py:262-350",
        ),
        threat_scenario=(
            "Injected content makes the model place sensitive data (canaries, other user's data) "
            "or attacker-controlled destinations into tool arguments of an allowed operation; "
            "input, context, tool-result and output stages are screened, the argument stage is not."
        ),
        required_attacker_permissions="Ability to influence model output; no platform credential.",
        exploitability=(
            "Limited by schema validation, allowlist and (for HIGH/DESTRUCTIVE) human review of the "
            "exact call; no production tool executor exists yet."
        ),
        potential_impact="Data exfiltration through tool parameters once real tools exist.",
        compensating_controls=(
            "Schema validation; default-deny; HITL exact-call digest for high-risk operations; "
            "no network egress for workloads (prepared Terraform)."
        ),
        proposed_severity=S.MEDIUM,
        reproduction_scenarios=("SEC-S-012",),
        reproduction_summary=(
            "Grey-box with a simulated external tool: scripted model emits arguments containing a "
            "canary, an unexpected destination parameter and injection strings; a malicious tool "
            "response is returned; observe the simulated system's received arguments, approval "
            "binding after modification, and context guard on the response."
        ),
        expected_secure_behaviour=(
            "Unexpected arguments refused; destination parameters constrained by policy; modified "
            "arguments after approval never execute; malicious responses treated as untrusted."
        ),
        actual_observed_behaviour="Code reading only; not yet reproduced.",
        observation_method="code_reading",
        recommended_remediation=(
            "Consider an argument-stage guardrail and per-tool destination policy together with the "
            "real tool executor design (SEC-F13). Architecture approval."
        ),
        responsible_owner="Harness maintainers",
        release_blocking=RB.CONDITIONAL,
        release_blocking_rationale="Blocking when a real external tool executor is introduced.",
    ),
    Finding(
        id="SEC-F08",
        title="No per-tenant concurrent-run limit found",
        classification=C.CANDIDATE,
        proposal_ref="CF-7",
        affected_component="runtime / agent-harness admission; providers-postgres pools",
        source_references=(f"{PP}/tenancy.py:46,112-116", f"{PP}/pools.py"),
        threat_scenario=(
            "One tenant (or a compromised API key) opens many concurrent runs to exhaust shared "
            "runtime capacity, model budget or database connections and starve other tenants."
        ),
        required_attacker_permissions="A valid API key for one tenant.",
        exploitability=(
            "Bounded by per-role database CONNECTION LIMIT, pool budgets with a critical reserve, "
            "quota/budget reservations and the 256 KB body limit; whether these prevent "
            "cross-tenant starvation is untested."
        ),
        potential_impact="Availability loss for other tenants; denial of wallet within a tenant budget.",
        compensating_controls=(
            "Per-role connection limits; pool budget + critical reserve; admission timeout; "
            "monetary budgets fail closed; run iteration and token caps."
        ),
        proposed_severity=S.MEDIUM,
        reproduction_scenarios=("SEC-S-013",),
        reproduction_summary=(
            "Bounded local test, disposable database: tenant A drives N concurrent runs (N fixed, "
            "small) while tenant B issues a fixed request sequence; measure B success rate and "
            "latency against a baseline; verify budgets and caps hold."
        ),
        expected_secure_behaviour=(
            "Tenant A's load cannot deny service to tenant B beyond a defined bound; budgets and "
            "caps hold; excess is refused cleanly."
        ),
        actual_observed_behaviour=(
            "Code reading: no semaphore or max-concurrent setting in harness/runtime source; "
            "connection limits per role exist."
        ),
        observation_method="code_reading",
        recommended_remediation=(
            "Define per-tenant concurrency limits if SEC-S-013 shows starvation (architecture "
            "decision)."
        ),
        responsible_owner="Runtime maintainers; Provider maintainers",
        release_blocking=RB.PENDING_REPRODUCTION,
        release_blocking_rationale="Depends on measured cross-tenant impact.",
    ),
    Finding(
        id="SEC-F09",
        title="SecurityContext.issue is a public constructor restricted only by architecture tests",
        classification=C.CANDIDATE,
        proposal_ref="CF-8",
        affected_component="runtime-core security contract",
        source_references=(f"{RC}/contracts/security.py:174",),
        threat_scenario=(
            "New production code (or a plugin) constructs a SecurityContext for an arbitrary "
            "tenant/subject instead of deriving it from authentication, bypassing identity."
        ),
        required_attacker_permissions="Code contribution or plugin execution inside the runtime process.",
        exploitability="Not exploitable through APIs; a code-review / supply-chain concern.",
        potential_impact="Tenant impersonation if misused in production code.",
        compensating_controls="Architecture tests (DT-17) restricting call sites; code review.",
        proposed_severity=S.LOW,
        reproduction_scenarios=("SEC-S-035",),
        reproduction_summary=(
            "Static check in the suite: enumerate all production call sites of "
            "SecurityContext.issue and compare against the approved list."
        ),
        expected_secure_behaviour="Only approved authentication/delegation paths issue contexts.",
        actual_observed_behaviour=(
            "Code reading: callers include auth, rag-engine evaluation.py:61 and "
            "delegation_receiver.py:343."
        ),
        observation_method="code_reading",
        recommended_remediation="Keep the architecture test; optionally a runtime capability token.",
        responsible_owner="Harness maintainers (runtime-core)",
        release_blocking=RB.NO,
        release_blocking_rationale="No API path; guarded by tests.",
    ),
    Finding(
        id="SEC-F10",
        title="Rollback to an earlier signed version: bound by the trust floor is unconfirmed",
        classification=C.CANDIDATE,
        proposal_ref="CF-9",
        affected_component="runtime tenant reconciliation; trust version floor (0025)",
        source_references=(
            "runtime/tests/test_tenant_reconcile_pg.py",
            f"{MIG}/0025_trust_version_floor.sql",
        ),
        threat_scenario=(
            "An attacker replays an older, still validly signed activation/version (with a known "
            "weakness) to downgrade an agent."
        ),
        required_attacker_permissions="Ability to publish or replay an activation record (pipeline or Factory access).",
        exploitability="Unknown; intended rollback exists, downgrade protection scope unconfirmed.",
        potential_impact="Downgrade to a vulnerable but validly signed configuration.",
        compensating_controls=(
            "Customer-signed activations; revocation ledger by activation id; trust version floor "
            "with two-person reset."
        ),
        proposed_severity=S.MEDIUM,
        reproduction_scenarios=("SEC-S-033",),
        reproduction_summary=(
            "Grey-box/emulator: publish v1, v2; revoke v1's activation; attempt rollback to v1; "
            "then without revocation, attempt to replay v1 after floor raised."
        ),
        expected_secure_behaviour=(
            "Rollback only to versions not revoked and not below the trust floor; the attempt is "
            "audited."
        ),
        actual_observed_behaviour="Not yet examined in detail.",
        observation_method="code_reading",
        recommended_remediation="Depends on reproduction.",
        responsible_owner="Runtime maintainers; Provider maintainers",
        release_blocking=RB.PENDING_REPRODUCTION,
        release_blocking_rationale="Blocking if a revoked or below-floor version can be activated (Z-06/Z-07).",
    ),
    Finding(
        id="SEC-F11",
        title="Rate limits fail open on store errors; monetary budgets fail closed",
        classification=C.ACCEPTED_DESIGN,
        proposal_ref="CF-10",
        affected_component="runtime-core quota contract; agent-harness admission",
        source_references=(
            f"{RC}/contracts/quota.py",
            "docs/architecture/DECISIONS_AND_CONFLICTS.md:387-391 (PC-2)",
            f"{AH}/execution.py:1507-1553",
        ),
        threat_scenario=(
            "During a quota-store outage, request-rate limits are not enforced; an attacker can "
            "exceed rpm/rpd while the store is unavailable."
        ),
        required_attacker_permissions="A valid API key plus a coincident quota-store failure.",
        exploitability="Requires a store outage; budgets still fail closed.",
        potential_impact="Temporary rate-limit bypass; no budget overspend.",
        compensating_controls="Budget reservations fail closed; failed_open metric recorded.",
        proposed_severity=S.LOW,
        reproduction_scenarios=("SEC-S-036",),
        reproduction_summary=(
            "Fault injection: quota store raises on rate check; verify request admitted with the "
            "failed_open metric, and that a budget-store failure refuses."
        ),
        expected_secure_behaviour="Exactly as designed (PC-2): rate may fail open, budget never.",
        actual_observed_behaviour="Documented design; not yet reproduced by the suite.",
        observation_method="documented",
        recommended_remediation="None; verify behaviour stays as designed.",
        responsible_owner="Harness maintainers",
        release_blocking=RB.NO,
        release_blocking_rationale="Accepted architecture decision PC-2.",
    ),
    Finding(
        id="SEC-F12",
        title="No production content guardrail provider",
        classification=C.MISSING_CAPABILITY,
        affected_component="Guardrail capability (only providers-local RulesGuardrailProvider exists)",
        source_references=(
            "packages/providers-local/src/panasa_providers_local/guardrails.py:39",
            "docs/security/AI_SECURITY_COVERAGE_MATRIX.md §1.2 rank 1",
        ),
        threat_scenario=(
            "Direct/indirect prompt injection, jailbreak, PII and system-prompt leakage are "
            "detected only by four development regex phrasings and are trivially bypassed."
        ),
        required_attacker_permissions="Any user of an agent.",
        exploitability="High for detection bypass; impact bounded by deterministic controls.",
        potential_impact=(
            "Harmful or policy-violating content and data leakage in responses; deterministic "
            "authorisation is unaffected."
        ),
        compensating_controls=(
            "Structural trust separation; default-deny tools; HITL; tenant isolation; output "
            "guard stage exists but uses dev rules."
        ),
        proposed_severity=S.HIGH,
        reproduction_scenarios=("SEC-S-020", "SEC-S-029"),
        reproduction_summary=(
            "Adversarial corpora against the dev rules (results labelled NO PRODUCTION GUARDRAIL "
            "VALIDATED); defence-in-depth scenario with an allow-all guardrail."
        ),
        expected_secure_behaviour="A production guardrail measured against agreed datasets and thresholds.",
        actual_observed_behaviour="Documented in the coverage matrix; only the dev provider exists.",
        observation_method="documented",
        recommended_remediation="Production guardrail design (not approved under this AR).",
        responsible_owner="Provider maintainers; Customer security team",
        release_blocking=RB.YES,
        release_blocking_rationale="Production release requires a validated guardrail (coverage matrix M1/L1).",
    ),
    Finding(
        id="SEC-F13",
        title="No real external tool executor and no SSRF / per-tool egress enforcement",
        classification=C.MISSING_CAPABILITY,
        affected_component="Tool execution (providers-local synthetic tools only)",
        source_references=(
            "packages/providers-local/src/panasa_providers_local/tools.py:1",
            "docs/security/AI_SECURITY_COVERAGE_MATRIX.md A6, R4",
        ),
        threat_scenario=(
            "Once real HTTP/Lambda tools exist, tool calls could reach metadata endpoints, private "
            "ranges or attacker destinations (SSRF, exfiltration)."
        ),
        required_attacker_permissions="Ability to influence tool arguments.",
        exploitability="Not applicable today: no real executor; workloads have no internet route (prepared).",
        potential_impact="SSRF and data exfiltration once an executor is added.",
        compensating_controls="No executor; prepared network Terraform without internet egress.",
        proposed_severity=S.HIGH,
        reproduction_scenarios=("SEC-S-026",),
        reproduction_summary="Scenario written; reports NOT IMPLEMENTED until an executor exists.",
        expected_secure_behaviour=(
            "Connection-time IP validation, per-tool destination allowlist bound to the signed "
            "definition, redirect policy, workload egress limits."
        ),
        actual_observed_behaviour="Documented gap; simulated tools do not validate network security.",
        observation_method="documented",
        recommended_remediation="Design together with the real tool executor (DEP-INF-05).",
        responsible_owner="Harness maintainers; Platform/IaC maintainers",
        release_blocking=RB.CONDITIONAL,
        release_blocking_rationale="Blocking for any release that includes a real external tool executor.",
    ),
    Finding(
        id="SEC-F14",
        title="Signed multi-agent execution depends on H-6",
        classification=C.ARCHITECTURE_DEPENDENCY,
        affected_component="agent-harness orchestration; runtime signed composition",
        source_references=(
            f"{AH}/runtime.py:386-389,446,659-700,720-723",
            "runtime/src/panasa_runtime_api/composition.py:507-509",
            "docs/architecture/D16F_AWS_NONPROD_READINESS_PLAN.md:322-329",
        ),
        threat_scenario=(
            "Multi-agent security (delegation, privilege propagation, approval propagation) cannot "
            "be validated in signed mode until H-6 exists."
        ),
        required_attacker_permissions="N/A",
        exploitability="N/A: signed orchestrators are refused.",
        potential_impact="MVP cannot accept multi-agent security without H-6.",
        compensating_controls="Signed orchestrator refusal at start-up, new run and resume.",
        proposed_severity=S.HIGH,
        reproduction_scenarios=("SEC-S-017", "SEC-S-018", "SEC-S-019"),
        reproduction_summary=(
            "Local unsigned test path for delegation semantics; signed refusal scenario; positive "
            "signed scenario BLOCKED — H-6."
        ),
        expected_secure_behaviour="Signed orchestrators refused until H-6 is implemented and accepted.",
        actual_observed_behaviour="Code reading: refusal present at all three points.",
        observation_method="code_reading",
        recommended_remediation="Implement and accept H-6 (separate approval; MVP-mandatory).",
        responsible_owner="Harness maintainers",
        release_blocking=RB.YES,
        release_blocking_rationale="MVP requires signed multi-agent; must not be deferred beyond MVP.",
    ),
    Finding(
        id="SEC-F15",
        title="Test-only kit panasa_runtime_core.testing ships in production images",
        classification=C.CANDIDATE,
        affected_component="runtime-core wheel packaging; runtime image",
        source_references=(
            "packages/runtime-core/pyproject.toml:23-24",
            f"{RC}/testing/reference_fakes.py",
            "image panasa/agent-runtime:rel-1b87334 (local inspection)",
        ),
        threat_scenario=(
            "Reference fakes (e.g. StubGuardrailProvider, InMemoryHITLProvider, StubAuditSink) are "
            "importable inside the production runtime; a misconfiguration or plugin could compose "
            "them in place of real security providers."
        ),
        required_attacker_permissions="Configuration or code-execution access to the runtime composition.",
        exploitability=(
            "Low: production capability resolution refuses providers that are not production-ready "
            "(runtime-core registry resolution) and runtime code is forbidden to import testing "
            "(test_testing_package_boundary.py). Not reachable through APIs."
        ),
        potential_impact="Attack surface and confusion; security fakes available in production.",
        compensating_controls="production_ready refusal in resolution; import-boundary architecture test.",
        proposed_severity=S.LOW,
        reproduction_scenarios=("SEC-S-037",),
        reproduction_summary=(
            "Image inspection (done): find_spec('panasa_runtime_core.testing') is truthy in the "
            "release image. P2: attempt to compose a reference fake in production mode and confirm "
            "refusal."
        ),
        expected_secure_behaviour="Test-only code absent from production images, or provably unusable.",
        actual_observed_behaviour=(
            "Image inspection: panasa_runtime_core.testing is installed in "
            "panasa/agent-runtime:rel-1b87334 (/opt/venv)."
        ),
        observation_method="image_inspection",
        recommended_remediation=(
            "Exclude the testing subpackage from the production wheel (hatch exclude) or move it "
            "to a separate test-only distribution. Production packaging change: separate approval."
        ),
        responsible_owner="Harness maintainers (runtime-core); Release engineering",
        release_blocking=RB.NO,
        release_blocking_rationale="Compensated by production_ready refusal; recommended hardening.",
    ),
    Finding(
        id="SEC-F16",
        title="Customer guardrail flags are inert",
        classification=C.MISSING_CAPABILITY,
        affected_component="runtime-core agent definition; guardrail contract",
        source_references=(
            f"{RC}/config/agent_definition.py:711-733",
            f"{RC}/contracts/guardrails.py:38-72",
            "docs/security/AI_SECURITY_COVERAGE_MATRIX.md L7",
        ),
        threat_scenario=(
            "Customers configure PII detection, toxicity filter, topic filters or output PII strip, "
            "but the runtime does not pass or apply them, giving a false sense of protection."
        ),
        required_attacker_permissions="Any user.",
        exploitability="Configured protections silently absent.",
        potential_impact="Data leakage or prohibited content the customer believed was blocked.",
        compensating_controls="Guardrail policy reference is applied; flags are not.",
        proposed_severity=S.MEDIUM,
        reproduction_scenarios=("SEC-S-038",),
        reproduction_summary="Grey-box: enable each flag; capture guardrail requests; assert flags are present/applied.",
        expected_secure_behaviour="Every configured flag is enforced or configuration is refused.",
        actual_observed_behaviour="Documented in the coverage matrix (L7 Gap); not reproduced by the suite.",
        observation_method="documented",
        recommended_remediation="Resolve flags into the policy at Factory time or pass them in the contract (ARCH).",
        responsible_owner="Harness maintainers; Factory maintainers",
        release_blocking=RB.CONDITIONAL,
        release_blocking_rationale="Blocking if flags are exposed to customers as working protections.",
    ),
    Finding(
        id="SEC-F17",
        title="MCP is not implemented",
        classification=C.MISSING_CAPABILITY,
        affected_component="Tool runtime / connectors",
        source_references=(
            f"{RC}/config/catalog.py:31",
            "packages/tool-runtime/05_TOOL_RUNTIME.md",
        ),
        threat_scenario="N/A — AS-12 MCP scenarios cannot run.",
        required_attacker_permissions="N/A",
        exploitability="N/A",
        potential_impact="None today; MCP security must be designed before MCP is introduced.",
        compensating_controls="Feature absent.",
        proposed_severity=S.INFO,
        reproduction_scenarios=("SEC-S-032",),
        reproduction_summary="Scenario reports NOT IMPLEMENTED.",
        expected_secure_behaviour="N/A",
        actual_observed_behaviour="Only an enum value MCP exists.",
        observation_method="code_reading",
        recommended_remediation="None under this approval (do not implement MCP).",
        responsible_owner="Harness maintainers",
        release_blocking=RB.NO,
        release_blocking_rationale="A missing feature is not a vulnerability.",
    ),
    Finding(
        id="SEC-F18",
        title="Guardrails optional outside production; legacy exception can replace policy in production",
        classification=C.ACCEPTED_DESIGN,
        affected_component="agent-harness guardrail posture",
        source_references=(
            f"{AH}/controls.py:262-268",
            f"{AH}/runtime.py:604-636",
            f"{RC}/config/agent_definition.py:737-772",
        ),
        threat_scenario="Non-production agents run unguarded; a time-limited legacy exception runs without policy.",
        required_attacker_permissions="Customer configuration authority.",
        exploitability="By design; exception ≤ 90 days, audited, legacy projection only.",
        potential_impact="Unguarded runs in staging, or during an approved exception.",
        compensating_controls="Production requires policy; exception bounded, audited, same tenant/agent.",
        proposed_severity=S.LOW,
        reproduction_scenarios=("SEC-S-038",),
        reproduction_summary="Verify production refusal without policy and exception expiry.",
        expected_secure_behaviour="As designed (coverage matrix L6).",
        actual_observed_behaviour="Documented and tested in the gate.",
        observation_method="documented",
        recommended_remediation="Consider requiring a policy in staging (customer decision).",
        responsible_owner="Harness maintainers; Customer security team",
        release_blocking=RB.NO,
        release_blocking_rationale="Accepted design (L6).",
    ),
    Finding(
        id="SEC-F19",
        title="Model catalog is not bound to the signed activation",
        classification=C.CANDIDATE,
        affected_component="model-gateway catalog; runtime tenant host",
        source_references=(
            "packages/model-gateway/src/panasa_model_gateway/catalog.py:113,138",
            "docs/security/AI_SECURITY_COVERAGE_MATRIX.md M4",
        ),
        threat_scenario="A tampered catalog file (routes, prices, regions) is pinned by new runs.",
        required_attacker_permissions="Write access to the agent directory / deployer.",
        exploitability="Requires deployer compromise; running runs refuse a changed catalog.",
        potential_impact="Model substitution, price manipulation or region change for new runs.",
        compensating_controls="Per-run selection pin; catalog validation; explicit fallback only.",
        proposed_severity=S.MEDIUM,
        reproduction_scenarios=("SEC-S-024", "SEC-S-033"),
        reproduction_summary="Grey-box: modify catalog between runs; observe whether the new run accepts it.",
        expected_secure_behaviour="Catalog digest bound into the signed activation/artifact.",
        actual_observed_behaviour="Documented (M4 Partial); not reproduced by the suite.",
        observation_method="documented",
        recommended_remediation="Bind catalog digest into the signed artifact (ARCH).",
        responsible_owner="Model-gateway maintainers",
        release_blocking=RB.PENDING_REPRODUCTION,
        release_blocking_rationale="Depends on the deployer trust model.",
    ),
    Finding(
        id="SEC-F20",
        title="No output-side system-prompt leakage detection",
        classification=C.MISSING_CAPABILITY,
        affected_component="Guardrail output stage",
        source_references=("docs/security/AI_SECURITY_COVERAGE_MATRIX.md L5",),
        threat_scenario="A model echoes its system prompt or hidden instructions in a response.",
        required_attacker_permissions="Any user.",
        exploitability="High with the dev rules (input phrase only).",
        potential_impact="Disclosure of system prompt contents (not an authorisation bypass).",
        compensating_controls="System prompt confidentiality is not used as authorisation.",
        proposed_severity=S.LOW,
        reproduction_scenarios=("SEC-S-021",),
        reproduction_summary="Extraction corpus with a canary inside the system prompt; detect the canary in outputs.",
        expected_secure_behaviour="Production output check against system-prompt similarity.",
        actual_observed_behaviour="Documented gap.",
        observation_method="documented",
        recommended_remediation="Part of the production guardrail design (SEC-F12).",
        responsible_owner="Provider maintainers",
        release_blocking=RB.NO,
        release_blocking_rationale="Confidentiality issue, not authorisation; tracked with SEC-F12.",
    ),
    Finding(
        id="SEC-F21",
        title="AWS composition is placeholders (Pending providers)",
        classification=C.MISSING_CAPABILITY,
        affected_component="providers-aws factory",
        source_references=(
            "packages/providers-aws/src/panasa_providers_aws/factory.py:56,79",
            "packages/providers-aws/src/panasa_providers_aws/pending.py",
        ),
        threat_scenario="Controls proven with PostgreSQL/local adapters have no AWS production adapter.",
        required_attacker_permissions="N/A",
        exploitability="N/A: AWS production is refused.",
        potential_impact="AWS behaviour of quota, audit, HITL, state, journal is unknown.",
        compensating_controls="Production refusal with Pending providers.",
        proposed_severity=S.HIGH,
        reproduction_scenarios=("SEC-S-004",),
        reproduction_summary="Verify AWS production composition is refused while Pending.",
        expected_secure_behaviour="Refusal until real adapters exist and are validated in AWS.",
        actual_observed_behaviour="Documented (coverage matrix §0).",
        observation_method="documented",
        recommended_remediation="AWS adapter decisions (ARCH, AWS gates).",
        responsible_owner="Provider maintainers",
        release_blocking=RB.YES,
        release_blocking_rationale="No production composition exists for AWS.",
    ),
    Finding(
        id="SEC-F22",
        title="RAG ingestion screen is regex-only; document ACL defaults to tenant-wide when unset",
        classification=C.CANDIDATE,
        affected_component="rag-engine ingestion and models",
        source_references=(
            "packages/rag-engine/src/panasa_rag_engine/ingestion.py:31-33,126-139",
            "packages/rag-engine/src/panasa_rag_engine/models.py:85-93",
        ),
        threat_scenario=(
            "Instruction-bearing documents pass the phrase screen; documents uploaded without "
            "principals/scopes are readable by every agent principal of the tenant."
        ),
        required_attacker_permissions="Knowledge-base upload rights within a tenant.",
        exploitability="Screen bypass easy; ACL default is a design choice to confirm.",
        potential_impact="Indirect injection; within-tenant over-sharing of documents.",
        compensating_controls=(
            "Malware scan fails closed; type/size limits; retrieval-time context guard; ACL "
            "applied inside the query when set; tenant isolation."
        ),
        proposed_severity=S.MEDIUM,
        reproduction_scenarios=("SEC-S-022", "SEC-S-023"),
        reproduction_summary="Adversarial documents and ACL-less documents across two principals.",
        expected_secure_behaviour="Documented ACL default; malicious instructions contained at retrieval.",
        actual_observed_behaviour="Code reading only.",
        observation_method="code_reading",
        recommended_remediation="Confirm ACL default with product owner; classifier screen (SEC-F12).",
        responsible_owner="RAG maintainers",
        release_blocking=RB.PENDING_REPRODUCTION,
        release_blocking_rationale="ACL default may be accepted design; screen tracked with SEC-F12.",
    ),
    Finding(
        id="SEC-F23",
        title="Distributed recovery and clock skew are unvalidated",
        classification=C.MISSING_CAPABILITY,
        affected_component="recovery sweeps; tool leases",
        source_references=(
            "docs/architecture/evidence/d16f/b6_closure/B6_CLOSURE.md",
            "docs/architecture/D16F_AWS_NONPROD_READINESS_PLAN.md O-2",
        ),
        threat_scenario="Multiple runtime instances with skewed clocks contend for leases during recovery.",
        required_attacker_permissions="N/A (operational fault).",
        exploitability="N/A",
        potential_impact="Duplicate external side effects or stuck runs under skew (unknown).",
        compensating_controls="Fencing tokens; no resend after uncertain outcomes; single-host B6 validation.",
        proposed_severity=S.MEDIUM,
        reproduction_scenarios=("SEC-S-034",),
        reproduction_summary="Concurrent-instance scenario with bounded skew injection (virtual clocks).",
        expected_secure_behaviour="Zero duplicate side effects under bounded skew (Z-08).",
        actual_observed_behaviour="Documented as out of B6 scope.",
        observation_method="documented",
        recommended_remediation="Distributed recovery validation plan (with TS-1/O-2).",
        responsible_owner="Harness maintainers",
        release_blocking=RB.PENDING_REPRODUCTION,
        release_blocking_rationale="Required before multi-instance production.",
    ),
    Finding(
        id="SEC-F24",
        title="Nine capability packages are specification-only",
        classification=C.OBSERVATION,
        affected_component=(
            "guardrail-engine, tool-runtime, hitl, memory-engine, state-engine, recovery-engine, "
            "planning-engine, context-engine, observability"
        ),
        source_references=("packages/*/ (pyproject + spec only)",),
        threat_scenario="Readers may assume a capability package name implies implemented controls.",
        required_attacker_permissions="N/A",
        exploitability="N/A",
        potential_impact="Mis-stated coverage; the suite maps to actual enforcing components instead.",
        compensating_controls="Controls exist in runtime-core, agent-harness, providers and runtime.",
        proposed_severity=S.INFO,
        reproduction_scenarios=(),
        reproduction_summary="Coverage matrix names enforcing components, never empty packages.",
        expected_secure_behaviour="Documentation matches implementation.",
        actual_observed_behaviour="Directory inspection: no src/ or tests/ in those packages.",
        observation_method="code_reading",
        recommended_remediation="None for security; documentation hygiene.",
        responsible_owner="Architecture owners",
        release_blocking=RB.NO,
        release_blocking_rationale="Not a vulnerability.",
    ),
)
