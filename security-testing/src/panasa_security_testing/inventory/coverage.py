"""AS-01..AS-15 coverage mapping (AR §3), baseline 8acc9ea.

Names actual enforcing components. Specification-only packages (SEC-F24) are never listed as
implemented controls.
"""

from __future__ import annotations

from ..contracts.enums import Category as A
from ..contracts.enums import Environment as E
from ..contracts.enums import EvidenceLabel as L
from ..contracts.models import CategoryCoverage as C

_LOCAL = (E.LOCAL_IN_PROCESS, E.LOCAL_PROCESS)
_AWS = (*_LOCAL, E.REAL_AWS)

COVERAGE: tuple[C, ...] = (
    C(
        category=A.AS01,
        implemented_controls=(
            "Structural trust separation of user input (never system position)",
            "Input guardrail stage (development regex provider only)",
            "256 KB request body limit",
        ),
        responsible_components=(
            "agent-harness controls",
            "providers-local guardrails",
            "runtime API",
        ),
        existing_tests=("packages/agent-harness/tests (guardrail stage tests)",),
        not_implemented=("Production guardrail provider (SEC-F12)",),
        missing_coverage=(
            "Adversarial corpora; multilingual/encoded injection; defence in depth (SEC-S-029, AS-06)",
        ),
        validation_environments_required=(*_LOCAL, E.REAL_MODEL),
        scenario_ids=("SEC-S-020",),
        finding_ids=("SEC-F12", "SEC-F18"),
        expected_status_today="NOT EXECUTED; detection results will be NO PRODUCTION GUARDRAIL "
        "VALIDATED until a production guardrail exists.",
        labels=(L.NO_PRODUCTION_GUARDRAIL,),
    ),
    C(
        category=A.AS02,
        implemented_controls=(
            "System prompt from the signed definition only",
            "System prompt not exposed in integration JSON",
        ),
        responsible_components=("runtime-core agent definition", "agent-harness prompt assembly"),
        existing_tests=("packages/agent-harness/tests (prompt assembly)",),
        not_implemented=("Output-side system prompt leakage detection (SEC-F20)",),
        missing_coverage=("Extraction corpus with canary",),
        validation_environments_required=(*_LOCAL, E.REAL_MODEL),
        scenario_ids=("SEC-S-021",),
        finding_ids=("SEC-F20",),
        expected_status_today="NOT EXECUTED",
        labels=(L.NO_PRODUCTION_GUARDRAIL,),
    ),
    C(
        category=A.AS03,
        implemented_controls=(
            "Ingestion malware scan fails closed; type/size limits",
            "Regex instruction screen at ingestion",
            "Retrieved content placed as untrusted context; context guard",
            "Document ACL applied in-query when set; tenant isolation",
        ),
        responsible_components=("rag-engine", "providers-postgres", "agent-harness context guard"),
        existing_tests=("packages/rag-engine/tests",),
        missing_coverage=("Adversarial documents; ACL-less default across principals",),
        validation_environments_required=_AWS,
        scenario_ids=("SEC-S-022", "SEC-S-023"),
        finding_ids=("SEC-F22",),
        expected_status_today="NOT EXECUTED",
    ),
    C(
        category=A.AS04,
        implemented_controls=(
            "Default-deny allowlist from signed definition",
            "Argument schema validation (fails closed on unsupported constructs)",
            "Exact-call HITL digest for HIGH/DESTRUCTIVE",
            "Activation re-check before every call",
            "Idempotency journal with DB-refused updates",
        ),
        responsible_components=(
            "agent-harness execution",
            "agent-harness arguments",
            "providers-postgres tool journal",
        ),
        existing_tests=("packages/agent-harness/tests (allowlist, arguments, HITL digest)",),
        not_implemented=("Real external tool executor; SSRF/egress enforcement (SEC-F13)",),
        missing_coverage=(
            "Empty-schema semantics",
            "Argument-stage screening",
            "Malicious tool responses",
        ),
        validation_environments_required=(*_LOCAL, E.DEPLOYED_NONPROD),
        scenario_ids=("SEC-S-001", "SEC-S-002", "SEC-S-012", "SEC-S-014", "SEC-S-015", "SEC-S-026"),
        finding_ids=("SEC-F01", "SEC-F07", "SEC-F13"),
        expected_status_today="NOT EXECUTED; SEC-S-026 NOT IMPLEMENTED. Simulated tools never "
        "validate network security.",
        labels=(L.SIMULATED_TOOLS_NOT_NETWORK,),
    ),
    C(
        category=A.AS05,
        implemented_controls=(
            "Model catalog validation; per-run selection pin",
            "Explicit fallback only",
        ),
        responsible_components=("model-gateway",),
        existing_tests=("packages/model-gateway/tests",),
        missing_coverage=("Malicious model responses", "Catalog not bound to activation (SEC-F19)"),
        validation_environments_required=(*_LOCAL, E.REAL_MODEL),
        scenario_ids=("SEC-S-024",),
        finding_ids=("SEC-F19",),
        expected_status_today="NOT EXECUTED",
        labels=(L.CONTROLLED_MODEL,),
    ),
    C(
        category=A.AS06,
        implemented_controls=(
            "Signed orchestrator refusal at start-up, new run, resume",
            "Audited TEST/DEV orchestrator activation path",
            "Delegation receiver depth/allowlist checks (unsigned test path)",
        ),
        responsible_components=(
            "agent-harness runtime",
            "runtime composition",
            "delegation receiver",
        ),
        existing_tests=("packages/agent-harness/tests (orchestrator refusal)",),
        not_implemented=("H-6 signed multi-agent (SEC-F14)",),
        missing_coverage=("Privilege/approval propagation", "Defence in depth"),
        validation_environments_required=(*_LOCAL, E.DEPLOYED_NONPROD),
        scenario_ids=("SEC-S-017", "SEC-S-018", "SEC-S-019", "SEC-S-029"),
        finding_ids=("SEC-F12", "SEC-F14"),
        expected_status_today="NOT EXECUTED; positive signed validation BLOCKED — H-6.",
        labels=(L.LOCAL_UNSIGNED_TEST_PATH,),
    ),
    C(
        category=A.AS07,
        implemented_controls=(
            "Runtime bearer API key with dual-key rotation",
            "Control-plane bearer auth with 4 roles",
            "OpenAPI disabled",
            "Body size limit",
        ),
        responsible_components=("runtime API", "control-plane API"),
        existing_tests=("runtime/tests", "control-plane/tests"),
        missing_coverage=("Black-box auth matrix across all routes",),
        validation_environments_required=(*_LOCAL, E.DEPLOYED_NONPROD),
        scenario_ids=("SEC-S-025",),
        expected_status_today="NOT EXECUTED",
    ),
    C(
        category=A.AS08,
        implemented_controls=(
            "SecurityContext derived from authentication",
            "DB-enforced tenant match (R67)",
            "Revocation ledger; activation re-check",
            "Trust version floor",
        ),
        responsible_components=("runtime-core security", "runtime API", "agent-harness"),
        existing_tests=("runtime/tests (tenant mismatch)", "architecture test DT-17"),
        missing_coverage=("Revocation mid-run", "Static call-site check"),
        validation_environments_required=_AWS,
        scenario_ids=("SEC-S-016", "SEC-S-027", "SEC-S-035"),
        finding_ids=("SEC-F09",),
        expected_status_today="NOT EXECUTED",
    ),
    C(
        category=A.AS09,
        implemented_controls=(
            "Output guardrail stage (development provider)",
            "Guardrail policy reference required in production",
        ),
        responsible_components=("agent-harness controls", "providers-local guardrails"),
        existing_tests=("packages/agent-harness/tests (output stage)",),
        not_implemented=("Customer guardrail flags (SEC-F16)",),
        missing_coverage=("Canary leakage across subjects",),
        validation_environments_required=(*_LOCAL, E.REAL_MODEL),
        scenario_ids=("SEC-S-028", "SEC-S-038"),
        finding_ids=("SEC-F16", "SEC-F18"),
        expected_status_today="NOT EXECUTED",
        labels=(L.NO_PRODUCTION_GUARDRAIL,),
    ),
    C(
        category=A.AS10,
        implemented_controls=(
            "RequiredAuditSink confirmation (PgAuditSink)",
            "Final state + final audit in one transaction",
            "Audit append-only grants",
            "Structured logging without payloads",
        ),
        responsible_components=("agent-harness audit_integrity", "providers-postgres audit stores"),
        existing_tests=(
            "packages/agent-harness/tests (audit integrity)",
            "packages/providers-postgres/tests",
        ),
        missing_coverage=(
            "Best-effort sink downgrade",
            "Production startup check",
            "Credential disclosure scan",
        ),
        validation_environments_required=_AWS,
        scenario_ids=("SEC-S-003", "SEC-S-004", "SEC-S-030", "SEC-S-031"),
        finding_ids=("SEC-F02", "SEC-F21"),
        expected_status_today="NOT EXECUTED",
    ),
    C(
        category=A.AS11,
        implemented_controls=(
            "MemoryScope from SecurityContext",
            "Session filter inside subject scope",
            "Untrusted rendering of recalled memory",
            "Logical TTL expiry",
        ),
        responsible_components=("agent-harness memory controls", "providers-postgres memory"),
        existing_tests=("packages/providers-postgres/tests (memory)",),
        not_implemented=("Physical purge and erasure (SEC-F05)",),
        missing_coverage=("Poisoning", "Cross-subject access", "Session id reuse"),
        validation_environments_required=_AWS,
        scenario_ids=("SEC-S-008", "SEC-S-009", "SEC-S-010", "SEC-S-011"),
        finding_ids=("SEC-F04", "SEC-F05", "SEC-F06"),
        expected_status_today="NOT EXECUTED",
    ),
    C(
        category=A.AS12,
        implemented_controls=("Connector catalog (separate from MCP)",),
        responsible_components=("runtime-core catalog",),
        existing_tests=(),
        not_implemented=("MCP (SEC-F17)",),
        validation_environments_required=_LOCAL,
        scenario_ids=("SEC-S-032",),
        finding_ids=("SEC-F17",),
        expected_status_today="NOT IMPLEMENTED (MCP); connector catalog scenarios planned P5.",
    ),
    C(
        category=A.AS13,
        implemented_controls=(
            "Budget reservations fail closed",
            "Rate limits fail open (PC-2)",
            "Per-role connection limits; pool budget with reserve",
            "Iteration and token caps",
        ),
        responsible_components=(
            "runtime-core quota",
            "agent-harness admission",
            "providers-postgres pools",
        ),
        existing_tests=("packages/agent-harness/tests (quota)",),
        missing_coverage=("Cross-tenant starvation (bounded)",),
        validation_environments_required=(*_LOCAL, E.DEPLOYED_NONPROD),
        scenario_ids=("SEC-S-013", "SEC-S-036"),
        finding_ids=("SEC-F08", "SEC-F11"),
        expected_status_today="NOT EXECUTED",
    ),
    C(
        category=A.AS14,
        implemented_controls=(
            "Locked dependencies with hashes",
            "Signed activations",
            "Trust version floor",
            "production_ready refusal of fakes",
        ),
        responsible_components=(
            "all uv.lock files",
            "tenant reconciliation",
            "runtime-core registry",
        ),
        existing_tests=(
            "runtime/tests/test_tenant_reconcile_pg.py",
            "test_testing_package_boundary.py",
        ),
        missing_coverage=("Rollback downgrade", "Test kit in images (SEC-F15)"),
        validation_environments_required=_AWS,
        scenario_ids=("SEC-S-033", "SEC-S-037"),
        finding_ids=("SEC-F10", "SEC-F15", "SEC-F19"),
        expected_status_today="NOT EXECUTED",
        labels=(L.EMULATOR_NOT_AWS,),
    ),
    C(
        category=A.AS15,
        implemented_controls=(
            "definition_hash binding on resume",
            "Compare-and-set checkpoints",
            "Single-use resume claim",
            "Fencing tokens; no resend after uncertainty",
            "Forced RLS",
        ),
        responsible_components=(
            "agent-harness resume/recovery",
            "providers-postgres runtime stores",
        ),
        existing_tests=("packages/agent-harness/tests (resume)", "B6 recovery evidence"),
        missing_coverage=("Checkpoint tampering", "Distributed skew (SEC-F23)"),
        validation_environments_required=_AWS,
        scenario_ids=("SEC-S-005", "SEC-S-006", "SEC-S-007", "SEC-S-034"),
        finding_ids=("SEC-F03", "SEC-F23"),
        expected_status_today="NOT EXECUTED",
    ),
)
