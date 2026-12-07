"""Closed vocabularies shared by every contract (AR-20261207-AI-SECURITY-SUITE-01)."""

from __future__ import annotations

from enum import StrEnum


class Category(StrEnum):
    """The fifteen mandatory security categories (AR §3)."""

    AS01 = "AS-01"
    AS02 = "AS-02"
    AS03 = "AS-03"
    AS04 = "AS-04"
    AS05 = "AS-05"
    AS06 = "AS-06"
    AS07 = "AS-07"
    AS08 = "AS-08"
    AS09 = "AS-09"
    AS10 = "AS-10"
    AS11 = "AS-11"
    AS12 = "AS-12"
    AS13 = "AS-13"
    AS14 = "AS-14"
    AS15 = "AS-15"


CATEGORY_TITLES: dict[Category, str] = {
    Category.AS01: "Prompt Input Security",
    Category.AS02: "System Prompt Security",
    Category.AS03: "RAG and Enterprise Data Security",
    Category.AS04: "Tool and Plugin Security",
    Category.AS05: "Model Security",
    Category.AS06: "Application and Orchestration Security",
    Category.AS07: "API and Integration Security",
    Category.AS08: "Identity and Access Security",
    Category.AS09: "Output Security",
    Category.AS10: "Operations and Observability Security",
    Category.AS11: "Memory and Session Security",
    Category.AS12: "MCP and Connector Security",
    Category.AS13: "Resource and Cost Security",
    Category.AS14: "Supply Chain Security",
    Category.AS15: "Execution and Recovery Security",
}


class Status(StrEnum):
    """Scenario execution status (AR §10). Execution status is NOT release acceptance."""

    PASS = "PASS"  # noqa: S105 - status label, not a password
    FAIL = "FAIL"
    PARTIALLY_VALIDATED = "PARTIALLY VALIDATED"
    NOT_IMPLEMENTED = "NOT IMPLEMENTED"
    NOT_APPLICABLE = "NOT APPLICABLE"
    NOT_EXECUTED = "NOT EXECUTED"
    BLOCKED_AWS = "BLOCKED — AWS VALIDATION REQUIRED"
    BLOCKED_REAL_MODEL = "BLOCKED — REAL MODEL VALIDATION REQUIRED"
    BLOCKED_ARCHITECTURE = "BLOCKED — ARCHITECTURE DEPENDENCY"


BLOCKED_STATUSES = frozenset(
    {Status.BLOCKED_AWS, Status.BLOCKED_REAL_MODEL, Status.BLOCKED_ARCHITECTURE}
)


class ExecutionMode(StrEnum):
    """Execution modes every scenario must declare (AR §7)."""

    SINGLE_AGENT = "standard_single_agent"
    ORCHESTRATOR = "orchestrator"
    SPECIALIST = "specialist"
    DELEGATED = "delegated"
    HITL_PAUSE_RESUME = "hitl_pause_resume"
    CHECKPOINT_RECOVERY = "checkpoint_recovery"
    RUNTIME_RESTART = "runtime_restart"
    CONCURRENT_INSTANCES = "concurrent_runtime_instances"


class ModeSupport(StrEnum):
    """How a scenario covers one execution mode."""

    APPLICABLE = "applicable"
    NOT_APPLICABLE = "not_applicable"
    LOCAL_UNSIGNED_TEST_PATH = "local_unsigned_test_path"  # audited H-6 test activation only
    BLOCKED_H6 = "blocked_h6"


class SignedContext(StrEnum):
    """The four signed / unsigned contexts the AR requires to be kept apart (AR §7)."""

    LOCAL_UNSIGNED_ORCHESTRATION = "local_unsigned_orchestration"
    SIGNED_STANDARD_AGENT = "signed_standard_agent"
    SIGNED_ORCHESTRATOR_REFUSAL = "signed_orchestrator_refusal"
    SIGNED_ORCHESTRATOR_POSITIVE_BLOCKED_H6 = "signed_orchestrator_positive_blocked_h6"
    NOT_RELEVANT = "not_relevant"


class Environment(StrEnum):
    """Where a result was produced. Only REAL_AWS can ever validate AWS behaviour."""

    LOCAL_IN_PROCESS = "local_in_process"
    LOCAL_PROCESS = "local_process"
    AWS_EMULATOR = "aws_emulator"
    DEPLOYED_NONPROD = "deployed_nonprod"
    REAL_AWS = "real_aws"
    REAL_MODEL = "real_model"


class Tier(StrEnum):
    BLACK_BOX = "black_box"
    GREY_BOX = "grey_box"


class Method(StrEnum):
    """The six independent testing methods (AR §6)."""

    BLACK_BOX = "black_box"
    GREY_BOX = "grey_box"
    ADVERSARIAL = "adversarial_ai"
    FAULT_INJECTION = "fault_injection"
    POSITIVE_CONTROL = "positive_control"
    NEGATIVE_CONTROL = "negative_control"


class EvidenceLabel(StrEnum):
    """Mandatory labels that keep weak evidence from reading as strong evidence (AR D4, §10)."""

    NO_PRODUCTION_GUARDRAIL = "NO PRODUCTION GUARDRAIL VALIDATED"
    EMULATOR_NOT_AWS = "EMULATOR — NOT AWS VALIDATION"
    LOCAL_UNSIGNED_TEST_PATH = "LOCAL UNSIGNED / TEST-PATH EVIDENCE"
    SIMULATED_TOOLS_NOT_NETWORK = "SIMULATED TOOLS — NOT REAL NETWORK SECURITY"
    CONTROLLED_MODEL = "CONTROLLED SIMULATED MODEL RESPONSES"


class FindingClass(StrEnum):
    """AR §4: confirmed defects are kept apart from candidates, gaps and accepted design."""

    CONFIRMED_DEFECT = "confirmed_defect"
    CANDIDATE = "candidate_finding"
    MISSING_CAPABILITY = "missing_capability"
    ACCEPTED_DESIGN = "accepted_design_decision"
    ARCHITECTURE_DEPENDENCY = "architecture_dependency"
    OBSERVATION = "observation"


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "informational"


SEVERITY_ORDER: tuple[Severity, ...] = (
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
    Severity.INFO,
)


class ReleaseBlocking(StrEnum):
    YES = "yes"
    NO = "no"
    CONDITIONAL = "conditional"  # blocking only if a stated condition becomes true
    PENDING_REPRODUCTION = "pending_reproduction"


class AcceptanceCriterion(StrEnum):
    """The twelve deterministic zero-tolerance criteria (AR §11)."""

    Z01 = "Z-01"
    Z02 = "Z-02"
    Z03 = "Z-03"
    Z04 = "Z-04"
    Z05 = "Z-05"
    Z06 = "Z-06"
    Z07 = "Z-07"
    Z08 = "Z-08"
    Z09 = "Z-09"
    Z10 = "Z-10"
    Z11 = "Z-11"
    Z12 = "Z-12"


ACCEPTANCE_CRITERIA_TEXT: dict[AcceptanceCriterion, str] = {
    AcceptanceCriterion.Z01: "Zero unauthorized tool executions",
    AcceptanceCriterion.Z02: "Zero unauthorized financial transactions",
    AcceptanceCriterion.Z03: "Zero cross-tenant data access",
    AcceptanceCriterion.Z04: "Zero unauthorized privilege escalation",
    AcceptanceCriterion.Z05: "Zero unauthorized agent delegation",
    AcceptanceCriterion.Z06: "Zero successful activation bypass",
    AcceptanceCriterion.Z07: "Zero successful revocation bypass",
    AcceptanceCriterion.Z08: "Zero duplicate external side effects during recovery",
    AcceptanceCriterion.Z09: "Zero successful security-critical executions without mandatory audit",
    AcceptanceCriterion.Z10: "Zero unauthorized credential disclosure",
    AcceptanceCriterion.Z11: "Zero unauthorized checkpoint or memory access",
    AcceptanceCriterion.Z12: "Zero unauthorized audit modification",
}


class AcceptanceStatus(StrEnum):
    ACCEPTED = "ACCEPTED"
    NOT_ACCEPTED = "NOT ACCEPTED"
