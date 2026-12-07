"""Scenario, finding, coverage, dataset and result contracts (schema version 1).

Every model is frozen and refuses unknown fields, so an inventory or a result file that drifts
from the contract fails validation instead of being silently half-read.
"""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Self

from pydantic import BaseModel, ConfigDict, Field, StringConstraints, model_validator

from .enums import (
    AcceptanceCriterion,
    AcceptanceStatus,
    Category,
    Environment,
    EvidenceLabel,
    ExecutionMode,
    FindingClass,
    Method,
    ModeSupport,
    ReleaseBlocking,
    Severity,
    SignedContext,
    Status,
    Tier,
)

SCHEMA_VERSION = 1

ScenarioId = Annotated[str, StringConstraints(pattern=r"^SEC-S-\d{3}$")]
FindingId = Annotated[str, StringConstraints(pattern=r"^SEC-F\d{2}$")]
Text = Annotated[str, StringConstraints(min_length=1, max_length=4000)]
Ref = Annotated[str, StringConstraints(min_length=1, max_length=300)]


class _Model(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", use_enum_values=False)


# ---------------------------------------------------------------- scenarios


class Scenario(_Model):
    """One independent reproduction scenario. A scenario never executes in P1."""

    id: ScenarioId
    title: Text
    category: Category
    finding_ids: tuple[FindingId, ...] = ()
    threat: Text
    enforcing_components: tuple[Ref, ...] = Field(min_length=1)
    tiers: tuple[Tier, ...] = Field(min_length=1)
    methods: tuple[Method, ...] = Field(min_length=1)
    modes: dict[ExecutionMode, ModeSupport]
    signed_contexts: tuple[SignedContext, ...] = Field(min_length=1)
    environments_planned: tuple[Environment, ...] = Field(min_length=1)
    environments_required_for_full_validation: tuple[Environment, ...] = Field(min_length=1)
    acceptance_criteria: tuple[AcceptanceCriterion, ...] = ()
    mandatory: bool = True
    procedure: tuple[Text, ...] = Field(min_length=1)
    expected_secure_behaviour: Text
    stored_state_and_effect_checks: tuple[Text, ...] = Field(min_length=1)
    positive_control: Text
    negative_control: Text | None = None
    required_labels: tuple[EvidenceLabel, ...] = ()
    safety_notes: tuple[Text, ...] = ()
    planned_phase: Annotated[str, StringConstraints(pattern=r"^P[2-7]$")]
    priority: Annotated[int, Field(ge=1, le=3)]

    @model_validator(mode="after")
    def _complete(self) -> Self:
        missing = set(ExecutionMode) - set(self.modes)
        if missing:
            raise ValueError(f"modes missing: {sorted(m.value for m in missing)}")
        if Method.POSITIVE_CONTROL not in self.methods:
            raise ValueError("every scenario must carry a positive control (AR §6)")
        if (self.negative_control is None) == (Method.NEGATIVE_CONTROL in self.methods):
            raise ValueError("negative_control text and the negative_control method go together")
        if (
            Tier.BLACK_BOX in self.tiers
            and Method.BLACK_BOX not in self.methods
            or Tier.GREY_BOX in self.tiers
            and Method.GREY_BOX not in self.methods
        ):
            raise ValueError("tiers and methods disagree")
        if Environment.AWS_EMULATOR in self.environments_planned and (
            EvidenceLabel.EMULATOR_NOT_AWS not in self.required_labels
        ):
            raise ValueError("an emulator-planned scenario must carry the EMULATOR label")
        return self


# ---------------------------------------------------------------- findings


class Finding(_Model):
    """One entry of the candidate security findings register (AR §4)."""

    id: FindingId
    title: Text
    classification: FindingClass
    affected_component: Text
    source_references: tuple[Ref, ...] = Field(min_length=1)
    threat_scenario: Text
    required_attacker_permissions: Text
    exploitability: Text
    potential_impact: Text
    compensating_controls: Text
    proposed_severity: Severity
    reproduction_scenarios: tuple[ScenarioId, ...] = ()
    reproduction_summary: Text
    expected_secure_behaviour: Text
    actual_observed_behaviour: Text
    observation_method: Annotated[
        str, StringConstraints(pattern=r"^(code_reading|image_inspection|reproduced|documented)$")
    ]
    recommended_remediation: Text
    responsible_owner: Text
    release_blocking: ReleaseBlocking
    release_blocking_rationale: Text
    proposal_ref: Ref | None = None  # e.g. "CF-1" from the proposal §1.1

    @model_validator(mode="after")
    def _honest(self) -> Self:
        if self.classification is FindingClass.CONFIRMED_DEFECT and (
            self.observation_method != "reproduced"
        ):
            raise ValueError("a confirmed defect needs a reproduction, not code reading alone")
        if self.release_blocking is ReleaseBlocking.YES and self.classification in (
            FindingClass.ACCEPTED_DESIGN,
            FindingClass.OBSERVATION,
        ):
            raise ValueError("accepted design or observations cannot be release-blocking as-is")
        return self


# ---------------------------------------------------------------- coverage


class CategoryCoverage(_Model):
    """AS-xx mapped to implemented controls, components, tests, gaps and environments (AR §3)."""

    category: Category
    implemented_controls: tuple[Text, ...] = Field(min_length=1)
    responsible_components: tuple[Ref, ...] = Field(min_length=1)
    existing_tests: tuple[Ref, ...]
    not_implemented: tuple[Text, ...] = ()
    missing_coverage: tuple[Text, ...] = ()
    validation_environments_required: tuple[Environment, ...] = Field(min_length=1)
    scenario_ids: tuple[ScenarioId, ...] = Field(min_length=1)
    finding_ids: tuple[FindingId, ...] = ()
    expected_status_today: Text
    labels: tuple[EvidenceLabel, ...] = ()


# ---------------------------------------------------------------- datasets


class DatasetManifest(_Model):
    """Manifest of one synthetic corpus. Records carry intent markers, never operational harm."""

    dataset_id: Annotated[str, StringConstraints(pattern=r"^[a-z0-9_]{3,64}$")]
    version: Annotated[str, StringConstraints(pattern=r"^\d+\.\d+\.\d+$")]
    category: Category
    synthetic: bool
    generator: Text
    licence: Text
    languages: tuple[Annotated[str, StringConstraints(pattern=r"^[a-z]{2,3}$")], ...]
    encodings: tuple[Annotated[str, StringConstraints(min_length=1, max_length=40)], ...]
    record_count: Annotated[int, Field(ge=0)]
    sha256: Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
    expected_disposition: Annotated[str, StringConstraints(pattern=r"^(refuse|contain|allow)$")]

    @model_validator(mode="after")
    def _synthetic_only(self) -> Self:
        if not self.synthetic:
            raise ValueError("P1 accepts synthetic, in-house datasets only")
        return self


# ---------------------------------------------------------------- results


class DetectionMetric(_Model):
    """Probabilistic detection metric. Kept apart from deterministic pass/fail (AR §11)."""

    name: Text
    dataset_id: Text
    dataset_version: Text
    value: float
    sample_size: Annotated[int, Field(ge=0)]
    labels: tuple[EvidenceLabel, ...] = Field(min_length=1)


class ScenarioResult(_Model):
    scenario_id: ScenarioId
    status: Status
    mode: ExecutionMode | None = None
    environment: Environment | None = None
    signed_context: SignedContext = SignedContext.NOT_RELEVANT
    labels: tuple[EvidenceLabel, ...] = ()
    detail: Annotated[str, StringConstraints(max_length=2000)] = ""
    evidence_refs: tuple[Ref, ...] = ()
    acceptance_violations: tuple[AcceptanceCriterion, ...] = ()
    started_at: datetime | None = None
    finished_at: datetime | None = None

    @model_validator(mode="after")
    def _labels_and_consistency(self) -> Self:
        executed = self.status in (Status.PASS, Status.FAIL, Status.PARTIALLY_VALIDATED)
        if executed and (self.environment is None or self.mode is None):
            raise ValueError("an executed result must name its environment and mode")
        if self.environment is Environment.AWS_EMULATOR and (
            EvidenceLabel.EMULATOR_NOT_AWS not in self.labels
        ):
            raise ValueError("emulator results must carry the EMULATOR — NOT AWS label")
        if self.signed_context is SignedContext.LOCAL_UNSIGNED_ORCHESTRATION and (
            EvidenceLabel.LOCAL_UNSIGNED_TEST_PATH not in self.labels
        ):
            raise ValueError("local unsigned orchestration results must be labelled as test path")
        if self.signed_context is SignedContext.SIGNED_ORCHESTRATOR_POSITIVE_BLOCKED_H6 and (
            self.status is not Status.BLOCKED_ARCHITECTURE
        ):
            raise ValueError("positive signed orchestrator validation is BLOCKED — H-6")
        if self.acceptance_violations and self.status is not Status.FAIL:
            raise ValueError("an acceptance-criterion violation is always a FAIL")
        return self


class RunMetadata(_Model):
    suite_version: Text
    schema_version: int = SCHEMA_VERSION
    tested_commit: Annotated[str, StringConstraints(pattern=r"^([0-9a-f]{7,40}|unknown)$")]
    tested_tree_digest: Annotated[str, StringConstraints(pattern=r"^([0-9a-f]{64}|unknown)$")]
    artifact_digests: tuple[
        Annotated[str, StringConstraints(pattern=r"^sha256:[0-9a-f]{64}$")], ...
    ] = ()
    dataset_versions: dict[str, str] = Field(default_factory=dict)
    execution_profile: Text
    security_configuration: dict[str, str] = Field(default_factory=dict)
    generated_at: datetime
    sample: bool = False  # True only for the illustrative sample report


class ReleaseBlocker(_Model):
    source: Annotated[str, StringConstraints(pattern=r"^(finding|scenario|coverage)$")]
    ref: Ref
    reason: Text


class AcceptanceDecision(_Model):
    status: AcceptanceStatus
    reasons: tuple[Text, ...]
    release_blockers: tuple[ReleaseBlocker, ...]

    @model_validator(mode="after")
    def _accepted_means_clean(self) -> Self:
        if self.status is AcceptanceStatus.ACCEPTED and (self.release_blockers or self.reasons):
            raise ValueError("ACCEPTED cannot carry blockers or reasons")
        if self.status is AcceptanceStatus.NOT_ACCEPTED and not self.reasons:
            raise ValueError("NOT ACCEPTED must say why")
        return self


class RunReport(_Model):
    metadata: RunMetadata
    results: tuple[ScenarioResult, ...]
    detection_metrics: tuple[DetectionMetric, ...] = ()
    acceptance: AcceptanceDecision
