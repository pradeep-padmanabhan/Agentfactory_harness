"""Definition Artifact, deployment pin and approved active-version pointer (D3).

The deployed runtime loads exactly the pinned, approved version and verifies it. There is
no fallback to an unpinned or "latest" version and no dependency on Factory registry
tables.
"""

from typing import Annotated, Final, Literal, Self

from pydantic import AwareDatetime, Field, PositiveInt, StringConstraints, model_validator

from panasa_runtime_core.config.agent_definition import AgentDefinition
from panasa_runtime_core.config.errors import DefinitionIntegrityError
from panasa_runtime_core.config.integrity import definition_hash, hashes_equal
from panasa_runtime_core.contracts.common import (
    AgentId,
    CoreModel,
    Identifier,
    ReasonCode,
    TenantId,
)
from panasa_runtime_core.contracts.common import (
    DefinitionHash as DefinitionHash,  # re-exported (moved to contracts.common, G3)
)

ARTIFACT_SCHEMA_VERSION: Final = "1"

LegacyConfigHash = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
FieldPath = Annotated[str, StringConstraints(pattern=r"^[a-z_][a-z0-9_.\[\]]{0,127}$")]


class ReportItem(CoreModel):
    code: ReasonCode
    field: FieldPath


class ProjectionReport(CoreModel):
    """Content-free projection summary: codes and field paths only, never values."""

    warnings: tuple[ReportItem, ...] = ()
    unmapped: tuple[FieldPath, ...] = ()


class DefinitionArtifact(CoreModel):
    artifact_schema_version: Literal["1"] = ARTIFACT_SCHEMA_VERSION
    tenant_id: TenantId
    agent_id: AgentId
    version: PositiveInt
    definition: AgentDefinition
    definition_hash: DefinitionHash
    source_config_hash: LegacyConfigHash | None = None
    projection_report: ProjectionReport = Field(default_factory=ProjectionReport)
    created_at: AwareDatetime

    @model_validator(mode="after")
    def _self_consistent(self) -> Self:
        identity = (self.tenant_id, self.agent_id, self.version)
        inner = (self.definition.tenant_id, self.definition.agent_id, self.definition.version)
        if identity != inner:
            raise ValueError("artifact identity does not match its definition")
        if not hashes_equal(self.definition_hash, definition_hash(self.definition)):
            raise ValueError("definition_hash does not match the definition (tampered)")
        return self

    @classmethod
    def build(
        cls,
        definition: AgentDefinition,
        *,
        created_at: AwareDatetime,
        source_config_hash: str | None = None,
        projection_report: ProjectionReport | None = None,
    ) -> "DefinitionArtifact":
        return cls(
            tenant_id=definition.tenant_id,
            agent_id=definition.agent_id,
            version=definition.version,
            definition=definition,
            definition_hash=definition_hash(definition),
            source_config_hash=source_config_hash,
            projection_report=projection_report or ProjectionReport(),
            created_at=created_at,
        )


class DefinitionPin(CoreModel):
    """What a deployment (or an approved activation) pins. Supplied by the environment."""

    tenant_id: TenantId
    agent_id: AgentId
    version: PositiveInt
    definition_hash: DefinitionHash
    legacy_config_hash: LegacyConfigHash | None = None


class ActiveVersionPointer(CoreModel):
    """Config-only activation pointer (Phase 3). Superseded for loading by the
    customer-signed ``ActivationRecord`` (draft.4 §5): ``approved_by_ref`` here is not
    verifiable, so no loader accepts this pointer any more. Kept for data compatibility."""

    tenant_id: TenantId
    agent_id: AgentId
    version: PositiveInt
    definition_hash: DefinitionHash
    activated_at: AwareDatetime
    approved_by_ref: Identifier
    """Reference to the approval record (mandatory human approval, CLAUDE_COMMON §10)."""

    def to_pin(self) -> DefinitionPin:
        return DefinitionPin(
            tenant_id=self.tenant_id,
            agent_id=self.agent_id,
            version=self.version,
            definition_hash=self.definition_hash,
        )


def verify_artifact(artifact: DefinitionArtifact, pin: DefinitionPin) -> None:
    """Raise ``DefinitionIntegrityError`` listing every mismatched field (names only)."""
    mismatches: list[str] = []
    if artifact.tenant_id != pin.tenant_id:
        mismatches.append("tenant_id")
    if artifact.agent_id != pin.agent_id:
        mismatches.append("agent_id")
    if artifact.version != pin.version:
        mismatches.append("version")
    if not hashes_equal(artifact.definition_hash, pin.definition_hash):
        mismatches.append("definition_hash")
    if not hashes_equal(artifact.definition_hash, definition_hash(artifact.definition)):
        mismatches.append("definition_content")
    if pin.legacy_config_hash is not None and (
        artifact.source_config_hash is None
        or not hashes_equal(artifact.source_config_hash, pin.legacy_config_hash)
    ):
        mismatches.append("legacy_config_hash")
    if mismatches:
        raise DefinitionIntegrityError(mismatches)
