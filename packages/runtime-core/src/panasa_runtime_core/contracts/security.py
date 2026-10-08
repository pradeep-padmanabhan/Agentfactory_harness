"""Trusted security context (00_AGENT_RUNTIME_CORE.md §12, LD-3).

A ``SecurityContext`` is trusted only when produced by an ``Authenticator``.
Tenant, agent, principal and end-user subject used for authorization or data
scoping must come from it, never from caller-supplied request fields.
"""

from enum import StrEnum
from typing import Annotated, Self

from pydantic import AwareDatetime, Field, StringConstraints, model_validator

from panasa_runtime_core.contracts.common import (
    AgentId,
    CoreModel,
    PrincipalId,
    SubjectId,
    TenantId,
)

Scope = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_.:-]{0,127}$")]


class PrincipalType(StrEnum):
    API_KEY = "api_key"
    JWT = "jwt"
    SERVICE = "service"


class SubjectSource(StrEnum):
    AUTHENTICATED = "authenticated"
    """Subject taken from the credential itself (e.g. JWT ``sub``)."""
    DELEGATED = "delegated"
    """Subject asserted by a service principal acting on behalf of an end user."""
    NONE = "none"


class DelegationMode(StrEnum):
    """Per-agent delegated-identity setting. Type only: the per-agent policy and
    legacy migration are pending review (DECISIONS_AND_CONFLICTS.md, LD-3)."""

    DISABLED = "disabled"
    ENABLED = "enabled"


_DELEGATING_PRINCIPALS = frozenset({PrincipalType.API_KEY, PrincipalType.SERVICE})


class Subject(CoreModel):
    subject_id: SubjectId | None = None
    source: SubjectSource = SubjectSource.NONE
    asserted_by: PrincipalId | None = None

    @model_validator(mode="after")
    def _check_consistency(self) -> Self:
        if (self.source is SubjectSource.NONE) != (self.subject_id is None):
            raise ValueError("subject_id must be set if and only if source is not NONE")
        if self.source is SubjectSource.DELEGATED and self.asserted_by is None:
            raise ValueError("a DELEGATED subject requires asserted_by")
        if self.source is not SubjectSource.DELEGATED and self.asserted_by is not None:
            raise ValueError("asserted_by is only valid for a DELEGATED subject")
        return self


class SecurityContext(CoreModel):
    """Validated identity and scope for one request. Contains no secret material."""

    tenant_id: TenantId
    agent_id: AgentId
    principal_id: PrincipalId
    principal_type: PrincipalType
    scopes: frozenset[Scope] = frozenset()
    subject: Subject = Field(default_factory=Subject)
    authenticated_at: AwareDatetime

    @model_validator(mode="after")
    def _check_subject_rules(self) -> Self:
        source = self.subject.source
        if source is SubjectSource.DELEGATED:
            if self.principal_type not in _DELEGATING_PRINCIPALS:
                raise ValueError(
                    "only API_KEY or SERVICE principals may assert a delegated subject"
                )
            if self.subject.asserted_by != self.principal_id:
                raise ValueError("a delegated subject must be asserted by the request principal")
        if source is SubjectSource.AUTHENTICATED and self.principal_type is PrincipalType.API_KEY:
            raise ValueError("an API key carries no end-user identity; use a DELEGATED subject")
        return self
