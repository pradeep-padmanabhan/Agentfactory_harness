"""Trusted security context (00_AGENT_RUNTIME_CORE.md §12, LD-3).

A ``SecurityContext`` is trusted only when produced by an ``Authenticator``.
Tenant, agent, principal and end-user subject used for authorization or data
scoping must come from it, never from caller-supplied request fields.

Phase 1.1 (P0_PHASE1_REVIEW.md F-1, F-2, F-5):

- ``SecurityContext.issue(...)`` is the ONLY construction path. Direct
  construction, ``model_validate`` / JSON deserialization, ``model_construct``,
  copy-with-update and pickling are all rejected, so tenant identity cannot be
  changed or smuggled in through ordinary model operations.
- Architecture rule (F-5): a SecurityContext is never deserialized or
  checkpointed. It is re-established by authentication on every request and on
  every resume. Only the runtime API's authentication step may call ``issue``;
  enforcement across packages is tracked as DT-17.
"""

from collections.abc import Iterable
from datetime import datetime
from enum import StrEnum
from typing import Annotated, Any, Final, NoReturn, Self

from pydantic import (
    AwareDatetime,
    Field,
    StringConstraints,
    ValidationInfo,
    model_validator,
)

from panasa_runtime_core.contracts.common import (
    AgentId,
    CoreModel,
    PrincipalId,
    SubjectId,
    TenantId,
)

Scope = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_.:-]{0,127}$")]

_ISSUE_CONTEXT_KEY = "_panasa_security_context_issue_token"
_ISSUE_TOKEN = object()


class PrincipalType(StrEnum):
    API_KEY = "api_key"
    JWT = "jwt"
    SERVICE = "service"
    OPERATOR = "operator"
    """draft.10 (X10-5): a customer operator acting on control-plane data for exactly one
    tenant/agent (reconciliation replay, subject-key revocation). Carries operator scopes
    and no end-user subject; refused on every agent-run path (``StepContext``)."""


class OperatorScope(StrEnum):
    QUOTA_RECONCILE = "quota:reconcile"
    SUBJECT_KEY_REVOKE = "subject_key:revoke"


OPERATOR_SCOPES: Final = frozenset(scope.value for scope in OperatorScope)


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
    """Validated identity and scope for one request. Contains no secret material.

    Create only with :meth:`issue`.
    """

    tenant_id: TenantId
    agent_id: AgentId
    principal_id: PrincipalId
    principal_type: PrincipalType
    scopes: frozenset[Scope] = frozenset()
    subject: Subject = Field(default_factory=Subject)
    authenticated_at: AwareDatetime

    @model_validator(mode="before")
    @classmethod
    def _require_issue(cls, data: Any, info: ValidationInfo) -> Any:
        context = info.context or {}
        if context.get(_ISSUE_CONTEXT_KEY) is not _ISSUE_TOKEN:
            raise ValueError(
                "SecurityContext must be created with SecurityContext.issue by the "
                "authentication step; it is never deserialized or copied with changes"
            )
        return data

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
        operator_scopes = self.scopes & OPERATOR_SCOPES
        if self.principal_type is PrincipalType.OPERATOR:
            if source is not SubjectSource.NONE:
                raise ValueError("an OPERATOR principal carries no end-user subject")
            if not self.scopes or self.scopes != operator_scopes:
                raise ValueError("an OPERATOR principal needs operator scopes and only those")
        elif operator_scopes:
            raise ValueError("operator scopes are only valid for an OPERATOR principal")
        return self

    @classmethod
    def issue(
        cls,
        *,
        tenant_id: str,
        agent_id: str,
        principal_id: str,
        principal_type: PrincipalType,
        authenticated_at: datetime,
        scopes: Iterable[str] = (),
        subject: Subject | None = None,
    ) -> "SecurityContext":
        """The single construction path. Call only from the authentication step."""
        return cls.model_validate(
            {
                "tenant_id": tenant_id,
                "agent_id": agent_id,
                "principal_id": principal_id,
                "principal_type": principal_type,
                "authenticated_at": authenticated_at,
                "scopes": frozenset(scopes),
                "subject": subject if subject is not None else Subject(),
            },
            context={_ISSUE_CONTEXT_KEY: _ISSUE_TOKEN},
        )

    def __reduce_ex__(self, protocol: Any) -> NoReturn:
        raise TypeError("SecurityContext cannot be pickled; re-authenticate instead (F-5)")


def require_operator_scope(
    security_context: SecurityContext, scope: OperatorScope, *, tenant_id: str, agent_id: str
) -> None:
    """draft.10 (X10-5): the context must be an OPERATOR for exactly this tenant/agent and
    hold ``scope``. Raises ``AuthorizationError`` (no detail)."""
    from panasa_runtime_core.errors import AuthorizationError

    if (
        security_context.principal_type is not PrincipalType.OPERATOR
        or scope.value not in security_context.scopes
        or (security_context.tenant_id, security_context.agent_id) != (tenant_id, agent_id)
    ):
        raise AuthorizationError()


def ensure_agent_run_principal(security_context: SecurityContext) -> None:
    """draft.10 (X10-5): operator contexts never run, resume or step an agent."""
    from panasa_runtime_core.errors import AuthorizationError

    if security_context.principal_type is PrincipalType.OPERATOR:
        raise AuthorizationError()
