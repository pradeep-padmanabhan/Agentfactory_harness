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

import re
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
    HITL_DECIDE = "hitl:decide"
    """draft.11: decide HUMAN reviews (never a specialist wait) for one tenant/agent."""
    RUN_READ = "run:read"
    """draft.11: read run summaries (ids, codes, counters) for one tenant/agent."""
    RUN_RECOVER = "run:recover"
    """draft.14: the RECOVERY principal. Continue an authorised existing run of one
    tenant/agent after its process crashed, as that run's ORIGINAL initiator (rebuilt from
    the checkpoint and verified against its subject binding). Granted ALONE: never with
    ``hitl:decide`` or any other scope; never starts, resumes or decides anything."""


OPERATOR_SCOPES: Final = frozenset(scope.value for scope in OperatorScope)
RESOURCE_BOUND_OPERATOR_SCOPES: Final = frozenset(
    {OperatorScope.HITL_DECIDE.value, OperatorScope.RUN_READ.value}
)
"""draft.11: scopes that may also be granted for ONE resource as ``<scope>:<resource>``."""
_OPERATOR_RESOURCE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


def is_operator_scope(scope: str) -> bool:
    """An operator scope, unbound or (draft.11) bound to one resource."""
    if scope in OPERATOR_SCOPES:
        return True
    base, sep, resource = scope.rpartition(":")
    return (
        bool(sep)
        and base in RESOURCE_BOUND_OPERATOR_SCOPES
        and _OPERATOR_RESOURCE.fullmatch(resource) is not None
    )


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
        operator_scopes = frozenset(s for s in self.scopes if is_operator_scope(s))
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
    security_context: SecurityContext,
    scope: OperatorScope,
    *,
    tenant_id: str,
    agent_id: str,
    resource: str | None = None,
) -> None:
    """draft.10 (X10-5): the context must be an OPERATOR for exactly this tenant/agent and
    hold ``scope``. draft.11: with ``resource``, the scope may also be resource-bound
    (``<scope>:<resource>``); an unbound scope covers every resource of the tenant/agent.
    Raises ``AuthorizationError`` (no detail)."""
    from panasa_runtime_core.errors import AuthorizationError

    granted = scope.value in security_context.scopes or (
        resource is not None and f"{scope.value}:{resource}" in security_context.scopes
    )
    if (
        security_context.principal_type is not PrincipalType.OPERATOR
        or not granted
        or (security_context.tenant_id, security_context.agent_id) != (tenant_id, agent_id)
    ):
        raise AuthorizationError()


def ensure_agent_run_principal(security_context: SecurityContext) -> None:
    """draft.10 (X10-5): operator contexts never run, resume or step an agent."""
    from panasa_runtime_core.errors import AuthorizationError

    if security_context.principal_type is PrincipalType.OPERATOR:
        raise AuthorizationError()
