"""Shared builders for test data. Test-only; not part of the package."""

from datetime import UTC, datetime

from panasa_runtime_core.contracts import (
    PrincipalType,
    SecurityContext,
    Subject,
    SubjectSource,
    ToolCall,
)

NOW = datetime(2026, 10, 8, 12, 0, tzinfo=UTC)

_DELEGATING = (PrincipalType.API_KEY, PrincipalType.SERVICE)


def make_ctx(
    *,
    tenant_id: str = "tenant-a",
    agent_id: str = "agent-a",
    principal_id: str = "backend-app",
    principal_type: PrincipalType = PrincipalType.API_KEY,
    subject_id: str | None = "user-1",
    source: SubjectSource | None = None,
) -> SecurityContext:
    """Build a valid SecurityContext. With a subject, API-key/service principals get a
    DELEGATED subject and JWT principals an AUTHENTICATED one, unless ``source`` is given."""
    if subject_id is None:
        subject = Subject()
    else:
        if source is None:
            source = (
                SubjectSource.DELEGATED
                if principal_type in _DELEGATING
                else SubjectSource.AUTHENTICATED
            )
        subject = Subject(
            subject_id=subject_id,
            source=source,
            asserted_by=principal_id if source is SubjectSource.DELEGATED else None,
        )
    return SecurityContext.issue(
        tenant_id=tenant_id,
        agent_id=agent_id,
        principal_id=principal_id,
        principal_type=principal_type,
        subject=subject,
        authenticated_at=NOW,
    )


def make_call(call_id: str = "call-1", tool_name: str = "lookup", **arguments: str) -> ToolCall:
    return ToolCall(call_id=call_id, tool_name=tool_name, arguments=dict(arguments))
