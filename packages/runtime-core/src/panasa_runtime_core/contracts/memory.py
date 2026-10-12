"""Memory contracts scoped by trusted identity (LD-3).

Legacy defect LD-3: persistent memory was keyed ``{agent_id}#{user_id}`` with no
tenant and a ``user_id`` taken from the request body. Here every query and write
carries a ``MemoryScope`` (tenant + agent + subject) that can only be derived
from a ``SecurityContext``; there is no free-text user-id field.

Architecture rule (F-5): a ``MemoryScope`` — and therefore any ``MemoryQuery`` or
``MemoryWrite`` — is never deserialized, checkpointed or pickled. It is rebuilt
from the authenticated ``SecurityContext`` on every request and every resume.
Direct construction, ``model_validate``/JSON, ``model_construct``, copy-with-update
and pickling are rejected (Phase 1.1, F-1/F-2).
"""

from enum import StrEnum
from typing import Annotated, Any, NoReturn, Protocol, runtime_checkable

from pydantic import AwareDatetime, Field, StringConstraints, ValidationInfo, model_validator

from panasa_runtime_core.contracts.common import (
    AgentId,
    CoreModel,
    Identifier,
    SessionId,
    SubjectId,
    TenantId,
)
from panasa_runtime_core.contracts.security import SecurityContext, SubjectSource

_SCOPE_CONTEXT_KEY = "_panasa_memory_scope_token"
_SCOPE_TOKEN = object()


class MemoryScopeError(ValueError):
    """A memory scope could not be derived from the security context."""


class MemoryScope(CoreModel):
    """Tenant + agent + subject partition for memory data.

    Build only via :meth:`from_security_context`. Direct construction and
    ``model_validate`` without the internal token are rejected so that a scope
    cannot be assembled from caller-supplied strings.
    """

    tenant_id: TenantId
    agent_id: AgentId
    subject_id: SubjectId

    @model_validator(mode="before")
    @classmethod
    def _require_trusted_construction(cls, data: Any, info: ValidationInfo) -> Any:
        context = info.context or {}
        if context.get(_SCOPE_CONTEXT_KEY) is not _SCOPE_TOKEN:
            raise ValueError("MemoryScope must be created with MemoryScope.from_security_context")
        return data

    @classmethod
    def from_security_context(cls, security_context: SecurityContext) -> "MemoryScope":
        subject = security_context.subject
        if subject.source is SubjectSource.NONE or subject.subject_id is None:
            raise MemoryScopeError("memory requires an authenticated or delegated subject")
        return cls.model_validate(
            {
                "tenant_id": security_context.tenant_id,
                "agent_id": security_context.agent_id,
                "subject_id": subject.subject_id,
            },
            context={_SCOPE_CONTEXT_KEY: _SCOPE_TOKEN},
        )

    def __reduce_ex__(self, protocol: Any) -> NoReturn:
        raise TypeError("MemoryScope cannot be pickled; rebuild it from the SecurityContext (F-5)")


class MemoryKind(StrEnum):
    SESSION = "session"
    PERSISTENT = "persistent"


MemoryContent = Annotated[str, StringConstraints(min_length=1, max_length=20_000)]


class MemoryQuery(CoreModel):
    scope: MemoryScope
    session_id: SessionId
    kind: MemoryKind
    query: Annotated[str, StringConstraints(max_length=10_000)] | None = None
    limit: int = Field(default=20, ge=1, le=200)


class MemoryWrite(CoreModel):
    scope: MemoryScope
    session_id: SessionId
    kind: MemoryKind
    content: MemoryContent
    ttl_days: int | None = Field(default=None, ge=1, le=3650)


class MemoryItem(CoreModel):
    memory_id: Identifier
    kind: MemoryKind
    session_id: SessionId
    content: MemoryContent
    created_at: AwareDatetime
    expires_at: AwareDatetime | None = None


class MemoryResult(CoreModel):
    items: tuple[MemoryItem, ...] = ()


@runtime_checkable
class MemoryProvider(Protocol):
    async def search(self, query: MemoryQuery) -> MemoryResult:
        """Return only items stored under exactly ``query.scope`` and ``query.kind``.

        draft.9 (D9-5): for ``MemoryKind.SESSION`` only items written with
        ``query.session_id`` are returned (``check_memory_session_isolation``).
        PERSISTENT memory spans the sessions of the same scope."""
        ...

    async def save(self, item: MemoryWrite) -> None: ...
