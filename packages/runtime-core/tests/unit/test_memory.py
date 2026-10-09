import pytest
from pydantic import ValidationError

from panasa_runtime_core.contracts import (
    MemoryItem,
    MemoryKind,
    MemoryQuery,
    MemoryResult,
    MemoryScope,
    MemoryWrite,
    SecurityContext,
)
from panasa_runtime_core.testing.builders import NOW


def test_scope_from_security_context(ctx: SecurityContext) -> None:
    scope = MemoryScope.from_security_context(ctx)
    assert (scope.tenant_id, scope.agent_id, scope.subject_id) == ("tenant-a", "agent-a", "user-1")


def test_query_limit_bounds(ctx: SecurityContext) -> None:
    scope = MemoryScope.from_security_context(ctx)
    for limit in (0, 201):
        with pytest.raises(ValidationError):
            MemoryQuery(scope=scope, session_id="s", kind=MemoryKind.SESSION, limit=limit)
    assert MemoryQuery(scope=scope, session_id="s", kind=MemoryKind.SESSION).limit == 20


def test_write_content_and_ttl_bounds(ctx: SecurityContext) -> None:
    scope = MemoryScope.from_security_context(ctx)
    with pytest.raises(ValidationError):
        MemoryWrite(scope=scope, session_id="s", kind=MemoryKind.PERSISTENT, content="")
    with pytest.raises(ValidationError):
        MemoryWrite(
            scope=scope, session_id="s", kind=MemoryKind.PERSISTENT, content="x", ttl_days=0
        )
    write = MemoryWrite(
        scope=scope, session_id="s", kind=MemoryKind.PERSISTENT, content="likes tea", ttl_days=30
    )
    assert write.ttl_days == 30


def test_result_holds_items() -> None:
    item = MemoryItem(
        memory_id="m-1", kind=MemoryKind.PERSISTENT, session_id="s", content="x", created_at=NOW
    )
    assert MemoryResult(items=(item,)).items == (item,)
