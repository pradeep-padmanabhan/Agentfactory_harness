"""LD-3 regression: memory is scoped by trusted identity, never by a body user_id.

Legacy defect (services/agent-runtime/memory.py:8, main.py:176,199): persistent
memory keyed ``{agent_id}#{user_id}`` with no tenant, using a ``user_id`` taken
from the request body.
"""

import pytest
from pydantic import ValidationError

from panasa_runtime_core.contracts import (
    AuditEvent,
    AuditEventType,
    AuditResult,
    MemoryKind,
    MemoryQuery,
    MemoryScope,
    MemoryScopeError,
    MemoryWrite,
    PrincipalType,
    SecurityContext,
    Subject,
    SubjectSource,
)
from panasa_runtime_core.testing import kits
from panasa_runtime_core.testing.builders import NOW, make_ctx
from panasa_runtime_core.testing.reference_fakes import InMemoryMemoryProvider


def test_memory_models_have_no_user_id_input() -> None:
    for model in (MemoryQuery, MemoryWrite, MemoryScope):
        assert "user_id" not in model.model_fields


@pytest.mark.parametrize("field", ["user_id", "subject_id", "tenant_id"])
def test_memory_query_rejects_identity_fields(ctx: SecurityContext, field: str) -> None:
    scope = MemoryScope.from_security_context(ctx)
    with pytest.raises(ValidationError):
        MemoryQuery.model_validate(
            {"scope": scope, "session_id": "s", "kind": "persistent", field: "user-2"}
        )


def test_scope_cannot_be_built_from_strings() -> None:
    with pytest.raises(ValidationError):
        MemoryScope(tenant_id="tenant-a", agent_id="agent-a", subject_id="user-2")
    with pytest.raises(ValidationError):
        MemoryScope.model_validate(
            {"tenant_id": "tenant-a", "agent_id": "agent-a", "subject_id": "user-2"}
        )


def test_scope_cannot_be_smuggled_as_dict(ctx: SecurityContext) -> None:
    with pytest.raises(ValidationError):
        MemoryQuery.model_validate(
            {
                "scope": {"tenant_id": "tenant-a", "agent_id": "agent-a", "subject_id": "victim"},
                "session_id": "s",
                "kind": MemoryKind.PERSISTENT,
            }
        )


def test_scope_requires_a_subject() -> None:
    with pytest.raises(MemoryScopeError):
        MemoryScope.from_security_context(make_ctx(subject_id=None))


def test_scope_includes_tenant() -> None:
    scope = MemoryScope.from_security_context(make_ctx(tenant_id="tenant-z"))
    assert scope.tenant_id == "tenant-z"


def test_delegated_subject_requires_service_principal_and_assertion() -> None:
    delegated = Subject(subject_id="user-2", source=SubjectSource.DELEGATED, asserted_by="p")
    with pytest.raises(ValidationError):
        SecurityContext.issue(
            tenant_id="t",
            agent_id="a",
            principal_id="p",
            principal_type=PrincipalType.JWT,
            subject=delegated,
            authenticated_at=NOW,
        )
    with pytest.raises(ValidationError):
        Subject(subject_id="user-2", source=SubjectSource.DELEGATED)


def test_api_key_cannot_claim_authenticated_end_user() -> None:
    with pytest.raises(ValidationError):
        SecurityContext.issue(
            tenant_id="t",
            agent_id="a",
            principal_id="api_key_caller",
            principal_type=PrincipalType.API_KEY,
            subject=Subject(subject_id="user-2", source=SubjectSource.AUTHENTICATED),
            authenticated_at=NOW,
        )


async def test_memory_isolated_across_tenant_agent_subject_and_kind() -> None:
    await kits.check_memory_isolation(InMemoryMemoryProvider(), make_ctx)


def test_subject_delegated_audit_event_exists() -> None:
    assert AuditEventType.SUBJECT_DELEGATED.value == "subject.delegated"


def _delegation_event(attributes: dict[str, object]) -> AuditEvent:
    return AuditEvent.model_validate(
        {
            "event_id": "evt-1",
            "timestamp": NOW,
            "tenant_id": "t",
            "agent_id": "a",
            "event_type": AuditEventType.SUBJECT_DELEGATED,
            "principal_id": "backend-app",
            "action": "assert_subject",
            "resource": "a",
            "result": AuditResult.ALLOWED,
            "attributes": attributes,
        }
    )


def test_delegation_audit_rejects_raw_user_id() -> None:
    with pytest.raises(ValidationError):
        _delegation_event({"user_id": "alice@example.com"})


def test_delegation_audit_accepts_keyed_hash() -> None:
    event = _delegation_event({"subject_hash": "hmac-sha256:9f2c"})
    assert event.attributes == {"subject_hash": "hmac-sha256:9f2c"}
