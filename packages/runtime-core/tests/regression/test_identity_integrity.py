"""Tenant identity and memory scope cannot be changed or forged through normal model
construction, copying or deserialization (Phase 1.1 approval condition 5; F-1, F-2, F-5).

Provenance (only the authentication step calls ``SecurityContext.issue``) is an
architecture rule enforced per package under DT-17.
"""

import copy
import pickle

import pytest
from pydantic import ValidationError

from panasa_runtime_core.contracts import (
    GuardrailRequest,
    MemoryKind,
    MemoryQuery,
    MemoryScope,
    PrincipalType,
    SecurityContext,
)
from panasa_runtime_core.testing.builders import GUARDRAIL_REF, NOW, make_ctx

CTX = make_ctx(tenant_id="tenant-a", agent_id="agent-a", subject_id="user-1")
SCOPE = MemoryScope.from_security_context(CTX)


# --- SecurityContext ----------------------------------------------------------------


def test_direct_construction_rejected() -> None:
    with pytest.raises(ValidationError, match=r"SecurityContext\.issue"):
        SecurityContext(
            tenant_id="tenant-victim",
            agent_id="a",
            principal_id="p",
            principal_type=PrincipalType.JWT,
            authenticated_at=NOW,
        )


def test_dict_and_json_deserialization_rejected() -> None:
    with pytest.raises(ValidationError):
        SecurityContext.model_validate(CTX.model_dump())
    with pytest.raises(ValidationError):
        SecurityContext.model_validate_json(CTX.model_dump_json())


@pytest.mark.parametrize(
    "update",
    [{"tenant_id": "tenant-victim"}, {"agent_id": "agent-b"}, {"principal_id": "other"}],
    ids=["tenant", "agent", "principal"],
)
def test_identity_cannot_be_changed_by_copy(update: dict[str, str]) -> None:
    with pytest.raises(ValidationError):
        CTX.model_copy(update=update)


def test_pickle_rejected_and_copies_are_identical() -> None:
    with pytest.raises(TypeError, match="cannot be pickled"):
        pickle.dumps(CTX)
    assert copy.copy(CTX) is CTX
    assert copy.deepcopy(CTX) is CTX


def test_nested_context_cannot_be_smuggled_as_dict() -> None:
    payload = {
        "security_context": {**CTX.model_dump(), "tenant_id": "tenant-victim"},
        "text": "x",
        "policy": GUARDRAIL_REF.model_dump(),
        "run_id": "run-1",
    }
    with pytest.raises(ValidationError):
        GuardrailRequest.model_validate(payload)


def test_issued_context_passes_through_nested_models_unchanged() -> None:
    request = GuardrailRequest(
        security_context=CTX, policy=GUARDRAIL_REF, run_id="run-1", text="hello"
    )
    assert request.security_context is CTX
    assert request.model_copy(update={"text": "other"}).security_context is CTX


# --- MemoryScope ------------------------------------------------------------------


def test_scope_deserialization_rejected() -> None:
    with pytest.raises(ValidationError):
        MemoryScope.model_validate_json(SCOPE.model_dump_json())


def test_scope_cannot_be_changed_by_copy() -> None:
    with pytest.raises(ValidationError):
        SCOPE.model_copy(update={"subject_id": "victim"})
    with pytest.raises(ValidationError):
        SCOPE.model_copy(update={"tenant_id": "tenant-b"})


def test_scope_pickle_rejected() -> None:
    with pytest.raises(TypeError, match="cannot be pickled"):
        pickle.dumps(SCOPE)


def test_query_copy_keeps_scope_and_cannot_swap_it_for_a_dict() -> None:
    query = MemoryQuery(scope=SCOPE, session_id="s", kind=MemoryKind.PERSISTENT)
    assert query.model_copy(update={"limit": 5}).scope is SCOPE
    with pytest.raises(ValidationError):
        query.model_copy(
            update={"scope": {"tenant_id": "tenant-a", "agent_id": "agent-a", "subject_id": "v"}}
        )


def test_query_cannot_be_deserialized() -> None:
    query = MemoryQuery(scope=SCOPE, session_id="s", kind=MemoryKind.PERSISTENT)
    with pytest.raises(ValidationError):
        MemoryQuery.model_validate_json(query.model_dump_json())
