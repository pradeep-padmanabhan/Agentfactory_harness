import pytest
from pydantic import ValidationError

from panasa_runtime_core.contracts import (
    DelegationMode,
    PrincipalType,
    SecurityContext,
    Subject,
    SubjectSource,
)
from panasa_runtime_core.testing.builders import NOW, make_ctx


def _ctx(
    principal_type: PrincipalType, subject: Subject, principal_id: str = "p-1"
) -> SecurityContext:
    return SecurityContext.issue(
        tenant_id="t",
        agent_id="a",
        principal_id=principal_id,
        principal_type=principal_type,
        subject=subject,
        authenticated_at=NOW,
    )


def test_authenticated_subject_with_jwt_is_valid() -> None:
    ctx = make_ctx(principal_type=PrincipalType.JWT, principal_id="sub-1", subject_id="sub-1")
    assert ctx.subject.source is SubjectSource.AUTHENTICATED
    assert ctx.subject.asserted_by is None


@pytest.mark.parametrize("principal_type", [PrincipalType.API_KEY, PrincipalType.SERVICE])
def test_delegated_subject_with_service_principal_is_valid(principal_type: PrincipalType) -> None:
    ctx = make_ctx(principal_type=principal_type)
    assert ctx.subject.source is SubjectSource.DELEGATED
    assert ctx.subject.asserted_by == ctx.principal_id


def test_delegated_subject_with_jwt_principal_is_rejected() -> None:
    subject = Subject(subject_id="u-1", source=SubjectSource.DELEGATED, asserted_by="p-1")
    with pytest.raises(ValidationError, match="API_KEY or SERVICE"):
        _ctx(PrincipalType.JWT, subject)


def test_delegated_subject_asserted_by_other_principal_is_rejected() -> None:
    subject = Subject(subject_id="u-1", source=SubjectSource.DELEGATED, asserted_by="someone-else")
    with pytest.raises(ValidationError, match="asserted by the request principal"):
        _ctx(PrincipalType.API_KEY, subject)


def test_authenticated_subject_with_api_key_is_rejected() -> None:
    subject = Subject(subject_id="u-1", source=SubjectSource.AUTHENTICATED)
    with pytest.raises(ValidationError, match="API key carries no end-user identity"):
        _ctx(PrincipalType.API_KEY, subject)


def test_none_source_with_subject_id_is_rejected() -> None:
    with pytest.raises(ValidationError):
        Subject(subject_id="u-1", source=SubjectSource.NONE)


def test_subject_source_without_subject_id_is_rejected() -> None:
    with pytest.raises(ValidationError):
        Subject(source=SubjectSource.AUTHENTICATED)


def test_delegated_subject_requires_asserted_by() -> None:
    with pytest.raises(ValidationError):
        Subject(subject_id="u-1", source=SubjectSource.DELEGATED)


def test_asserted_by_only_allowed_for_delegated() -> None:
    with pytest.raises(ValidationError):
        Subject(subject_id="u-1", source=SubjectSource.AUTHENTICATED, asserted_by="p-1")


def test_no_subject_is_valid_for_any_principal() -> None:
    ctx = make_ctx(subject_id=None)
    assert ctx.subject.source is SubjectSource.NONE


def test_authenticated_at_must_be_timezone_aware() -> None:
    with pytest.raises(ValidationError):
        SecurityContext.issue(
            tenant_id="t",
            agent_id="a",
            principal_id="p",
            principal_type=PrincipalType.JWT,
            authenticated_at=NOW.replace(tzinfo=None),
        )


def test_scopes_are_immutable() -> None:
    ctx = SecurityContext.issue(
        tenant_id="t",
        agent_id="a",
        principal_id="p",
        principal_type=PrincipalType.JWT,
        scopes=frozenset({"agent:invoke"}),
        authenticated_at=NOW,
    )
    assert isinstance(ctx.scopes, frozenset)


def test_delegation_mode_values() -> None:
    assert {m.value for m in DelegationMode} == {"disabled", "enabled"}
