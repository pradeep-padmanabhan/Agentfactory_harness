"""draft.14: the recovery principal and the context a crashed run continues under."""

import pytest

from panasa_runtime_core import CONTRACT_VERSION
from panasa_runtime_core.contracts import PrincipalType, SecurityContext, SubjectSource
from panasa_runtime_core.contracts.delegation import (
    InitiatorAuthority,
    is_recovery_principal,
    recovered_initiator_context,
)
from panasa_runtime_core.contracts.security import OperatorScope, Subject
from panasa_runtime_core.errors import AuthorizationError
from panasa_runtime_core.testing.builders import NOW

RECOVER = OperatorScope.RUN_RECOVER.value


def operator(*scopes: str, agent_id: str = "agent-a") -> SecurityContext:
    return SecurityContext.issue(
        tenant_id="tenant-a",
        agent_id=agent_id,
        principal_id="recovery:agent-a",
        principal_type=PrincipalType.OPERATOR,
        authenticated_at=NOW,
        scopes=scopes,
    )


def test_contract_version() -> None:
    assert CONTRACT_VERSION == "1.0.0-draft.16"


def test_only_an_operator_with_exactly_run_recover_for_this_agent_qualifies() -> None:
    assert is_recovery_principal(operator(RECOVER), "tenant-a", "agent-a")
    assert not is_recovery_principal(operator(RECOVER), "tenant-b", "agent-a")
    assert not is_recovery_principal(operator(RECOVER, agent_id="agent-b"), "tenant-a", "agent-a")
    assert not is_recovery_principal(
        operator(RECOVER, OperatorScope.HITL_DECIDE.value), "tenant-a", "agent-a"
    )
    assert not is_recovery_principal(operator(OperatorScope.RUN_READ.value), "tenant-a", "agent-a")
    user = SecurityContext.issue(
        tenant_id="tenant-a",
        agent_id="agent-a",
        principal_id="usr-1",
        principal_type=PrincipalType.SERVICE,
        authenticated_at=NOW,
        scopes=("agent:delegate_high_risk",),
    )
    assert not is_recovery_principal(user, "tenant-a", "agent-a")


@pytest.mark.parametrize(
    ("initiator", "subject"),
    [
        (
            InitiatorAuthority(
                principal_type=PrincipalType.JWT,
                principal_id="usr-alice",
                subject_id="usr-alice",
                subject_source=SubjectSource.AUTHENTICATED,
                max_risk="HIGH",
            ),
            Subject(subject_id="usr-alice", source=SubjectSource.AUTHENTICATED),
        ),
        (
            InitiatorAuthority(
                principal_type=PrincipalType.API_KEY,
                principal_id="app-1",
                subject_id="end-user-9",
                subject_source=SubjectSource.DELEGATED,
            ),
            Subject(subject_id="end-user-9", source=SubjectSource.DELEGATED, asserted_by="app-1"),
        ),
        (
            InitiatorAuthority(principal_type=PrincipalType.SERVICE, principal_id="svc"),
            Subject(),
        ),
    ],
)
def test_the_rebuilt_context_is_the_initiator_with_no_scopes(
    initiator: InitiatorAuthority, subject: Subject
) -> None:
    ctx = recovered_initiator_context(
        operator(RECOVER), initiator, tenant_id="tenant-a", agent_id="agent-a", now=NOW
    )
    assert (ctx.principal_id, ctx.principal_type) == (
        initiator.principal_id,
        initiator.principal_type,
    )
    assert ctx.subject == subject
    assert ctx.scopes == frozenset()  # HIGH authority stays in the checkpoint, never re-granted


def test_a_non_recovery_principal_cannot_rebuild_a_context() -> None:
    initiator = InitiatorAuthority(principal_type=PrincipalType.JWT, principal_id="usr-alice")
    for principal in (operator(OperatorScope.HITL_DECIDE.value), operator(RECOVER, agent_id="b")):
        with pytest.raises(AuthorizationError):
            recovered_initiator_context(
                principal, initiator, tenant_id="tenant-a", agent_id="agent-a", now=NOW
            )


# --- F3T-D3: the effective scopes of a standard-run recovery ---------------------------------


def test_the_rebuilt_context_carries_only_the_effective_scopes_passed() -> None:
    initiator = InitiatorAuthority(principal_type=PrincipalType.JWT, principal_id="usr-alice")
    ctx = recovered_initiator_context(
        operator(RECOVER),
        initiator,
        tenant_id="tenant-a",
        agent_id="agent-a",
        now=NOW,
        scopes=("reports:read", "agent:invoke"),
    )
    assert ctx.scopes == frozenset({"agent:invoke", "reports:read"})


def test_delegation_and_operator_scopes_are_never_carried_into_a_recovery() -> None:
    from panasa_runtime_core.contracts.delegation import DELEGATION_SCOPE

    initiator = InitiatorAuthority(principal_type=PrincipalType.JWT, principal_id="usr-alice")
    smuggled = (DELEGATION_SCOPE, *(s.value for s in OperatorScope), "agent:invoke")
    ctx = recovered_initiator_context(
        operator(RECOVER),
        initiator,
        tenant_id="tenant-a",
        agent_id="agent-a",
        now=NOW,
        scopes=smuggled,
    )
    assert ctx.scopes == frozenset({"agent:invoke"})
