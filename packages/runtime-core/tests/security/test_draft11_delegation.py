"""draft.11 delegation security: assertion verification (forged, expired, replayed,
cross-tenant, wrongly scoped), specialist pin approval, effective authority (no widening,
HIGH only with every condition, DESTRUCTIVE never), untrusted specialist output, the
32 000-character limit, run-tree budgets and operator scopes."""

import asyncio
from datetime import timedelta

import pytest
from pydantic import ValidationError

from panasa_runtime_core.config import (
    DelegationAcceptance,
    DelegationGrant,
    SignatureAlgorithm,
    SpecialistRecord,
    ToolRisk,
    check_specialist_pins,
)
from panasa_runtime_core.contracts import (
    ContentTrust,
    ContextSegment,
    GuardrailContextRequest,
    ModelContext,
    OperatorScope,
    SecurityContext,
    require_operator_scope,
)
from panasa_runtime_core.contracts.delegation import (
    DELEGATION_SCOPE,
    DelegationOperation,
    DelegationReason,
    DelegationRefusedError,
    DelegationRequest,
    DelegationResult,
    DelegationStatus,
    DelegationUsage,
    EnvelopeSlice,
    InitiatorAuthority,
    completed_result,
    derive_delegation_key,
    derive_initiator_authority,
    effective_delegation_authority,
    narrow_grant,
    request_digest,
    specialist_security_context_fields,
    verify_delegation_assertion,
)
from panasa_runtime_core.contracts.run_tree import SliceRequest, TreeBudget, plan_slices
from panasa_runtime_core.contracts.security import PrincipalType, SubjectSource
from panasa_runtime_core.errors import AuthorizationError
from panasa_runtime_core.testing.builders import (
    GUARDRAIL_REF,
    NOW,
    make_ctx,
    make_definition,
    pinned_orchestration,
)
from panasa_runtime_core.testing.delegation import (
    TEST_DELEGATION_KEY_ID,
    InMemoryNonceCache,
    InMemoryTreeBudgetLedger,
    delegation_trust,
    make_claims,
    pin,
    sign_delegation,
)

ISSUER = pin("orchestrator-a")
AUDIENCE = pin("specialist-a", fill="b")
REQUEST = DelegationRequest(input="synthetic question", input_trust="user")
ACCEPT = (DelegationAcceptance(orchestrator_agent_id="orchestrator-a"),)


async def _verify(
    assertion,  # type: ignore[no-untyped-def]
    *,
    operation: DelegationOperation = DelegationOperation.DELEGATE,
    request: DelegationRequest | None = REQUEST,
    audience=AUDIENCE,  # type: ignore[no-untyped-def]
    tenant_id: str = "tenant-a",
    acceptance=ACCEPT,  # type: ignore[no-untyped-def]
    trust=None,  # type: ignore[no-untyped-def]
    nonces: InMemoryNonceCache | None = None,
    now=NOW,  # type: ignore[no-untyped-def]
):  # type: ignore[no-untyped-def]
    return await verify_delegation_assertion(
        assertion,
        operation=operation,
        received_digest=request_digest(operation, request),
        audience=audience,
        tenant_id=tenant_id,
        acceptance=acceptance,
        trust=trust or delegation_trust(),
        nonces=nonces or InMemoryNonceCache(clock=lambda: NOW),
        now=now,
    )


async def _refused(reason: DelegationReason, assertion, **kwargs) -> DelegationRefusedError:  # type: ignore[no-untyped-def]
    with pytest.raises(DelegationRefusedError) as caught:
        await _verify(assertion, **kwargs)
    assert caught.value.reason is reason
    return caught.value


# --- valid assertion ---------------------------------------------------------------------


async def test_valid_assertion_is_accepted() -> None:
    verified = await _verify(sign_delegation(make_claims(now=NOW)))
    assert verified.claims.audience == AUDIENCE
    assert verified.acceptance == ACCEPT[0]


# --- forged ------------------------------------------------------------------------------


async def test_forged_signature_refused() -> None:
    forged = sign_delegation(make_claims(now=NOW), secret=b"x" * 32)
    await _refused(DelegationReason.ASSERTION_INVALID, forged)


async def test_claims_altered_after_signing_refused() -> None:
    signed = sign_delegation(make_claims(now=NOW))
    widened = signed.model_copy(
        update={
            "claims": signed.claims.model_copy(update={"grant": DelegationGrant(max_risk="HIGH")})
        }
    )
    await _refused(DelegationReason.ASSERTION_INVALID, widened)


async def test_unknown_key_refused() -> None:
    await _refused(
        DelegationReason.ASSERTION_UNTRUSTED,
        sign_delegation(make_claims(now=NOW), key_id="unknown-key"),
    )


async def test_revoked_key_refused() -> None:
    # Revocation removes the key from the customer verifier; the key→tenant binding alone
    # never makes a key trusted.
    trust = delegation_trust(keys={"other-key": (b"k" * 32, SignatureAlgorithm.ED25519)})
    await _refused(
        DelegationReason.ASSERTION_UNTRUSTED, sign_delegation(make_claims(now=NOW)), trust=trust
    )


async def test_wrong_algorithm_for_key_refused() -> None:
    signed = sign_delegation(make_claims(now=NOW), algorithm=SignatureAlgorithm.ECDSA_P256_SHA256)
    await _refused(DelegationReason.ASSERTION_UNTRUSTED, signed)


async def test_malformed_signature_refused() -> None:
    signed = sign_delegation(make_claims(now=NOW))
    await _refused(
        DelegationReason.ASSERTION_INVALID,
        signed.model_copy(update={"signature": "A" * 17}),
    )


# --- expired / lifetime --------------------------------------------------------------------


async def test_expired_assertion_refused() -> None:
    signed = sign_delegation(make_claims(now=NOW, lifetime=timedelta(seconds=30)))
    await _refused(DelegationReason.ASSERTION_EXPIRED, signed, now=NOW + timedelta(seconds=36))


async def test_clock_tolerance_is_five_seconds() -> None:
    signed = sign_delegation(make_claims(now=NOW, lifetime=timedelta(seconds=30)))
    await _verify(signed, now=NOW + timedelta(seconds=35))


async def test_assertion_from_the_future_refused() -> None:
    signed = sign_delegation(make_claims(now=NOW, issued_at=NOW + timedelta(seconds=10)))
    await _refused(DelegationReason.ASSERTION_EXPIRED, signed)


def test_lifetime_above_120_seconds_unrepresentable() -> None:
    with pytest.raises(ValidationError, match=r"0..120 seconds"):
        make_claims(now=NOW, lifetime=timedelta(seconds=121))
    assert make_claims(now=NOW, lifetime=timedelta(seconds=120))


# --- replay ------------------------------------------------------------------------------


async def test_replayed_assertion_refused() -> None:
    nonces = InMemoryNonceCache(clock=lambda: NOW)
    signed = sign_delegation(make_claims(now=NOW))
    await _verify(signed, nonces=nonces)
    await _refused(DelegationReason.ASSERTION_REPLAYED, signed, nonces=nonces)


async def test_concurrent_replays_single_winner() -> None:
    nonces = InMemoryNonceCache(clock=lambda: NOW)
    signed = sign_delegation(make_claims(now=NOW))
    outcomes = await asyncio.gather(
        *(_verify(signed, nonces=nonces) for _ in range(10)), return_exceptions=True
    )
    assert sum(not isinstance(o, BaseException) for o in outcomes) == 1
    assert all(
        o.reason is DelegationReason.ASSERTION_REPLAYED
        for o in outcomes
        if isinstance(o, DelegationRefusedError)
    )


async def test_forged_attempt_does_not_burn_the_nonce() -> None:
    nonces = InMemoryNonceCache(clock=lambda: NOW)
    claims = make_claims(now=NOW)
    await _refused(
        DelegationReason.ASSERTION_INVALID,
        sign_delegation(claims, secret=b"x" * 32),
        nonces=nonces,
    )
    await _verify(sign_delegation(claims), nonces=nonces)


# --- cross tenant ----------------------------------------------------------------------------


async def test_tenant_a_key_cannot_sign_for_tenant_b() -> None:
    signed = sign_delegation(make_claims(now=NOW, tenant_id="tenant-b"))
    await _refused(DelegationReason.ISSUER_MISMATCH, signed, tenant_id="tenant-b")


async def test_specialist_in_another_tenant_refuses() -> None:
    await _refused(
        DelegationReason.TENANT_MISMATCH,
        sign_delegation(make_claims(now=NOW)),
        tenant_id="tenant-b",
    )


async def test_nonces_are_per_tenant() -> None:
    nonces = InMemoryNonceCache(clock=lambda: NOW)
    assert await nonces.remember("tenant-a", "0" * 32, NOW + timedelta(minutes=1))
    assert await nonces.remember("tenant-b", "0" * 32, NOW + timedelta(minutes=1))


# --- incorrectly scoped ---------------------------------------------------------------------


async def test_wrong_audience_version_refused() -> None:
    await _refused(
        DelegationReason.PIN_MISMATCH,
        sign_delegation(make_claims(now=NOW)),
        audience=pin("specialist-a", version=2, fill="b"),
    )


async def test_wrong_audience_hash_refused() -> None:
    await _refused(
        DelegationReason.PIN_MISMATCH,
        sign_delegation(make_claims(now=NOW)),
        audience=pin("specialist-a", fill="e"),
    )


async def test_status_assertion_cannot_start_work() -> None:
    status_claims = make_claims(now=NOW, operation=DelegationOperation.STATUS)
    await _refused(DelegationReason.OPERATION_MISMATCH, sign_delegation(status_claims))


async def test_unaccepted_orchestrator_refused() -> None:
    await _refused(
        DelegationReason.DELEGATION_NOT_ACCEPTED,
        sign_delegation(make_claims(now=NOW)),
        acceptance=(DelegationAcceptance(orchestrator_agent_id="someone-else"),),
    )


async def test_tampered_request_body_refused() -> None:
    await _refused(
        DelegationReason.REQUEST_TAMPERED,
        sign_delegation(make_claims(now=NOW)),
        request=DelegationRequest(input="a different question", input_trust="user"),
    )


async def test_cycle_refused() -> None:
    claims = make_claims(now=NOW, ancestry=(AUDIENCE,))
    await _refused(DelegationReason.CYCLE_DETECTED, sign_delegation(claims))


def test_self_delegation_unrepresentable() -> None:
    with pytest.raises(ValidationError, match="itself"):
        make_claims(now=NOW, audience=pin("orchestrator-a", fill="b"))


async def test_forwarded_subject_needs_acceptance() -> None:
    initiator = InitiatorAuthority(
        principal_type=PrincipalType.API_KEY,
        principal_id="backend-app",
        subject_id="user-1",
        subject_source=SubjectSource.DELEGATED,
    )
    signed = sign_delegation(make_claims(now=NOW, initiator=initiator))
    await _refused(DelegationReason.SUBJECT_NOT_ACCEPTED, signed)
    accepting = (
        DelegationAcceptance(
            orchestrator_agent_id="orchestrator-a", accept_delegated_subjects=True
        ),
    )
    await _verify(signed, acceptance=accepting)


@pytest.mark.parametrize(
    ("envelope", "reason"),
    [
        ({"steps": 0}, DelegationReason.STEPS_EXHAUSTED),
        ({"tokens": 0}, DelegationReason.TOKENS_EXHAUSTED),
        ({"cost_usd": 0.0}, DelegationReason.COST_EXHAUSTED),
        ({"deadline": NOW}, DelegationReason.DEADLINE_PASSED),
    ],
)
async def test_exhausted_envelope_is_a_limit_not_a_denial(
    envelope: dict[str, object], reason: DelegationReason
) -> None:
    base = {"steps": 5, "deadline": NOW + timedelta(minutes=5), "max_parallel": 4, "max_depth": 1}
    claims = make_claims(now=NOW, envelope=EnvelopeSlice.model_validate(base | envelope))
    refused = await _refused(reason, sign_delegation(claims))
    assert refused.status is DelegationStatus.LIMIT_EXCEEDED


# --- specialist pins ----------------------------------------------------------------------


class _Resolver:
    def __init__(self, records: dict[tuple[str, str, int], SpecialistRecord]) -> None:
        self._records = records

    async def resolve_specialist_pin(
        self, tenant_id: str, agent_id: str, version: int
    ) -> SpecialistRecord | None:
        return self._records.get((tenant_id, agent_id, version))


def _record(**overrides: object) -> SpecialistRecord:
    data: dict[str, object] = {
        "tenant_id": "tenant-a",
        "agent_id": "s-1",
        "version": 1,
        "definition_hash": "sha256:" + "b" * 64,
        "approved": True,
    }
    return SpecialistRecord.model_validate(data | overrides)


def _orchestrator():  # type: ignore[no-untyped-def]
    return make_definition(
        role="orchestrator", capabilities={"orchestration": pinned_orchestration("s-1")}
    )


async def test_approved_matching_pin_passes() -> None:
    resolver = _Resolver({("tenant-a", "s-1", 1): _record()})
    assert await check_specialist_pins(_orchestrator(), resolver) == ()


@pytest.mark.parametrize(
    ("records", "code"),
    [
        ({}, "specialist_unknown"),
        ({("tenant-a", "s-1", 1): _record(tenant_id="tenant-b")}, "specialist_cross_tenant"),
        (
            {("tenant-a", "s-1", 1): _record(definition_hash="sha256:" + "c" * 64)},
            "specialist_hash_mismatch",
        ),
        ({("tenant-a", "s-1", 1): _record(approved=False)}, "specialist_not_approved"),
    ],
)
async def test_unapproved_or_mismatched_pins_refused(
    records: dict[tuple[str, str, int], SpecialistRecord], code: str
) -> None:
    problems = await check_specialist_pins(_orchestrator(), _Resolver(records))
    assert [p.code for p in problems] == [code]
    assert problems[0].severity.value == "error"


async def test_other_tenants_specialist_is_unknown() -> None:
    resolver = _Resolver({("tenant-b", "s-1", 1): _record(tenant_id="tenant-b")})
    problems = await check_specialist_pins(_orchestrator(), resolver)
    assert [p.code for p in problems] == ["specialist_unknown"]


# --- effective authority ------------------------------------------------------------------

OPS = {
    "read": ToolRisk.LOW,
    "update": ToolRisk.MEDIUM,
    "approve_payment": ToolRisk.HIGH,
    "delete_all": ToolRisk.DESTRUCTIVE,
}
HIGH_INITIATOR = InitiatorAuthority(
    principal_type=PrincipalType.JWT, principal_id="user-app", max_risk="HIGH"
)
HIGH_ACCEPT = DelegationAcceptance(orchestrator_agent_id="orchestrator-a", max_risk="HIGH")


def test_default_ceiling_is_medium() -> None:
    effective = effective_delegation_authority(
        OPS,
        DelegationGrant(),
        ACCEPT[0],
        InitiatorAuthority(principal_type=PrincipalType.API_KEY, principal_id="backend-app"),
    )
    assert effective.operations == {"read", "update"}
    assert effective.max_risk == "MEDIUM"


def test_high_needs_every_condition() -> None:
    grant = DelegationGrant(max_risk="HIGH")
    full = effective_delegation_authority(OPS, grant, HIGH_ACCEPT, HIGH_INITIATOR)
    assert "approve_payment" in full.operations and full.allow_review_pause
    weaker = (
        (DelegationGrant(max_risk="MEDIUM"), HIGH_ACCEPT, HIGH_INITIATOR),
        (grant, ACCEPT[0], HIGH_INITIATOR),
        (grant, HIGH_ACCEPT, HIGH_INITIATOR.model_copy(update={"max_risk": "MEDIUM"})),
        (DelegationGrant(max_risk="HIGH", allow_review_pause=False), HIGH_ACCEPT, HIGH_INITIATOR),
    )
    for g, a, i in weaker:
        assert "approve_payment" not in effective_delegation_authority(OPS, g, a, i).operations


def test_destructive_is_never_delegable() -> None:
    grant = DelegationGrant(operations=("delete_all", "read"), max_risk="HIGH")
    effective = effective_delegation_authority(OPS, grant, HIGH_ACCEPT, HIGH_INITIATOR)
    assert effective.operations == {"read"}
    for model in (DelegationGrant, DelegationAcceptance):
        data = {"max_risk": "DESTRUCTIVE"}
        if model is DelegationAcceptance:
            data["orchestrator_agent_id"] = "orchestrator-a"
        with pytest.raises(ValidationError):
            model.model_validate(data)
    with pytest.raises(ValidationError):
        InitiatorAuthority(
            principal_type=PrincipalType.JWT,
            principal_id="u",
            max_risk="DESTRUCTIVE",  # type: ignore[arg-type]
        )


def test_grant_only_narrows_across_hops() -> None:
    received = DelegationGrant(operations=("read", "update"), max_risk="MEDIUM")
    configured = DelegationGrant(operations=("update", "approve_payment"), max_risk="HIGH")
    narrowed = narrow_grant(received, configured)
    assert narrowed.operations == ("update",)
    assert narrowed.max_risk == "MEDIUM"
    paused = narrow_grant(DelegationGrant(allow_review_pause=False), DelegationGrant())
    assert paused.allow_review_pause is False


def test_initiator_high_only_from_verified_scopes() -> None:
    for principal in (PrincipalType.API_KEY, PrincipalType.SERVICE, PrincipalType.JWT):
        ctx = make_ctx(principal_type=principal)
        assert derive_initiator_authority(ctx, ("payments:approve",)).max_risk == "MEDIUM"
    scoped = SecurityContext.issue(
        tenant_id="tenant-a",
        agent_id="agent-a",
        principal_id="user-app",
        principal_type=PrincipalType.JWT,
        authenticated_at=NOW,
        scopes=("payments:approve",),
    )
    assert derive_initiator_authority(scoped, ("payments:approve",)).max_risk == "HIGH"


def test_operators_never_initiate() -> None:
    with pytest.raises(ValidationError, match="operators"):
        InitiatorAuthority(principal_type=PrincipalType.OPERATOR, principal_id="ops")


def test_specialist_context_is_a_scoped_service_without_credentials() -> None:
    initiator = InitiatorAuthority(
        principal_type=PrincipalType.API_KEY,
        principal_id="backend-app",
        subject_id="user-1",
        subject_source=SubjectSource.DELEGATED,
    )
    claims = make_claims(now=NOW, initiator=initiator)
    refused = specialist_security_context_fields(claims, ACCEPT[0])
    assert refused["principal_type"] is PrincipalType.SERVICE
    assert refused["scopes"] == frozenset({DELEGATION_SCOPE})
    assert refused["subject_id"] is None
    accepted = specialist_security_context_fields(
        claims, ACCEPT[0].model_copy(update={"accept_delegated_subjects": True})
    )
    assert accepted["subject_source"] is SubjectSource.DELEGATED
    assert accepted["subject_id"] == "user-1"


# --- specialist output -------------------------------------------------------------------


def test_specialist_output_is_untrusted_context() -> None:
    system = ContextSegment(trust=ContentTrust.TRUSTED_SYSTEM, content="sys")
    agent = ContextSegment(trust=ContentTrust.UNTRUSTED_AGENT, content="specialist says")
    assert ModelContext(system=system, segments=(agent,))
    with pytest.raises(ValidationError, match="TRUSTED_SYSTEM"):
        ModelContext(system=agent)
    request = GuardrailContextRequest(
        security_context=make_ctx(),
        policy=GUARDRAIL_REF,
        run_id="run-1",
        trust=ContentTrust.UNTRUSTED_AGENT,
        text="specialist says",
    )
    assert request.trust is ContentTrust.UNTRUSTED_AGENT


def test_oversized_output_is_rejected_never_truncated() -> None:
    key = "dk1-" + "1" * 64
    exact = completed_result(key, "run-c", "x" * 32_000, DelegationUsage())
    assert exact.status is DelegationStatus.COMPLETED and len(exact.output or "") == 32_000
    over = completed_result(key, "run-c", "x" * 32_001, DelegationUsage(steps=2))
    assert over.status is DelegationStatus.FAILED
    assert over.reason is DelegationReason.OUTPUT_TOO_LARGE
    assert over.output is None and over.usage.steps == 2
    with pytest.raises(ValidationError):
        DelegationResult(
            delegation_key=key,
            status=DelegationStatus.COMPLETED,
            child_run_id="run-c",
            output="x" * 32_001,
        )


def test_result_reason_must_match_status() -> None:
    key = "dk1-" + "1" * 64
    with pytest.raises(ValidationError):
        DelegationResult(delegation_key=key, status=DelegationStatus.DENIED)
    with pytest.raises(ValidationError):
        DelegationResult(
            delegation_key=key,
            status=DelegationStatus.DENIED,
            reason=DelegationReason.OUTPUT_TOO_LARGE,
        )


# --- delegation keys ----------------------------------------------------------------------


def test_delegation_key_is_stable_and_bound() -> None:
    key = bytes(range(32))
    base = derive_delegation_key(key, "tenant-a", "orchestrator-a", "run-1", 3, 0)
    assert base == derive_delegation_key(key, "tenant-a", "orchestrator-a", "run-1", 3, 0)
    variants = {
        derive_delegation_key(key, "tenant-b", "orchestrator-a", "run-1", 3, 0),
        derive_delegation_key(key, "tenant-a", "orchestrator-b", "run-1", 3, 0),
        derive_delegation_key(key, "tenant-a", "orchestrator-a", "run-2", 3, 0),
        derive_delegation_key(key, "tenant-a", "orchestrator-a", "run-1", 4, 0),
        derive_delegation_key(key, "tenant-a", "orchestrator-a", "run-1", 3, 1),
        derive_delegation_key(bytes(32), "tenant-a", "orchestrator-a", "run-1", 3, 0),
    }
    assert base not in variants and len(variants) == 6
    with pytest.raises(ValueError):
        derive_delegation_key(b"", "tenant-a", "orchestrator-a", "run-1", 3, 0)


# --- run-tree budget -----------------------------------------------------------------------


def _tree(**overrides: object) -> TreeBudget:
    data: dict[str, object] = {
        "steps": 10,
        "tokens": 1000,
        "cost_usd": 1.0,
        "deadline": NOW + timedelta(minutes=5),
        "max_parallel": 4,
        "max_depth": 2,
    }
    return TreeBudget.model_validate(data | overrides)


def _req(i: int) -> SliceRequest:
    return SliceRequest(delegation_key=f"dk1-{i:064x}", agent_id=f"s-{i}")


def test_equal_split_is_the_default() -> None:
    outcome = plan_slices(_tree(), [_req(1), _req(2)], NOW)
    assert [s.steps for s in outcome.slices] == [5, 5]
    assert [s.tokens for s in outcome.slices] == [500, 500]
    assert sum(s.cost_usd or 0 for s in outcome.slices) <= 1.0
    assert all(s.max_depth == 1 for s in outcome.slices)


@pytest.mark.parametrize(
    ("tree", "count", "reason"),
    [
        ({"max_parallel": 1}, 2, DelegationReason.PARALLELISM_EXCEEDED),
        ({"max_depth": 0}, 1, DelegationReason.DEPTH_EXCEEDED),
        ({"deadline": NOW}, 1, DelegationReason.DEADLINE_PASSED),
        ({"steps": 1}, 2, DelegationReason.STEPS_EXHAUSTED),
        ({"tokens": 1}, 2, DelegationReason.TOKENS_EXHAUSTED),
    ],
)
def test_reservation_refusals_are_typed(
    tree: dict[str, object], count: int, reason: DelegationReason
) -> None:
    outcome = plan_slices(_tree(**tree), [_req(i) for i in range(count)], NOW)
    assert outcome.refused is not None and outcome.refused.reason is reason
    assert outcome.slices == ()


async def test_concurrent_reservations_cannot_exceed_the_tree() -> None:
    ledger = InMemoryTreeBudgetLedger()
    await ledger.open_tree("tenant-a", "run-root", _tree(steps=7))
    outcomes = await asyncio.gather(
        *(ledger.reserve("tenant-a", "run-root", [_req(i)], NOW) for i in range(20))
    )
    granted = [s for o in outcomes for s in o.slices]
    assert sum(s.steps for s in granted) <= 7
    assert sum(s.tokens or 0 for s in granted) <= 1000
    assert sum(s.cost_usd or 0 for s in granted) <= 1.0 + 1e-9


# --- operator scopes ------------------------------------------------------------------------


def _ctx(principal_type: PrincipalType, *scopes: str) -> SecurityContext:
    return SecurityContext.issue(
        tenant_id="tenant-a",
        agent_id="agent-a",
        principal_id="ops-1",
        principal_type=principal_type,
        authenticated_at=NOW,
        scopes=scopes,
    )


def _operator(*scopes: str) -> SecurityContext:
    return _ctx(PrincipalType.OPERATOR, *scopes)


def test_operator_scopes_are_tenant_agent_and_resource_bound() -> None:
    kwargs = {"tenant_id": "tenant-a", "agent_id": "agent-a"}
    require_operator_scope(_operator("hitl:decide"), OperatorScope.HITL_DECIDE, **kwargs)
    require_operator_scope(
        _operator("run:read:run-1"), OperatorScope.RUN_READ, resource="run-1", **kwargs
    )
    with pytest.raises(AuthorizationError):
        require_operator_scope(
            _operator("run:read:run-1"), OperatorScope.RUN_READ, resource="run-2", **kwargs
        )
    with pytest.raises(AuthorizationError):
        require_operator_scope(
            _operator("hitl:decide"),
            OperatorScope.HITL_DECIDE,
            tenant_id="tenant-b",
            agent_id="agent-a",
        )
    for scope in ("hitl:decide", "run:read:run-1"):  # never held by a non-operator
        with pytest.raises(ValidationError, match="operator"):
            _ctx(PrincipalType.SERVICE, scope)
    for bad in ("quota:reconcile:t", "run:read:", "run:read:has space", "hitl:decideX"):
        with pytest.raises(ValidationError):
            _operator(bad)


def test_test_key_constant_is_tenant_bound() -> None:
    trust = delegation_trust()
    assert trust.tenant_of(TEST_DELEGATION_KEY_ID, SignatureAlgorithm.ED25519) == "tenant-a"
