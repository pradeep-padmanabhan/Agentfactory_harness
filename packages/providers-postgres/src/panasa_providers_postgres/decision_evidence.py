"""Detective control for verified operator decisions (D16-C D-1 follow-up, D-A P1).

Until D-B (a separate decision authority with its own database principal) the runtime role
still writes review decisions and reconciliation resolutions itself, so a holder of the
runtime credential can record one directly, bypassing the runtime's checks. This verifier
DETECTS that; it does not prevent it.

It runs with a credential the runtime does not hold (the tenant's Factory role, which can
read but not write these tables) and with PUBLIC keys only, and re-verifies every recorded
decision against the evidence written in the decision's own transaction
(``operator_decision_evidence``, migration 0014, append-only, database time):

* ``missing_evidence``: a decision or resolution with no evidence row;
* ``invalid_assertion``: the evidence does not verify (signature, issuer, audience), or
  was not live when it was recorded;
* ``binding_mismatch``: the evidence authorises something other than what is recorded
  (tenant, agent, version, action, resource, decision, run, tool, or the decider);
* ``separation_violated``: the decider is the recorded requester or initiator, the end
  user that caller named (E-1), or the requester is unknown;
* ``no_current_grant``: the decider holds no review grant for the agent NOW (grants are
  not historical: a grant revoked after a genuine decision is reported too, for triage);
* ``orphan_evidence``: evidence for a resource with no recorded decision;
* ``approval_without_verified_decision``: a duplicate approval whose review is not an
  approved, evidenced decision by the same decider;
* ``key_revoked_before_decision`` (K-2a, migration 0016): the evidence was signed with a key
  the authoritative registry had already revoked when the decision was recorded;
* ``legacy_unevidenced``: a decision without evidence that is listed in the tenant's
  cut-over snapshot (``legacy_unevidenced_decisions``, taken in the same transaction as the
  move to ``authority_enabled``). Not a finding of the new regime, but kept visible for
  triage. Any decision without evidence that is NOT in the snapshot is
  ``missing_evidence``: a backdated ``decided_at`` does not make it legacy.

Known limits: reconciliation items carry no agent version, so a resolution's version
binding is not re-checked.

P2-R1 D-F25-2 (SEC-F25): the same evidence checks are also the PREVENTIVE control on the
execution path. ``require_resume_evidence`` runs inside the resume claim's transaction (with
the runtime's own credential and the runtime's operator trust document, PUBLIC keys only)
and refuses an ``approved`` review whose evidence is missing, does not verify, was not live
when recorded (database time), is bound to anything else, names a decider who is the
requester, or was signed with a key that is not ``active`` NOW. The runtime cannot mint an
assertion, so a review it marked approved itself can no longer cause execution.
"""

from collections.abc import Callable
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from panasa_runtime_core.contracts.hitl import DecisionEvidenceInvalidError
from panasa_runtime_core.contracts.operator_assertion import (
    OperatorAction,
    OperatorAssertionClaims,
    OperatorAssertionError,
    SignatureCheck,
    audience,
    check_binding,
    verify_recorded_assertion,
)

from panasa_providers_postgres.pools import TenantPools, tenant_tx

EvidenceTrust = Callable[[], tuple[str, SignatureCheck]]
"""P2-R1 D-F25-2: the runtime's CURRENT operator trust: ``() -> (issuer, signature check)``,
re-read on every call (key rotation). Raises when no trust is available (fail closed)."""


class EvidenceProblem(StrEnum):
    MISSING_EVIDENCE = "missing_evidence"
    INVALID_ASSERTION = "invalid_assertion"
    BINDING_MISMATCH = "binding_mismatch"
    SEPARATION_VIOLATED = "separation_violated"
    NO_CURRENT_GRANT = "no_current_grant"
    ORPHAN_EVIDENCE = "orphan_evidence"
    APPROVAL_WITHOUT_VERIFIED_DECISION = "approval_without_verified_decision"
    KEY_REVOKED_BEFORE_DECISION = "key_revoked_before_decision"
    LEGACY_UNEVIDENCED = "legacy_unevidenced"


@dataclass(frozen=True, slots=True)
class EvidenceFinding:
    action: str  # "hitl.decide" | "reconciliation.resolve" | "duplicate_approval"
    resource: str
    problem: EvidenceProblem


_DECIDED_REVIEWS = (
    "SELECT r.review_id, r.run_id, r.tool_name, r.status, r.decided_by, r.agent_version, "
    "r.requested_by, r.requested_subject, e.assertion, e.subject AS evidence_subject, "
    "extract(epoch FROM e.recorded_at)::float8 AS recorded_at, EXISTS (SELECT 1 FROM "
    "panasa.review_grants g WHERE g.tenant_id = r.tenant_id AND g.agent_id = r.agent_id AND "
    "g.user_id = r.decided_by AND g.version IN (0, r.agent_version)) AS granted, "
    "EXISTS (SELECT 1 FROM panasa.legacy_unevidenced_decisions l WHERE "
    "l.tenant_id = r.tenant_id AND l.agent_id = r.agent_id AND "
    "l.action = 'hitl.decide' AND l.resource = r.review_id) AS legacy, "
    "extract(epoch FROM k.revoked_at)::float8 AS key_revoked_at "
    "FROM panasa.reviews r LEFT JOIN panasa.operator_decision_evidence e ON "
    "e.tenant_id = r.tenant_id AND e.agent_id = r.agent_id AND e.action = 'hitl.decide' AND "
    "e.resource = r.review_id "
    "LEFT JOIN panasa.operator_signing_keys k ON k.issuer = e.issuer AND k.key_id = e.key_id "
    "WHERE r.tenant_id = $1 AND r.agent_id = $2 AND "
    "(r.decision_token IS NOT NULL OR r.status IN ('approved', 'rejected')) "
    "ORDER BY r.review_id"
)
_RESOLVED_ITEMS = (
    "SELECT r.item_id, r.resolution, r.resolved_by, e.assertion, "
    "e.subject AS evidence_subject, extract(epoch FROM e.recorded_at)::float8 AS recorded_at, "
    "coalesce(a.initiated_by, v.requested_by) AS initiator, CASE WHEN a.initiated_by IS NOT "
    "NULL THEN a.initiated_subject ELSE v.requested_subject END AS named_subject, "
    "EXISTS (SELECT 1 FROM panasa.review_grants g WHERE g.tenant_id = r.tenant_id AND "
    "g.agent_id = r.agent_id AND g.user_id = r.resolved_by) AS granted, "
    "EXISTS (SELECT 1 FROM panasa.legacy_unevidenced_decisions l WHERE "
    "l.tenant_id = r.tenant_id AND l.agent_id = r.agent_id AND "
    "l.action = 'reconciliation.resolve' AND l.resource = r.item_id) AS legacy, "
    "extract(epoch FROM k.revoked_at)::float8 AS key_revoked_at "
    "FROM panasa.reconciliation_items r "
    "LEFT JOIN panasa.tool_attempts a ON a.tenant_id = r.tenant_id AND a.agent_id = r.agent_id "
    "AND a.run_id = r.run_id AND a.call_id = r.call_id "
    "LEFT JOIN panasa.reviews v ON v.tenant_id = r.tenant_id AND v.agent_id = r.agent_id AND "
    "v.review_id = r.review_id "
    "LEFT JOIN panasa.operator_decision_evidence e ON e.tenant_id = r.tenant_id AND "
    "e.agent_id = r.agent_id AND e.action = 'reconciliation.resolve' AND "
    "e.resource = r.item_id "
    "LEFT JOIN panasa.operator_signing_keys k ON k.issuer = e.issuer AND k.key_id = e.key_id "
    "WHERE r.tenant_id = $1 AND r.agent_id = $2 AND "
    "r.resolution IS NOT NULL ORDER BY r.item_id"
)
_ORPHANS = (
    "SELECT e.action, e.resource FROM panasa.operator_decision_evidence e WHERE "
    "e.tenant_id = $1 AND e.agent_id = $2 AND NOT EXISTS (SELECT 1 FROM panasa.reviews r "
    "WHERE e.action = 'hitl.decide' AND r.tenant_id = e.tenant_id AND r.agent_id = e.agent_id "
    "AND r.review_id = e.resource AND r.decision_token IS NOT NULL) AND NOT EXISTS (SELECT 1 "
    "FROM panasa.reconciliation_items i WHERE e.action = 'reconciliation.resolve' AND "
    "i.tenant_id = e.tenant_id AND i.agent_id = e.agent_id AND i.item_id = e.resource AND "
    "i.resolution IS NOT NULL) ORDER BY e.resource"
)
_APPROVALS = (
    "SELECT d.approval_id, d.approved_by, r.status, r.decided_by, e.nonce IS NOT NULL AS "
    "evidenced FROM panasa.duplicate_approvals d LEFT JOIN panasa.reviews r ON "
    "r.tenant_id = d.tenant_id AND r.agent_id = d.agent_id AND r.review_id = d.review_id "
    "LEFT JOIN panasa.operator_decision_evidence e ON e.tenant_id = d.tenant_id AND "
    "e.agent_id = d.agent_id AND e.action = 'hitl.decide' AND e.resource = d.review_id "
    "WHERE d.tenant_id = $1 AND d.agent_id = $2 ORDER BY d.approval_id"
)


async def verify_decision_evidence(
    pools: TenantPools,
    tenant: str,
    agent: str,
    *,
    issuer: str,
    check_signature: SignatureCheck,
) -> list[EvidenceFinding]:
    """Every problem found for this (tenant, agent); an empty list means every recorded
    decision, resolution and duplicate approval is backed by genuine evidence. Read-only.
    ``pools`` must carry a credential the runtime does not hold (the Factory's)."""
    async with tenant_tx(pools, tenant) as db:
        reviews = await db.fetch(_DECIDED_REVIEWS, tenant, agent)
        items = await db.fetch(_RESOLVED_ITEMS, tenant, agent)
        orphans = await db.fetch(_ORPHANS, tenant, agent)
        approvals = await db.fetch(_APPROVALS, tenant, agent)
    check = _Checker(tenant, agent, issuer, check_signature)
    findings: list[EvidenceFinding] = []
    for row in reviews:
        status = str(row["status"])
        problems = check.evidence(
            row,
            OperatorAction.HITL_DECIDE,
            str(row["review_id"]),
            # only an approved, unclaimed review can latch to timed_out (migration 0014)
            decision=status if status in ("approved", "rejected") else "approved",
            decider=row["decided_by"],
            version=row["agent_version"],
            run_id=row["run_id"],
            tool_name=row["tool_name"],
        )
        problems += _people(row["decided_by"], row["requested_by"], row["requested_subject"])
        problems += [] if row["granted"] else [EvidenceProblem.NO_CURRENT_GRANT]
        findings += [EvidenceFinding("hitl.decide", row["review_id"], p) for p in problems]
    for row in items:
        problems = check.evidence(
            row,
            OperatorAction.RECONCILIATION_RESOLVE,
            str(row["item_id"]),
            decision=str(row["resolution"]),
            decider=row["resolved_by"],
            version=None,
        )
        problems += _people(row["resolved_by"], row["initiator"], row["named_subject"])
        problems += [] if row["granted"] else [EvidenceProblem.NO_CURRENT_GRANT]
        findings += [EvidenceFinding("reconciliation.resolve", row["item_id"], p) for p in problems]
    findings += [
        EvidenceFinding(row["action"], row["resource"], EvidenceProblem.ORPHAN_EVIDENCE)
        for row in orphans
    ]
    findings += [
        EvidenceFinding(
            "duplicate_approval",
            row["approval_id"],
            EvidenceProblem.APPROVAL_WITHOUT_VERIFIED_DECISION,
        )
        for row in approvals
        if row["status"] != "approved"
        or not row["evidenced"]
        or row["decided_by"] is None
        or row["approved_by"] != row["decided_by"]
    ]
    return findings


class _Checker:
    def __init__(self, tenant: str, agent: str, issuer: str, check: SignatureCheck) -> None:
        self._tenant, self._agent, self._issuer, self._check = tenant, agent, issuer, check

    def evidence(
        self,
        row: Any,
        action: OperatorAction,
        resource: str,
        *,
        decision: str,
        decider: str | None,
        version: int | None,
        run_id: str | None = None,
        tool_name: str | None = None,
    ) -> list[EvidenceProblem]:
        if row["assertion"] is None:
            if row["legacy"]:
                return [EvidenceProblem.LEGACY_UNEVIDENCED]
            return [EvidenceProblem.MISSING_EVIDENCE]
        if row["key_revoked_at"] is not None and row["key_revoked_at"] <= row["recorded_at"]:
            return [EvidenceProblem.KEY_REVOKED_BEFORE_DECISION]
        try:
            claims = verify_recorded_assertion(
                str(row["assertion"]),
                check_signature=self._check,
                issuer=self._issuer,
                expected_audience=audience(self._tenant, self._agent),
                recorded_at=float(row["recorded_at"]),
            )
        except OperatorAssertionError:
            return [EvidenceProblem.INVALID_ASSERTION]
        if not self._bound(claims, action, resource, decision, version, run_id, tool_name) or (
            decider is None or claims.sub != decider or row["evidence_subject"] != decider
        ):
            return [EvidenceProblem.BINDING_MISMATCH]
        return []

    def _bound(
        self,
        claims: OperatorAssertionClaims,
        action: OperatorAction,
        resource: str,
        decision: str,
        version: int | None,
        run_id: str | None,
        tool_name: str | None,
    ) -> bool:
        if version is None and action is OperatorAction.HITL_DECIDE:
            return False  # a review always records its agent version
        try:
            check_binding(
                claims,
                tenant_id=self._tenant,
                agent_id=self._agent,
                version=claims.v if version is None else version,
                action=action,
                resource=resource,
                decision=decision,
                run_id=run_id,  # a resolution's assertion binds neither (runtime route)
                tool_name=tool_name,
            )
        except OperatorAssertionError:
            return False
        return True


def _people(
    decider: str | None, initiator: str | None, named_subject: str | None
) -> list[EvidenceProblem]:
    if decider is None or initiator is None or decider in (initiator, named_subject):
        return [EvidenceProblem.SEPARATION_VIOLATED]
    return []


_RESUME_EVIDENCE = (
    "SELECT r.run_id, r.tool_name, r.decided_by, r.agent_version, r.requested_by, "
    "r.requested_subject, e.assertion, e.subject AS evidence_subject, "
    "e.decision AS evidence_decision, e.issuer AS evidence_issuer, "
    "e.key_id AS evidence_key_id, e.nonce AS evidence_nonce, "
    "extract(epoch FROM e.recorded_at)::float8 AS recorded_at, "
    "CASE WHEN e.assertion IS NULL THEN NULL "
    "ELSE panasa.signing_key_status(e.issuer, e.key_id) END AS key_status "
    "FROM panasa.reviews r LEFT JOIN panasa.operator_decision_evidence e ON "
    "e.tenant_id = r.tenant_id AND e.agent_id = r.agent_id AND e.action = 'hitl.decide' AND "
    "e.resource = r.review_id "
    "WHERE r.tenant_id = $1 AND r.agent_id = $2 AND r.review_id = $3"
)


async def require_resume_evidence(
    db: Any, tenant: str, agent: str, review_id: str, trust: EvidenceTrust
) -> None:
    """P2-R1 D-F25-2: raise ``DecisionEvidenceInvalidError`` unless the ``approved`` review
    ``review_id`` carries genuine operator-signed decision evidence (see module docstring).
    Runs in the caller's (claim) transaction; codes only, nothing is logged."""
    row = await db.fetchrow(_RESUME_EVIDENCE, tenant, agent, review_id)
    if row is None or row["assertion"] is None:
        raise DecisionEvidenceInvalidError  # legacy or forged approval: no evidence
    if row["key_status"] != "active" or row["evidence_decision"] != "approved":
        raise DecisionEvidenceInvalidError
    try:
        issuer, check_signature = trust()
    except Exception:
        raise DecisionEvidenceInvalidError from None  # no trust: verify nothing
    checked = {**dict(row), "legacy": False, "key_revoked_at": None}
    problems = _Checker(tenant, agent, issuer, check_signature).evidence(
        checked,
        OperatorAction.HITL_DECIDE,
        review_id,
        decision="approved",
        decider=row["decided_by"],
        version=row["agent_version"],
        run_id=row["run_id"],
        tool_name=row["tool_name"],
    )
    problems += _people(row["decided_by"], row["requested_by"], row["requested_subject"])
    if problems:
        raise DecisionEvidenceInvalidError
    # The key status above was read for the row's issuer/key_id columns: they must be the
    # signed claims' own (a row naming an active key must not carry an assertion signed by
    # another, e.g. revoked, key), and the row's nonce must be the signed nonce.
    try:
        claims = verify_recorded_assertion(
            str(row["assertion"]),
            check_signature=check_signature,
            issuer=issuer,
            expected_audience=audience(tenant, agent),
            recorded_at=float(row["recorded_at"]),
        )
    except OperatorAssertionError:
        raise DecisionEvidenceInvalidError from None
    if (claims.iss, claims.kid, claims.n) != (
        row["evidence_issuer"],
        row["evidence_key_id"],
        row["evidence_nonce"],
    ):
        raise DecisionEvidenceInvalidError


__all__ = [
    "EvidenceFinding",
    "EvidenceProblem",
    "EvidenceTrust",
    "require_resume_evidence",
    "verify_decision_evidence",
]
