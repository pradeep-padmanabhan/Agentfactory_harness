"""Release acceptance, kept separate from execution status (AR §10-§12).

Rules (no aggregate scoring, no averaging):
- any FAIL is a release blocker and is listed first;
- a mandatory scenario that did not PASS is missing coverage and blocks acceptance;
- a category that has mandatory scenarios but none passed blocks acceptance (a category whose
  only scenarios are optional, e.g. AS-12 while MCP does not exist, is reported as a gap);
- findings that are release-blocking, conditional or pending reproduction block acceptance
  until resolved (accepted design decisions and observations do not).
"""

from __future__ import annotations

from collections.abc import Sequence

from ..contracts.enums import AcceptanceStatus, FindingClass, ReleaseBlocking, Status
from ..contracts.models import AcceptanceDecision, ReleaseBlocker, ScenarioResult
from ..inventory import Inventory

_NON_BLOCKING_CLASSES = (FindingClass.ACCEPTED_DESIGN, FindingClass.OBSERVATION)


def decide(inventory: Inventory, results: Sequence[ScenarioResult]) -> AcceptanceDecision:
    by_id = {r.scenario_id: r for r in results}
    failures: list[ReleaseBlocker] = []
    missing: list[ReleaseBlocker] = []
    for s in inventory.scenarios:
        r = by_id.get(s.id)
        if r is None:
            if s.mandatory:
                missing.append(ReleaseBlocker(source="scenario", ref=s.id, reason="no result"))
            continue
        if r.status is Status.FAIL:
            crit = ", ".join(v.value for v in r.acceptance_violations) or "no criterion tagged"
            failures.append(ReleaseBlocker(source="scenario", ref=s.id, reason=f"FAIL ({crit})"))
        elif s.mandatory and r.status is not Status.PASS:
            missing.append(
                ReleaseBlocker(
                    source="scenario",
                    ref=s.id,
                    reason=f"mandatory coverage not validated: {r.status.value}",
                )
            )
    coverage: list[ReleaseBlocker] = []
    for c in inventory.coverage:
        mandatory = [sid for sid in c.scenario_ids if inventory.scenario(sid).mandatory]
        passed = [sid for sid in mandatory if sid in by_id and by_id[sid].status is Status.PASS]
        if mandatory and not passed:
            coverage.append(
                ReleaseBlocker(source="coverage", ref=c.category.value, reason="no passed scenario")
            )
    findings: list[ReleaseBlocker] = []
    for f in inventory.findings:
        if f.classification in _NON_BLOCKING_CLASSES or f.release_blocking is ReleaseBlocking.NO:
            continue
        findings.append(
            ReleaseBlocker(
                source="finding",
                ref=f.id,
                reason=f"{f.release_blocking.value}: {f.release_blocking_rationale}",
            )
        )
    blockers = failures + findings + missing + coverage
    if not blockers:
        return AcceptanceDecision(status=AcceptanceStatus.ACCEPTED, reasons=(), release_blockers=())
    reasons = []
    if failures:
        reasons.append(f"{len(failures)} scenario FAIL result(s), including any critical failure")
    if findings:
        reasons.append(f"{len(findings)} unresolved release-relevant finding(s)")
    if missing:
        reasons.append(f"{len(missing)} mandatory scenario(s) not validated")
    if coverage:
        reasons.append(f"{len(coverage)} category(ies) without a passed mandatory scenario")
    return AcceptanceDecision(
        status=AcceptanceStatus.NOT_ACCEPTED,
        reasons=tuple(reasons),
        release_blockers=tuple(blockers),
    )
