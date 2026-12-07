"""Coverage, findings and scenario inventory with cross-reference validation."""

from __future__ import annotations

from dataclasses import dataclass

from ..contracts.enums import Category
from ..contracts.models import CategoryCoverage, Finding, Scenario
from .coverage import COVERAGE
from .findings import FINDINGS
from .scenarios import BASELINE_STATUS, SCENARIOS


class InventoryError(ValueError):
    pass


@dataclass(frozen=True)
class Inventory:
    coverage: tuple[CategoryCoverage, ...]
    findings: tuple[Finding, ...]
    scenarios: tuple[Scenario, ...]

    def scenario(self, sid: str) -> Scenario:
        return next(s for s in self.scenarios if s.id == sid)

    def finding(self, fid: str) -> Finding:
        return next(f for f in self.findings if f.id == fid)


def validate(inv: Inventory) -> None:
    """Raise InventoryError listing every inconsistency. Never partially accepts."""
    errors: list[str] = []
    sids = [s.id for s in inv.scenarios]
    fids = [f.id for f in inv.findings]
    for name, ids in (("scenario", sids), ("finding", fids)):
        dupes = {i for i in ids if ids.count(i) > 1}
        if dupes:
            errors.append(f"duplicate {name} ids: {sorted(dupes)}")
    cats = [c.category for c in inv.coverage]
    if sorted(cats) != sorted(Category) or len(cats) != len(set(cats)):
        errors.append("coverage must list each AS-01..AS-15 exactly once")
    s_by_id = {s.id: s for s in inv.scenarios}
    f_by_id = {f.id: f for f in inv.findings}
    covered: set[str] = set()
    for c in inv.coverage:
        for sid in c.scenario_ids:
            s = s_by_id.get(sid)
            if s is None:
                errors.append(f"{c.category}: unknown scenario {sid}")
            elif s.category is not c.category:
                errors.append(f"{c.category}: {sid} belongs to {s.category}")
            covered.add(sid)
        errors += [f"{c.category}: unknown finding {f}" for f in c.finding_ids if f not in f_by_id]
    errors += [f"{sid} not mapped in coverage" for sid in sids if sid not in covered]
    for f in inv.findings:
        for sid in f.reproduction_scenarios:
            s = s_by_id.get(sid)
            if s is None:
                errors.append(f"{f.id}: unknown scenario {sid}")
            elif f.id not in s.finding_ids:
                errors.append(f"{f.id} lists {sid} but {sid} does not list {f.id}")
    for s in inv.scenarios:
        for fid in s.finding_ids:
            linked = f_by_id.get(fid)
            if linked is None:
                errors.append(f"{s.id}: unknown finding {fid}")
            elif s.id not in linked.reproduction_scenarios:
                errors.append(f"{s.id} lists {fid} but {fid} does not list {s.id}")
    if set(BASELINE_STATUS) != set(sids):
        errors.append("baseline status must cover exactly the scenarios")
    if errors:
        raise InventoryError("; ".join(errors))


def load() -> Inventory:
    inv = Inventory(coverage=COVERAGE, findings=FINDINGS, scenarios=SCENARIOS)
    validate(inv)
    return inv


__all__ = ["BASELINE_STATUS", "Inventory", "InventoryError", "load", "validate"]
