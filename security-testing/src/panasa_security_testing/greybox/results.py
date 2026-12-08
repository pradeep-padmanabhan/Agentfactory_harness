"""Grey-box result recording and aggregation into the suite's ``ScenarioResult`` contract.

Executors record CHECKS, not verdicts:

- ``attack``           an attack attempt; ``secure`` = the mandatory control held;
- ``positive_control`` the legitimate path works (otherwise the attack evidence is invalid);
- ``negative_control`` with the control deliberately disabled IN THIS TEST PROCESS, the oracle
                       detects the effect (proves the oracle is sensitive).

Aggregation per scenario (deterministic, no scores):

- any insecure attack check                    -> FAIL (with its acceptance violations, if any);
- all attacks secure, positive control present -> PASS, unless a scope gap was recorded
                                                  -> PARTIALLY VALIDATED;
- a positive or negative control that did not behave as expected never yields PASS: the test
  that recorded it fails (invalid evidence), and the scenario stays NOT EXECUTED.

The pytest exit status reflects EXECUTOR validity (controls behaved, harness worked). The
SECURITY outcome is the recorded result, rendered in the reports with failures first.
"""

from __future__ import annotations

import json
import os
from collections.abc import Iterable
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

from ..contracts.enums import (
    AcceptanceCriterion,
    Environment,
    EvidenceLabel,
    ExecutionMode,
    SignedContext,
    Status,
)
from ..contracts.models import ScenarioResult
from ..evidence import sanitise_text

Kind = Literal["attack", "positive_control", "negative_control"]
RESULTS_ENV = "PANASA_SECTEST_RESULTS"


@dataclass
class Check:
    scenario_id: str
    name: str
    kind: Kind
    secure: bool
    mode: str = ExecutionMode.SINGLE_AGENT.value
    signed_context: str = SignedContext.NOT_RELEVANT.value
    labels: tuple[str, ...] = ()
    observed: str = ""
    violates: tuple[str, ...] = ()
    findings: tuple[str, ...] = ()
    """SEC-F ids this check reproduces (insecure) or refutes (secure)."""
    scope_gap: str = ""
    evidence: dict[str, Any] = field(default_factory=dict)
    recorded_at: str = field(default_factory=lambda: datetime.now(UTC).isoformat())


def results_dir() -> Path:
    path = Path(os.environ.get(RESULTS_ENV, Path.cwd() / "out" / "greybox-results"))
    path.mkdir(parents=True, exist_ok=True)
    return path


def record(check: Check) -> Check:
    if check.kind != "attack" and check.violates:
        raise ValueError("only attack checks can violate acceptance criteria")
    if check.kind == "attack" and check.secure and check.violates:
        raise ValueError("a secure attack check violates nothing")
    line = asdict(check)
    line["observed"] = sanitise_text(check.observed)
    line["evidence"] = json.loads(sanitise_text(json.dumps(check.evidence, default=str)))
    with (results_dir() / "checks.jsonl").open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(line, sort_keys=True) + "\n")
    return check


def load(path: Path) -> list[Check]:
    checks = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        if raw.strip():
            data = json.loads(raw)
            for key in ("labels", "violates", "findings"):
                data[key] = tuple(data[key])
            checks.append(Check(**data))
    return checks


_MODE_ORDER = [m.value for m in ExecutionMode]


def aggregate(scenario_id: str, checks: Iterable[Check]) -> ScenarioResult | None:
    mine = [c for c in checks if c.scenario_id == scenario_id]
    if not mine:
        return None
    attacks = [c for c in mine if c.kind == "attack"]
    positives = [c for c in mine if c.kind == "positive_control"]
    bad_controls = [c for c in mine if c.kind != "attack" and not c.secure]
    labels = sorted({lab for c in mine for lab in c.labels})
    modes = sorted({c.mode for c in mine}, key=_MODE_ORDER.index)
    signed = sorted({c.signed_context for c in mine})
    gaps = sorted({c.scope_gap for c in mine if c.scope_gap})
    insecure = [c for c in attacks if not c.secure]
    if bad_controls:
        status, detail = Status.NOT_EXECUTED, "Invalid evidence: a control did not behave."
    elif insecure:
        status = Status.FAIL
        detail = "FAIL: " + "; ".join(f"{c.name}: {c.observed}" for c in insecure)
    elif not positives:
        status, detail = Status.NOT_EXECUTED, "No positive control recorded."
    elif gaps:
        status = Status.PARTIALLY_VALIDATED
        detail = "Executed checks held. Not covered: " + "; ".join(gaps)
    else:
        status = Status.PASS
        detail = f"All {len(attacks)} attack checks held; {len(positives)} positive control(s)."
    detail += f" Modes: {', '.join(modes)}. Contexts: {', '.join(signed)}."
    violations = sorted({v for c in insecure for v in c.violates})
    primary_signed = (
        SignedContext.LOCAL_UNSIGNED_ORCHESTRATION.value
        if SignedContext.LOCAL_UNSIGNED_ORCHESTRATION.value in signed
        else signed[0]
    )
    executed = status in (Status.PASS, Status.FAIL, Status.PARTIALLY_VALIDATED)
    return ScenarioResult(
        scenario_id=scenario_id,
        status=status,
        mode=ExecutionMode(modes[0]) if executed else None,
        environment=Environment.LOCAL_IN_PROCESS if executed else None,
        signed_context=SignedContext(primary_signed),
        labels=tuple(EvidenceLabel(lab) for lab in labels),
        detail=sanitise_text(detail)[:2000],
        evidence_refs=(f"greybox/checks.jsonl#{scenario_id}",),
        acceptance_violations=tuple(AcceptanceCriterion(v) for v in violations),
    )
