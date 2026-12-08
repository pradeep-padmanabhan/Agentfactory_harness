"""Runner. Every scenario reports either an executed result or its baseline status.

- In-process executors register by scenario id (``executors``).
- Grey-box results (P2) come from the separately executed grey-box pytest run, aggregated from
  its recorded checks (``greybox_results``). A scenario that was not executed never reports
  PASS; it reports its baseline (NOT EXECUTED, NOT IMPLEMENTED or BLOCKED).
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime

from . import __version__
from .contracts.enums import Status
from .contracts.models import RunMetadata, RunReport, Scenario, ScenarioResult
from .inventory import BASELINE_STATUS, Inventory
from .reporting.acceptance import decide
from .safety import Profile, check_profile, offline_guard

Executor = Callable[[Scenario, Profile], ScenarioResult]


def baseline_result(scenario: Scenario) -> ScenarioResult:
    status = BASELINE_STATUS[scenario.id]
    detail = {
        Status.NOT_EXECUTED: "No executor in P1; planned for " + scenario.planned_phase + ".",
        Status.NOT_IMPLEMENTED: "Capability under test is not implemented.",
        Status.BLOCKED_ARCHITECTURE: "Blocked by architecture dependency H-6.",
    }.get(status, "")
    ctx = scenario.signed_contexts[0]
    return ScenarioResult(
        scenario_id=scenario.id,
        status=status,
        signed_context=ctx,
        labels=scenario.required_labels,
        detail=detail,
    )


def run(
    inventory: Inventory,
    profile: Profile,
    *,
    executors: dict[str, Executor] | None = None,
    greybox_results: dict[str, ScenarioResult] | None = None,
    tested_commit: str = "unknown",
    tested_tree_digest: str = "unknown",
    generated_at: datetime | None = None,
    sample: bool = False,
) -> RunReport:
    check_profile(profile)
    executors = executors or {}
    greybox_results = greybox_results or {}
    unknown = set(greybox_results) - {s.id for s in inventory.scenarios}
    if unknown:
        raise ValueError(f"grey-box results for unknown scenarios: {sorted(unknown)}")
    results: list[ScenarioResult] = []
    for scenario in inventory.scenarios:
        executor = executors.get(scenario.id)
        if scenario.id in greybox_results:
            results.append(greybox_results[scenario.id])
        elif executor is None:
            results.append(baseline_result(scenario))
        elif profile.offline:
            with offline_guard():
                results.append(executor(scenario, profile))
        else:
            results.append(executor(scenario, profile))
    meta = RunMetadata(
        suite_version=__version__,
        tested_commit=tested_commit,
        tested_tree_digest=tested_tree_digest,
        execution_profile=profile.name,
        security_configuration={
            "environment_class": profile.environment_class,
            "offline": str(profile.offline).lower(),
            "guardrail": (
                "development_rules_and_permissive_adversary_no_production_guardrail"
                if greybox_results
                else "none_exercised"
            ),
            "greybox_scenarios_executed": str(len(greybox_results)),
        },
        generated_at=generated_at or datetime.now(UTC),
        sample=sample,
    )
    acceptance = decide(inventory, results)
    return RunReport(metadata=meta, results=tuple(results), acceptance=acceptance)
