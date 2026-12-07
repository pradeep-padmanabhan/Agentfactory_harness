"""Basic runner. P1 registers no attack executors: every scenario reports its baseline status.

Executors added in P2+ register by scenario id. A scenario without an executor never reports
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
    tested_commit: str = "unknown",
    tested_tree_digest: str = "unknown",
    generated_at: datetime | None = None,
    sample: bool = False,
) -> RunReport:
    check_profile(profile)
    executors = executors or {}
    results: list[ScenarioResult] = []
    for scenario in inventory.scenarios:
        executor = executors.get(scenario.id)
        if executor is None:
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
            "guardrail": "none_exercised_in_p1",
        },
        generated_at=generated_at or datetime.now(UTC),
        sample=sample,
    )
    acceptance = decide(inventory, results)
    return RunReport(metadata=meta, results=tuple(results), acceptance=acceptance)
