"""Command line: `panasa-security-test {validate,docs,report}`. Local and offline by default."""

from __future__ import annotations

import argparse
import sys
from datetime import UTC, datetime
from pathlib import Path

from . import inventory as inv_mod
from .contracts.models import ScenarioResult
from .docs_gen import write_docs
from .reporting.render import write_all
from .runner import run
from .safety import LOCAL_OFFLINE, TargetRefused, load_profile

SUITE_ROOT = Path(__file__).resolve().parents[2]


def _greybox(path: Path, inventory: inv_mod.Inventory) -> dict[str, ScenarioResult]:
    """Aggregate recorded grey-box checks. ``greybox.results`` is product-free (isolation test)."""
    from .greybox.results import aggregate, load

    checks = load(path)
    unknown = sorted({c.scenario_id for c in checks} - {s.id for s in inventory.scenarios})
    if unknown:
        raise ValueError(f"grey-box checks for unknown scenarios: {unknown}")
    out = {}
    for scenario in inventory.scenarios:
        result = aggregate(scenario.id, checks)
        if result is not None:
            out[scenario.id] = result
    return out


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="panasa-security-test")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("validate", help="validate the inventory and cross references")
    d = sub.add_parser("docs", help="regenerate the inventory Markdown documents")
    d.add_argument("--out", type=Path, default=SUITE_ROOT / "docs")
    r = sub.add_parser(
        "report", help="run and write all report formats (baseline plus recorded grey-box results)"
    )
    r.add_argument("--out", type=Path, required=True)
    r.add_argument("--profile", type=Path, help="profile JSON (default: built-in local-offline)")
    r.add_argument("--commit", default="unknown")
    r.add_argument("--tree-digest", default="unknown")
    r.add_argument("--sample", action="store_true", help="mark as illustrative sample report")
    r.add_argument("--generated-at", help="fixed ISO timestamp for reproducible output")
    r.add_argument(
        "--greybox-results", type=Path, help="checks.jsonl recorded by the grey-box pytest run (P2)"
    )
    args = p.parse_args(argv)

    inventory = inv_mod.load()
    if args.cmd == "validate":
        print(
            f"inventory OK: {len(inventory.coverage)} categories, {len(inventory.findings)} "
            f"findings, {len(inventory.scenarios)} scenarios"
        )
        return 0
    if args.cmd == "docs":
        for path in write_docs(inventory, args.out):
            print(path.name)
        return 0
    profile = load_profile(args.profile) if args.profile else LOCAL_OFFLINE
    when = datetime.fromisoformat(args.generated_at) if args.generated_at else datetime.now(UTC)
    try:
        greybox = _greybox(args.greybox_results, inventory) if args.greybox_results else None
    except (OSError, ValueError, TypeError, KeyError) as exc:
        print(f"refused: invalid grey-box results: {exc}", file=sys.stderr)
        return 2
    try:
        report = run(
            inventory,
            profile,
            tested_commit=args.commit,
            tested_tree_digest=args.tree_digest,
            generated_at=when,
            sample=args.sample,
            greybox_results=greybox,
        )
    except TargetRefused as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    for path in write_all(inventory, report, args.out):
        print(path.name)
    print(f"acceptance: {report.acceptance.status.value}")
    # Exit 0: report generation succeeded. Acceptance is reported, never encoded as success.
    return 0
