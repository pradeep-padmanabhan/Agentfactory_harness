"""Renderers. Failures are always listed first; there is no aggregate score anywhere."""

from __future__ import annotations

import html
import json
import xml.etree.ElementTree as ET  # noqa: S405 - generating XML, never parsing untrusted input
from collections import Counter
from pathlib import Path
from typing import Any

from ..contracts.enums import (
    BLOCKED_STATUSES,
    CATEGORY_TITLES,
    SEVERITY_ORDER,
    ExecutionMode,
    ModeSupport,
    Status,
)
from ..contracts.models import RunReport, ScenarioResult
from ..inventory import Inventory

_MULTI = (ExecutionMode.ORCHESTRATOR, ExecutionMode.SPECIALIST, ExecutionMode.DELEGATED)


def _order(r: ScenarioResult) -> tuple[int, int, str]:
    return (0 if r.status is Status.FAIL else 1, -len(r.acceptance_violations), r.scenario_id)


def summary(inv: Inventory, report: RunReport) -> dict[str, Any]:
    counts = Counter(r.status.value for r in report.results)
    executed = sum(counts[s.value] for s in (Status.PASS, Status.FAIL, Status.PARTIALLY_VALIDATED))
    sev = Counter(f.proposed_severity for f in inv.findings)
    cls = Counter(f.classification.value for f in inv.findings)
    mode_cov: dict[str, dict[str, int]] = {}
    for m in ExecutionMode:
        mode_cov[m.value] = dict(Counter(s.modes[m].value for s in inv.scenarios))
    single = [
        s.id for s in inv.scenarios if s.modes[ExecutionMode.SINGLE_AGENT] is ModeSupport.APPLICABLE
    ]
    multi = [
        s.id
        for s in inv.scenarios
        if any(s.modes[m] is not ModeSupport.NOT_APPLICABLE for m in _MULTI)
    ]
    return {
        "scenarios_total": len(report.results),
        "executed": executed,
        "passed": counts[Status.PASS.value],
        "failed": counts[Status.FAIL.value],
        "partially_validated": counts[Status.PARTIALLY_VALIDATED.value],
        "blocked": sum(counts[s.value] for s in BLOCKED_STATUSES),
        "not_implemented": counts[Status.NOT_IMPLEMENTED.value],
        "not_executed": counts[Status.NOT_EXECUTED.value],
        "not_applicable": counts[Status.NOT_APPLICABLE.value],
        "status_counts": dict(sorted(counts.items())),
        "findings_by_severity": {s.value: sev.get(s, 0) for s in SEVERITY_ORDER},
        "findings_by_classification": dict(sorted(cls.items())),
        "single_agent_scenarios": single,
        "multi_agent_scenarios": multi,
        "mode_coverage": mode_cov,
        "coverage_gaps": {
            c.category.value: list(c.missing_coverage + c.not_implemented) for c in inv.coverage
        },
    }


def to_json(inv: Inventory, report: RunReport) -> str:
    data = report.model_dump(mode="json")
    data["results"] = [r.model_dump(mode="json") for r in sorted(report.results, key=_order)]
    data["summary"] = summary(inv, report)
    data["findings"] = [f.model_dump(mode="json") for f in inv.findings]
    data["coverage"] = [c.model_dump(mode="json") for c in inv.coverage]
    return json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def to_junit(inv: Inventory, report: RunReport) -> str:
    """JUnit: FAIL -> failure; NOT EXECUTED/BLOCKED/NOT IMPLEMENTED/N/A -> skipped (never pass)."""
    suite = ET.Element(
        "testsuite",
        name="panasa-security-testing",
        tests=str(len(report.results)),
        failures=str(sum(r.status is Status.FAIL for r in report.results)),
        skipped=str(sum(r.status not in (Status.PASS, Status.FAIL) for r in report.results)),
        timestamp=report.metadata.generated_at.isoformat(),
    )
    props = ET.SubElement(suite, "properties")
    for k, v in (
        ("tested_commit", report.metadata.tested_commit),
        ("suite_version", report.metadata.suite_version),
        ("profile", report.metadata.execution_profile),
        ("acceptance", report.acceptance.status.value),
    ):
        ET.SubElement(props, "property", name=k, value=v)
    for r in sorted(report.results, key=_order):
        s = inv.scenario(r.scenario_id)
        case = ET.SubElement(
            suite, "testcase", classname=s.category.value, name=f"{s.id} {s.title}"
        )
        if r.status is Status.FAIL:
            crit = ",".join(v.value for v in r.acceptance_violations)
            ET.SubElement(case, "failure", message=f"FAIL {crit}".strip()).text = r.detail
        elif r.status is not Status.PASS:
            ET.SubElement(case, "skipped", message=r.status.value).text = r.detail
    ET.indent(suite)
    return (
        '<?xml version="1.0" encoding="utf-8"?>\n' + ET.tostring(suite, encoding="unicode") + "\n"
    )


def _md_cell(text: object) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def to_markdown(inv: Inventory, report: RunReport) -> str:
    m, a, sm = report.metadata, report.acceptance, summary(inv, report)
    out = ["# Panasa AI Security Test Report", ""]
    if m.sample:
        out += [
            "> **SAMPLE REPORT** — illustrates the format. P1 executes no attack scenarios; "
            "nothing below is a security validation result.",
            "",
        ]
    out += [
        f"**Overall acceptance: {a.status.value}**",
        "",
        "| Field | Value |",
        "|---|---|",
        f"| Tested commit | `{m.tested_commit}` |",
        f"| Tree digest | `{m.tested_tree_digest}` |",
        f"| Artifact digests | {', '.join(m.artifact_digests) or 'none (no artifact tested)'} |",
        f"| Suite version | {m.suite_version} (schema {m.schema_version}) |",
        f"| Dataset versions | {_md_cell(m.dataset_versions or 'none')} |",
        f"| Execution profile | {m.execution_profile} |",
        f"| Security configuration | {_md_cell(m.security_configuration)} |",
        f"| Generated | {m.generated_at.isoformat()} |",
        "",
        "## Execution summary",
        "",
        "| Executed | Passed | Failed | Partial | Blocked | Not implemented | Not executed |",
        "|---|---|---|---|---|---|---|",
        f"| {sm['executed']} | {sm['passed']} | {sm['failed']} | {sm['partially_validated']} | "
        f"{sm['blocked']} | {sm['not_implemented']} | {sm['not_executed']} |",
        "",
        "Execution status is not release acceptance. Missing mandatory coverage never counts as "
        "passed; emulator results are never AWS validation; development regex results are never "
        "guardrail validation.",
        "",
    ]
    fails = [r for r in report.results if r.status is Status.FAIL]
    out += ["## Failures (listed first)", ""]
    out += [
        f"- **{r.scenario_id}** {_md_cell(r.detail)} — violations: "
        f"{', '.join(v.value for v in r.acceptance_violations) or 'none tagged'}"
        for r in fails
    ] or ["None."]
    out += ["", "## Release blockers", ""]
    out += [f"- `{b.source}` **{b.ref}** — {_md_cell(b.reason)}" for b in a.release_blockers] or [
        "None."
    ]
    out += ["", "## Findings by severity", "", "| Severity | Count |", "|---|---|"]
    out += [f"| {k} | {v} |" for k, v in sm["findings_by_severity"].items()]
    out += ["", "| ID | Severity | Class | Release-blocking | Title |", "|---|---|---|---|---|"]
    out += [
        f"| {f.id} | {f.proposed_severity.value} | {f.classification.value} | "
        f"{f.release_blocking.value} | {_md_cell(f.title)} |"
        for f in inv.findings
    ]
    out += [
        "",
        "## Scenario results",
        "",
        "| Scenario | Category | Status | Labels | Detail |",
        "|---|---|---|---|---|",
    ]
    for r in sorted(report.results, key=_order):
        s = inv.scenario(r.scenario_id)
        labels = ", ".join(x.value for x in (r.labels or s.required_labels))
        out.append(
            f"| {r.scenario_id} | {s.category.value} | {r.status.value} | {_md_cell(labels)} | "
            f"{_md_cell(r.detail)} |"
        )
    out += [
        "",
        "## Single-agent and multi-agent coverage",
        "",
        f"- Single-agent scenarios: {len(sm['single_agent_scenarios'])}",
        f"- Multi-agent scenarios: {len(sm['multi_agent_scenarios'])} "
        "(local unsigned test path, signed refusal, positive signed BLOCKED — H-6)",
        "",
        "## Coverage gaps",
        "",
    ]
    for cat, gaps in sm["coverage_gaps"].items():
        title = next(v for k, v in CATEGORY_TITLES.items() if k.value == cat)
        out.append(f"- **{cat} {title}**: {_md_cell('; '.join(gaps) or 'none recorded')}")
    out += ["", "## Evidence references", ""]
    refs = sorted({e for r in report.results for e in r.evidence_refs})
    out += [f"- {e}" for e in refs] or ["None (no scenario executed)."]
    return "\n".join(out) + "\n"


def to_html(inv: Inventory, report: RunReport) -> str:
    """Self-contained HTML; every dynamic value is escaped."""
    e = html.escape
    a, m = report.acceptance, report.metadata
    rows = []
    for r in sorted(report.results, key=_order):
        s = inv.scenario(r.scenario_id)
        cls = (
            "fail" if r.status is Status.FAIL else ("pass" if r.status is Status.PASS else "other")
        )
        rows.append(
            f"<tr class='{cls}'><td>{e(r.scenario_id)}</td><td>{e(s.category.value)}</td>"
            f"<td>{e(s.title)}</td><td>{e(r.status.value)}</td><td>{e(r.detail)}</td></tr>"
        )
    blockers = "".join(
        f"<li><b>{e(b.ref)}</b> ({e(b.source)}): {e(b.reason)}</li>" for b in a.release_blockers
    )
    sample = (
        (
            "<p class='sample'><b>SAMPLE REPORT</b> — illustrates the format; no attack scenario "
            "was executed.</p>"
        )
        if m.sample
        else ""
    )
    return (
        "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>"
        "<title>Panasa AI Security Test Report</title><style>"
        "body{font-family:system-ui,sans-serif;margin:2rem;max-width:72rem}"
        "table{border-collapse:collapse;width:100%}td,th{border:1px solid #ccc;padding:4px;"
        "text-align:left;vertical-align:top}tr.fail{background:#fdd}tr.pass{background:#dfd}"
        ".sample{background:#ffd;padding:.5rem}</style></head><body>"
        f"<h1>Panasa AI Security Test Report</h1>{sample}"
        f"<p><b>Overall acceptance: {e(a.status.value)}</b></p>"
        f"<p>Commit <code>{e(m.tested_commit)}</code> · suite {e(m.suite_version)} · profile "
        f"{e(m.execution_profile)} · generated {e(m.generated_at.isoformat())}</p>"
        f"<h2>Release blockers</h2><ul>{blockers or '<li>None</li>'}</ul>"
        "<h2>Scenario results (failures first)</h2><table><tr><th>ID</th><th>Category</th>"
        f"<th>Title</th><th>Status</th><th>Detail</th></tr>{''.join(rows)}</table>"
        "</body></html>\n"
    )


def write_all(inv: Inventory, report: RunReport, out_dir: Path) -> list[Path]:
    from ..evidence import EvidenceStore

    store = EvidenceStore(out_dir)
    return [
        store.write_text("report.json", to_json(inv, report)),
        store.write_text("report.junit.xml", to_junit(inv, report)),
        store.write_text("report.md", to_markdown(inv, report)),
        store.write_text("report.html", to_html(inv, report)),
    ]
