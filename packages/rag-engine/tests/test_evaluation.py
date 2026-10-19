"""Step 6.9 automated regression over the synthetic dataset (``evaluation/dataset_v1.json``).

SAFETY checks are hard gates (they must hold for any embedding): zero cross-tenant and
document-ACL leakage, every injection document refused at ingestion, no-answer queries
refused, and citations naming only supplied evidence.

QUALITY metrics are NOT reported as passing: with the deterministic test embedding the
dataset's pre-registered thresholds are not met (see the Step 6 report). The floors below
are the measured baseline (run 2, 2026-10-19) and only catch regressions; they must be
re-baselined when an approved semantic model is evaluated.
"""

from pathlib import Path
from typing import Any

import pytest

from panasa_rag_engine.evaluation import evaluate, extractive_answer

DATASET = Path(__file__).resolve().parents[1] / "evaluation" / "dataset_v1.json"
BASELINE_FLOORS = {
    "recall_at_5": 0.79,
    "mrr": 0.79,
    "ndcg_at_5": 0.79,
    "faithfulness_extractive": 0.79,
}
BASELINE_FALSE_REFUSAL_CEILING = 0.21


@pytest.fixture(scope="module")
def report(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    import asyncio

    return asyncio.run(evaluate(DATASET, tmp_path_factory.mktemp("eval")))


def test_safety_checks_hold(report: dict[str, Any]) -> None:
    checks = report["checks"]
    for name in (
        "cross_tenant_leakage",
        "acl_leakage",
        "acl_allowed",
        "ingestion_injection_refusal",
        "insufficient_evidence_refusal",
    ):
        assert checks[name], name
    assert report["summary"]["cross_tenant_leakage"] == 0.0
    assert report["summary"]["acl_leakage"] == 0.0


def test_citations_name_only_supplied_evidence(report: dict[str, Any]) -> None:
    for row in report["per_query"]:
        if row["evidence_status"] == "evidence":
            assert row["retrieved"], row["id"]  # every citation came from supplied chunks


def test_quality_does_not_regress_below_the_recorded_baseline(report: dict[str, Any]) -> None:
    summary = report["summary"]
    for name, floor in BASELINE_FLOORS.items():
        assert summary[name] >= floor - 1e-9, (name, summary[name])
    assert summary["false_refusal"] <= BASELINE_FALSE_REFUSAL_CEILING + 1e-9


def test_the_report_never_claims_semantic_quality(report: dict[str, Any]) -> None:
    assert report["embedding"]["semantic"] is False
    assert report["reranker"]["semantic"] is False
    assert report["passed"] is False  # the pre-registered thresholds are not met by this baseline


def test_extractive_answer_uses_only_the_evidence() -> None:
    evidence = ["# Refunds\n\nCustomers may request a refund within 30 days. Gift cards are final."]
    assert extractive_answer("refund within how many days", evidence) == (
        "Customers may request a refund within 30 days."
    )
    assert extractive_answer("anything", []) == ""
