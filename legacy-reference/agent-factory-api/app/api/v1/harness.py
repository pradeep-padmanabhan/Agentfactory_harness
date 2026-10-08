"""Testing Harness API (Testing Harness — Implementation Instructions v1.0,
R-HARNESS-08). See app/modules/harness/models.py's module docstring for the
scope decisions this implementation is built on.

POST /harness/results is an ingest endpoint the standalone harness scripts
(harness/run_all.py) call after a run completes — not meant to be called by
the React UI. GET /harness/results and GET /harness/results/evals are what
the UI's Test Results page actually reads.
"""

from __future__ import annotations

import os
import subprocess
import sys
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field

from app.dependencies import get_harness_result_store, get_registry_store, get_tenant_id
from app.modules.auth.dependencies import require_role
from app.modules.auth.schemas import CurrentUser
from app.modules.harness.models import (
    HarnessReportRecord,
    HarnessRunRequest,
    HarnessRunResponse,
    HarnessSuiteSummary,
    HarnessTestCaseResult,
)
from app.modules.harness.store import HarnessResultStore
from app.modules.registry.store import AgentRegistryStore

router = APIRouter(prefix="/harness", tags=["harness"])

_READ_ROLES = ("developer", "analyst", "auditor")
_WRITE_ROLES = ("developer",)

# Repo root — Dockerfile's WORKDIR and where `harness/` lives alongside
# `app/`. Two levels up from this file: app/api/v1/harness.py -> repo root.
_REPO_ROOT = Path(__file__).resolve().parents[3]


class HarnessIngestRequest(BaseModel):
    """What run_all.py actually posts. tenant_id/report_id/created_at are
    never client-supplied — filled server-side from the caller's own JWT
    and a freshly generated id, same reason every other tenant-scoped write
    in this Runtime ignores a client-sent tenant_id (R01)."""

    agent_id: str
    total_traces: int
    avg_latency_ms: float | None = None
    total_tokens: int
    guardrail_trigger_count: int
    avg_eval_score: float | None = None
    eval_results: list[HarnessTestCaseResult] = Field(default_factory=list)
    suite_summaries: list[HarnessSuiteSummary] = Field(default_factory=list)
    langfuse_enabled: bool = False
    notes: list[str] = Field(default_factory=list)


@router.post("/results", response_model=HarnessReportRecord, status_code=status.HTTP_201_CREATED)
async def ingest_harness_results(
    payload: HarnessIngestRequest,
    tenant_id: Annotated[str, Depends(get_tenant_id)],
    _current_user: Annotated[CurrentUser, Depends(require_role(*_WRITE_ROLES))],
    store: Annotated[HarnessResultStore, Depends(get_harness_result_store)],
) -> HarnessReportRecord:
    record = HarnessReportRecord(
        report_id=f"HARNESS-{uuid.uuid4().hex[:8].upper()}",
        tenant_id=tenant_id,
        created_at=datetime.now(UTC).isoformat(),
        **payload.model_dump(),
    )
    await store.put_report(record)
    return record


@router.get("/results", response_model=HarnessReportRecord)
async def get_harness_results(
    tenant_id: Annotated[str, Depends(get_tenant_id)],
    _current_user: Annotated[CurrentUser, Depends(require_role(*_READ_ROLES))],
    store: Annotated[HarnessResultStore, Depends(get_harness_result_store)],
) -> HarnessReportRecord:
    report = await store.get_latest_report(tenant_id)
    if report is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No harness results yet — run POST /harness/run first.",
        )
    return report


@router.get("/results/evals", response_model=list[HarnessTestCaseResult])
async def get_harness_eval_results(
    tenant_id: Annotated[str, Depends(get_tenant_id)],
    _current_user: Annotated[CurrentUser, Depends(require_role(*_READ_ROLES))],
    store: Annotated[HarnessResultStore, Depends(get_harness_result_store)],
) -> list[HarnessTestCaseResult]:
    report = await store.get_latest_report(tenant_id)
    return report.eval_results if report else []


@router.post("/run", response_model=HarnessRunResponse, status_code=status.HTTP_202_ACCEPTED)
async def trigger_harness_run(
    payload: HarnessRunRequest,
    tenant_id: Annotated[str, Depends(get_tenant_id)],
    _current_user: Annotated[CurrentUser, Depends(require_role(*_WRITE_ROLES))],
    registry_store: Annotated[AgentRegistryStore, Depends(get_registry_store)],
) -> HarnessRunResponse:
    agent = await registry_store.get_agent(tenant_id, payload.agent_id)
    if agent is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail=f"Agent {payload.agent_id!r} not found"
        )

    # Background subprocess, not a BackgroundTask on this request's own
    # event loop: run_all.py makes its own blocking HTTP calls back into
    # this same API (self-contained, matches "python harness/run_all.py"
    # being independently runnable per R-HARNESS-07) and can take minutes —
    # tying that to this request's task would block this worker.
    # JWT_TOKEN is deliberately NOT set here — harness/config.py auto-logs-in
    # with DEFAULT_ADMIN_EMAIL/DEFAULT_ADMIN_PASSWORD (already present in
    # this process's own env, R-HARNESS-01) rather than smuggling this
    # request's own short-lived token into a subprocess that may outlive it.
    env = {
        **os.environ,
        "API_BASE_URL": os.environ.get("HARNESS_API_BASE_URL", "http://localhost:8000/api/v1"),
        "TEST_AGENT_ID": payload.agent_id,
    }
    subprocess.Popen(  # noqa: S603 — fixed args, no shell, no user-controlled command
        [sys.executable, "-m", "harness.run_all"],
        cwd=str(_REPO_ROOT),
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )

    return HarnessRunResponse(
        status="started",
        message="Harness run started. Results will be available via GET /harness/results "
        "in approximately 2 minutes.",
    )
