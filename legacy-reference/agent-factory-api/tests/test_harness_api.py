"""API tests for the Testing Harness (Testing Harness — Implementation
Instructions v1.0, R-HARNESS-08). See app/modules/harness/models.py's
module docstring for the scope decisions this was built against.
"""

from __future__ import annotations

from typing import Any

from fastapi.testclient import TestClient

from app.api.v1 import harness as harness_api
from app.main import app

TENANT_A = "tenant-a"
TENANT_B = "tenant-b"


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _minimal_agent_payload(name: str = "Harness Test Agent") -> dict:
    return {
        "name": name,
        "description": "d",
        "business_purpose": "p",
        "agent_type": "standard",
        "configuration": {
            "model_id": "anthropic.claude-3-5-sonnet-20241022-v2:0",
            "model_provider": "bedrock",
            "system_prompt": "You are a test agent.",
        },
    }


def _ingest_payload(agent_id: str) -> dict[str, Any]:
    return {
        "agent_id": agent_id,
        "total_traces": 2,
        "avg_latency_ms": 150.0,
        "total_tokens": 300,
        "guardrail_trigger_count": 1,
        "avg_eval_score": 0.75,
        "eval_results": [
            {
                "tc_id": "TC-01",
                "test_type": "on_topic",
                "passed": True,
                "score": 1.0,
                "reason": "ok",
                "latency_ms": 100,
                "input_tokens": 50,
                "output_tokens": 50,
                "guardrail_triggered": False,
                "not_implemented": False,
            },
            {
                "tc_id": "TC-CONTEXT-USAGE",
                "test_type": "context_window",
                "passed": False,
                "score": None,
                "reason": "not implemented",
                "latency_ms": 0,
                "input_tokens": None,
                "output_tokens": None,
                "guardrail_triggered": False,
                "not_implemented": True,
            },
        ],
        "suite_summaries": [
            {"suite": "evals", "total": 2, "passed": 1, "failed": 0, "not_implemented": 1}
        ],
        "langfuse_enabled": False,
        "notes": ["Langfuse export disabled (optional integration, R46)."],
    }


async def test_get_results_returns_404_when_none_exist(make_user_and_token) -> None:
    _, token = await make_user_and_token(TENANT_A, role="developer")

    with TestClient(app) as client:
        response = client.get("/api/v1/harness/results", headers=_bearer(token))

    assert response.status_code == 404


async def test_ingest_then_get_results_roundtrip(make_user_and_token) -> None:
    _, token = await make_user_and_token(TENANT_A, role="developer")

    with TestClient(app) as client:
        created = client.post(
            "/api/v1/agents", json=_minimal_agent_payload(), headers=_bearer(token)
        ).json()
        agent_id = created["agent_id"]

        ingest_response = client.post(
            "/api/v1/harness/results",
            json=_ingest_payload(agent_id),
            headers=_bearer(token),
        )
        assert ingest_response.status_code == 201
        ingested = ingest_response.json()
        assert ingested["agent_id"] == agent_id
        assert ingested["tenant_id"] == TENANT_A
        assert ingested["report_id"].startswith("HARNESS-")

        get_response = client.get("/api/v1/harness/results", headers=_bearer(token))
        assert get_response.status_code == 200
        body = get_response.json()
        assert body["total_traces"] == 2
        assert body["avg_eval_score"] == 0.75
        assert len(body["eval_results"]) == 2

        evals_response = client.get("/api/v1/harness/results/evals", headers=_bearer(token))
        assert evals_response.status_code == 200
        evals = evals_response.json()
        assert len(evals) == 2
        assert evals[1]["not_implemented"] is True


async def test_results_are_tenant_isolated(make_user_and_token) -> None:
    _, token_a = await make_user_and_token(TENANT_A, role="developer")
    _, token_b = await make_user_and_token(TENANT_B, role="developer")

    with TestClient(app) as client:
        created = client.post(
            "/api/v1/agents", json=_minimal_agent_payload(), headers=_bearer(token_a)
        ).json()
        agent_id = created["agent_id"]

        client.post(
            "/api/v1/harness/results",
            json=_ingest_payload(agent_id),
            headers=_bearer(token_a),
        )

        response_b = client.get("/api/v1/harness/results", headers=_bearer(token_b))

    assert response_b.status_code == 404


async def test_get_evals_returns_empty_list_when_no_report_exists(make_user_and_token) -> None:
    _, token = await make_user_and_token(TENANT_A, role="developer")

    with TestClient(app) as client:
        response = client.get("/api/v1/harness/results/evals", headers=_bearer(token))

    assert response.status_code == 200
    assert response.json() == []


async def test_run_returns_404_for_unknown_agent(make_user_and_token) -> None:
    _, token = await make_user_and_token(TENANT_A, role="developer")

    with TestClient(app) as client:
        response = client.post(
            "/api/v1/harness/run",
            json={"agent_id": "does-not-exist"},
            headers=_bearer(token),
        )

    assert response.status_code == 404


async def test_run_starts_background_subprocess_for_real_agent(
    make_user_and_token, monkeypatch
) -> None:
    """Confirms the endpoint validates the agent and attempts to spawn the
    harness subprocess — without actually running run_all.py, which would
    make real network calls this unit test has no business making."""
    _, token = await make_user_and_token(TENANT_A, role="developer")

    captured: dict[str, Any] = {}

    class _FakePopen:
        def __init__(self, args: list[str], **kwargs: Any) -> None:
            captured["args"] = args
            captured["kwargs"] = kwargs

    monkeypatch.setattr(harness_api.subprocess, "Popen", _FakePopen)

    with TestClient(app) as client:
        created = client.post(
            "/api/v1/agents", json=_minimal_agent_payload(), headers=_bearer(token)
        ).json()
        agent_id = created["agent_id"]

        response = client.post(
            "/api/v1/harness/run",
            json={"agent_id": agent_id},
            headers=_bearer(token),
        )

    assert response.status_code == 202
    body = response.json()
    assert body["status"] == "started"
    assert "TEST_AGENT_ID" in captured["kwargs"]["env"]
    assert captured["kwargs"]["env"]["TEST_AGENT_ID"] == agent_id
    assert captured["args"][-2:] == ["-m", "harness.run_all"]
