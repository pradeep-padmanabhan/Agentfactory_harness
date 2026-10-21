"""Runtime HTTP API for a standard agent, in process: legacy wire shapes, authentication,
H-5 run identity, HITL pause/approve/resume through the operator API, fixed error bodies,
no content in operator answers."""

import json
from pathlib import Path
from typing import Any

import pytest
from panasa_providers_local.auth_context import local_token
from panasa_providers_local.runner import write_example

from panasa_runtime_api.app import create_app
from panasa_runtime_api.composition import OPERATOR_TOKEN_FILE, compose_runtime
from tests.asgi import call
from tests.conftest import ATTEMPTS, local_env

TRANSFER = '#tool wire_transfer {"amount": 10}'


@pytest.fixture
def data_dir(tmp_path: Path) -> Path:
    data = tmp_path / "local"
    write_example(data, data / "catalog.json")
    (data / OPERATOR_TOKEN_FILE).write_text("operator-token-for-tests", encoding="utf-8")
    return data


async def _app(data: Path) -> tuple[Any, str]:
    composition = await compose_runtime(local_env(data))
    return create_app(composition), local_token(data / "developer_token")


def _operator(data: Path) -> str:
    return (data / OPERATOR_TOKEN_FILE).read_text(encoding="utf-8")


async def test_health_ready_and_config_carry_no_secrets(data_dir: Path) -> None:
    app, _ = await _app(data_dir)
    status, health = await call(app, "GET", "/health")
    assert status == 200 and health["status"] == "ok"
    status, ready = await call(app, "GET", "/ready")
    assert status == 200 and ready["role"] == "standard" and ready["engine"] == "local"
    assert ready["definition_hash"].startswith("sha256:")
    _, config = await call(app, "GET", "/config")
    text = json.dumps(config).lower()
    assert "token" not in text and "prompt" not in text


async def test_chat_requires_the_agent_credential(data_dir: Path) -> None:
    app, _ = await _app(data_dir)
    body = {"message": "hello", "session_id": "s-1"}
    assert await call(app, "POST", "/chat", body=body) == (401, {"detail": "Unauthorized"})
    assert (await call(app, "POST", "/chat", body=body, token="wrong"))[0] == 401
    operator_key = _operator(data_dir)
    assert (await call(app, "POST", "/chat", body=body, token=operator_key))[0] == 401


async def test_chat_legacy_shape_and_harness_run_id(data_dir: Path) -> None:
    app, token = await _app(data_dir)
    body = {"message": "What is the status?", "session_id": "s-1"}
    status, reply = await call(app, "POST", "/chat", body=body, token=token)
    assert status == 200
    expected = {
        "response",
        "session_id",
        "run_id",
        "hitl_pending",
        "approval_review_id",
        "approval_status",
    }
    assert expected <= set(reply)
    assert reply["hitl_pending"] is False and reply["run_id"].startswith("run-")
    chosen = {"message": "x", "session_id": "s-1", "run_id": "run-chosen"}
    assert (await call(app, "POST", "/chat", body=chosen, token=token))[0] == 422  # H-5


async def test_body_limits(data_dir: Path) -> None:
    app, token = await _app(data_dir)
    big = {"message": "x" * 40_000, "session_id": "s"}
    assert (await call(app, "POST", "/chat", body=big, token=token))[0] == 422
    huge = b"{" + b" " * (300 * 1024) + b"}"
    assert (await call(app, "POST", "/chat", raw=huge, token=token))[0] == 413


async def test_hitl_pause_operator_decision_and_single_resume(data_dir: Path) -> None:
    app, token = await _app(data_dir)
    operator_key = _operator(data_dir)
    body = {"message": TRANSFER, "session_id": "s-2"}
    status, paused = await call(app, "POST", "/chat", body=body, token=token)
    assert status == 202 and paused["hitl_pending"] is True
    review = paused["approval_review_id"]
    assert (await call(app, "GET", "/operator/reviews", token=token))[0] == 401  # agent key
    status, listing = await call(app, "GET", "/operator/reviews", token=operator_key)
    assert status == 200
    [item] = [i for i in listing["items"] if i["review_id"] == review]
    assert item["tool_name"] == "wire_transfer" and "amount" not in json.dumps(listing)
    status, early = await call(app, "POST", f"/approvals/{review}/resume", token=token)
    assert status == 409 and early["detail"] == "review_pending"
    path = f"/operator/reviews/{review}/decision"
    bound = {
        "decision": "approved",
        "run_id": paused["run_id"],
        "agent_version": 1,
        "tool_name": "wire_transfer",
        "reviewer_id": "reviewer-1",
    }
    # D16-C decision 3: an unbound decision is malformed; a decision bound to another run,
    # another agent version or another operation is refused and changes nothing.
    unbound = await call(app, "POST", path, body={"decision": "approved"}, token=operator_key)
    assert unbound[0] == 422
    for wrong in (
        {"run_id": "run-of-someone-else"},
        {"agent_version": 2},
        {"tool_name": "lookup"},
    ):
        status, refused = await call(app, "POST", path, body={**bound, **wrong}, token=operator_key)
        assert (status, refused) == (409, {"detail": "approval_binding_mismatch"}), wrong
    status, still = await call(app, "POST", f"/approvals/{review}/resume", token=token)
    assert status == 409 and still["detail"] == "review_pending"  # nothing was decided
    assert (await call(app, "POST", path, body=bound, token=operator_key))[0] == 200
    again = await call(
        app, "POST", path, body={**bound, "decision": "rejected"}, token=operator_key
    )
    assert again[0] == 409  # a decision is final
    status, done = await call(app, "POST", f"/approvals/{review}/resume", token=token)
    assert status == 200 and done["status"] == "completed"
    assert done["run_id"] == paused["run_id"]
    assert (await call(app, "POST", f"/approvals/{review}/resume", token=token))[0] == 409
    assert (await call(app, "POST", "/approvals/REV-unknown/resume", token=token))[0] == 404


async def test_operator_runs_are_codes_only(data_dir: Path) -> None:
    app, token = await _app(data_dir)
    operator_key = _operator(data_dir)
    secret_text = "Synthetic customer sentence that must never appear in run summaries"
    body = {"message": secret_text, "session_id": "s-3"}
    _, reply = await call(app, "POST", "/chat", body=body, token=token)
    status, runs = await call(app, "GET", "/operator/runs", token=operator_key)
    assert status == 200 and any(r["run_id"] == reply["run_id"] for r in runs["items"])
    assert secret_text not in json.dumps(runs)
    run_path = f"/operator/runs/{reply['run_id']}"
    status, one = await call(app, "GET", run_path, token=operator_key)
    assert status == 200 and one["events"]
    assert (await call(app, "GET", "/operator/runs/run-unknown", token=operator_key))[0] == 404


async def test_delegations_are_not_served_without_trust_configuration(data_dir: Path) -> None:
    app, _ = await _app(data_dir)
    assert (await call(app, "POST", "/delegations", raw=b"{}"))[0] == 404


async def test_no_outbound_connection(data_dir: Path) -> None:
    app, token = await _app(data_dir)
    await call(app, "POST", "/chat", body={"message": "hi", "session_id": "s"}, token=token)
    assert not ATTEMPTS
