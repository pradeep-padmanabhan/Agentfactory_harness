"""D16F F7.1 (F71-D8, F71-D9) on the runtime HTTP API: execution-phase-aware failures.

- Before the run's first side-effect boundary: 503 with ``retry_safe: true``; a connection
  budget or cluster connection exhaustion is ``runtime_busy`` with ``Retry-After``.
- After it: 503 ``run_interrupted`` with the run id, ``retry_safe: false`` and NO
  ``Retry-After``; never a 500.
- Response release: a refusal after the final model step withholds the response (503
  ``Agent not active``, or ``run_interrupted`` when a tool already executed)."""

from pathlib import Path
from typing import Any

import pytest
from agent_harness.errors import ActivationRefusedError, RunInterruptedError
from agent_harness.runtime import HarnessRuntime
from panasa_providers_local.auth_context import local_token
from panasa_providers_local.runner import write_example
from panasa_providers_postgres.pools import PoolExhaustedError
from panasa_runtime_core.errors import DependencyUnavailableError

from panasa_runtime_api.app import create_app
from panasa_runtime_api.composition import OPERATOR_TOKEN_FILE, compose_runtime
from tests.asgi import call
from tests.conftest import local_env

LOOKUP = '#tool lookup {"q": "order 42"}'


@pytest.fixture
def data_dir(tmp_path: Path) -> Path:
    data = tmp_path / "local"
    write_example(data, data / "catalog.json")
    (data / OPERATOR_TOKEN_FILE).write_text("operator-token-for-tests", encoding="utf-8")
    return data


async def _composed(data: Path) -> tuple[Any, Any, str]:
    composition = await compose_runtime(local_env(data))
    return composition, create_app(composition), local_token(data / "developer_token")


async def _chat(app: Any, token: str, message: str = "hello") -> tuple[int, Any, dict[str, str]]:
    headers: dict[str, str] = {}
    status, body = await call(
        app,
        "POST",
        "/chat",
        body={"message": message, "session_id": "s-1"},
        token=token,
        response_headers=headers,
    )
    return status, body, headers


def _raising(error: BaseException) -> Any:
    async def fail(*_: Any, **__: Any) -> Any:
        raise error

    return fail


def _chained(side_effects: bool, cause: BaseException) -> RunInterruptedError:
    try:
        try:
            raise cause
        except BaseException:
            raise DependencyUnavailableError() from None
    except DependencyUnavailableError as wrapped:
        try:
            raise RunInterruptedError(
                "run-0123456789abcdef", side_effects_possible=side_effects, cause_code="x"
            ) from wrapped
        except RunInterruptedError as error:
            return error
    raise AssertionError("unreachable")


# --- mapping of the Harness error --------------------------------------------------------


@pytest.mark.parametrize("code", ["connection_budget_exhausted", "cluster_connections_exhausted"])
async def test_exhaustion_before_side_effects_is_busy_and_retry_safe(
    data_dir: Path, code: str
) -> None:
    composition, app, token = await _composed(data_dir)
    composition.loop.start = _raising(_chained(False, PoolExhaustedError(code)))
    status, body, headers = await _chat(app, token)
    assert (status, body) == (503, {"detail": "runtime_busy", "retry_safe": True})
    assert headers["retry-after"] == "1"


async def test_other_store_failure_before_side_effects_has_no_retry_hint(
    data_dir: Path,
) -> None:
    composition, app, token = await _composed(data_dir)
    composition.loop.start = _raising(_chained(False, ConnectionError("db down")))
    status, body, headers = await _chat(app, token)
    assert (status, body) == (503, {"detail": "dependency_unavailable", "retry_safe": True})
    assert "retry-after" not in headers


async def test_failure_after_side_effects_is_run_interrupted_without_retry_after(
    data_dir: Path,
) -> None:
    composition, app, token = await _composed(data_dir)
    # even when caused by pool exhaustion: past the boundary it is never "busy, retry"
    error = _chained(True, PoolExhaustedError("cluster_connections_exhausted"))
    composition.loop.start = _raising(error)
    status, body, headers = await _chat(app, token)
    assert (status, body) == (
        503,
        {"detail": "run_interrupted", "run_id": "run-0123456789abcdef", "retry_safe": False},
    )
    assert "retry-after" not in headers


async def test_resume_maps_interruptions_too(data_dir: Path) -> None:
    composition, app, token = await _composed(data_dir)

    async def run_of(*_: Any) -> str:
        return "run-0123456789abcdef"

    composition.providers.hitl.run_id_of = run_of
    composition.loop.resume = _raising(_chained(True, OSError("lost")))
    headers: dict[str, str] = {}
    status, body = await call(
        app, "POST", "/approvals/rev-1/resume", token=token, response_headers=headers
    )
    assert status == 503 and body["detail"] == "run_interrupted"
    assert body["retry_safe"] is False and "retry-after" not in headers


# --- end to end through the real Harness -------------------------------------------------


async def test_cluster_exhaustion_at_admission_is_runtime_busy(data_dir: Path) -> None:
    composition, app, token = await _composed(data_dir)
    healthy = composition.providers.stores.quota.check
    composition.providers.stores.quota.check = _raising(
        PoolExhaustedError("cluster_connections_exhausted")
    )
    status, body, headers = await _chat(app, token)
    assert (status, body) == (503, {"detail": "runtime_busy", "retry_safe": True})
    assert headers["retry-after"] == "1"
    composition.providers.stores.quota.check = healthy
    assert (await _chat(app, token))[0] == 200  # retry after recovery succeeds


async def test_unhandled_store_failure_before_execution_is_not_a_500(data_dir: Path) -> None:
    composition, app, token = await _composed(data_dir)
    state = composition.providers.stores.state
    original = state.save
    calls = {"n": 0}

    async def save(*args: Any, **kwargs: Any) -> Any:
        calls["n"] += 1
        if calls["n"] == 1:
            raise ConnectionError("too many connections")
        return await original(*args, **kwargs)

    state.save = save
    status, body, _ = await _chat(app, token)
    assert status == 503 and body["retry_safe"] is True
    assert body["detail"] in {"dependency_unavailable", "runtime_busy"}


async def _refuse_at_release(
    monkeypatch: pytest.MonkeyPatch, app: Any, token: str, message: str
) -> None:
    """Count the activation checks of one healthy run, then refuse the LAST one of the next
    run (the response-release check). The runtime is immutable: patched on the class, for
    this test only."""
    real = HarnessRuntime.verify_activation_now
    seen: dict[str, int | None] = {"n": 0, "refuse_at": None}

    async def verify(self: HarnessRuntime, definition: Any) -> None:
        seen["n"] = (seen["n"] or 0) + 1
        if seen["refuse_at"] is not None and seen["n"] == seen["refuse_at"]:
            raise ActivationRefusedError(["activation_revoked"])
        await real(self, definition)

    monkeypatch.setattr(HarnessRuntime, "verify_activation_now", verify)
    assert (await _chat(app, token, message))[0] == 200
    per_run = seen["n"]
    assert per_run is not None and per_run >= 1
    seen["n"], seen["refuse_at"] = 0, per_run


async def test_response_withheld_without_side_effects(
    data_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, app, token = await _composed(data_dir)
    await _refuse_at_release(monkeypatch, app, token, "hello")
    status, body, headers = await _chat(app, token, "hello")
    assert (status, body) == (503, {"detail": "Agent not active"})
    assert "retry-after" not in headers


async def test_response_withheld_after_a_tool_executed(
    data_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _, app, token = await _composed(data_dir)
    await _refuse_at_release(monkeypatch, app, token, LOOKUP)
    status, body, headers = await _chat(app, token, LOOKUP)
    assert status == 503 and body["detail"] == "run_interrupted"
    assert body["retry_safe"] is False and body["run_id"].startswith("run-")
    assert "retry-after" not in headers


async def test_the_operator_run_view_answers_busy_not_500_under_pool_exhaustion(
    data_dir: Path,
) -> None:
    """F7.1 performance finding 2: the operator run view under pool exhaustion."""
    composition, app, _ = await _composed(data_dir)
    composition.providers.stores.audit_events = _raising(
        PoolExhaustedError("cluster_connections_exhausted")
    )
    headers: dict[str, str] = {}
    status, body = await call(
        app, "GET", "/operator/runs", token="operator-token-for-tests", response_headers=headers
    )
    assert (status, body) == (503, {"detail": "runtime_busy", "retry_safe": True})
    assert headers["retry-after"] == "1"
