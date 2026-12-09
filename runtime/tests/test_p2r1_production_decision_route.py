"""P2-R1 D-F25-1 at the runtime HTTP boundary: a production runtime never records a human
decision itself. ``POST /operator/reviews/{id}/decision`` answers ``410
decision_authority_required`` before any verification or write, even with a valid operator
token and a correctly signed ``pa1`` assertion. Decisions go through the Decision Authority
(no runtime fallback).

The composition is the development composition; only the environment the route reads is
production. A full production start needs the production engine and signed activation, and
those are covered elsewhere (agent-harness ``test_p2r1_decisions``)."""

from pathlib import Path
from typing import Any

import pytest
from panasa_providers_local.auth_context import local_token
from panasa_providers_local.runner import write_example
from panasa_runtime_core.contracts.operator_assertion import HEADER, OperatorAction
from panasa_runtime_core.registry import RuntimeEnvironment

from panasa_runtime_api.app import create_app
from panasa_runtime_api.composition import OPERATOR_TOKEN_FILE, compose_runtime
from tests.asgi import call
from tests.assertions import Issuer, VerifyingHITL
from tests.conftest import local_env

TRANSFER = '#tool wire_transfer {"amount": 10}'


class _ProductionView:
    """The real HarnessRuntime, reporting the production environment."""

    def __init__(self, inner: Any) -> None:
        self._inner = inner

    @property
    def environment(self) -> RuntimeEnvironment:
        return RuntimeEnvironment.PRODUCTION

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)


@pytest.fixture
def data_dir(tmp_path: Path) -> Path:
    data = tmp_path / "local"
    write_example(data, data / "catalog.json")
    (data / OPERATOR_TOKEN_FILE).write_text("operator-token-for-tests", encoding="utf-8")
    return data


@pytest.mark.parametrize("production", [False, True])
async def test_production_decision_route_answers_410_and_records_nothing(
    data_dir: Path, production: bool
) -> None:
    issuer = Issuer()
    issuer.publish(data_dir)
    composition = await compose_runtime(local_env(data_dir))
    try:
        VerifyingHITL(composition.providers.hitl)
        app = create_app(composition)
        token = local_token(data_dir / "developer_token")
        _, paused = await call(
            app, "POST", "/chat", body={"message": TRANSFER, "session_id": "s"}, token=token
        )
        review, run = paused["approval_review_id"], paused["run_id"]
        if production:
            composition.runtime = _ProductionView(composition.runtime)  # type: ignore[assignment]
        claims = issuer.claims(
            composition.agent_id,
            "reviewer-1",
            OperatorAction.HITL_DECIDE,
            review,
            "approved",
            run=run,
            tool="wire_transfer",
        )
        status, body = await call(
            app,
            "POST",
            f"/operator/reviews/{review}/decision",
            body={
                "decision": "approved",
                "run_id": run,
                "agent_version": 1,
                "tool_name": "wire_transfer",
            },
            token="operator-token-for-tests",
            headers={HEADER: issuer.sign(claims)},
        )
        calls = composition.providers.hitl.verifying.calls
        if production:
            assert (status, body["detail"]) == (410, "decision_authority_required")
            assert calls == []  # nothing verified, nothing recorded
        else:  # positive control: the same signed decision is accepted in development
            assert status == 200, body
            assert len(calls) == 1
    finally:
        await composition.aclose()
