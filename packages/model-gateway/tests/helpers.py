"""Synthetic fixtures for the gateway tests. No network, SDK or credentials."""

from pathlib import Path
from typing import Any

from agent_harness.boundaries import ModelRequest
from panasa_runtime_core.contracts import ToolDefinition

from panasa_model_gateway.adapter import ProviderCall, ProviderResult
from panasa_model_gateway.catalog import ModelCatalog
from panasa_model_gateway.errors import ProviderError
from panasa_model_gateway.ledger import SpendLedger
from panasa_model_gateway.mock import MockAdapter
from panasa_model_gateway.service import ModelGatewayService

SYSTEM = "You are a synthetic test assistant."
RUN_1 = "lr1-v1-" + "1" * 64
RUN_2 = "lr1-v1-" + "2" * 64


def route(model_id: str = "mock-priced", **overrides: Any) -> dict[str, Any]:
    return {
        "model_id": model_id,
        "adapter": "mock",
        "invoke_id": f"mock/{model_id}",
        "input_price_per_mtok_usd": 3.0,
        "output_price_per_mtok_usd": 15.0,
        "max_output_tokens_cap": 1024,
        "context_window_tokens": 200_000,
        "supports_tool_use": True,
        "supports_count_tokens": True,
        **overrides,
    }


def catalog(*routes: dict[str, Any], version: str = "test-1") -> ModelCatalog:
    return ModelCatalog.model_validate(
        {"catalog_version": version, "routes": list(routes) or [route()]}
    )


class FakeBedrock(MockAdapter):
    """A scripted 'paid' adapter kind used to exercise paid-route rules offline."""

    @property
    def kind(self) -> str:
        return "bedrock"


def paid_route(model_id: str = "paid-model", **overrides: Any) -> dict[str, Any]:
    return route(model_id, **{"adapter": "bedrock", "region": "eu-west-2", **overrides})


def gateway(
    cat: ModelCatalog | None = None,
    *,
    script: list[ProviderResult | ProviderError] | None = None,
    ledger: SpendLedger | None = None,
    sleeps: list[float] | None = None,
) -> tuple[ModelGatewayService, MockAdapter, FakeBedrock]:
    mock = MockAdapter(script or [])
    paid = FakeBedrock(script or [])
    recorded = sleeps if sleeps is not None else []

    async def sleep(seconds: float) -> None:
        recorded.append(seconds)

    service = ModelGatewayService(
        cat or catalog(), {"mock": mock, "bedrock": paid}, ledger=ledger, sleep=sleep
    )
    return service, mock, paid


def ledger(tmp_path: Path, allocation: float = 20.0, run_cap: float = 0.5) -> SpendLedger:
    return SpendLedger(tmp_path / "spend.sqlite", allocation_usd=allocation, run_cap_usd=run_cap)


def request(
    message: str = "Synthetic question?",
    *,
    model_id: str = "mock-priced",
    run_ref: str = RUN_1,
    max_tokens: int = 64,
    messages: list[dict[str, Any]] | None = None,
    tools: list[ToolDefinition] | None = None,
    **options: Any,
) -> ModelRequest:
    return ModelRequest.build(
        messages or [{"role": "system", "content": SYSTEM}, {"role": "user", "content": message}],
        tools=tools or [],
        options={
            "run_ref": run_ref,
            "provider": "bedrock",
            "model_id": model_id,
            "max_tokens": max_tokens,
            "temperature": 0.2,
            "top_p": 0.9,
            "stop_sequences": [],
            **options,
        },
    )


def result(text: str = "ok", input_tokens: int = 100, output_tokens: int = 10) -> ProviderResult:
    return ProviderResult(
        input_tokens=input_tokens, output_tokens=output_tokens, stop_reason="stop", text=text
    )


def last_call(adapter: MockAdapter) -> ProviderCall:
    return adapter.calls[-1]
