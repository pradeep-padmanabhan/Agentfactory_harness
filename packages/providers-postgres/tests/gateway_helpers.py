"""Minimal synthetic gateway fixtures (mirrors model-gateway's test helpers)."""

from typing import Any

from agent_harness.boundaries import ModelRequest
from panasa_model_gateway.catalog import ModelCatalog

RUN_1 = "lr1-v1-" + "1" * 64


def catalog() -> ModelCatalog:
    return ModelCatalog.model_validate(
        {
            "catalog_version": "test-1",
            "routes": [
                {
                    "model_id": "mock-priced",
                    "adapter": "mock",
                    "invoke_id": "mock/mock-priced",
                    "input_price_per_mtok_usd": 3.0,
                    "output_price_per_mtok_usd": 15.0,
                    "max_output_tokens_cap": 1024,
                    "context_window_tokens": 200_000,
                    "supports_tool_use": True,
                    "supports_count_tokens": True,
                }
            ],
        }
    )


def request(**options: Any) -> ModelRequest:
    return ModelRequest.build(
        [{"role": "system", "content": "Synthetic."}, {"role": "user", "content": "Hello?"}],
        tools=[],
        options={
            "run_ref": RUN_1,
            "provider": "bedrock",
            "model_id": "mock-priced",
            "max_tokens": 64,
            "temperature": 0.2,
            "top_p": 0.9,
            "stop_sequences": [],
            **options,
        },
    )
