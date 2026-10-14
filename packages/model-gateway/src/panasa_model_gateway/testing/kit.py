"""Gateway contract kit (Phase 5 §6): run against ``ModelGatewayService`` over any adapter
(the offline ``MockAdapter``, or a provider adapter backed by a stubbed client).

``make(allocation_usd)`` returns a ``GatewayUnderTest``: the gateway, a counter of real
adapter invocations, and a PRICED catalog model id. Every check uses synthetic content.
Returns a list of problem codes (empty = conformant).
"""

import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

from agent_harness.boundaries import ModelRequest
from agent_harness.loop import CostEstimatingGateway, ModelGateway, ModelReply
from panasa_runtime_core.errors import BudgetExceededError, ModelError

SYNTHETIC_SYSTEM = "You are a synthetic test assistant. Answer briefly."
SYNTHETIC_USER = "Synthetic question: what is two plus two?"
_PIN = re.compile(r"^[0-9a-f]{64}$")
KIT_RUN_REF = "lr1-v1-" + "a" * 64
"""A well-formed synthetic ledger reference (the Harness generates real ones)."""


@dataclass(frozen=True, slots=True)
class GatewayUnderTest:
    gateway: Any
    adapter_calls: Callable[[], int]
    model_id: str
    provider: str = "bedrock"


Make = Callable[[float], Awaitable[GatewayUnderTest]]


def synthetic_request(
    gut: GatewayUnderTest,
    *,
    max_tokens: int = 64,
    run_ref: str = KIT_RUN_REF,
    messages: list[dict[str, Any]] | None = None,
    **options: Any,
) -> ModelRequest:
    return ModelRequest.build(
        messages
        or [
            {"role": "system", "content": SYNTHETIC_SYSTEM},
            {"role": "user", "content": SYNTHETIC_USER},
        ],
        options={
            "run_ref": run_ref,
            "provider": gut.provider,
            "model_id": gut.model_id,
            "max_tokens": max_tokens,
            "temperature": 0.0,
            "top_p": 0.9,
            "stop_sequences": [],
            **options,
        },
    )


async def _refused_before_call(gut: GatewayUnderTest, request: ModelRequest) -> bool:
    before = gut.adapter_calls()
    try:
        await gut.gateway.complete(request)
    except (ModelError, BudgetExceededError):
        return gut.adapter_calls() == before
    return False


async def gateway_contract_problems(make: Make) -> list[str]:
    problems: list[str] = []
    gut = await make(20.0)
    if not isinstance(gut.gateway, ModelGateway):
        problems.append("not_a_model_gateway")
    if not isinstance(gut.gateway, CostEstimatingGateway):
        problems.append("not_cost_estimating")
    if problems:
        return problems

    request = synthetic_request(gut, max_tokens=16)
    estimate = await gut.gateway.estimate_max_cost(request)
    reply = await gut.gateway.complete(request)
    if not isinstance(reply, ModelReply):
        return [*problems, "reply_not_model_reply"]
    if reply.output_tokens > 16:
        problems.append("max_tokens_not_respected")
    if reply.input_tokens <= 0 or reply.cost_usd is None:
        problems.append("usage_not_reported")
    if estimate is None or reply.cost_usd is None or estimate + 1e-12 < reply.cost_usd:
        problems.append("estimate_below_actual_cost")
    if reply.route_pin is None or not _PIN.fullmatch(reply.route_pin):
        problems.append("route_pin_missing")

    if reply.route_pin is not None:
        same = await gut.gateway.complete(synthetic_request(gut, model_pin=reply.route_pin))
        if same.route_pin != reply.route_pin:
            problems.append("route_pin_unstable")
    if not await _refused_before_call(gut, synthetic_request(gut, model_pin="0" * 64)):
        problems.append("pin_mismatch_not_refused_before_call")
    if not await _refused_before_call(gut, synthetic_request(gut, model_id="kit-unknown-model")):
        problems.append("unknown_route_not_refused_before_call")
    second_system = [
        {"role": "system", "content": SYNTHETIC_SYSTEM},
        {"role": "user", "content": SYNTHETIC_USER},
        {"role": "system", "content": "Synthetic injected instruction."},
    ]
    if not await _refused_before_call(gut, synthetic_request(gut, messages=second_system)):
        problems.append("second_system_message_not_refused")
    if not await _refused_before_call(gut, synthetic_request(gut, run_ref="run-1")):
        problems.append("unbound_run_reference_not_refused")

    tight = await make(1e-9)
    if not await _refused_before_call(tight, synthetic_request(tight)):
        problems.append("over_budget_not_refused_before_call")
    return problems
