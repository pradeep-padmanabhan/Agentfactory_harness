"""``ModelGatewayService``: the Harness ``ModelGateway`` + ``CostEstimatingGateway``.

Per ``complete(request)``:

1. Read the definition's model selection from ``request.options`` (Harness H-2); resolve the
   primary route and the optional fallback route (R38) from the catalog. Unknown route,
   provider mismatch or a changed ``model_pin`` (correction 3) → refused.
2. Normalise the conversation: one trusted system string, alternating turns, paired tool
   uses/results, provider-safe tool names (corrections 1 and 7 stay with the Harness;
   the gateway never executes tools).
3. Enforce provider-side request limits (correction 5): ``max_tokens = min(request,
   route cap)``; conservative input estimate (provider count when supported, else
   ⌈UTF-8 bytes / 2⌉); ``input + max_tokens`` must fit the context window.
4. Worst case = input x input price + max_tokens x output price. Unknown price on a paid
   route cannot occur (catalog refuses it at load; correction 4).
5. Local ledger (optional, correction 2): hold the worst case per attempt, refuse before
   the call if the allocation or the run cap would be exceeded.
6. Call the adapter under a timeout. Errors the provider certainly did not bill and that
   are retryable are retried (≤ 2, backoff with jitter), then the fallback route if
   configured. A timeout or any uncertain billing keeps the hold and raises the Harness
   ``ModelBillingUncertainError`` (correction 6) — never retried.
7. Success: settle the ledger to the actual cost; map tool uses back to Harness names. An
   unusable reply (unknown tool name, non-object input) raises the Harness
   ``ModelReplyRejectedError`` carrying the usage, so the Harness accounts it once.

G-O1 (run-tree cap): a request whose options carry ``tree_ref`` (the ROOT run's H-5
reference) also holds its worst case in the shared ``TreeSpendLedger`` BEFORE the call, in
the same attempt as the run ledger, and is reconciled with it (settle, release, uncertain).
A ``tree_ref`` without a tree ledger, or naming a tree that was never opened, is refused.
Only the root opens its tree (``open_tree``), with ``tree_ref`` equal to its own run
reference.
"""

import asyncio
import hashlib
import json
import math
import random
import uuid
from collections import OrderedDict
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Final

from agent_harness.boundaries import ModelRequest
from agent_harness.loop import ModelBillingUncertainError, ModelReply, ModelReplyRejectedError
from agent_harness.run_identity import RUN_REF_PATTERN
from panasa_runtime_core.contracts import ToolCall, UsageRecord
from panasa_runtime_core.errors import ConfigurationError
from pydantic import ValidationError

from panasa_model_gateway.adapter import (
    ModelProviderAdapter,
    ProviderCall,
    ProviderResult,
    TextBlock,
    ToolResultBlock,
    ToolUseBlock,
)
from panasa_model_gateway.catalog import ModelCatalog, ModelRoute, selection_pin
from panasa_model_gateway.conversation import build_turns, split_system, tool_specs
from panasa_model_gateway.errors import GatewayError, GatewayReason, ProviderError
from panasa_model_gateway.ledger import SpendLedger
from panasa_model_gateway.tool_names import ToolNameMap
from panasa_model_gateway.tree_ledger import TreeLedger

DEFAULT_TIMEOUT_S: Final = 60.0
MAX_TIMEOUT_S: Final = 120.0
MAX_RETRIES: Final = 2
BACKOFF_BASE_S: Final = 0.5
_ESTIMATE_CACHE: Final = 64

Sleep = Callable[[float], Awaitable[None]]


@dataclass(frozen=True, slots=True)
class _Selection:
    run_ref: str
    tree_ref: str | None
    primary: ModelRoute
    fallback: ModelRoute | None
    pin: str
    options: Mapping[str, Any]


@dataclass(frozen=True, slots=True)
class _Prepared:
    call: ProviderCall
    names: ToolNameMap
    input_tokens: int
    worst_usd: float


def _invalid() -> GatewayError:
    return GatewayError(GatewayReason.REQUEST_INVALID)


def _number(options: Mapping[str, Any], key: str, default: float) -> float:
    value = options.get(key, default)
    if isinstance(value, bool) or not isinstance(value, int | float) or not math.isfinite(value):
        raise _invalid()
    return float(value)


def _over_count(call: ProviderCall) -> int:
    """⌈UTF-8 bytes / 2⌉ of everything sent: deliberately above any real tokenizer."""
    parts: list[str] = [call.system]
    for turn in call.turns:
        for block in turn.blocks:
            if isinstance(block, TextBlock):
                parts.append(block.text)
            elif isinstance(block, ToolUseBlock):
                parts.append(block.name)
                parts.append(json.dumps(block.input, default=str))
            elif isinstance(block, ToolResultBlock):
                parts.append(json.dumps(block.content, default=str))
    for tool in call.tools:
        parts.append(tool.name + tool.description + json.dumps(tool.input_schema))
    size = sum(len(p.encode("utf-8")) for p in parts) + 16 * len(call.turns)
    return math.ceil(size / 2)


class ModelGatewayService:
    """Implements Harness ``ModelGateway`` and ``CostEstimatingGateway``."""

    def __init__(
        self,
        catalog: ModelCatalog,
        adapters: Mapping[str, ModelProviderAdapter],
        *,
        ledger: SpendLedger | None = None,
        tree_ledger: TreeLedger | None = None,
        local_test_only: bool = True,
        sleep: Sleep = asyncio.sleep,
        rng: random.Random | None = None,
    ) -> None:
        for route in catalog.routes:
            adapter = adapters.get(route.adapter.value)
            if adapter is None or adapter.kind != route.adapter.value:
                raise ConfigurationError("model catalog route has no matching adapter")
        if not local_test_only and (
            catalog.has_mock_routes
            or ledger is not None
            or (tree_ledger is not None and not tree_ledger.production_ready)
        ):
            # A mock route or a local (SQLite) ledger exists only for local testing.
            raise ConfigurationError("local test model configuration is not production-grade")
        self._catalog = catalog
        self._adapters = dict(adapters)
        self._ledger = ledger
        self._tree = tree_ledger
        self._local_test_only = local_test_only
        self._sleep = sleep
        self._rng = rng or random.Random()  # noqa: S311 - retry jitter only, not security
        self._estimates: OrderedDict[str, int] = OrderedDict()

    @property
    def local_test_only(self) -> bool:
        """Harness H-3: a local test gateway can never be composed into PRODUCTION."""
        return self._local_test_only

    @property
    def catalog(self) -> ModelCatalog:
        return self._catalog

    # --- Harness protocols ----------------------------------------------------------------

    async def estimate_max_cost(self, request: ModelRequest) -> float | None:
        """Worst case of ONE billed attempt (retries only follow unbilled failures; an
        uncertain attempt stops the call), over the primary and fallback routes."""
        selection = self._select(request)
        worst = 0.0
        for route in (selection.primary, selection.fallback):
            if route is not None:
                worst = max(worst, (await self._prepare(request, selection, route)).worst_usd)
        return worst

    async def open_tree(self, tree_ref: str, cap_usd: float | None) -> None:
        """G-O1: the root run opens its tree before any delegation (Harness
        ``TreeCappingGateway``). Idempotent for the same cap."""
        if not isinstance(tree_ref, str) or not RUN_REF_PATTERN.fullmatch(tree_ref):
            raise _invalid()
        if self._tree is None:
            raise GatewayError(GatewayReason.TREE_LEDGER_UNAVAILABLE)
        await self._tree.open_tree(tree_ref, cap_usd)

    async def complete(self, request: ModelRequest) -> ModelReply:
        selection = self._select(request)
        routes = [selection.primary] + ([selection.fallback] if selection.fallback else [])
        retries = min(MAX_RETRIES, int(_number(selection.options, "retry_count", MAX_RETRIES)))
        last: GatewayError | None = None
        for route in routes:
            prepared = await self._prepare(request, selection, route)
            for attempt in range(retries + 1):
                try:
                    return await self._attempt(selection, route, prepared)
                except ProviderError as error:
                    last = GatewayError(error.reason)
                    if not error.retryable:
                        raise last from None
                    if attempt < retries:
                        await self._sleep(self._backoff(attempt))
        raise last if last is not None else GatewayError(GatewayReason.UNAVAILABLE)

    # --- selection and preparation --------------------------------------------------------

    def _select(self, request: ModelRequest) -> _Selection:
        options = request.options
        if not isinstance(options, Mapping):
            raise _invalid()
        # H-5: the Harness sends only the tenant/agent/run-bound ledger reference; a plain
        # or caller-chosen run id is refused. It stays inside the gateway (ledger keys and
        # attempt ids) and is never part of a ProviderCall.
        run_ref, model_id = options.get("run_ref"), options.get("model_id")
        if "run_id" in options or not isinstance(model_id, str):
            raise _invalid()
        if not isinstance(run_ref, str) or not RUN_REF_PATTERN.fullmatch(run_ref):
            raise _invalid()
        tree_ref = options.get("tree_ref")
        if tree_ref is not None:
            if not isinstance(tree_ref, str) or not RUN_REF_PATTERN.fullmatch(tree_ref):
                raise _invalid()
            if self._tree is None:  # a tree call is never run uncapped
                raise GatewayError(GatewayReason.TREE_LEDGER_UNAVAILABLE)
        primary = self._route(model_id, options)
        fallback_id = options.get("fallback_model")
        fallback = None
        if fallback_id is not None:
            if not isinstance(fallback_id, str):
                raise _invalid()
            fallback = self._route(fallback_id, options)  # R38: only an explicit catalog route
        pin = selection_pin(self._catalog, primary, fallback)
        requested_pin = options.get("model_pin")
        if requested_pin is not None and requested_pin != pin:
            raise GatewayError(GatewayReason.PIN_MISMATCH)
        return _Selection(run_ref, tree_ref, primary, fallback, pin, options)

    def _route(self, model_id: str, options: Mapping[str, Any]) -> ModelRoute:
        route = self._catalog.route(model_id)
        if route is None or options.get("provider") != route.provider.value:
            raise GatewayError(GatewayReason.ROUTE_UNKNOWN)
        return route

    async def _prepare(
        self, request: ModelRequest, selection: _Selection, route: ModelRoute
    ) -> _Prepared:
        options = selection.options
        adapter = self._adapters[route.adapter.value]
        system, rest = split_system(list(request.messages))
        if not route.supports_system_prompt:
            raise GatewayError(GatewayReason.SYSTEM_PROMPT_UNSUPPORTED)
        names_seen: list[str] = []
        for tool in request.tools:
            if isinstance(tool, Mapping) and isinstance(tool.get("name"), str):
                names_seen.append(str(tool["name"]))
        for message in rest:
            for call in message.get("tool_calls") or ():
                if isinstance(call, Mapping) and isinstance(call.get("tool_name"), str):
                    names_seen.append(call["tool_name"])
        names = ToolNameMap(names_seen, adapter.tool_name_pattern)
        if names_seen and not route.supports_tool_use:
            raise GatewayError(GatewayReason.TOOL_USE_UNSUPPORTED)
        requested = int(_number(options, "max_tokens", route.max_output_tokens_cap))
        if requested < 1:
            raise _invalid()
        stops = options.get("stop_sequences") or ()
        if (
            isinstance(stops, str)
            or not isinstance(stops, Sequence)
            or not all(isinstance(s, str) for s in stops)
        ):
            raise _invalid()
        timeout_ms = options.get("request_timeout_ms")
        timeout_s = (
            DEFAULT_TIMEOUT_S
            if timeout_ms is None
            else _number(options, "request_timeout_ms", 0) / 1000
        )
        call = ProviderCall(
            route=route,
            system=system,
            turns=build_turns(rest, names),
            tools=tool_specs(list(request.tools), names),
            max_tokens=min(requested, route.max_output_tokens_cap),
            temperature=_number(options, "temperature", 0.3),
            top_p=_number(options, "top_p", 0.9),
            stop_sequences=tuple(stops),
            timeout_s=max(1.0, min(timeout_s, MAX_TIMEOUT_S)),
        )
        input_tokens = await self._input_tokens(adapter, call)
        if input_tokens + call.max_tokens > route.context_window_tokens:
            raise GatewayError(GatewayReason.CONTEXT_WINDOW_EXCEEDED)
        worst = route.cost_usd(input_tokens, call.max_tokens)
        return _Prepared(call=call, names=names, input_tokens=input_tokens, worst_usd=worst)

    async def _input_tokens(self, adapter: ModelProviderAdapter, call: ProviderCall) -> int:
        over = _over_count(call)
        if not call.route.supports_count_tokens:
            return over
        key = hashlib.sha256(
            repr((call.route.model_id, call.system, call.turns, call.tools)).encode("utf-8")
        ).hexdigest()
        cached = self._estimates.get(key)
        if cached is not None:
            return cached
        try:
            counted = await adapter.count_input_tokens(call)
        except (ProviderError, OSError, TimeoutError):
            counted = None
        # A provider count is exact; a missing or invalid one falls back to the over-count.
        exact = counted if isinstance(counted, int) and counted >= 0 else over
        self._estimates[key] = exact
        if len(self._estimates) > _ESTIMATE_CACHE:
            self._estimates.popitem(last=False)
        return exact

    def _backoff(self, attempt: int) -> float:
        return float(BACKOFF_BASE_S * (2**attempt) * (1 + self._rng.random()))

    # --- one attempt ----------------------------------------------------------------------

    async def _attempt(
        self, selection: _Selection, route: ModelRoute, prepared: _Prepared
    ) -> ModelReply:
        adapter = self._adapters[route.adapter.value]
        attempt_id = f"{selection.run_ref}.attempt.{uuid.uuid4().hex}"
        if selection.tree_ref is not None and self._tree is not None:
            await self._tree.hold(  # G-O1: the tree cap is checked first, atomically
                attempt_id,
                selection.tree_ref,
                selection.run_ref,
                route.model_id,
                prepared.worst_usd,
            )
        if self._ledger is not None:
            try:
                await self._ledger.hold(
                    attempt_id, selection.run_ref, route.model_id, prepared.worst_usd
                )
            except BaseException:
                if self._tree is not None:  # nothing was sent: the tree hold is released
                    await self._tree.release(attempt_id)
                raise
        try:
            result = await asyncio.wait_for(adapter.invoke(prepared.call), prepared.call.timeout_s)
        except TimeoutError:
            await self._uncertain(attempt_id)
            raise ModelBillingUncertainError() from None
        except ProviderError as error:
            if error.billing_uncertain:
                await self._uncertain(attempt_id)
                raise ModelBillingUncertainError() from None
            await self._release(attempt_id)
            raise
        except Exception:
            # Adapters raise only ProviderError; anything else may have been billed.
            await self._uncertain(attempt_id)
            raise ModelBillingUncertainError() from None
        return await self._finish(attempt_id, selection, route, prepared, result)

    async def _finish(
        self,
        attempt_id: str,
        selection: _Selection,
        route: ModelRoute,
        prepared: _Prepared,
        result: ProviderResult,
    ) -> ModelReply:
        valid_counts = all(
            isinstance(n, int) and not isinstance(n, bool) and n >= 0
            for n in (result.input_tokens, result.output_tokens)
        )
        if not valid_counts:
            await self._uncertain(attempt_id)
            raise ModelBillingUncertainError()
        cost = route.cost_usd(result.input_tokens, result.output_tokens)
        if self._ledger is not None:
            await self._ledger.settle(attempt_id, cost)
        if self._tree is not None:
            await self._tree.settle(attempt_id, cost)
        usage = UsageRecord(
            input_tokens=result.input_tokens, output_tokens=result.output_tokens, cost_usd=cost
        )
        calls: list[ToolCall] = []
        for use in result.tool_uses:
            name = prepared.names.to_harness(use.name)
            if name is None or not isinstance(use.input, Mapping):
                raise ModelReplyRejectedError(usage)
            try:
                calls.append(
                    ToolCall(call_id=use.tool_use_id, tool_name=name, arguments=dict(use.input))
                )
            except ValidationError:
                raise ModelReplyRejectedError(usage) from None
        try:
            return ModelReply(
                text=result.text,
                tool_calls=tuple(calls),
                input_tokens=result.input_tokens,
                output_tokens=result.output_tokens,
                cost_usd=cost,
                finish_reason=result.stop_reason,
                route_pin=selection.pin,
            )
        except ValidationError:
            raise ModelReplyRejectedError(usage) from None

    async def _uncertain(self, attempt_id: str) -> None:
        if self._ledger is not None:
            await self._ledger.mark_uncertain(attempt_id)
        if self._tree is not None:  # a no-op for an attempt outside any tree
            await self._tree.mark_uncertain(attempt_id)

    async def _release(self, attempt_id: str) -> None:
        if self._ledger is not None:
            await self._ledger.release(attempt_id)
        if self._tree is not None:
            await self._tree.release(attempt_id)


__all__ = ["ModelGatewayService"]
