"""Amazon Bedrock Converse adapter (Phase 5, MG-B4) for ``panasa-model-gateway``.

All SDK access goes through ``_sdk`` (correction 10). The mapping is pure and tested
offline with botocore ``Stubber``; no paid inference happens in tests.

Request mapping (``ProviderCall`` → ``Converse``):

- ``system`` → ``system=[{"text": …}]`` — the ONLY trusted instruction (correction 1);
- user text blocks (untrusted, labelled by the Harness) → ``{"text": …}`` in user messages;
- assistant tool uses → ``{"toolUse": {toolUseId, name, input}}`` (provider-safe names);
- tool results → ``{"toolResult": {toolUseId, content: [{"json"} | {"text"}], status}}``;
- tools → ``toolConfig.tools[].toolSpec{name, description?, inputSchema.json}``;
- ``maxTokens`` / ``temperature`` / ``topP`` / ``stopSequences`` → ``inferenceConfig``.

Response mapping: text blocks are joined; ``toolUse`` blocks become ``ToolUseBlock``s (the
gateway maps names back and rejects unknown ones); ``usage`` → token counts (missing usage
after a successful call = uncertain billing); ``stopReason`` → ``stop`` / ``max_tokens`` /
``tool_use`` / ``content_filtered``.

Credentials: the default chain (``AWS_PROFILE`` SSO or temporary environment credentials).
Long-term keys (no session token) are refused before any call (``long_term_aws_keys_refused``);
missing or expired credentials → ``model_credentials_unavailable``. Values are never read
into this module, logged or returned.
"""

import json
import re
from collections.abc import Callable, Mapping
from typing import Any, Final

from agent_harness.composition import ProviderConfigurationError
from panasa_model_gateway.adapter import (
    PROVIDER_SAFE_TOOL_NAME,
    ProviderCall,
    ProviderResult,
    StopReason,
    TextBlock,
    ToolResultBlock,
    ToolUseBlock,
)
from panasa_model_gateway.errors import GatewayReason, ProviderError

from panasa_providers_aws import _sdk

ClientFactory = Callable[[str, float], Any]
"""``(service, read_timeout_s) -> client``; injectable for Stubber tests."""
CredentialCheck = Callable[[], str]

_STOP: Final[Mapping[str, StopReason]] = {
    "end_turn": "stop",
    "stop_sequence": "stop",
    "max_tokens": "max_tokens",
    "model_context_window_exceeded": "max_tokens",
    "tool_use": "tool_use",
    "guardrail_intervened": "content_filtered",
    "content_filtered": "content_filtered",
}
_REGION: Final = re.compile(r"^[a-z]{2}(-[a-z]+)+-\d$")


def _tool_result_content(content: Any) -> list[dict[str, Any]]:
    if isinstance(content, dict | list):
        return [{"json": content}]
    if isinstance(content, str):
        return [{"text": content or "(empty)"}]
    return [{"text": json.dumps(content)}]


def to_converse_request(call: ProviderCall) -> dict[str, Any]:
    messages: list[dict[str, Any]] = []
    for turn in call.turns:
        content: list[dict[str, Any]] = []
        for block in turn.blocks:
            if isinstance(block, TextBlock):
                content.append({"text": block.text})
            elif isinstance(block, ToolUseBlock):
                content.append(
                    {
                        "toolUse": {
                            "toolUseId": block.tool_use_id,
                            "name": block.name,
                            "input": block.input,
                        }
                    }
                )
            elif isinstance(block, ToolResultBlock):
                content.append(
                    {
                        "toolResult": {
                            "toolUseId": block.tool_use_id,
                            "content": _tool_result_content(block.content),
                            "status": block.status,
                        }
                    }
                )
        messages.append({"role": turn.role, "content": content})
    inference: dict[str, Any] = {
        "maxTokens": call.max_tokens,
        "temperature": call.temperature,
        "topP": call.top_p,
    }
    if call.stop_sequences:
        inference["stopSequences"] = list(call.stop_sequences)
    request: dict[str, Any] = {
        "modelId": call.route.invoke_id,
        "system": [{"text": call.system}],
        "messages": messages,
        "inferenceConfig": inference,
    }
    if call.tools:
        specs = []
        for tool in call.tools:
            spec: dict[str, Any] = {"name": tool.name, "inputSchema": {"json": tool.input_schema}}
            if tool.description:
                spec["description"] = tool.description
            specs.append({"toolSpec": spec})
        request["toolConfig"] = {"tools": specs}
    return request


def _uncertain(reason: GatewayReason = GatewayReason.REPLY_INVALID) -> ProviderError:
    return ProviderError(reason, billing_uncertain=True)


def from_converse_response(response: Mapping[str, Any]) -> ProviderResult:
    """A malformed success response cannot be priced reliably: it is uncertain billing."""
    usage = response.get("usage")
    if not isinstance(usage, Mapping):
        raise _uncertain()
    tokens_in, tokens_out = usage.get("inputTokens"), usage.get("outputTokens")
    counts = (tokens_in, tokens_out)
    if not all(isinstance(n, int) and not isinstance(n, bool) and n >= 0 for n in counts):
        raise _uncertain()
    message = response.get("output", {}).get("message", {})
    blocks = message.get("content", []) if isinstance(message, Mapping) else []
    texts: list[str] = []
    uses: list[ToolUseBlock] = []
    for block in blocks if isinstance(blocks, list) else []:
        if not isinstance(block, Mapping):
            continue
        if isinstance(block.get("text"), str):
            texts.append(block["text"])
        use = block.get("toolUse")
        if isinstance(use, Mapping):
            # Non-object input is passed through as-is: the gateway rejects it after
            # accounting (the call was billed), never silently "fixes" it.
            raw_input: Any = use.get("input")
            uses.append(
                ToolUseBlock(
                    tool_use_id=str(use.get("toolUseId", "")),
                    name=str(use.get("name", "")),
                    input=raw_input,
                )
            )
    return ProviderResult(
        input_tokens=int(str(tokens_in)),
        output_tokens=int(str(tokens_out)),
        stop_reason=_STOP.get(str(response.get("stopReason")), "stop"),
        text="".join(texts) or None,
        tool_uses=tuple(uses),
    )


def _count_tokens_request(call: ProviderCall) -> dict[str, Any]:
    request = to_converse_request(call)
    converse = {"messages": request["messages"], "system": request["system"]}
    if "toolConfig" in request:
        converse["toolConfig"] = request["toolConfig"]
    return {"modelId": call.route.invoke_id, "input": {"converse": converse}}


class BedrockConverseAdapter:
    """``ModelProviderAdapter`` for ``adapter: bedrock`` routes."""

    def __init__(self, client_factory: ClientFactory, credential_check: CredentialCheck) -> None:
        self._client_factory = client_factory
        self._credential_check = credential_check
        self._clients: dict[tuple[str, float], Any] = {}

    @property
    def kind(self) -> str:
        return "bedrock"

    @property
    def tool_name_pattern(self) -> re.Pattern[str]:
        return PROVIDER_SAFE_TOOL_NAME

    def _client(self, timeout_s: float) -> Any:
        key = ("bedrock-runtime", timeout_s)
        if key not in self._clients:
            self._clients[key] = self._client_factory("bedrock-runtime", timeout_s)
        return self._clients[key]

    async def _require_temporary_credentials(self) -> None:
        kind = await _sdk.call(self._credential_check)
        if kind == "long_term":
            raise ProviderError(GatewayReason.LONG_TERM_KEYS_REFUSED)
        if kind != "temporary":
            raise ProviderError(GatewayReason.CREDENTIALS_UNAVAILABLE)

    async def invoke(self, call: ProviderCall) -> ProviderResult:
        await self._require_temporary_credentials()  # before anything is sent
        request = to_converse_request(call)
        client = self._client(call.timeout_s)
        try:
            response = await _sdk.call(client.converse, **request)
        except Exception as exc:
            reason, uncertain = _sdk.bedrock_failure(exc)
            raise ProviderError(GatewayReason(reason), billing_uncertain=uncertain) from None
        return from_converse_response(response)

    async def count_input_tokens(self, call: ProviderCall) -> int | None:
        """``CountTokens`` (no inference, not billed as a model call). Any failure → None:
        the gateway then over-counts conservatively."""
        try:
            await self._require_temporary_credentials()
            response = await _sdk.call(
                self._client(call.timeout_s).count_tokens, **_count_tokens_request(call)
            )
        except Exception:
            return None
        tokens = response.get("inputTokens") if isinstance(response, Mapping) else None
        return tokens if isinstance(tokens, int) and not isinstance(tokens, bool) else None


def bedrock_adapter_from_environment(env: Mapping[str, str]) -> BedrockConverseAdapter:
    """LOCAL_BEDROCK wiring (``panasa-providers-local``). ``AWS_REGION`` is required;
    credentials come from the default chain and are checked (temporary only) before every
    call. Only ``bedrock-runtime`` clients are created here (``_sdk`` allow-list)."""
    region = env.get("AWS_REGION") or env.get("AWS_DEFAULT_REGION")
    if not region or not _REGION.fullmatch(region):
        raise ProviderConfigurationError(["missing:AWS_REGION"])

    def factory(service: str, timeout_s: float) -> Any:
        return _sdk.bedrock_client(service, region, read_timeout_s=timeout_s)

    return BedrockConverseAdapter(factory, lambda: _sdk.credential_kind(region))
