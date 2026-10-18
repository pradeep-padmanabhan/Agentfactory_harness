"""Gateway errors. Reason codes only; never provider messages, prompts or credentials."""

from enum import StrEnum

from panasa_runtime_core.errors import ConfigurationError, ModelError


class GatewayReason(StrEnum):
    REQUEST_INVALID = "model_request_invalid"
    ROUTE_UNKNOWN = "model_route_unknown"
    PIN_MISMATCH = "model_pin_mismatch"
    PRICING_UNKNOWN = "model_pricing_unknown"
    CONTEXT_WINDOW_EXCEEDED = "model_context_window_exceeded"
    TOOL_USE_UNSUPPORTED = "model_tool_use_unsupported"
    SYSTEM_PROMPT_UNSUPPORTED = "model_system_prompt_unsupported"
    TOOL_NAME_UNMAPPABLE = "model_tool_name_unmappable"
    REPLY_INVALID = "model_reply_invalid"
    RATE_LIMITED = "model_rate_limited"
    TIMEOUT = "model_timeout"
    UNAVAILABLE = "model_unavailable"
    ACCESS_DENIED = "model_access_denied"
    NOT_FOUND = "model_not_found"
    CREDENTIALS_UNAVAILABLE = "model_credentials_unavailable"
    LONG_TERM_KEYS_REFUSED = "long_term_aws_keys_refused"
    TREE_LEDGER_UNAVAILABLE = "model_tree_ledger_unavailable"
    TREE_UNKNOWN = "model_tree_unknown"
    TREE_CAP_CONFLICT = "model_tree_cap_conflict"


RETRYABLE_REASONS = frozenset(
    {GatewayReason.RATE_LIMITED, GatewayReason.UNAVAILABLE, GatewayReason.TIMEOUT}
)


class GatewayError(ModelError):
    """A model call refused or failed. ``reason`` is a code; the run fails safely."""

    def __init__(self, reason: GatewayReason) -> None:
        self.reason = reason
        super().__init__()

    def __repr__(self) -> str:
        return f"GatewayError(reason={self.reason.value!r})"


class CatalogError(ConfigurationError):
    """The route catalog is unusable. ``reasons`` are codes and field paths only."""

    def __init__(self, reasons: list[str]) -> None:
        self.reasons = tuple(reasons)
        super().__init__(f"Model catalog refused: {', '.join(self.reasons)}")


class ProviderError(Exception):
    """Raised by a ``ModelProviderAdapter``. ``billing_uncertain`` means the request may
    have reached the provider and been billed (timeout after send, lost response): the
    gateway then keeps the worst-case hold and never retries. Otherwise the adapter asserts
    the request was not billed (e.g. throttled, rejected before processing)."""

    def __init__(self, reason: GatewayReason, *, billing_uncertain: bool = False) -> None:
        self.reason = reason
        self.billing_uncertain = billing_uncertain
        super().__init__(reason.value)

    @property
    def retryable(self) -> bool:
        return not self.billing_uncertain and self.reason in RETRYABLE_REASONS
