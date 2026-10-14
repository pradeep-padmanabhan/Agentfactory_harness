"""Route catalog (Phase 5 §3.3): the only place a model id becomes a provider route.

A definition's ``ModelSettings.model_id`` must name a catalog route; the gateway never picks
a model on its own. Paid routes require both prices (correction 4): an unpriced paid route
is refused at load time, so no paid call can ever be made at an unknown price.

The catalog is versioned. ``selection_pin`` digests the primary route, the optional
fallback route and the catalog version: a run keeps the same pin for its whole life,
including after a resume (correction 3).
"""

import hashlib
import json
import math
from enum import StrEnum
from pathlib import Path
from typing import Annotated, Final

from panasa_runtime_core.config.agent_definition import ModelProvider
from panasa_runtime_core.contracts.common import CoreModel
from pydantic import Field, PositiveInt, StringConstraints, ValidationError, model_validator

from panasa_model_gateway.errors import CatalogError

MAX_CATALOG_BYTES: Final = 1_000_000
MAX_ROUTES: Final = 256

ModelIdText = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][\x21-\x7e]{0,255}$")]
InvokeId = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][\x21-\x7e]{0,2047}$")]
Region = Annotated[str, StringConstraints(pattern=r"^[a-z]{2}(-[a-z]+)+-\d$")]
CatalogVersion = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")]


class AdapterKind(StrEnum):
    MOCK = "mock"
    BEDROCK = "bedrock"

    @property
    def paid(self) -> bool:
        return self is not AdapterKind.MOCK


class ModelRoute(CoreModel):
    model_id: ModelIdText
    adapter: AdapterKind
    invoke_id: InvokeId
    """Bedrock model id or inference-profile id/ARN; free text for ``mock``."""
    provider: ModelProvider = ModelProvider.BEDROCK
    region: Region | None = None
    input_price_per_mtok_usd: float | None = Field(default=None, ge=0.0, le=1000.0)
    output_price_per_mtok_usd: float | None = Field(default=None, ge=0.0, le=1000.0)
    max_output_tokens_cap: PositiveInt = Field(le=200_000)
    context_window_tokens: PositiveInt = Field(le=10_000_000)
    supports_tool_use: bool = False
    supports_system_prompt: bool = True
    supports_count_tokens: bool = False

    @model_validator(mode="after")
    def _paid_routes_are_priced_and_located(self) -> "ModelRoute":
        if self.adapter.paid:
            for price in (self.input_price_per_mtok_usd, self.output_price_per_mtok_usd):
                if price is None or not math.isfinite(price) or price <= 0.0:
                    raise ValueError("pricing_required_for_paid_route")
            if self.region is None:
                raise ValueError("region_required_for_paid_route")
        if self.max_output_tokens_cap >= self.context_window_tokens:
            raise ValueError("output_cap_must_be_below_context_window")
        return self

    @property
    def input_price(self) -> float:
        return self.input_price_per_mtok_usd or 0.0

    @property
    def output_price(self) -> float:
        return self.output_price_per_mtok_usd or 0.0

    def cost_usd(self, input_tokens: int, output_tokens: int) -> float:
        return (input_tokens * self.input_price + output_tokens * self.output_price) / 1_000_000


class ModelCatalog(CoreModel):
    catalog_version: CatalogVersion
    routes: tuple[ModelRoute, ...] = Field(min_length=1, max_length=MAX_ROUTES)

    @model_validator(mode="after")
    def _unique(self) -> "ModelCatalog":
        ids = [r.model_id for r in self.routes]
        if len(set(ids)) != len(ids):
            raise ValueError("duplicate_model_id")
        return self

    def route(self, model_id: str) -> ModelRoute | None:
        for route in self.routes:
            if route.model_id == model_id:
                return route
        return None

    @property
    def has_mock_routes(self) -> bool:
        return any(r.adapter is AdapterKind.MOCK for r in self.routes)


def selection_pin(catalog: ModelCatalog, primary: ModelRoute, fallback: ModelRoute | None) -> str:
    """SHA-256 over the resolved selection: routes (invoke id, region, prices, caps) and the
    catalog version. Lowercase hex, 64 characters (Harness ``RoutePin``)."""
    document = {
        "catalog_version": catalog.catalog_version,
        "primary": primary.model_dump(mode="json"),
        "fallback": fallback.model_dump(mode="json") if fallback is not None else None,
    }
    canonical = json.dumps(document, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def parse_catalog(raw: bytes) -> ModelCatalog:
    """Validate a catalog document. Problems are codes and field paths, never values."""
    if len(raw) > MAX_CATALOG_BYTES:
        raise CatalogError(["catalog_too_large"])
    try:
        document = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise CatalogError(["catalog_not_json"]) from None
    try:
        return ModelCatalog.model_validate(document)
    except ValidationError as exc:
        reasons = []
        for error in exc.errors():
            location = ".".join(str(part) for part in error["loc"]) or "catalog"
            message = str(error.get("msg", ""))
            code = (
                message.rsplit(", ", 1)[-1] if message.startswith("Value error") else error["type"]
            )
            reasons.append(f"{location}:{code}")
        raise CatalogError(sorted(set(reasons))) from None


def load_catalog(path: str | Path) -> ModelCatalog:
    file = Path(path)
    try:
        raw = file.read_bytes()
    except OSError:
        raise CatalogError(["catalog_unreadable"]) from None
    return parse_catalog(raw)
