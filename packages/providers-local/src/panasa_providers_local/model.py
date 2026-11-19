"""Model gateway wiring for the local modes.

- LOCAL_MOCK: every catalog route must be a ``mock`` route; only ``MockAdapter`` is
  registered. No AWS SDK is imported, no credentials are read, no network is used.
- LOCAL_BEDROCK: the Bedrock adapter is imported lazily from ``panasa-providers-aws``
  (optional extra ``bedrock``); all Bedrock SDK access stays inside that package
  (correction 10).

Both modes use the local spend ledger as an ADDITIONAL limit; the Harness quota remains
authoritative (correction 2). The run-tree ledger (G-O1) caps a whole delegation tree in
one store shared by the parent and its specialists.
"""

import importlib
from collections.abc import Mapping
from typing import Any

from agent_harness.composition import ProviderConfigurationError
from panasa_model_gateway.adapter import ModelProviderAdapter
from panasa_model_gateway.catalog import AdapterKind, ModelCatalog, load_catalog
from panasa_model_gateway.errors import CatalogError
from panasa_model_gateway.ledger import SpendLedger
from panasa_model_gateway.mock import MockAdapter
from panasa_model_gateway.service import ModelGatewayService

from panasa_providers_local.settings import LocalSettings
from panasa_providers_local.stores import model_tree_ledger, store_backend

BEDROCK_ADAPTER_MODULE = "panasa_providers_aws.bedrock_adapter"


def _catalog(settings: LocalSettings) -> ModelCatalog:
    try:
        return load_catalog(settings.catalog_file)
    except CatalogError as exc:
        raise ProviderConfigurationError([f"catalog:{r}" for r in exc.reasons]) from None


def _bedrock_adapter(env: Mapping[str, str]) -> ModelProviderAdapter:
    try:
        module: Any = importlib.import_module(BEDROCK_ADAPTER_MODULE)
    except ImportError:
        raise ProviderConfigurationError(["bedrock_adapter_not_installed"]) from None
    adapter: ModelProviderAdapter = module.bedrock_adapter_from_environment(env)
    return adapter


def build_model_gateway(
    settings: LocalSettings, env: Mapping[str, str], pools: Any = None
) -> tuple[ModelGatewayService, SpendLedger | None]:
    """With ``PANASA_STORE_BACKEND=postgres`` the run-tree ledger is the tenant-bound
    PostgreSQL ledger and the gateway's local per-run SQLite spend ledger is not used: the
    authoritative spend control is the Harness quota store (also PostgreSQL)."""
    catalog = _catalog(settings)
    adapters: dict[str, ModelProviderAdapter] = {"mock": MockAdapter()}
    if settings.model_mode == "mock":
        if any(r.adapter is not AdapterKind.MOCK for r in catalog.routes):
            raise ProviderConfigurationError(["catalog:paid_route_in_mock_mode"])
    else:
        adapters["bedrock"] = _bedrock_adapter(env)
    ledger = (
        None
        if store_backend(env) == "postgres"
        else SpendLedger(
            settings.ledger,
            allocation_usd=settings.budget_usd,
            run_cap_usd=settings.run_budget_usd,
        )
    )
    gateway = ModelGatewayService(
        catalog,
        adapters,
        ledger=ledger,
        tree_ledger=model_tree_ledger(settings, env, pools),
        local_test_only=True,
    )
    return gateway, ledger
