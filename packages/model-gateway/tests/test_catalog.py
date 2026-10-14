import json
from pathlib import Path

import pytest

from panasa_model_gateway.catalog import load_catalog, parse_catalog, selection_pin
from panasa_model_gateway.errors import CatalogError
from tests.helpers import catalog, paid_route, route


def _reasons(document: object) -> tuple[str, ...]:
    with pytest.raises(CatalogError) as info:
        parse_catalog(json.dumps(document).encode())
    return info.value.reasons


def test_a_valid_catalog_loads(tmp_path: Path) -> None:
    file = tmp_path / "catalog.json"
    file.write_text(json.dumps({"catalog_version": "v1", "routes": [route(), paid_route()]}))
    cat = load_catalog(file)
    assert cat.route("paid-model") is not None and cat.route("nope") is None


@pytest.mark.parametrize("field", ["input_price_per_mtok_usd", "output_price_per_mtok_usd"])
@pytest.mark.parametrize("value", [None, 0.0])
def test_paid_routes_without_prices_are_refused(field: str, value: object) -> None:
    reasons = _reasons({"catalog_version": "v1", "routes": [paid_route(**{field: value})]})
    assert any("pricing_required_for_paid_route" in r for r in reasons)


def test_paid_routes_need_a_region() -> None:
    document = {"catalog_version": "v1", "routes": [paid_route(region=None)]}
    assert any("region_required_for_paid_route" in r for r in _reasons(document))


def test_negative_prices_and_unknown_fields_are_refused() -> None:
    assert _reasons({"catalog_version": "v1", "routes": [route(input_price_per_mtok_usd=-1)]})
    assert _reasons({"catalog_version": "v1", "routes": [route(secret="x")]})


def test_mock_routes_may_be_free() -> None:
    cat = catalog(route(input_price_per_mtok_usd=None, output_price_per_mtok_usd=None))
    assert cat.routes[0].cost_usd(1000, 1000) == 0.0


@pytest.mark.parametrize(
    "document",
    [
        {"catalog_version": "v1", "routes": []},
        {"catalog_version": "v1", "routes": [route(), route()]},
        {"catalog_version": "", "routes": [route()]},
        {"routes": [route()]},
        {"catalog_version": "v1", "routes": [route(max_output_tokens_cap=300_000)]},
        {"catalog_version": "v1", "routes": [route(context_window_tokens=100)]},
    ],
)
def test_invalid_catalogs_are_refused(document: object) -> None:
    assert _reasons(document)


def test_unreadable_and_non_json_catalogs_are_refused(tmp_path: Path) -> None:
    with pytest.raises(CatalogError, match="catalog_unreadable"):
        load_catalog(tmp_path / "missing.json")
    with pytest.raises(CatalogError, match="catalog_not_json"):
        parse_catalog(b"{not json")


def test_errors_never_echo_values() -> None:
    reasons = _reasons({"catalog_version": "v1", "routes": [route(invoke_id="SECRET VALUE")]})
    assert all("SECRET" not in r for r in reasons)


def test_pin_changes_with_price_region_profile_or_catalog_version() -> None:
    base = catalog(paid_route())
    pin = selection_pin(base, base.routes[0], None)
    assert len(pin) == 64
    for changed in (
        catalog(paid_route(input_price_per_mtok_usd=4.0)),
        catalog(paid_route(region="us-east-1")),
        catalog(paid_route(invoke_id="eu.profile.other")),
        catalog(paid_route(), version="test-2"),
    ):
        assert selection_pin(changed, changed.routes[0], None) != pin
    with_fallback = catalog(paid_route(), route())
    assert selection_pin(with_fallback, with_fallback.routes[0], with_fallback.routes[1]) != pin
    assert selection_pin(base, base.routes[0], None) == pin  # stable
