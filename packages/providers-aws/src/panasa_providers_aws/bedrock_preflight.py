"""Read-only Bedrock account preflight (Phase 5 §2.2; run by the account owner in MG-B5).

For every ``bedrock`` route in the catalog it reports — without any inference call:

- caller account and credential kind (temporary / long_term / missing; never values);
- foundation model: exists, lifecycle status, supports on-demand inference;
- model availability: agreement, authorisation, entitlement, region availability;
- inference profile (when the invoke id is a profile): status and destination models;
- catalog: prices present (paid routes always are; the catalog refuses otherwise);
- optional ``probe_count_tokens``: one ``CountTokens`` call on a synthetic message (no
  model inference). Off by default.

Every failure is a reason code, never an exception message. Clients come only from the
``_sdk`` allow-list (``sts``, ``bedrock``, ``bedrock-runtime``).

Usage::

    python -m panasa_providers_aws.bedrock_preflight --catalog catalog.json [--probe]
"""

import argparse
import asyncio
import json
import os
import re
import sys
from collections.abc import Callable, Mapping
from dataclasses import asdict, dataclass, field
from typing import Any, Final

from panasa_model_gateway.catalog import AdapterKind, ModelCatalog, ModelRoute, load_catalog
from panasa_model_gateway.errors import CatalogError

from panasa_providers_aws import _sdk

ClientFactory = Callable[[str], Any]
_PROFILE: Final = re.compile(r"(^|:)inference-profile/|^(us|eu|apac|us-gov|jp|au|ca|global)\.")
_PROBE_MESSAGE: Final = "Synthetic preflight message."


@dataclass
class RouteReport:
    model_id: str
    invoke_id: str
    region: str | None
    priced: bool
    is_inference_profile: bool
    checks: dict[str, Any] = field(default_factory=dict)
    problems: list[str] = field(default_factory=list)

    @property
    def ready(self) -> bool:
        return not self.problems


@dataclass
class PreflightReport:
    region: str
    account_id: str | None
    credential_kind: str
    routes: list[RouteReport]
    problems: list[str] = field(default_factory=list)

    @property
    def ready(self) -> bool:
        return not self.problems and all(r.ready for r in self.routes)

    def to_dict(self) -> dict[str, Any]:
        document = asdict(self)
        document["ready"] = self.ready
        for route, report in zip(document["routes"], self.routes, strict=True):
            route["ready"] = report.ready
        return document


def _code(exc: BaseException) -> str:
    return _sdk.error_code(exc) or type(exc).__name__


async def _check_route(
    route: ModelRoute, bedrock: Any, runtime: Any | None, *, probe: bool
) -> RouteReport:
    report = RouteReport(
        model_id=route.model_id,
        invoke_id=route.invoke_id,
        region=route.region,
        priced=route.input_price_per_mtok_usd is not None
        and route.output_price_per_mtok_usd is not None,
        is_inference_profile=bool(_PROFILE.search(route.invoke_id)),
    )
    if not report.priced:
        report.problems.append("pricing_missing")
    foundation_ids = [route.invoke_id]
    if report.is_inference_profile:
        try:
            profile = await _sdk.call(
                bedrock.get_inference_profile, inferenceProfileIdentifier=route.invoke_id
            )
            report.checks["profile_status"] = profile.get("status")
            report.checks["profile_type"] = profile.get("type")
            models = [m.get("modelArn", "") for m in profile.get("models", [])]
            report.checks["profile_destination_models"] = models
            if profile.get("status") != "ACTIVE":
                report.problems.append("inference_profile_not_active")
            foundation_ids = [arn.rsplit("/", 1)[-1] for arn in models if arn] or []
        except Exception as exc:
            report.problems.append(f"inference_profile_unavailable:{_code(exc)}")
            foundation_ids = []
    for model_id in foundation_ids[:1]:  # the profile's source model (or the model itself)
        try:
            details = (await _sdk.call(bedrock.get_foundation_model, modelIdentifier=model_id)).get(
                "modelDetails", {}
            )
            lifecycle = details.get("modelLifecycle", {}).get("status")
            inference = details.get("inferenceTypesSupported", [])
            report.checks["foundation_model"] = model_id
            report.checks["lifecycle"] = lifecycle
            report.checks["inference_types"] = inference
            if lifecycle not in (None, "ACTIVE"):
                report.problems.append("model_not_active")
            if not report.is_inference_profile and "ON_DEMAND" not in inference:
                report.problems.append("on_demand_not_supported_use_inference_profile")
        except Exception as exc:
            report.problems.append(f"foundation_model_unavailable:{_code(exc)}")
        try:
            availability = await _sdk.call(
                bedrock.get_foundation_model_availability, modelId=model_id
            )
            for key in (
                "agreementAvailability",
                "authorizationStatus",
                "entitlementAvailability",
                "regionAvailability",
            ):
                value = availability.get(key)
                report.checks[key] = value.get("status") if isinstance(value, Mapping) else value
            if report.checks.get("authorizationStatus") != "AUTHORIZED":
                report.problems.append("model_access_not_authorized")
            if report.checks.get("entitlementAvailability") != "AVAILABLE":
                report.problems.append("model_not_entitled")
            if report.checks.get("regionAvailability") != "AVAILABLE":
                report.problems.append("model_not_available_in_region")
        except Exception as exc:
            report.problems.append(f"availability_unavailable:{_code(exc)}")
    if probe and runtime is not None:
        try:
            counted = await _sdk.call(
                runtime.count_tokens,
                modelId=route.invoke_id,
                input={
                    "converse": {
                        "messages": [{"role": "user", "content": [{"text": _PROBE_MESSAGE}]}]
                    }
                },
            )
            report.checks["count_tokens"] = counted.get("inputTokens")
        except Exception as exc:
            report.checks["count_tokens"] = f"unsupported:{_code(exc)}"  # advisory only
    return report


async def run_preflight(
    catalog: ModelCatalog,
    region: str,
    client_factory: ClientFactory,
    credential_kind: Callable[[], str],
    *,
    probe_count_tokens: bool = False,
) -> PreflightReport:
    kind = await _sdk.call(credential_kind)
    report = PreflightReport(region=region, account_id=None, credential_kind=kind, routes=[])
    if kind == "long_term":
        report.problems.append("long_term_aws_keys_refused")
    if kind != "temporary":
        report.problems.append("temporary_credentials_required")
        return report
    try:
        identity = await _sdk.call(client_factory("sts").get_caller_identity)
        report.account_id = identity.get("Account")
    except Exception as exc:
        report.problems.append(f"caller_identity_unavailable:{_code(exc)}")
        return report
    bedrock = client_factory("bedrock")
    runtime = client_factory("bedrock-runtime") if probe_count_tokens else None
    for route in catalog.routes:
        if route.adapter is not AdapterKind.BEDROCK:
            continue
        if route.region is not None and route.region != region:
            report.problems.append(f"route_region_mismatch:{route.model_id}")
        report.routes.append(await _check_route(route, bedrock, runtime, probe=probe_count_tokens))
    if not report.routes:
        report.problems.append("no_bedrock_routes_in_catalog")
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="bedrock-preflight")
    parser.add_argument("--catalog", required=True)
    parser.add_argument("--region", default=os.environ.get("AWS_REGION"))
    parser.add_argument("--probe", action="store_true", help="also call CountTokens (no inference)")
    args = parser.parse_args(argv)
    if not args.region:
        print(json.dumps({"ready": False, "problems": ["missing:AWS_REGION"]}))
        return 2
    try:
        catalog = load_catalog(args.catalog)
    except CatalogError as exc:
        print(json.dumps({"ready": False, "problems": list(exc.reasons)}))
        return 2
    region: str = args.region
    report = asyncio.run(
        run_preflight(
            catalog,
            region,
            lambda service: _sdk.bedrock_client(service, region, read_timeout_s=30.0),
            lambda: _sdk.credential_kind(region),
            probe_count_tokens=args.probe,
        )
    )
    print(json.dumps(report.to_dict(), indent=2, sort_keys=True, default=str))
    return 0 if report.ready else 1


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
