"""IAM policy and read-only preflight for local Bedrock use (MG-B4). Offline (Stubber)."""

from typing import Any

import boto3
import pytest
from botocore.stub import Stubber
from panasa_model_gateway.catalog import ModelCatalog

from panasa_providers_aws.bedrock_preflight import run_preflight
from panasa_providers_aws.iam import BEDROCK_LOCAL_ACTIONS, bedrock_local_invoke_policy

REGION = "eu-west-2"
MODEL_ARN = "arn:aws:bedrock:eu-west-2::foundation-model/anthropic.claude-test-v1:0"
PROFILE_ARN = (
    "arn:aws:bedrock:eu-west-2:123456789012:inference-profile/eu.anthropic.claude-test-v1:0"
)


def test_invoke_is_scoped_to_catalog_arns_and_everything_else_denied() -> None:
    policy = bedrock_local_invoke_policy([MODEL_ARN], [PROFILE_ARN])
    statements = {s["Sid"]: s for s in policy["Statement"]}
    invoke = statements["InvokeCatalogModelsOnly"]
    assert invoke["Resource"] == [MODEL_ARN, PROFILE_ARN]
    assert set(invoke["Action"]) == {"bedrock:InvokeModel", "bedrock:CountTokens"}
    assert statements["NothingElse"]["Effect"] == "Deny"
    assert set(statements["NothingElse"]["NotAction"]) == set(BEDROCK_LOCAL_ACTIONS)
    allowed = [s for s in policy["Statement"] if s["Effect"] == "Allow"]
    wildcard = [s["Sid"] for s in allowed if s["Resource"] == "*"]
    assert wildcard == ["PreflightListModels"]
    assert not any(
        a.startswith(("dynamodb:", "kms:", "s3:", "secretsmanager:")) for a in BEDROCK_LOCAL_ACTIONS
    )
    assert "bedrock:InvokeModelWithResponseStream" not in BEDROCK_LOCAL_ACTIONS


@pytest.mark.parametrize(
    ("models", "profiles"),
    [
        ([], []),
        (["*"], []),
        ([MODEL_ARN], ["*"]),
        (["arn:aws:bedrock:eu-west-2::foundation-model/*"], []),
    ],
)
def test_wildcards_and_malformed_arns_are_refused(models: list[str], profiles: list[str]) -> None:
    with pytest.raises(ValueError):
        bedrock_local_invoke_policy(models, profiles)


def _catalog(invoke_id: str) -> ModelCatalog:
    return ModelCatalog.model_validate(
        {
            "catalog_version": "preflight-1",
            "routes": [
                {
                    "model_id": "claude-test",
                    "adapter": "bedrock",
                    "invoke_id": invoke_id,
                    "region": REGION,
                    "input_price_per_mtok_usd": 3.0,
                    "output_price_per_mtok_usd": 15.0,
                    "max_output_tokens_cap": 1024,
                    "context_window_tokens": 200000,
                }
            ],
        }
    )


def _clients() -> dict[str, Any]:
    keys = {
        "region_name": REGION,
        "aws_access_key_id": "ASIAFAKE",
        "aws_secret_access_key": "fake",
        "aws_session_token": "fake",
    }
    return {s: boto3.client(s, **keys) for s in ("sts", "bedrock")}


AVAILABLE = {
    "modelId": "anthropic.claude-test-v1:0",
    "agreementAvailability": {"status": "AVAILABLE"},
    "authorizationStatus": "AUTHORIZED",
    "entitlementAvailability": "AVAILABLE",
    "regionAvailability": "AVAILABLE",
}
DETAILS = {
    "modelDetails": {
        "modelArn": MODEL_ARN,
        "modelId": "anthropic.claude-test-v1:0",
        "modelLifecycle": {"status": "ACTIVE"},
        "inferenceTypesSupported": ["INFERENCE_PROFILE"],
    }
}


async def test_preflight_through_an_inference_profile_is_ready() -> None:
    clients = _clients()
    with Stubber(clients["sts"]) as sts, Stubber(clients["bedrock"]) as bedrock:
        sts.add_response(
            "get_caller_identity",
            {
                "Account": "123456789012",
                "Arn": "arn:aws:sts::123456789012:assumed-role/dev/x",
                "UserId": "x",
            },
        )
        bedrock.add_response(
            "get_inference_profile",
            {
                "inferenceProfileName": "EU Claude",
                "inferenceProfileArn": PROFILE_ARN,
                "inferenceProfileId": "eu.anthropic.claude-test-v1:0",
                "models": [{"modelArn": MODEL_ARN}],
                "status": "ACTIVE",
                "type": "SYSTEM_DEFINED",
            },
            {"inferenceProfileIdentifier": "eu.anthropic.claude-test-v1:0"},
        )
        bedrock.add_response(
            "get_foundation_model", DETAILS, {"modelIdentifier": "anthropic.claude-test-v1:0"}
        )
        bedrock.add_response(
            "get_foundation_model_availability",
            AVAILABLE,
            {"modelId": "anthropic.claude-test-v1:0"},
        )
        report = await run_preflight(
            _catalog("eu.anthropic.claude-test-v1:0"),
            REGION,
            clients.__getitem__,
            lambda: "temporary",
        )
    assert report.ready, report.to_dict()
    assert report.account_id == "123456789012"
    assert report.routes[0].is_inference_profile


async def test_preflight_reports_missing_access_and_on_demand_problems() -> None:
    clients = _clients()
    with Stubber(clients["sts"]) as sts, Stubber(clients["bedrock"]) as bedrock:
        sts.add_response(
            "get_caller_identity", {"Account": "123456789012", "Arn": "a" * 20, "UserId": "x"}
        )
        bedrock.add_response("get_foundation_model", DETAILS)
        bedrock.add_response(
            "get_foundation_model_availability",
            {**AVAILABLE, "authorizationStatus": "NOT_AUTHORIZED"},
        )
        report = await run_preflight(
            _catalog("anthropic.claude-test-v1:0"), REGION, clients.__getitem__, lambda: "temporary"
        )
    assert not report.ready
    assert set(report.routes[0].problems) == {
        "model_access_not_authorized",
        "on_demand_not_supported_use_inference_profile",
    }


@pytest.mark.parametrize("kind", ["long_term", "missing"])
async def test_preflight_refuses_without_temporary_credentials_before_any_call(kind: str) -> None:
    def no_clients(service: str) -> Any:
        raise AssertionError("no client may be created")

    report = await run_preflight(
        _catalog("anthropic.claude-test-v1:0"), REGION, no_clients, lambda: kind
    )
    assert not report.ready and "temporary_credentials_required" in report.problems
    assert ("long_term_aws_keys_refused" in report.problems) is (kind == "long_term")


async def test_preflight_errors_are_codes_only() -> None:
    clients = _clients()
    with Stubber(clients["sts"]) as sts, Stubber(clients["bedrock"]) as bedrock:
        sts.add_response(
            "get_caller_identity", {"Account": "123456789012", "Arn": "a" * 20, "UserId": "x"}
        )
        bedrock.add_client_error("get_foundation_model", "AccessDeniedException", "SECRET-DETAIL")
        bedrock.add_client_error(
            "get_foundation_model_availability", "ThrottlingException", "SECRET"
        )
        report = await run_preflight(
            _catalog("anthropic.claude-test-v1:0"), REGION, clients.__getitem__, lambda: "temporary"
        )
    problems = report.routes[0].problems
    assert "foundation_model_unavailable:AccessDeniedException" in problems
    assert "SECRET" not in str(report.to_dict())
