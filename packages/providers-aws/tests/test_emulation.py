"""Local provider-test infrastructure: in-process AWS emulation (moto). Proves the SDK seam
works offline; no real adapter is exercised (Phase 4A.5) and AWS is never contacted."""

from collections.abc import Iterator

import pytest

from panasa_providers_aws import _sdk
from panasa_providers_aws.settings import load_aws_settings

pytestmark = pytest.mark.emulation


@pytest.fixture
def emulated(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    from moto import mock_aws

    for name, value in {
        "AWS_ACCESS_KEY_ID": "testing",
        "AWS_SECRET_ACCESS_KEY": "testing",
        "AWS_SESSION_TOKEN": "testing",
    }.items():
        monkeypatch.setenv(name, value)
    with mock_aws():
        yield


async def test_conditional_write_semantics_are_available_in_emulation(emulated: None) -> None:
    settings = load_aws_settings({"RUNTIME_ENVIRONMENT": "test", "AWS_REGION": "eu-west-2"})
    dynamodb = _sdk.client("dynamodb", settings)
    await _sdk.call(
        dynamodb.create_table,
        TableName="emulated-run-state",
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
        BillingMode="PAY_PER_REQUEST",
    )
    put = {
        "TableName": "emulated-run-state",
        "Item": {"pk": {"S": "tenant-a#agent-a#run-1"}},
        "ConditionExpression": "attribute_not_exists(pk)",
    }
    await _sdk.call(dynamodb.put_item, **put)
    with pytest.raises(dynamodb.exceptions.ConditionalCheckFailedException):
        await _sdk.call(dynamodb.put_item, **put)  # compare-and-set style refusal


def test_endpoint_override_reaches_the_client() -> None:
    settings = load_aws_settings(
        {
            "RUNTIME_ENVIRONMENT": "development",
            "AWS_REGION": "eu-west-2",
            "PANASA_AWS_ENDPOINT_URL": "http://localhost:4566",
        }
    )
    client = _sdk.client("dynamodb", settings)
    assert client.meta.endpoint_url == "http://localhost:4566"
    assert client.meta.region_name == "eu-west-2"
