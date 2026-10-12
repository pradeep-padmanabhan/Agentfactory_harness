"""OPT-IN verification against a dedicated customer-like AWS TEST account.

Emulation (moto) cannot prove DynamoDB strong consistency, transaction isolation or IAM
enforcement. This suite does, against real resources, and is skipped unless
``PANASA_AWS_LIVE_TESTS=1``. It never runs in ordinary CI and must never point at a
production account. Required environment (test account only)::

    PANASA_AWS_LIVE_TESTS=1
    AWS_REGION=<region>
    PANASA_LIVE_ACTIVATIONS_TABLE=<pre-provisioned table, PK/SK strings>
    PANASA_LIVE_KMS_KEY_ARN=<ECC_NIST_P256 SIGN_VERIFY key>
    PANASA_LIVE_RUNTIME_ROLE_ARN=<role with runtime_reader_policy for tenant-live/agent-live>
    PANASA_LIVE_WRITER_ROLE_ARN=<role with approval_writer_policy>

Credentials come from the caller's environment (an operator of the test account).
"""

import os
import uuid
from datetime import timedelta
from typing import Any

import pytest
from agent_harness.signing import load_trust_anchors
from panasa_runtime_core.config import (
    ActivationRecord,
    ActivationState,
    KnownActivationStatus,
)
from panasa_runtime_core.contracts import utc_now
from panasa_runtime_core.contracts.auth import AgentIdentity

from panasa_providers_aws import _sdk
from panasa_providers_aws.activation_store import (
    DynamoDbActivationStatus,
    DynamoDbActivationWriter,
    partition_key,
)
from panasa_providers_aws.kms_signing import KmsActivationSigner, export_trust_anchor
from panasa_providers_aws.settings import load_aws_settings
from tests.conftest import RecordingAudit

pytestmark = pytest.mark.skipif(
    os.environ.get("PANASA_AWS_LIVE_TESTS") != "1",
    reason="live AWS test-account verification is opt-in (PANASA_AWS_LIVE_TESTS=1)",
)

KEY_ID = "live-p256"


def _required(name: str) -> str:
    value = os.environ.get(name)
    if not value:
        pytest.skip(f"{name} not set")
    return value


def _assumed(service: str, role_arn: str, region: str) -> Any:
    import boto3  # test-only (the live suite runs outside the isolation rule's scope: tests)

    sts = boto3.client("sts", region_name=region)
    creds = sts.assume_role(RoleArn=role_arn, RoleSessionName=f"panasa-live-{uuid.uuid4().hex[:8]}")
    c = creds["Credentials"]
    return boto3.client(
        service,
        region_name=region,
        aws_access_key_id=c["AccessKeyId"],
        aws_secret_access_key=c["SecretAccessKey"],
        aws_session_token=c["SessionToken"],
    )


@pytest.fixture
async def live() -> dict[str, Any]:
    region = _required("AWS_REGION")
    table = _required("PANASA_LIVE_ACTIVATIONS_TABLE")
    key_arn = _required("PANASA_LIVE_KMS_KEY_ARN")
    settings = load_aws_settings({"RUNTIME_ENVIRONMENT": "test", "AWS_REGION": region})
    kms = _sdk.client("kms", settings)
    anchors = {"anchors": [await export_trust_anchor(kms, key_arn, KEY_ID)]}
    verifier = load_trust_anchors(__import__("json").dumps(anchors).encode())
    agent = f"agent-live-{uuid.uuid4().hex[:8]}"  # isolated partition per run
    return {
        "region": region,
        "table": table,
        "settings": settings,
        "verifier": verifier,
        "signer": KmsActivationSigner(
            kms, {KEY_ID: key_arn}, RecordingAudit(), principal_id="live"
        ),
        "identity": AgentIdentity(tenant_id="tenant-live", agent_id=agent),
    }


def _record(identity: AgentIdentity) -> ActivationRecord:
    return ActivationRecord.model_validate(
        {
            "tenant_id": identity.tenant_id,
            "agent_id": identity.agent_id,
            "version": 1,
            "definition_hash": "sha256:" + "1" * 64,
            "environment": "test",
            "approved_by_ref": "live-approval",
            "approved_at": utc_now() - timedelta(minutes=5),
            "key_id": KEY_ID,
        }
    )


async def test_live_revocation_is_immediately_visible_to_every_replica(
    live: dict[str, Any],
) -> None:
    settings, table, verifier = live["settings"], live["table"], live["verifier"]
    writer = DynamoDbActivationWriter(
        _sdk.client("dynamodb", settings), table, verifier, RecordingAudit(), principal_id="live"
    )
    signed = await live["signer"].sign(_record(live["identity"]))
    write = await writer.activate(signed)
    replicas = [
        DynamoDbActivationStatus(_sdk.client("dynamodb", settings), table, verifier)
        for _ in range(3)
    ]
    for replica in replicas:
        status = await replica.status(live["identity"], 1)
        assert isinstance(status, KnownActivationStatus) and status.state is ActivationState.ACTIVE
    await writer.revoke(live["identity"], write.activation_id, reason_code="live_test")
    for replica in replicas:  # strongly consistent: no propagation delay tolerated
        status = await replica.status(live["identity"], 1)
        assert isinstance(status, KnownActivationStatus) and status.state is ActivationState.REVOKED


def test_live_runtime_role_cannot_write_or_read_other_partitions(live: dict[str, Any]) -> None:
    role = _required("PANASA_LIVE_RUNTIME_ROLE_ARN")
    client = _assumed("dynamodb", role, live["region"])
    own = partition_key("tenant-live", "agent-live")
    other = partition_key("tenant-other", "agent-live")
    client.get_item(
        TableName=live["table"],
        Key={"PK": {"S": own}, "SK": {"S": "GENERATION"}},
        ConsistentRead=True,
    )
    for call in (
        lambda: client.get_item(
            TableName=live["table"], Key={"PK": {"S": other}, "SK": {"S": "GENERATION"}}
        ),
        lambda: client.put_item(TableName=live["table"], Item={"PK": {"S": own}, "SK": {"S": "X"}}),
        lambda: client.query(
            TableName=live["table"],
            KeyConditionExpression="PK = :p",
            ExpressionAttributeValues={":p": {"S": own}},
        ),
    ):
        with pytest.raises(Exception) as info:
            call()
        assert _sdk.error_code(info.value) == "AccessDeniedException"


def test_live_writer_role_cannot_sign(live: dict[str, Any]) -> None:
    role = _required("PANASA_LIVE_WRITER_ROLE_ARN")
    kms = _assumed("kms", role, live["region"])
    with pytest.raises(Exception) as info:
        kms.sign(
            KeyId=_required("PANASA_LIVE_KMS_KEY_ARN"),
            Message=b"x",
            MessageType="RAW",
            SigningAlgorithm="ECDSA_SHA_256",
        )
    assert _sdk.error_code(info.value) == "AccessDeniedException"
