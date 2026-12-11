"""Shared fixtures: an in-process emulated customer account (moto) with an activation table,
customer KMS ECDSA P-256 signing keys, a read-only trust-anchor file and the activation
signer / writer / reader wired exactly as in production (never contacts AWS)."""

import json
import os
import stat
import time
from collections.abc import AsyncIterator, Callable, Iterator
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest
from agent_harness.signing import AsymmetricSignatureVerifier, load_trust_anchors
from panasa_runtime_core.config import ActivationRecord, DefinitionArtifact
from panasa_runtime_core.contracts import AuditEvent, utc_now
from panasa_runtime_core.testing.builders import GUARDRAIL_REF, policy, tool_binding
from panasa_runtime_core.testing.builders import make_artifact as core_make_artifact

from panasa_providers_aws import _sdk
from panasa_providers_aws.activation_store import (
    DynamoDbActivationStatus,
    DynamoDbActivationWriter,
)
from panasa_providers_aws.kms_signing import KmsActivationSigner, export_trust_anchor
from panasa_providers_aws.settings import AwsProviderSettings, load_aws_settings
from tests.aws_emulator import emulator_backend, selected_backend

# P2-R1 F01: every allowed binding declares a closed argument schema.
TOOL_SCHEMA = {
    "type": "object",
    "properties": {"q": {}, "n": {}, "amount": {}},
    "additionalProperties": False,
}

REGION = "eu-west-2"
TABLE = "customer-activations"
KEY_1 = "customer-p256-2026a"
KEY_2 = "customer-p256-2026b"


class RecordingAudit:
    def __init__(self) -> None:
        self.events: list[AuditEvent] = []

    async def write(self, event: AuditEvent) -> None:
        self.events.append(event)

    async def write_required(self, event: AuditEvent) -> None:  # P2-R1 D-F02-1
        if all(e.event_id != event.event_id for e in self.events):
            self.events.append(event)


def make_artifact(**overrides: Any) -> DefinitionArtifact:
    capabilities = dict(overrides.pop("capabilities", {}) or {})
    capabilities.setdefault("guardrails", {"policy": GUARDRAIL_REF.model_dump()})
    capabilities.setdefault(
        "tools",
        {
            "bindings": [
                tool_binding("lookup", input_schema=TOOL_SCHEMA),
                tool_binding("wire_transfer", input_schema=TOOL_SCHEMA),
            ],
            "policies": [policy("lookup", "LOW"), policy("wire_transfer", "HIGH")],
        },
    )
    capabilities.setdefault("hitl", {"enabled": True, "timeout_hours": 24})
    return core_make_artifact(capabilities=capabilities, **overrides)


ARTIFACT = make_artifact()


def record_for(
    artifact: DefinitionArtifact = ARTIFACT, *, key_id: str = KEY_1, **overrides: Any
) -> ActivationRecord:
    data: dict[str, Any] = {
        "tenant_id": artifact.tenant_id,
        "agent_id": artifact.agent_id,
        "version": artifact.version,
        "definition_hash": artifact.definition_hash,
        "environment": "production",
        "approved_by_ref": "customer-approval-1",
        "approved_at": utc_now() - timedelta(hours=1),
        "key_id": key_id,
    }
    data.update(overrides)
    return ActivationRecord.model_validate(data)


def create_activation_table(
    client: Any, name: str = TABLE, *, fresh_client: Callable[[], Any] | None = None
) -> None:
    client.create_table(
        TableName=name,
        KeySchema=[
            {"AttributeName": "PK", "KeyType": "HASH"},
            {"AttributeName": "SK", "KeyType": "RANGE"},
        ],
        AttributeDefinitions=[
            {"AttributeName": "PK", "AttributeType": "S"},
            {"AttributeName": "SK", "AttributeType": "S"},
        ],
        BillingMode="PAY_PER_REQUEST",
    )
    # Real DynamoDB (and the AWS Emulator) create tables asynchronously: wait until ACTIVE.
    client.get_waiter("table_exists").wait(
        TableName=name, WaiterConfig={"Delay": 1, "MaxAttempts": 60}
    )
    if fresh_client is not None:
        # AWS Emulator 1.0.382 fidelity quirk: a NEW connection sees a new table only ~3 s after
        # creation (the creating connection sees it at once). Every replica in these tests uses
        # its own client, so wait until a fresh client can see it (instant on moto).
        other = fresh_client()
        for _ in range(100):
            try:
                other.describe_table(TableName=name)
                return
            except Exception:
                time.sleep(0.1)
        raise AssertionError(f"table {name} never became visible to a new client")


def write_read_only(path: Path, document: dict[str, Any]) -> str:
    path.write_text(json.dumps(document), encoding="utf-8")
    os.chmod(path, stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)  # customer-controlled, read-only
    return str(path)


@pytest.fixture
def aws(monkeypatch: pytest.MonkeyPatch) -> Iterator[str | None]:
    """The emulated customer account for one test. Default: in-process moto (no network).
    ``AWS_TEST_BACKEND=emulator``: a fresh, guarded local AWS Emulator (tests/aws_emulator.py);
    yields its loopback endpoint. Optional: nothing else depends on the emulator."""
    if selected_backend() == "emulator":
        with emulator_backend(monkeypatch) as run:
            yield run.endpoint
        return
    from moto import mock_aws

    for name in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"):
        monkeypatch.setenv(name, "testing")
    with mock_aws():
        yield None


class ActivationWorld:
    """One emulated customer account for the activation flow."""

    def __init__(self, settings: AwsProviderSettings, tmp_path: Path) -> None:
        self.settings = settings
        self.tmp_path = tmp_path
        self.dynamodb = _sdk.client("dynamodb", settings)
        self.kms = _sdk.client("kms", settings)
        create_activation_table(
            self.dynamodb, fresh_client=lambda: _sdk.client("dynamodb", settings)
        )
        self.kms_keys: dict[str, str] = {}
        self.anchors: list[dict[str, str]] = []
        self.revoked_key_ids: list[str] = []
        self.audit = RecordingAudit()

    def create_key(self, key_id: str, spec: str = "ECC_NIST_P256") -> str:
        arn = self.kms.create_key(KeySpec=spec, KeyUsage="SIGN_VERIFY")["KeyMetadata"]["Arn"]
        self.kms_keys[key_id] = arn
        return str(arn)

    async def trust(self, key_id: str) -> None:
        self.anchors.append(await export_trust_anchor(self.kms, self.kms_keys[key_id], key_id))

    def anchor_document(self) -> dict[str, Any]:
        document: dict[str, Any] = {"anchors": list(self.anchors)}
        if self.revoked_key_ids:
            document["revoked_key_ids"] = list(self.revoked_key_ids)
        return document

    def anchors_file(self, name: str = "anchors.json") -> str:
        return write_read_only(self.tmp_path / name, self.anchor_document())

    def verifier(self) -> AsymmetricSignatureVerifier:
        return load_trust_anchors(json.dumps(self.anchor_document()).encode())

    def signer(self) -> KmsActivationSigner:
        return KmsActivationSigner(
            self.kms, self.kms_keys, self.audit, principal_id="approval-system"
        )

    def writer(self) -> DynamoDbActivationWriter:
        return DynamoDbActivationWriter(
            self.dynamodb, TABLE, self.verifier(), self.audit, principal_id="approval-system"
        )

    def reader(self) -> DynamoDbActivationStatus:
        """A runtime replica (its own SDK client, its own process-local observations)."""
        return DynamoDbActivationStatus(
            _sdk.client("dynamodb", self.settings), TABLE, self.verifier()
        )

    async def activate(self, record: ActivationRecord | None = None) -> Any:
        signed = await self.signer().sign(record or record_for())
        return signed, await self.writer().activate(signed)


@pytest.fixture
def settings(aws: str | None) -> AwsProviderSettings:
    env = {
        "RUNTIME_ENVIRONMENT": "test",
        "AWS_REGION": REGION,
        "PANASA_AWS_ACTIVATIONS_TABLE": TABLE,
    }
    if aws is not None:  # the emulator: the SAME provider settings, only the endpoint differs
        env["PANASA_AWS_ENDPOINT_URL"] = aws
    return load_aws_settings(env)


@pytest.fixture
async def world(settings: AwsProviderSettings, tmp_path: Path) -> AsyncIterator[ActivationWorld]:
    world = ActivationWorld(settings, tmp_path)
    world.create_key(KEY_1)
    world.create_key(KEY_2)
    await world.trust(KEY_1)
    await world.trust(KEY_2)
    yield world
