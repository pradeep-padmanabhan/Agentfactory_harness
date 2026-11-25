"""D16F F7.1: a customer revocation-ledger bucket in the emulated account (moto, or the AWS
Emulator with ``AWS_TEST_BACKEND=emulator``), plus the customer's revocation KMS key (an
emulated KMS ECC P-256 key, as for activation signing). Never contacts AWS."""

import json
from dataclasses import dataclass, field
from typing import Any

from panasa_providers_aws import _sdk
from panasa_providers_aws.revocation_ledger import (
    LedgerLocation,
    LedgerPublisher,
    LedgerReader,
)
from tests.aws_emulator import selected_backend
from tests.conftest import ActivationWorld

OWNER = "000000000000" if selected_backend() == "emulator" else "123456789012"
BUCKET = "customer-trust-ledger"
REVOCATION_KEY = "customer-revocation-2026a"
TENANT = "tenant-a"


def make_ledger_bucket(s3: Any, kms_key_arn: str, *, mode: str = "COMPLIANCE") -> None:
    s3.create_bucket(
        Bucket=BUCKET,
        CreateBucketConfiguration={"LocationConstraint": "eu-west-2"},
        ObjectLockEnabledForBucket=True,
    )
    s3.put_object_lock_configuration(
        Bucket=BUCKET,
        ObjectLockConfiguration={
            "ObjectLockEnabled": "Enabled",
            "Rule": {"DefaultRetention": {"Mode": mode, "Days": 1}},
        },
    )
    s3.put_bucket_encryption(
        Bucket=BUCKET,
        ServerSideEncryptionConfiguration={
            "Rules": [
                {
                    "ApplyServerSideEncryptionByDefault": {
                        "SSEAlgorithm": "aws:kms",
                        "KMSMasterKeyID": kms_key_arn,
                    }
                }
            ]
        },
    )


@dataclass
class LedgerWorld:
    world: ActivationWorld
    s3: Any
    location: LedgerLocation
    revocation_key_arn: str
    sent: list[tuple[str, dict[str, Any]]] = field(default_factory=list)

    def reader(self) -> LedgerReader:
        return LedgerReader(self.s3, self.location)

    def publisher(self) -> LedgerPublisher:
        return LedgerPublisher(self.s3, self.location)

    def anchors_bytes(self, *, separated: bool = True) -> bytes:
        """F71-D2: the revocation key has ``revocation`` usage, every other key
        ``activation`` (``separated=False``: a legacy combined document)."""
        document = self.world.anchor_document()
        if separated:
            for anchor in document["anchors"]:
                anchor["usage"] = (
                    ["revocation"] if anchor["key_id"] == REVOCATION_KEY else ["activation"]
                )
        return json.dumps(document).encode()


async def make_ledger_world(world: ActivationWorld) -> LedgerWorld:
    s3 = _sdk.client("s3", world.settings)
    ledger_key = world.kms.create_key()["KeyMetadata"]["Arn"]  # the bucket's SSE-KMS key
    make_ledger_bucket(s3, ledger_key)
    arn = world.create_key(REVOCATION_KEY)
    await world.trust(REVOCATION_KEY)
    location = LedgerLocation(BUCKET, OWNER, kms_key_arn=ledger_key)
    out = LedgerWorld(world, s3, location, arn)
    s3.meta.events.register(
        "provide-client-params.s3.*",
        lambda params, model, **_: out.sent.append((model.name, dict(params))),
    )
    return out
