"""D16F-F2-R3: the S3 artifact store against IN-PROCESS EMULATION (moto) and, with
``AWS_TEST_BACKEND=emulator``, the local AWS Emulator. Never contacts AWS.

Proven here: tenant-prefixed content addresses (pinned to Runtime Core's key rule); write-once
publishing with GOVERNANCE Object Lock, a checksum and the tenant's own KMS key; idempotent
republishing and refused conflicts; every read re-verified (checksum, tenant, key, lock) and
failing closed; a store never touches another tenant's prefix; preflight refuses unsafe
buckets; least-privilege policy documents; and end to end, published bytes verify only against
the exact pin.

NOT proven here (real-AWS validation, separately gated): IAM and KMS policy ENFORCEMENT,
``ExpectedBucketOwner`` enforcement (moto ignores it; that it is SENT is asserted), Object
Lock compliance semantics, VPC endpoints."""

import base64
import json
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import timedelta
from typing import Any

import pytest
from panasa_runtime_core.config import DefinitionPin
from panasa_runtime_core.config import artifact_store as core_store

from panasa_providers_aws import _sdk
from panasa_providers_aws.artifact_store import (
    LOCK_MODE,
    ArtifactConflictError,
    ArtifactLocation,
    ArtifactNotFoundError,
    ArtifactStoreError,
    S3ArtifactStore,
    encryption_context,
    iam_policies,
    object_key,
)
from tests.aws_emulator import selected_backend
from tests.conftest import make_artifact

pytestmark = pytest.mark.emulation

OWNER = "000000000000" if selected_backend() == "emulator" else "123456789012"
BUCKET = "panasa-nonprod-artifacts"
A, B = "tenant-a", "tenant-b"


@dataclass
class World:
    s3: Any
    keys: dict[str, str]
    sent: list[tuple[str, dict[str, Any]]]

    def store(self, tenant: str, **overrides: Any) -> S3ArtifactStore:
        location = ArtifactLocation(BUCKET, OWNER, tenant, self.keys[tenant], **overrides)
        return S3ArtifactStore(self.s3, location)


def make_bucket(s3: Any, *, lock: bool = True, mode: str = LOCK_MODE) -> None:
    s3.create_bucket(
        Bucket=BUCKET,
        CreateBucketConfiguration={"LocationConstraint": "eu-west-2"},
        ObjectLockEnabledForBucket=lock,
    )
    if lock:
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
            "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms"}}]
        },
    )


@pytest.fixture
def world(settings: Any) -> Iterator[World]:
    s3 = _sdk.client("s3", settings)
    kms = _sdk.client("kms", settings)
    keys = {t: kms.create_key()["KeyMetadata"]["Arn"] for t in (A, B)}  # one key per tenant
    make_bucket(s3)
    sent: list[tuple[str, dict[str, Any]]] = []
    s3.meta.events.register(
        "provide-client-params.s3.*",
        lambda params, model, **_: sent.append((model.name, dict(params))),
    )
    yield World(s3, keys, sent)


def _artifact(tenant: str = A) -> tuple[bytes, str, DefinitionPin]:
    artifact = make_artifact(tenant_id=tenant)
    pin = DefinitionPin(
        tenant_id=artifact.tenant_id,
        agent_id=artifact.agent_id,
        version=artifact.version,
        definition_hash=artifact.definition_hash,
    )
    return artifact.model_dump_json().encode(), core_store.digest_of(artifact.definition_hash), pin


def test_the_key_rule_matches_runtime_core() -> None:
    digest = "a" * 64
    for kind in ("artifacts", "catalogs"):
        assert object_key(A, kind, digest) == core_store.object_key(A, kind, digest)
    for bad in ("", "..", "a/b"):
        with pytest.raises(ArtifactStoreError, match="tenant_invalid"):
            object_key(bad, "artifacts", digest)


def test_locations_are_validated() -> None:
    key = f"arn:aws:kms:eu-west-2:{OWNER}:key/k"
    for kwargs, reason in (
        ({"owner_account_id": "123"}, "account_id_invalid"),
        ({"tenant_id": "../x"}, "tenant_invalid"),
        ({"kms_key_arn": "arn:aws:kms:eu-west-2:999999999999:key/k"}, "kms_key_not_in_owner"),
        ({"retention": timedelta(hours=1)}, "retention_out_of_range"),
        ({"retention": timedelta(days=4000)}, "retention_out_of_range"),
    ):
        values: dict[str, Any] = {
            "bucket": BUCKET,
            "owner_account_id": OWNER,
            "tenant_id": A,
            "kms_key_arn": key,
            **kwargs,
        }
        with pytest.raises(ArtifactStoreError, match=reason):
            ArtifactLocation(**values)


async def test_publish_and_retrieve_verify_end_to_end_against_the_exact_pin(world: World) -> None:
    raw, digest, pin = _artifact()
    publisher, runtime = world.store(A), world.store(A)  # separate principals in AWS
    key = await publisher.put(A, "artifacts", digest, raw)
    assert key == f"tenants/{A}/artifacts/sha256-{digest}.json"
    fetched = await runtime.get(A, "artifacts", digest)
    assert core_store.verify_published(fetched, pin).definition_hash == pin.definition_hash
    store_calls = list(world.sent)  # every request the store made
    head = world.s3.head_object(Bucket=BUCKET, Key=key)
    assert head["ObjectLockMode"] == LOCK_MODE and head["ObjectLockRetainUntilDate"]
    assert head["ServerSideEncryption"] == "aws:kms" and head["SSEKMSKeyId"] == world.keys[A]
    puts = [p for name, p in world.sent if name == "PutObject"]
    assert puts and all(p["IfNoneMatch"] == "*" for p in puts)
    context = json.loads(base64.b64decode(puts[0]["SSEKMSEncryptionContext"]))
    assert context == encryption_context(A)
    assert store_calls and all(p.get("ExpectedBucketOwner") == OWNER for _, p in store_calls)


async def test_republishing_is_idempotent_and_conflicts_are_refused(world: World) -> None:
    raw, digest, _ = _artifact()
    store = world.store(A)
    key = await store.put(A, "artifacts", digest, raw)
    assert await store.put(A, "artifacts", digest, raw) == key
    reordered = json.dumps(dict(reversed(list(json.loads(raw).items())))).encode()
    assert await store.put(A, "artifacts", digest, reordered) == key  # same JSON value
    changed = json.loads(raw)
    changed["created_at"] = "2030-01-01T00:00:00Z"
    with pytest.raises(ArtifactConflictError):
        await store.put(A, "artifacts", digest, json.dumps(changed).encode())
    assert await store.get(A, "artifacts", digest) == raw  # never replaced


async def test_catalogs_are_addressed_by_their_bytes(world: World) -> None:
    raw = json.dumps({"routes": []}).encode()
    digest = core_store.bytes_digest(raw)
    store = world.store(A)
    await store.put(A, "catalogs", digest, raw)
    assert await store.get(A, "catalogs", digest) == raw
    with pytest.raises(ArtifactStoreError, match="catalog_hash_mismatch"):
        await store.put(A, "catalogs", "0" * 64, raw)


async def test_a_store_never_reaches_another_tenants_prefix(world: World) -> None:
    raw, digest, _ = _artifact(B)
    await world.store(B).put(B, "artifacts", digest, raw)
    store_a = world.store(A)
    before = len(world.sent)
    for call in (store_a.get(B, "artifacts", digest), store_a.put(B, "artifacts", digest, raw)):
        with pytest.raises(ArtifactStoreError, match="tenant_mismatch"):
            await call
    assert len(world.sent) == before  # refused before any request
    with pytest.raises(ArtifactNotFoundError):  # A's prefix never holds B's artifact
        await store_a.get(A, "artifacts", digest)


async def test_reads_fail_closed_on_anything_unverified(world: World) -> None:
    raw, digest, _ = _artifact()
    key = object_key(A, "artifacts", digest)
    store = world.store(A)
    cases = {
        # written outside the publisher: no lock, no metadata
        "artifact_checksum_mismatch": {},
        # claims another tenant
        "artifact_tenant_mismatch": {
            "Metadata": {"panasa-tenant": B, "panasa-sha256": core_store.bytes_digest(raw)},
            "ChecksumAlgorithm": "SHA256",
        },
        # encrypted with another tenant's key
        "artifact_not_tenant_kms": {
            "Metadata": {"panasa-tenant": A, "panasa-sha256": core_store.bytes_digest(raw)},
            "ChecksumAlgorithm": "SHA256",
            "ServerSideEncryption": "aws:kms",
            "SSEKMSKeyId": world.keys[B],
        },
    }
    for reason, extra in cases.items():
        world.s3.put_object(Bucket=BUCKET, Key=key, Body=raw, **extra)
        with pytest.raises(ArtifactStoreError, match=reason):
            await store.get(A, "artifacts", digest)


async def test_preflight_refuses_unsafe_buckets(settings: Any) -> None:
    s3 = _sdk.client("s3", settings)
    key = _sdk.client("kms", settings).create_key()["KeyMetadata"]["Arn"]
    make_bucket(s3, mode="COMPLIANCE")  # compliance needs a separate decision (D-R3-4)
    store = S3ArtifactStore(s3, ArtifactLocation(BUCKET, OWNER, A, key))
    raw, digest, _ = _artifact()
    with pytest.raises(ArtifactStoreError, match="default_retention_not_governance"):
        await store.put(A, "artifacts", digest, raw)


def test_policies_are_least_privilege_for_one_tenant() -> None:
    key = f"arn:aws:kms:eu-west-2:{OWNER}:key/tenant-a"
    policies = iam_policies(ArtifactLocation(BUCKET, OWNER, A, key))
    prefix = f"arn:aws:s3:::{BUCKET}/tenants/{A}/*"

    def allowed(role: str) -> list[dict[str, Any]]:
        return [s for s in policies[role]["Statement"] if s["Effect"] == "Allow"]

    def denied(role: str) -> set[str]:
        return {
            a for s in policies[role]["Statement"] if s["Effect"] == "Deny" for a in s["Action"]
        }

    runtime_actions = {
        a
        for s in allowed("runtime")
        for a in [s["Action"]]
        for a in (a if isinstance(a, list) else [a])
    }
    bucket_reads = {
        "s3:GetBucketObjectLockConfiguration",
        "s3:GetBucketVersioning",
        "s3:GetEncryptionConfiguration",
    }
    assert runtime_actions == {"s3:GetObject", "s3:GetObjectVersion", "kms:Decrypt"} | bucket_reads
    assert {"s3:PutObject", "s3:ListBucket", "s3:DeleteObjectVersion"} <= denied("runtime")
    for role in ("publisher", "runtime"):
        s3_statements = [s for s in allowed(role) if s["Sid"].endswith("Artifacts")]
        assert all(s["Resource"] == prefix for s in s3_statements)  # one tenant prefix only
        kms = [s for s in allowed(role) if "KMS" in s["Sid"].upper() or "Key" in s["Sid"]]
        assert all(s["Resource"] == key for s in kms)
        assert all(
            s["Condition"]["StringEquals"] == {"kms:EncryptionContext:panasa-tenant": A}
            for s in kms
        )
        assert {"s3:BypassGovernanceRetention", "s3:DeleteObjectVersion"} <= denied(role)
    for role in ("publisher", "runtime"):  # preflight's reads: this bucket only, read-only
        settings = [s for s in allowed(role) if s["Sid"] == "ReadBucketSafetySettings"]
        assert len(settings) == 1 and settings[0]["Resource"] == f"arn:aws:s3:::{BUCKET}"
        assert set(settings[0]["Action"]) == bucket_reads
    # an upload-only condition key never guards a GET (it would never match on real S3)
    for statement in allowed("publisher"):
        if "s3:x-amz-server-side-encryption" in statement.get("Condition", {}).get(
            "StringEquals", {}
        ):
            assert set(statement["Action"]) == {"s3:PutObject", "s3:PutObjectRetention"}
    publisher = allowed("publisher")[0]
    assert (
        publisher["Condition"]["StringEquals"]["s3:x-amz-server-side-encryption-aws-kms-key-id"]
        == key
    )


@pytest.mark.skipif(
    selected_backend() == "emulator",
    reason="the platform client has no endpoint override by design (task role only)",
)
async def test_the_platform_store_the_factory_uses_publishes_with_the_task_role(
    world: World,
) -> None:
    """D16F-R3-R1 (AR-1123-1): ``platform_store`` is the ONE entry point the Factory's
    publisher module may use: a task-role S3 client bound to one tenant's location."""
    from panasa_providers_aws import _sdk as sdk
    from panasa_providers_aws.artifact_store import platform_store

    assert "s3" in sdk.PLATFORM_SERVICES
    with pytest.raises(PermissionError):
        sdk.platform_client("dynamodb", "eu-west-2")  # still an explicit allow-list
    store = platform_store(ArtifactLocation(BUCKET, OWNER, A, world.keys[A]), "eu-west-2")
    raw, digest, pin = _artifact()
    await store.put(A, "artifacts", digest, raw)
    fetched = await world.store(A).get(A, "artifacts", digest)
    assert core_store.verify_published(fetched, pin).definition_hash == pin.definition_hash
    with pytest.raises(ArtifactStoreError, match="tenant_mismatch"):
        await store.put(B, "artifacts", digest, raw)


# --- D16F F5 (AR-1123-7): the tenant runtime's read-only store -----------------------------


async def test_the_runtime_store_reads_verified_bytes_and_cannot_publish(
    world: World, settings: Any
) -> None:
    from panasa_providers_aws.artifact_store import ReadOnlyArtifactStore, runtime_store

    raw, digest, _ = _artifact()
    world.store(A).put_sync(A, "artifacts", digest, raw)
    location = ArtifactLocation(BUCKET, OWNER, A, world.keys[A])
    reader = runtime_store(location, settings)
    assert isinstance(reader, ReadOnlyArtifactStore)
    assert not hasattr(reader, "put") and not hasattr(reader, "put_sync")
    reader.preflight()
    assert await reader.get(A, "artifacts", digest) == raw
    with pytest.raises(ArtifactStoreError, match="tenant_mismatch"):
        await reader.get(B, "artifacts", digest)  # never another tenant's prefix


def test_the_runtime_store_refuses_an_endpoint_override_in_production() -> None:
    from panasa_runtime_core.registry import RuntimeEnvironment

    from panasa_providers_aws.artifact_store import runtime_store
    from panasa_providers_aws.settings import AwsProviderSettings

    production = AwsProviderSettings(
        environment=RuntimeEnvironment.PRODUCTION,
        region="eu-west-2",
        tables={},
        run_payload_bucket=None,
        alerts_topic_arn=None,
        invalidation_topic_arn=None,
        rate_limit_redis_url=None,
        trust_anchors_file=None,
        endpoint_url="http://127.0.0.1:4566",
        subject_key_rotation_max_days=90,
        orphan_min_age_seconds=3600,
        orphan_sweep_interval_hours=24,
    )
    location = ArtifactLocation(BUCKET, OWNER, A, f"arn:aws:kms:eu-west-2:{OWNER}:key/k")
    with pytest.raises(ArtifactStoreError, match="endpoint_override_forbidden_in_production"):
        runtime_store(location, production)
