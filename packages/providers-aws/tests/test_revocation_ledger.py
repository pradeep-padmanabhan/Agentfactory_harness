"""D16F F7.1 (F71-D1, AR-1124-9): the durable revocation ledger's AWS side against IN-PROCESS
EMULATION (moto) and, with ``AWS_TEST_BACKEND=emulator``, the local AWS Emulator.

Proven here: write-once publication (a conditional-write conflict is typed), the lock,
checksum, SSE-KMS and metadata parameters, ExpectedBucketOwner on every request; a replacing
version and a delete marker are DETECTED from the version listing and such keys are never
fetched; pagination to the end and an incomplete listing refused; checksum and tenant mismatches
refused; reason codes for throttling, denial and unreachable endpoints; preflight; the policy
documents; and the runtime factory (codes only).

NOT proven here (live acceptance, separately gated): IAM/KMS/bucket-policy ENFORCEMENT,
ExpectedBucketOwner enforcement (moto ignores it), Object Lock COMPLIANCE semantics."""

import base64
import hashlib
import json
from collections.abc import AsyncIterator
from typing import Any

import pytest
from agent_harness.composition import ProviderConfigurationError

from panasa_providers_aws import factory
from panasa_providers_aws.revocation_ledger import (
    LedgerConfigurationError,
    LedgerConflictError,
    LedgerListing,
    LedgerLocation,
    LedgerPublisher,
    LedgerReader,
    LedgerUnavailableError,
    iam_policies,
    object_key,
    parse_sequence,
    preflight,
)
from tests.conftest import ActivationWorld
from tests.ledger_world import BUCKET, OWNER, TENANT, LedgerWorld, make_ledger_world

pytestmark = pytest.mark.emulation


def envelope(tenant: str = TENANT, sequence: int = 1, **extra: Any) -> bytes:
    """A structurally valid envelope (the signature is not checked by this module)."""
    payload = json.dumps({"tenant_id": tenant, "sequence": sequence, **extra}).encode()
    return json.dumps(
        {
            "payload_b64": base64.b64encode(payload).decode(),
            "key_id": "k",
            "algorithm": "ECDSA_P256_SHA256",
            "signature_b64": base64.b64encode(b"sig").decode(),
        }
    ).encode()


@pytest.fixture
async def ledger(world: ActivationWorld) -> AsyncIterator[LedgerWorld]:
    yield await make_ledger_world(world)


def test_the_key_rule() -> None:
    assert object_key(TENANT, 7) == "revocations/tenant-a/0000000007.json"
    assert parse_sequence(TENANT, "revocations/tenant-a/0000000007.json") == 7
    for bad in (
        "revocations/tenant-a/7.json",
        "revocations/tenant-b/0000000007.json",
        "revocations/tenant-a/0000000000.json",
        "revocations/tenant-a/x/0000000001.json",
    ):
        assert parse_sequence(TENANT, bad) is None  # fmt: skip
    for bad_sequence in (0, -1, 10**10, True):
        with pytest.raises(LedgerConfigurationError, match="sequence_invalid"):
            object_key(TENANT, bad_sequence)
    with pytest.raises(LedgerConfigurationError, match="tenant_invalid"):
        object_key("../x", 1)


@pytest.mark.parametrize(
    ("kwargs", "reason"),
    [
        ({"owner_account_id": "123"}, "owner"),
        ({"bucket": "Bad_Bucket"}, "bucket_invalid"),
        ({"kms_key_arn": "arn:aws:kms:eu-west-2:999999999999:key/k"}, "kms_key_not_in_owner"),
        ({"lock_mode": "NONE"}, "lock_mode_invalid"),
    ],
)
def test_locations_are_validated(kwargs: dict[str, Any], reason: str) -> None:
    values: dict[str, Any] = {"bucket": BUCKET, "owner_account_id": OWNER, **kwargs}
    with pytest.raises(LedgerConfigurationError, match=reason):
        LedgerLocation(**values)


async def test_publish_writes_once_with_lock_checksum_kms_and_metadata(
    ledger: LedgerWorld,
) -> None:
    body = envelope()
    await ledger.publisher().publish(TENANT, 1, body)
    with pytest.raises(LedgerConflictError):
        await ledger.publisher().publish(TENANT, 1, envelope(extra="other"))
    puts = [p for name, p in ledger.sent if name == "PutObject"]
    assert len(puts) == 2
    put = puts[0]
    assert put["IfNoneMatch"] == "*" and put["ObjectLockMode"] == "COMPLIANCE"
    assert put["ObjectLockRetainUntilDate"] and put["ChecksumAlgorithm"] == "SHA256"
    assert put["ServerSideEncryption"] == "aws:kms"
    assert put["SSEKMSKeyId"] == ledger.location.kms_key_arn
    payload = base64.b64decode(json.loads(body)["payload_b64"])
    assert put["Metadata"] == {
        "panasa-tenant": TENANT,
        "panasa-sequence": "1",
        "panasa-payload-sha256": hashlib.sha256(payload).hexdigest(),
    }
    assert all(p.get("ExpectedBucketOwner") == OWNER for _, p in ledger.sent)

    reader = ledger.reader()
    listing = await reader.read(TENANT)
    assert listing.complete and len(listing.objects) == 1
    obj = listing.objects[0]
    assert (obj.sequence, obj.version_count, obj.delete_marker, obj.body) == (1, 1, False, body)
    gets = [p for name, p in ledger.sent if name == "GetObject"]
    assert gets and all(p["VersionId"] == obj.version_id for p in gets)
    assert all(p["ChecksumMode"] == "ENABLED" for p in gets)
    assert all(p.get("ExpectedBucketOwner") == OWNER for _, p in ledger.sent)


async def test_the_payload_must_match_the_key(ledger: LedgerWorld) -> None:
    for body in (envelope(sequence=2), envelope(tenant="tenant-b"), b"{}", b"not json"):
        with pytest.raises(LedgerConfigurationError):
            await ledger.publisher().publish(TENANT, 1, body)
    assert not [n for n, _ in ledger.sent if n == "PutObject"]


async def test_a_second_version_under_an_existing_key_is_detected_and_not_fetched(
    ledger: LedgerWorld,
) -> None:
    await ledger.publisher().publish(TENANT, 1, envelope())
    ledger.s3.put_object(  # simulate a logical replacement (no If-None-Match)
        Bucket=BUCKET, Key=object_key(TENANT, 1), Body=envelope(extra="forged")
    )
    listing = await ledger.reader().read(TENANT)
    (obj,) = listing.objects
    assert obj.version_count == 2 and obj.version_id is None and obj.body is None


async def test_a_delete_marker_is_detected(ledger: LedgerWorld) -> None:
    await ledger.publisher().publish(TENANT, 1, envelope())
    await ledger.publisher().publish(TENANT, 2, envelope(sequence=2))
    ledger.s3.delete_object(Bucket=BUCKET, Key=object_key(TENANT, 2))  # marker, version kept
    reader = ledger.reader()
    listing = await reader.read(TENANT)
    two = next(o for o in listing.objects if o.sequence == 2)
    assert two.delete_marker and two.version_count == 1 and two.body is None
    assert await reader.fetch(TENANT, [two.key]) == {}


async def test_listing_follows_pagination_to_the_end(ledger: LedgerWorld) -> None:
    for sequence in range(1, 6):
        await ledger.publisher().publish(TENANT, sequence, envelope(sequence=sequence))
    ledger.s3.meta.events.register(
        "provide-client-params.s3.ListObjectVersions",
        lambda params, **_: params.update(MaxKeys=2),
    )
    listing = await ledger.reader().read(TENANT)
    assert [o.sequence for o in listing.objects] == [1, 2, 3, 4, 5]
    assert all(o.body for o in listing.objects)
    assert len([n for n, _ in ledger.sent if n == "ListObjectVersions"]) >= 3


async def test_other_tenants_and_unexpected_keys(ledger: LedgerWorld) -> None:
    await ledger.publisher().publish("tenant-b", 1, envelope(tenant="tenant-b"))
    ledger.s3.put_object(Bucket=BUCKET, Key="revocations/tenant-a/notes.txt", Body=b"x")
    reader = ledger.reader()
    listing = await reader.list(TENANT)
    assert [(o.key, o.sequence) for o in listing.objects] == [
        ("revocations/tenant-a/notes.txt", None)
    ]
    with pytest.raises(LedgerUnavailableError) as refused:
        await reader.fetch(TENANT, [object_key("tenant-b", 1)])
    assert refused.value.reason == "tenant"


async def test_tenant_metadata_mismatch_is_refused(ledger: LedgerWorld) -> None:
    body = envelope()
    digest = base64.b64encode(hashlib.sha256(body).digest()).decode()
    ledger.s3.put_object(
        Bucket=BUCKET,
        Key=object_key(TENANT, 1),
        Body=body,
        ChecksumAlgorithm="SHA256",
        ChecksumSHA256=digest,
        Metadata={"panasa-tenant": "tenant-b", "panasa-sequence": "1"},
    )
    with pytest.raises(LedgerUnavailableError) as refused:
        await ledger.reader().read(TENANT)
    assert refused.value.reason == "tenant"


class _Wrapped:
    """The real client with one operation's response altered (fault injection)."""

    def __init__(self, inner: Any, **overrides: Any) -> None:
        self._inner, self._overrides = inner, overrides

    def __getattr__(self, name: str) -> Any:
        if name in self._overrides:
            return self._overrides[name]
        return getattr(self._inner, name)


async def test_checksum_mismatch_is_refused(ledger: LedgerWorld) -> None:
    await ledger.publisher().publish(TENANT, 1, envelope())

    def tampered(**kwargs: Any) -> Any:
        response = ledger.s3.get_object(**kwargs)
        response["ChecksumSHA256"] = base64.b64encode(b"\0" * 32).decode()
        return response

    reader = LedgerReader(_Wrapped(ledger.s3, get_object=tampered), ledger.location)
    with pytest.raises(LedgerUnavailableError) as refused:
        await reader.read(TENANT)
    assert refused.value.reason == "checksum"


class _ClientError(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.response = {"Error": {"Code": code}}


def _location() -> LedgerLocation:
    return LedgerLocation(BUCKET, OWNER, kms_key_arn=f"arn:aws:kms:eu-west-2:{OWNER}:key/k")


class _Fake:
    def __init__(self, pages: list[Any] | None = None, error: Exception | None = None) -> None:
        self.pages, self.error, self.calls = list(pages or []), error, []

    def list_object_versions(self, **kwargs: Any) -> Any:
        self.calls.append(kwargs)
        if self.error is not None:
            raise self.error
        return self.pages.pop(0)

    def put_object(self, **kwargs: Any) -> Any:
        raise self.error or AssertionError

    def get_object_lock_configuration(self, **kwargs: Any) -> Any:
        return {
            "ObjectLockConfiguration": {
                "ObjectLockEnabled": "Enabled",
                "Rule": {"DefaultRetention": {"Mode": "COMPLIANCE", "Days": 1}},
            }
        }

    def get_bucket_versioning(self, **kwargs: Any) -> Any:
        return {"Status": "Enabled"}

    def get_bucket_encryption(self, **kwargs: Any) -> Any:
        key = _location().kms_key_arn
        rule = {"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms",
                                                        "KMSMasterKeyID": key}}  # fmt: skip
        return {"ServerSideEncryptionConfiguration": {"Rules": [rule]}}


@pytest.mark.parametrize(
    "pages",
    [
        [{"IsTruncated": True, "Versions": []}],  # truncated, no continuation point
        [{"IsTruncated": True, "NextVersionIdMarker": "v", "Versions": []}],
    ],
)
def test_an_incomplete_listing_is_refused(pages: list[Any]) -> None:
    with pytest.raises(LedgerUnavailableError) as refused:
        LedgerReader(_Fake(pages), _location()).list_sync(TENANT)
    assert refused.value.reason == "incomplete"


def test_pagination_passes_both_markers() -> None:
    fake = _Fake(
        [
            {"IsTruncated": True, "NextKeyMarker": "k", "NextVersionIdMarker": "v",
             "Versions": [{"Key": object_key(TENANT, 1), "VersionId": "a"}]},
            {"IsTruncated": False, "Versions": [{"Key": object_key(TENANT, 2), "VersionId": "b"}]},
        ]
    )  # fmt: skip
    listing = LedgerReader(fake, _location()).list_sync(TENANT)
    assert isinstance(listing, LedgerListing) and [o.sequence for o in listing.objects] == [1, 2]
    assert fake.calls[1]["KeyMarker"] == "k" and fake.calls[1]["VersionIdMarker"] == "v"


def test_a_listing_outside_the_prefix_is_refused() -> None:
    fake = _Fake([{"IsTruncated": False, "Versions": [{"Key": "revocations/tenant-b/x"}]}])
    with pytest.raises(LedgerUnavailableError, match="tenant"):
        LedgerReader(fake, _location()).list_sync(TENANT)


@pytest.mark.parametrize(
    ("error", "reason"),
    [
        (_ClientError("SlowDown"), "throttled"),
        (_ClientError("ThrottlingException"), "throttled"),
        (_ClientError("AccessDenied"), "denied"),
        (ConnectionError("down"), "unreachable"),
        (_ClientError("InternalError"), "unreachable"),
    ],
)
def test_read_and_write_failures_are_reason_codes(error: Exception, reason: str) -> None:
    with pytest.raises(LedgerUnavailableError) as refused:
        LedgerReader(_Fake(error=error), _location()).list_sync(TENANT)
    assert refused.value.reason == reason
    with pytest.raises(LedgerUnavailableError) as failed:
        LedgerPublisher(_Fake(error=error), _location()).publish_sync(TENANT, 1, envelope())
    assert failed.value.reason == reason


async def test_preflight(ledger: LedgerWorld) -> None:
    preflight(ledger.s3, ledger.location)
    governance = LedgerLocation(
        BUCKET, OWNER, kms_key_arn=ledger.location.kms_key_arn, lock_mode="GOVERNANCE"
    )
    with pytest.raises(LedgerConfigurationError, match="default_retention_mode_mismatch"):
        preflight(ledger.s3, governance)
    other_key = LedgerLocation(BUCKET, OWNER, kms_key_arn=f"arn:aws:kms:eu-west-2:{OWNER}:key/x")
    with pytest.raises(LedgerConfigurationError, match="encryption_not_customer_kms"):
        preflight(ledger.s3, other_key)
    with pytest.raises(LedgerConfigurationError, match="kms_key_required"):
        preflight(ledger.s3, LedgerLocation(BUCKET, OWNER))
    with pytest.raises(LedgerConfigurationError, match="kms_key_required"):
        LedgerPublisher(ledger.s3, LedgerLocation(BUCKET, OWNER))


async def test_preflight_refuses_a_bucket_without_object_lock(ledger: LedgerWorld) -> None:
    ledger.s3.create_bucket(
        Bucket="plain-bucket", CreateBucketConfiguration={"LocationConstraint": "eu-west-2"}
    )
    plain = LedgerLocation("plain-bucket", OWNER, kms_key_arn=ledger.location.kms_key_arn)
    with pytest.raises(LedgerConfigurationError, match="object_lock_disabled"):
        preflight(ledger.s3, plain)
    with pytest.raises(LedgerConfigurationError):
        await LedgerPublisher(ledger.s3, plain).publish(TENANT, 1, envelope())


def test_policy_documents_are_least_privilege() -> None:
    location = _location()
    publisher = "arn:aws:iam::111111111111:role/customer-trust-publisher"
    docs = iam_policies(location, publisher, ["tenant-a", "tenant-b"])
    allowed = [s for s in docs["publisher"]["Statement"] if s["Effect"] == "Allow"]
    actions = {a for s in allowed for a in ([s["Action"]] if isinstance(s["Action"], str)
                                            else s["Action"])}  # fmt: skip
    assert "s3:DeleteObject" not in actions and "s3:BypassGovernanceRetention" not in actions
    write = next(s for s in allowed if s["Sid"] == "WriteOnceLedgerEntries")
    assert write["Resource"] == f"arn:aws:s3:::{BUCKET}/revocations/*"
    runtime_a = docs["runtime"]["tenant-a"]["Statement"]
    listing = next(s for s in runtime_a if s["Sid"] == "ListOwnTenantLedger")
    assert listing["Condition"]["StringLike"]["s3:prefix"] == [
        "revocations/tenant-a/",
        "revocations/tenant-a/*",
    ]
    read = next(s for s in runtime_a if s["Sid"] == "ReadOwnTenantLedger")
    assert read["Resource"] == f"arn:aws:s3:::{BUCKET}/revocations/tenant-a/*"
    deny = next(s for s in runtime_a if s["Effect"] == "Deny")
    assert "s3:PutObject" in deny["Action"] and "s3:DeleteObject" in deny["Action"]
    sids = {s["Sid"] for s in docs["bucket"]["Statement"]}
    assert {"OnlyThePublisherWrites", "RequireWriteOnce", "CustomerKeyOnly", "TlsOnly"} <= sids


# --- the runtime factory (F71-D1b: the ledger is the ONLY revocation source) ---------------


def _env(world: ActivationWorld, **extra: str) -> dict[str, str]:
    env = {"RUNTIME_ENVIRONMENT": "test", "AWS_REGION": "eu-west-2"}
    if world.settings.endpoint_url:
        env["PANASA_AWS_ENDPOINT_URL"] = world.settings.endpoint_url
    env.update(extra)
    return env


async def test_the_factory_builds_a_reader_of_the_customer_ledger(ledger: LedgerWorld) -> None:
    await ledger.publisher().publish(TENANT, 1, envelope())
    source = factory.revocation_ledger_source(
        _env(
            ledger.world,
            PANASA_TRUST_LEDGER_BUCKET=BUCKET,
            PANASA_TRUST_LEDGER_BUCKET_OWNER=OWNER,
        )
    )
    assert isinstance(source, LedgerReader) and source.location.owner_account_id == OWNER
    listing = await source.list(TENANT)
    assert await source.fetch(TENANT, [o.key for o in listing.objects]) == {
        object_key(TENANT, 1): envelope()
    }


@pytest.mark.parametrize(
    ("extra", "codes"),
    [
        ({}, ["missing:PANASA_TRUST_LEDGER_BUCKET", "missing:PANASA_TRUST_LEDGER_BUCKET_OWNER"]),
        (
            {"PANASA_TRUST_LEDGER_BUCKET": BUCKET, "PANASA_TRUST_LEDGER_BUCKET_OWNER": "12"},
            ["invalid:PANASA_TRUST_LEDGER_BUCKET_OWNER"],
        ),
        (
            {"PANASA_TRUST_LEDGER_BUCKET": "Bad_Bucket", "PANASA_TRUST_LEDGER_BUCKET_OWNER": OWNER},
            ["invalid:PANASA_TRUST_LEDGER_BUCKET"],
        ),
    ],
)
def test_the_factory_refuses_with_codes(extra: dict[str, str], codes: list[str]) -> None:
    env = {"RUNTIME_ENVIRONMENT": "test", "AWS_REGION": "eu-west-2", **extra}
    with pytest.raises(ProviderConfigurationError) as refused:
        factory.revocation_ledger_source(env)
    assert list(refused.value.reasons) == codes


def test_the_factory_refuses_an_endpoint_override_in_production() -> None:
    env = {
        "RUNTIME_ENVIRONMENT": "production",
        "AWS_REGION": "eu-west-2",
        "PANASA_AWS_ENDPOINT_URL": "https://127.0.0.1:1",
        "PANASA_TRUST_LEDGER_BUCKET": BUCKET,
        "PANASA_TRUST_LEDGER_BUCKET_OWNER": OWNER,
    }
    with pytest.raises(ProviderConfigurationError):
        factory.revocation_ledger_source(env)


def test_the_secret_channel_is_retired() -> None:
    for name in ("SecretRevocationSource", "revocation_source", "ENV_REVOCATIONS_ARN"):
        assert not hasattr(factory, name)
