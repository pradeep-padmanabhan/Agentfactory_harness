"""D16F F5 (AR-1123-6/7): the whole publish-to-execution sequence of the shared tenant runtime,
LOCALLY, on a REAL disposable PostgreSQL database (gated migration 0027 activated) and an
EMULATED AWS account: in-process moto by default, the local AWS Emulator with
``AWS_TEST_BACKEND=emulator`` (deploy/local/aws-emulator; one fresh container per test).

    publisher writes the artifact (S3, write-once, GOVERNANCE lock, the tenant's own KMS key)
      -> the desired version is recorded in PostgreSQL (the Factory's login)
      -> the tenant runtime pulls it READ-ONLY and verifies it (tenant, agent, version, hash)
      -> the Harness verifies the CUSTOMER-SIGNED activation (KMS ECDSA P-256, public anchors)
      -> the agent serves

Negative cases (each fails closed with a reason code, without touching other agents):
cross-tenant artifacts, tampered bytes, a revoked activation, a wrong or unusable tenant key,
stale or unsatisfiable desired-version records, and a record "signed" by anyone other than
the customer (e.g. the Factory).

The publisher here calls the same ``S3ArtifactStore.put`` the Factory's ``artifact_publisher``
calls (that module, its settings and its boundary are tested in control-plane); the Factory
process itself is not started.

NOT proven (separately gated real-AWS validation): IAM and KMS key-policy ENFORCEMENT
(neither moto nor the emulator enforces them; these tests prove the runtime's own
fail-closed behaviour), Object Lock compliance semantics, VPC endpoints, customer VPC
isolation."""

import base64
import hashlib
import importlib.util
import json
import os
import stat
import sys
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from agent_harness.errors import HarnessStartupError
from agent_harness.signing import load_trust_anchors
from panasa_providers_aws import _sdk
from panasa_providers_aws.activation_store import DynamoDbActivationWriter
from panasa_providers_aws.artifact_store import (
    ArtifactLocation,
    S3ArtifactStore,
)
from panasa_providers_aws.kms_signing import (
    KmsActivationSigner,
    export_trust_anchor,
)
from panasa_providers_aws.settings import load_aws_settings
from panasa_providers_local.auth_context import local_token
from panasa_providers_local.runner import example_catalog, example_definition
from panasa_providers_postgres.pools import StaticTenantPools
from panasa_providers_postgres.publications import PgPublicationStore, StalePublicationError
from panasa_runtime_core.config import ActivationRecord, DefinitionArtifact
from panasa_runtime_core.config.artifact_store import bytes_digest, digest_of
from panasa_runtime_core.contracts import AuditEvent, utc_now
from panasa_runtime_core.contracts.auth import AgentIdentity

from panasa_runtime_api.tenant_host import (
    ENV_DELIVERY,
    ENV_RECONCILE_SECONDS,
    TenantHostApp,
    TenantRuntimeHost,
)
from tests.asgi import call
from tests.cluster import TENANT
from tests.pg_support import PgWorld
from tests.test_tenant_host import CHAT, _env

GATE = frozenset({"agent_publications"})
REGION = "eu-west-2"
BUCKET = "panasa-nonprod-artifacts"
TABLE = "customer-activations"
CUSTOMER_KEY = "customer-p256-2026a"
REVOCATION_KEY = "customer-rev-2026a"  # F7.1 (F71-D2): the separate revocation authority
LEDGER_BUCKET = "customer-trust-ledger"
A, B = TENANT, "tenant-b"  # PgWorld provisions logins for ONE tenant per database
CATALOG = json.dumps(example_catalog()).encode()
CATALOG_HASH = "sha256:" + bytes_digest(CATALOG)
EMULATOR = os.environ.get("AWS_TEST_BACKEND") == "emulator"


def _emulator_module() -> Any:
    """providers-aws's guarded emulator backend (loaded by path: it is test support code)."""
    path = Path(__file__).resolve().parents[2] / "packages/providers-aws/tests/aws_emulator.py"
    spec = importlib.util.spec_from_file_location("panasa_aws_emulator_support", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def aws(monkeypatch: pytest.MonkeyPatch) -> Iterator[str | None]:
    if EMULATOR:
        with _emulator_module().emulator_backend(monkeypatch) as run:
            yield run.endpoint
        return
    from moto import mock_aws

    for name in ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"):
        monkeypatch.setenv(name, "testing")
    with mock_aws():
        yield None


@pytest.fixture
async def world(tmp_path: Path) -> AsyncIterator[PgWorld]:
    w = PgWorld(tmp_path / "db", activate=GATE)
    await w.create()
    try:
        yield w
    finally:
        await w.drop()


class Audit:
    def __init__(self) -> None:
        self.events: list[AuditEvent] = []

    async def write(self, event: AuditEvent) -> None:
        self.events.append(event)


class Account:
    """The emulated AWS account: the artifact bucket, one KMS key per tenant, the customer's
    activation table, the customer's signing key and its PUBLIC trust-anchor file."""

    def __init__(self, endpoint: str | None, tmp: Path) -> None:
        env = {"RUNTIME_ENVIRONMENT": "development", "AWS_REGION": REGION}
        if endpoint is not None:
            env["PANASA_AWS_ENDPOINT_URL"] = endpoint
        self.aws_env = env
        self.settings = load_aws_settings(env)
        self.s3 = _sdk.client("s3", self.settings)
        self.kms = _sdk.client("kms", self.settings)
        self.dynamodb = _sdk.client("dynamodb", self.settings)
        # F7.1 (F71-D1): the customer's revocation ledger (write-once, Object Lock COMPLIANCE)
        self.s3.create_bucket(
            Bucket=LEDGER_BUCKET,
            CreateBucketConfiguration={"LocationConstraint": REGION},
            ObjectLockEnabledForBucket=True,
        )
        self.s3.put_object_lock_configuration(
            Bucket=LEDGER_BUCKET,
            ObjectLockConfiguration={
                "ObjectLockEnabled": "Enabled",
                "Rule": {"DefaultRetention": {"Mode": "COMPLIANCE", "Days": 1}},
            },
        )
        self.ledger_key = str(self.kms.create_key()["KeyMetadata"]["Arn"])
        self.s3.put_bucket_encryption(
            Bucket=LEDGER_BUCKET,
            ServerSideEncryptionConfiguration={
                "Rules": [
                    {
                        "ApplyServerSideEncryptionByDefault": {
                            "SSEAlgorithm": "aws:kms",
                            "KMSMasterKeyID": self.ledger_key,
                        }
                    }
                ]
            },
        )
        self.ledger_state: dict[str, tuple[int, str, list[str], list[str]]] = {}
        self.owner = _sdk.client("sts", self.settings).get_caller_identity()["Account"]
        self.tenant_keys = {t: self.kms.create_key()["KeyMetadata"]["Arn"] for t in (A, B)}
        self.s3.create_bucket(
            Bucket=BUCKET,
            CreateBucketConfiguration={"LocationConstraint": REGION},
            ObjectLockEnabledForBucket=True,
        )
        self.s3.put_object_lock_configuration(
            Bucket=BUCKET,
            ObjectLockConfiguration={
                "ObjectLockEnabled": "Enabled",
                "Rule": {"DefaultRetention": {"Mode": "GOVERNANCE", "Days": 1}},
            },
        )
        self.s3.put_bucket_encryption(
            Bucket=BUCKET,
            ServerSideEncryptionConfiguration={
                "Rules": [{"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms"}}]
            },
        )
        self.dynamodb.create_table(
            TableName=TABLE,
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
        self.dynamodb.get_waiter("table_exists").wait(
            TableName=TABLE, WaiterConfig={"Delay": 1, "MaxAttempts": 60}
        )
        self.signing_keys: dict[str, str] = {}
        self.anchors: list[dict[str, str]] = []
        self.tmp = tmp
        self._files = 0
        self.audit = Audit()

    def signing_key(self, key_id: str) -> str:
        arn = self.kms.create_key(KeySpec="ECC_NIST_P256", KeyUsage="SIGN_VERIFY")["KeyMetadata"]
        self.signing_keys[key_id] = str(arn["Arn"])
        return self.signing_keys[key_id]

    async def trust(self, key_id: str, usage: list[str] | None = None) -> None:
        anchor = dict(await export_trust_anchor(self.kms, self.signing_keys[key_id], key_id))
        if usage is not None:  # F71-D2: separate activation and revocation authorities
            anchor["usage"] = usage
        self.anchors.append(anchor)

    def anchors_file(self) -> str:
        """A fresh read-only copy per runtime: the anchors a runtime trusts are fixed at its
        start-up (customer-controlled, never rewritten in place)."""
        self._files += 1
        path = self.tmp / f"anchors-{self._files}.json"
        path.write_text(json.dumps({"anchors": self.anchors}), encoding="utf-8")
        os.chmod(path, stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)
        return str(path)

    def publish_revocations(
        self,
        tenant: str,
        keys: list[str],
        activations: list[str] | None = None,
        *,
        validity: timedelta = timedelta(hours=24),
    ) -> int:
        """The CUSTOMER trust publisher appends the next cumulative ledger entry, signed with
        its revocation KMS key (never a key the runtime or the Factory holds), write-once."""
        from panasa_providers_aws.revocation_ledger import LedgerLocation, LedgerPublisher

        sequence, previous, old_keys, old_acts = self.ledger_state.get(tenant, (0, "", [], []))
        keys_all = sorted(set(old_keys) | set(keys))
        acts_all = sorted(set(old_acts) | set(activations or []))
        issued = datetime.now(UTC) - timedelta(seconds=30)
        payload = json.dumps(
            {
                "format": "panasa.trust-revocations/v2",
                "tenant_id": tenant,
                "sequence": sequence + 1,
                "previous_sha256": previous or None,
                "checkpoint": sequence == 0,
                "issued_at": issued.strftime("%Y-%m-%dT%H:%M:%SZ"),
                "expires_at": (issued + validity).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "revoked_key_ids": keys_all,
                "revoked_activation_ids": acts_all,
            }
        ).encode()
        signature = self.kms.sign(
            KeyId=self.signing_keys[REVOCATION_KEY],
            Message=payload,
            MessageType="RAW",
            SigningAlgorithm="ECDSA_SHA_256",
        )["Signature"]
        body = json.dumps(
            {
                "payload_b64": base64.b64encode(payload).decode(),
                "key_id": REVOCATION_KEY,
                "algorithm": "ECDSA_P256_SHA256",
                "signature_b64": base64.b64encode(signature).decode(),
            }
        ).encode()
        location = LedgerLocation(LEDGER_BUCKET, self.owner, kms_key_arn=self.ledger_key)
        LedgerPublisher(self.s3, location).publish_sync(tenant, sequence + 1, body)
        self.ledger_state[tenant] = (
            sequence + 1,
            hashlib.sha256(payload).hexdigest(),
            keys_all,
            acts_all,
        )
        return sequence + 1

    def store(self, tenant: str) -> S3ArtifactStore:
        """The PUBLISHER's store (what the Factory's artifact_publisher builds)."""
        location = ArtifactLocation(BUCKET, self.owner, tenant, self.tenant_keys[tenant])
        return S3ArtifactStore(self.s3, location)

    def writer(self, *trusted: str) -> DynamoDbActivationWriter:
        """The customer approval system (or, in the forgery test, someone else's)."""
        anchors = [a for a in self.anchors if a["key_id"] in trusted]
        verifier = load_trust_anchors(json.dumps({"anchors": anchors}).encode())
        return DynamoDbActivationWriter(
            self.dynamodb, TABLE, verifier, self.audit, principal_id="approval-system"
        )

    async def approve(self, artifact: DefinitionArtifact, key_id: str = CUSTOMER_KEY) -> str:
        """The CUSTOMER signs and records the activation of exactly this pin."""
        record = ActivationRecord.model_validate(
            {
                "tenant_id": artifact.tenant_id,
                "agent_id": artifact.agent_id,
                "version": artifact.version,
                "definition_hash": artifact.definition_hash,
                "environment": "development",
                "approved_by_ref": "customer-approval-1",
                "approved_at": utc_now() - timedelta(minutes=5),
                "key_id": key_id,
            }
        )
        signer = KmsActivationSigner(
            self.kms, self.signing_keys, self.audit, principal_id="approval-system"
        )
        signed = await signer.sign(record)
        written = await self.writer(key_id).activate(signed)
        return str(written.activation_id)


@pytest.fixture
async def account(aws: str | None, tmp_path: Path) -> Account:
    acct = Account(aws, tmp_path)
    acct.signing_key(CUSTOMER_KEY)
    await acct.trust(CUSTOMER_KEY, ["activation"])
    acct.signing_key(REVOCATION_KEY)
    await acct.trust(REVOCATION_KEY, ["revocation"])
    return acct


def artifact_of(agent: str, version: int = 1, tenant: str = A) -> DefinitionArtifact:
    definition = example_definition(tenant, agent)
    if version != 1:
        definition = definition.model_copy(update={"version": version})
    return DefinitionArtifact.build(definition, created_at=utc_now())


class Tenant:
    """The publisher side and the shared runtime of ONE tenant."""

    def __init__(
        self, tmp: Path, world: PgWorld, account: Account, tenant: str = A, **extra: str
    ) -> None:
        self.tenant = tenant
        self.account = account
        self.factory = PgPublicationStore(
            StaticTenantPools({tenant: world.settings("factory")}, application_name="test")
        )
        settings = {
            **world.env(),
            **account.aws_env,
            ENV_DELIVERY: "reconcile",
            ENV_RECONCILE_SECONDS: "0.2",
            "PANASA_ARTIFACT_STORE": "s3",
            "PANASA_ARTIFACT_BUCKET": BUCKET,
            "PANASA_ARTIFACT_BUCKET_OWNER": account.owner,
            "PANASA_ARTIFACT_KMS_KEY_ARN": account.tenant_keys[tenant],
            "PANASA_TENANT_ACTIVATION": "signed",
            "PANASA_AWS_ACTIVATIONS_TABLE": TABLE,
        }
        anchors = account.anchors_file()
        settings["PANASA_TRUST_ANCHORS_FILE"] = anchors
        settings["PANASA_TRUST_ANCHORS_SHA256"] = hashlib.sha256(
            Path(anchors).read_bytes()
        ).hexdigest()
        if tenant not in account.ledger_state:  # F7.1: the first (checkpoint) ledger entry
            account.publish_revocations(tenant, [])
        settings["PANASA_TRUST_LEDGER_BUCKET"] = LEDGER_BUCKET
        settings["PANASA_TRUST_LEDGER_BUCKET_OWNER"] = account.owner
        settings.update(extra)  # the test's own change wins
        self.env = _env(tmp / tenant, tenant, **settings)
        self.app = TenantHostApp(TenantRuntimeHost.from_env(self.env), recovery_interval=None)

    @property
    def root(self) -> Path:
        return self.app.host.root

    async def put(self, artifact: DefinitionArtifact, tenant: str | None = None) -> None:
        store = self.account.store(tenant or self.tenant)
        raw = artifact.model_dump_json().encode()
        await store.put(
            tenant or self.tenant, "artifacts", digest_of(artifact.definition_hash), raw
        )

    async def publish(self, artifact: DefinitionArtifact, *, store: bool = True) -> None:
        if store:
            await self.put(artifact)
        await self.account.store(self.tenant).put(
            self.tenant, "catalogs", bytes_digest(CATALOG), CATALOG
        )
        (self.root / artifact.agent_id / f"v{artifact.version}").mkdir(parents=True, exist_ok=True)
        await self.factory.publish(
            self.tenant,
            artifact.agent_id,
            artifact.version,
            definition_hash=artifact.definition_hash,
            catalog_hash=CATALOG_HASH,
            role="standard",
            actor="usr-dev",
            reason="deploy",
        )

    async def desire(self, agent: str, version: int, desired: str) -> None:
        row = await self.factory.get(self.tenant, agent, version)
        assert row is not None
        await self.factory.change(
            self.tenant,
            agent,
            version,
            expected_generation=row.generation,
            desired=desired,  # type: ignore[arg-type]
            actor="usr-dev",
            reason="test",
        )

    async def chat(self, agent: str, version: int = 1) -> int:
        token = local_token(self.root / agent / f"v{version}" / "developer_token")
        path = f"/agents/{agent}/v{version}/chat"
        return (await call(self.app, "POST", path, body=CHAT, token=token))[0]

    async def reconcile(self) -> dict[str, Any]:
        # what the host's lifespan does before reconciling and every poll interval (F7-D3)
        await self.app.host.poll_revocations()
        summary = await self.app.host.reconcile()
        assert summary is not None
        return summary

    async def close(self) -> None:
        await self.app.host.close()


@pytest.fixture
async def tenant(tmp_path: Path, world: PgWorld, account: Account) -> AsyncIterator[Tenant]:
    t = Tenant(tmp_path, world, account)
    yield t
    await t.close()


# --- the whole sequence -------------------------------------------------------------------


async def test_publish_retrieve_verify_signed_activation_then_serve(
    tenant: Tenant, account: Account
) -> None:
    payments = artifact_of("payments")
    await tenant.publish(payments)
    # published and desired, but the customer has not signed: the Harness refuses
    summary = await tenant.reconcile()
    assert summary["refused"]["payments@1"] == "activation:activation_record_missing"
    assert tenant.app.host.activations() == []
    await account.approve(payments)  # the customer's approval system signs this exact pin
    summary = await tenant.reconcile()
    assert summary["activated"] == ["payments@1"]
    assert await tenant.chat("payments") == 200
    observed = await tenant.factory.observed(A, "payments", 1)
    assert observed is not None and observed.state == "serving"
    # the runtime wrote the VERIFIED bytes it retrieved from S3 itself
    written = tenant.root / "payments" / "v1" / "definitions" / A / "payments" / "1.json"
    assert written.read_bytes() == payments.model_dump_json().encode()


async def test_storing_or_signing_alone_activates_nothing(tenant: Tenant, account: Account) -> None:
    payments = artifact_of("payments")
    await tenant.put(payments)  # stored in S3, never published
    await account.approve(payments)  # even signed by the customer
    (tenant.root / "payments" / "v1").mkdir(parents=True)
    summary = await tenant.reconcile()
    assert summary["serving"] == 0 and tenant.app.host.activations() == []


# --- negative cases -----------------------------------------------------------------------


async def test_a_record_signed_by_anyone_but_the_customer_is_refused(
    tenant: Tenant, account: Account
) -> None:
    """The Factory (or anyone else) holding its OWN signing key cannot authorise execution:
    the runtime trusts the customer's public anchors only."""
    payments = artifact_of("payments")
    await tenant.publish(payments)
    account.signing_key("factory-key")
    await account.trust("factory-key")  # trusted by the forger's own writer only; the
    # runtime's anchor file was written at its start-up from the customer's anchors
    await account.approve(payments, key_id="factory-key")
    stored = account.dynamodb.scan(TableName=TABLE)["Items"]
    assert any(item["SK"]["S"].startswith("ACTIVATION#") for item in stored)  # it IS there
    summary = await tenant.reconcile()  # ...but it does not verify against the anchors
    assert summary["refused"]["payments@1"] == "activation:activation_record_missing"
    assert tenant.app.host.activations() == []
    await account.approve(payments)  # positive control: the customer's own signature
    summary = await tenant.reconcile()
    assert summary["activated"] == ["payments@1"]


async def test_a_revoked_activation_blocks_new_execution(tenant: Tenant, account: Account) -> None:
    payments = artifact_of("payments")
    await tenant.publish(payments)
    activation_id = await account.approve(payments)
    await tenant.reconcile()
    assert await tenant.chat("payments") == 200
    await account.writer(CUSTOMER_KEY).revoke(
        AgentIdentity(tenant_id=A, agent_id="payments"), activation_id, reason_code="incident"
    )
    assert await tenant.chat("payments") == 503  # the Harness re-checks on every run
    # the artifact stays stored and the desired state is unchanged: revocation is the
    # customer's decision, not a deletion
    raw = await account.store(A).get(A, "artifacts", digest_of(payments.definition_hash))
    assert raw == payments.model_dump_json().encode()
    row = await tenant.factory.get(A, "payments", 1)
    assert row is not None and row.desired == "active"


async def test_tampered_bytes_under_the_pinned_key_are_refused(
    tenant: Tenant, account: Account
) -> None:
    payments, orders = artifact_of("payments"), artifact_of("orders")
    for artifact in (payments, orders):
        await tenant.publish(artifact)
        await account.approve(artifact)
    tampered = payments.model_dump_json().replace("payments", "paymentz").encode()
    key = f"tenants/{A}/artifacts/sha256-{digest_of(payments.definition_hash)}.json"
    account.s3.put_object(  # out of band, bypassing the publisher (no checksum or metadata)
        Bucket=BUCKET,
        Key=key,
        Body=tampered,
        ServerSideEncryption="aws:kms",
        SSEKMSKeyId=account.tenant_keys[A],
    )
    summary = await tenant.reconcile()
    assert summary["refused"]["payments@1"] in {
        "artifact_checksum_mismatch",
        "artifact_tenant_mismatch",
        "artifact_not_locked",
    }
    assert summary["activated"] == ["orders@1"]  # the other agent is untouched
    assert await tenant.chat("orders") == 200


async def test_cross_tenant_artifacts_are_never_served(
    tmp_path: Path, world: PgWorld, account: Account
) -> None:
    other = PgWorld(tmp_path / "db-b", tenant=B, activate=GATE)  # tenant B's own logins
    await other.create()
    a, b = Tenant(tmp_path, world, account, A), Tenant(tmp_path, other, account, B)
    try:
        theirs = artifact_of("payments", tenant=A)
        await a.put(theirs)  # stored only under tenant A's prefix, with A's key
        await b.publish(theirs, store=False)  # B's desired state pins A's artifact
        summary = await b.reconcile()
        assert summary["refused"]["payments@1"] in {
            "artifact_not_found",
            "artifact_tenant_mismatch",
        }
        # even A's bytes copied into B's prefix (with B's key) fail the pin's tenant check
        await a.account.store(B).put(
            B, "artifacts", digest_of(theirs.definition_hash), theirs.model_dump_json().encode()
        )
        summary = await b.reconcile()
        assert "payments@1" in summary["refused"]
        assert b.app.host.activations() == []
    finally:
        await a.close()
        await b.close()
        await other.drop()


async def test_a_runtime_holding_another_tenants_key_reads_nothing(
    tmp_path: Path, world: PgWorld, account: Account
) -> None:
    """Configured with the wrong KMS key (a missing or mistaken key grant), every artifact is
    refused: the stored object is not encrypted under the key this runtime is bound to."""
    owner = Tenant(tmp_path / "publisher", world, account, A)
    wrong = Tenant(
        tmp_path / "wrong",
        world,
        account,
        A,
        PANASA_ARTIFACT_KMS_KEY_ARN=account.tenant_keys[B],
    )
    try:
        payments = artifact_of("payments")
        await owner.publish(payments)
        await account.approve(payments)
        (wrong.root / "payments" / "v1").mkdir(parents=True)
        summary = await wrong.reconcile()
        assert summary["refused"]["payments@1"] == "artifact_not_tenant_kms"
        assert wrong.app.host.activations() == []
    finally:
        await owner.close()
        await wrong.close()


@pytest.mark.skipif(not EMULATOR, reason="moto does not model KMS key state on S3 reads")
async def test_a_disabled_tenant_key_refuses_new_versions_and_keeps_serving_ones(
    tenant: Tenant, account: Account
) -> None:
    payments, orders = artifact_of("payments"), artifact_of("orders")
    await tenant.publish(payments)
    await account.approve(payments)
    await tenant.reconcile()
    await tenant.publish(orders)  # stored while the key was usable
    await account.approve(orders)
    account.kms.disable_key(KeyId=account.tenant_keys[A])
    summary = await tenant.reconcile()
    assert "orders@1" in summary["refused"]  # cannot be decrypted any more
    assert await tenant.chat("payments") == 200  # already verified and serving
    with pytest.raises(Exception, match=r"KMS\.DisabledException"):  # nor can anything new
        await tenant.put(artifact_of("refunds"))


async def test_stale_and_unsatisfiable_desired_records(tenant: Tenant, account: Account) -> None:
    v1, v2 = artifact_of("payments", 1), artifact_of("payments", 2)
    for artifact in (v1, v2):
        await tenant.publish(artifact)
        await account.approve(artifact)
    await tenant.reconcile()
    assert await tenant.chat("payments", 1) == 200 and await tenant.chat("payments", 2) == 200
    # a stale writer (old generation) changes nothing
    row = await tenant.factory.get(A, "payments", 2)
    assert row is not None
    await tenant.desire("payments", 2, "inactive")
    with pytest.raises(StalePublicationError):
        await tenant.factory.change(
            A,
            "payments",
            2,
            expected_generation=row.generation,
            desired="active",
            actor="usr-dev",
            reason="stale",
        )
    summary = await tenant.reconcile()
    assert summary["retired"] == ["payments@2"]
    assert await tenant.chat("payments", 1) == 200 and await tenant.chat("payments", 2) == 404
    # a desired record whose artifact was never stored is refused; serving versions stay
    ghost = artifact_of("payments", 3)
    await account.approve(ghost)
    await tenant.publish(ghost, store=False)
    summary = await tenant.reconcile()
    assert summary["refused"]["payments@3"] == "artifact_not_found"
    assert await tenant.chat("payments", 1) == 200


async def test_s3_failing_mid_run_keeps_serving_versions_and_refuses_new_ones(
    tenant: Tenant, account: Account, monkeypatch: pytest.MonkeyPatch
) -> None:
    from panasa_providers_aws import artifact_store as aws_store

    payments, orders = artifact_of("payments"), artifact_of("orders")
    await tenant.publish(payments)
    await account.approve(payments)
    await tenant.reconcile()

    def unreachable(*_: Any, **__: Any) -> bytes:
        raise aws_store.ArtifactStoreError("s3_unreachable")

    await tenant.publish(orders)
    await account.approve(orders)
    monkeypatch.setattr(aws_store.S3ArtifactStore, "get_sync", unreachable)
    summary = await tenant.reconcile()
    assert summary["refused"] == {"orders@1": "s3_unreachable"}  # the reason code survives
    assert await tenant.chat("payments") == 200  # already verified and serving: untouched
    monkeypatch.undo()  # S3 back: the next pass catches up by itself
    summary = await tenant.reconcile()
    assert summary["activated"] == ["orders@1"]


# --- secure configuration and recovery ---------------------------------------------------


async def test_a_restarted_runtime_rebuilds_from_the_desired_state_alone(
    tmp_path: Path, world: PgWorld, account: Account
) -> None:
    first = Tenant(tmp_path, world, account)
    payments = artifact_of("payments")
    await first.publish(payments)
    await account.approve(payments)
    await first.reconcile()
    await first.close()
    second = Tenant(tmp_path, world, account)  # same tenant, fresh process state
    try:
        assert second.app.host.activations() == []
        summary = await second.reconcile()
        assert summary["activated"] == ["payments@1"]
        assert await second.chat("payments") == 200
    finally:
        await second.close()


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ({"PANASA_ARTIFACT_BUCKET": "Not_A_Bucket"}, "tenant_host_invalid:PANASA_ARTIFACT_BUCKET"),
        ({"PANASA_ARTIFACT_BUCKET": "no-such-bucket"}, "tenant_host_artifact_store:"),
        (
            {"PANASA_ARTIFACT_BUCKET_OWNER": "12345"},
            "tenant_host_artifact_store:account_id_invalid",
        ),
        ({"PANASA_TRUST_ANCHORS_FILE": ""}, "tenant_host_missing:PANASA_TRUST_ANCHORS_FILE"),
        ({"PANASA_ARTIFACT_STORE_DIR": "x"}, "tenant_host_artifact_store_ambiguous"),
        # S3 unreachable at start-up: the preflight fails, the host never starts
        ({"PANASA_AWS_ENDPOINT_URL": "http://127.0.0.1:9"}, "tenant_host_artifact_store:"),
    ],
)
async def test_unsafe_or_incomplete_aws_configuration_refuses_the_host(
    tmp_path: Path, world: PgWorld, account: Account, change: dict[str, str], reason: str
) -> None:
    with pytest.raises(HarnessStartupError) as refused:
        Tenant(tmp_path, world, account, **change)
    assert any(r.startswith(reason) for r in refused.value.reasons), refused.value.reasons
    rendered = " ".join(refused.value.reasons)
    assert BUCKET not in rendered and account.owner not in rendered  # codes, never values


async def test_a_bucket_without_object_lock_refuses_the_host(
    tmp_path: Path, world: PgWorld, account: Account
) -> None:
    account.s3.create_bucket(
        Bucket="unlocked-bucket", CreateBucketConfiguration={"LocationConstraint": REGION}
    )
    with pytest.raises(HarnessStartupError) as refused:
        Tenant(tmp_path, world, account, PANASA_ARTIFACT_BUCKET="unlocked-bucket")
    assert any(r.startswith("tenant_host_artifact_store:") for r in refused.value.reasons)


async def test_an_orchestrator_is_refused_in_signed_mode(
    tenant: Tenant, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Orchestrator activation stays the separately gated H-6 controlled test activation."""
    from types import SimpleNamespace

    from panasa_runtime_api import composition

    async def orchestrator(_env: Any) -> Any:
        return SimpleNamespace(definition=SimpleNamespace(role="orchestrator"))

    monkeypatch.setattr(composition, "_artifact", orchestrator)
    with pytest.raises(HarnessStartupError) as refused:
        await composition.compose_runtime(
            {"RUNTIME_ENVIRONMENT": "development"}, activation=tenant.app.host.activation
        )
    assert refused.value.reasons == ("signed_activation_orchestrator_not_supported",)


# --- F7.1: the durable revocation ledger (F71-D1, F71-D2, F71-D4) -------------------------


async def test_revoking_the_activation_key_in_the_ledger_stops_new_execution(
    tenant: Tenant, account: Account
) -> None:
    """The revocation authority publishes a ledger entry revoking the activation key: the
    running host enforces it at the next poll, without a redeploy or a table change. A second
    object version under an existing key (logical replacement) is detected and fails closed."""
    artifact = artifact_of("kyc")
    await tenant.publish(artifact)
    await account.approve(artifact)
    await tenant.reconcile()
    assert await tenant.chat("kyc") == 200
    sequence = account.publish_revocations(A, [CUSTOMER_KEY])
    assert await tenant.app.host.poll_revocations() == "applied"
    assert await tenant.chat("kyc") == 503
    # an unconditional overwrite (blocked in AWS by the bucket policy; possible here) creates a
    # second VERSION under the same key: Object Lock does not stop that, the verifier does
    account.s3.put_object(
        Bucket=LEDGER_BUCKET, Key=f"revocations/{A}/{sequence:010d}.json", Body=b"{}"
    )
    assert await tenant.app.host.poll_revocations() == "ledger_object_replaced"
    assert await tenant.chat("kyc") == 503  # nothing was un-revoked
    assert tenant.app.host.resources()["trust_revocation"]["revoked_key_ids"] == [CUSTOMER_KEY]


async def test_an_activation_revoked_in_the_ledger_stays_refused_while_the_table_says_active(
    tenant: Tenant, account: Account
) -> None:
    """F71-D4: record-level revocation evidence independent of the activation table. The
    table still says ACTIVE (as a restored backup would), the key is still valid, and the
    activation is refused because the ledger lists its immutable id."""
    artifact = artifact_of("kyc")
    await tenant.publish(artifact)
    activation_id = await account.approve(artifact)
    await tenant.reconcile()
    assert await tenant.chat("kyc") == 200
    account.publish_revocations(A, [], [activation_id])
    assert await tenant.app.host.poll_revocations() == "applied"
    assert await tenant.chat("kyc") == 503
    assert tenant.app.host.activation.verifier.trusts(
        CUSTOMER_KEY, tenant.app.host.activation.verifier.anchor_algorithms()[CUSTOMER_KEY]
    )


async def test_without_a_valid_ledger_nothing_runs(
    tmp_path: Path, world: PgWorld, account: Account
) -> None:
    """Missing or invalid revocation evidence is handled safely: the host starts, reports not
    ready and refuses every run until a valid entry is verified."""
    account.ledger_state[A] = (0, "", [], [])  # no entry published for this tenant yet
    t = Tenant(tmp_path, world, account)
    try:
        artifact = artifact_of("kyc")
        await t.publish(artifact)
        await account.approve(artifact)
        assert await t.app.host.poll_revocations() == "ledger_empty"
        assert t.app.host.revocation_stale
        assert (await call(t.app, "GET", "/ready"))[0] == 503
        await t.app.host.reconcile()  # activation verification refuses while stale
        assert await t.chat("kyc") in (404, 503)
        account.publish_revocations(A, [])
        await t.reconcile()
        assert await t.chat("kyc") == 200
    finally:
        await t.close()


async def test_an_entry_for_another_tenant_under_this_prefix_is_refused(
    tenant: Tenant, account: Account
) -> None:
    sequence = account.publish_revocations(B, [CUSTOMER_KEY])
    stolen = account.s3.get_object(
        Bucket=LEDGER_BUCKET, Key=f"revocations/{B}/{sequence:010d}.json"
    )["Body"].read()
    next_a = account.ledger_state[A][0] + 1
    account.s3.put_object(
        Bucket=LEDGER_BUCKET, Key=f"revocations/{A}/{next_a:010d}.json", Body=stolen
    )
    before = tenant.app.host.resources()["trust_revocation"]["sequence"]
    reason = await tenant.app.host.poll_revocations()
    # refused by the reader (checksum/tenant metadata) or by the Harness verifier: never applied
    assert reason in (
        "checksum",
        "tenant",
        "revocation_tenant_mismatch",
        "ledger_sequence_mismatch",
        "ledger_entry_missing",
    )
    assert tenant.app.host.resources()["trust_revocation"]["sequence"] == before
