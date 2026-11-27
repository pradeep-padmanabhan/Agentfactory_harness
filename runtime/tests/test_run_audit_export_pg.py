"""D16F F7 closure (AR-1124-14, section 3): end to end, from committed mandatory audit evidence
on REAL PostgreSQL through the run-audit exporter to an emulated S3 Object Lock evidence store,
then independent reconciliation by the existing verifier.

The runtime is composed in-process on a disposable database with gated migration 0028 activated
there only; real chat requests commit the audit chain; the tenant's exporter login is provisioned
through ``tenancy.provision(..., "exporter")``. The store is the customer's
``S3ObjectLockAuditStore`` on moto, or on the AWS Emulator with ``AWS_TEST_BACKEND=emulator``.

Emulation evidence only: real IAM (cross-account principals), KMS key policies and Object Lock
COMPLIANCE enforcement are acceptance work in a customer account."""

import importlib.util
import json
import os
import sys
from collections.abc import AsyncIterator, Iterator
from pathlib import Path
from typing import Any, Final

import pytest
from panasa_providers_aws import _sdk
from panasa_providers_aws.settings import load_aws_settings
from panasa_providers_aws.trust_audit_s3 import (
    AuditDestination,
    S3ObjectLockAuditStore,
    TrustAuditVerifier,
    bucket_policy_findings,
    iam_policies,
)
from panasa_providers_local.auth_context import local_token
from panasa_providers_local.runner import write_example
from panasa_providers_postgres.connection import connect
from panasa_providers_postgres.run_audit_export import (
    FileExportProgress,
    PgRunAuditSource,
    RunAuditExporter,
    acknowledged,
    drain,
)
from panasa_providers_postgres.tenancy import provision

from panasa_runtime_api.app import create_app
from panasa_runtime_api.composition import OPERATOR_TOKEN_FILE, compose_runtime
from tests.asgi import call
from tests.conftest import local_env
from tests.pg_support import LOCAL, PgWorld, admin_settings

EMULATOR: Final = os.environ.get("AWS_TEST_BACKEND") == "emulator"
LOGGING: Final = "000000000000" if EMULATOR else "123456789012"
WORKLOAD: Final = "210987654321"
REGION: Final = "eu-west-2"
BUCKET: Final = "customer-evidence-e2e"
GATE: Final = "audit_evidence_export"
ENVIRONMENT: Final = "development"
LOOKUP: Final = '#tool lookup {"q": "order 42"}'


def _emulator_module() -> Any:
    path = Path(__file__).resolve().parents[2] / "packages/providers-aws/tests/aws_emulator.py"
    spec = importlib.util.spec_from_file_location("panasa_aws_emulator_support_e2e", path)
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
    # the exporter's NOLOGIN group is cluster bootstrap, required by 0028's precondition
    admin = await connect(admin_settings("postgres", "postgres"), application_name="test")
    try:
        await admin.execute((LOCAL / "postgres" / "add_audit_exporter_role.sql").read_text("utf-8"))
    finally:
        await admin.close()
    w = PgWorld(tmp_path / "db", activate=frozenset({GATE}))
    await w.create()
    boot = await connect(admin_settings("postgres", w.name), application_name="test")
    try:
        await boot.execute(
            (LOCAL / "postgres" / "provision_audit_exporter_database.sql").read_text("utf-8")
        )
    finally:
        await boot.close()
    try:
        yield w
    finally:
        await w.drop()


@pytest.fixture
def data_dir(tmp_path: Path) -> Path:
    data = tmp_path / "local"
    write_example(data, data / "catalog.json")
    (data / OPERATOR_TOKEN_FILE).write_text("operator-token-for-tests", encoding="utf-8")
    return data


def _destination(endpoint: str | None) -> tuple[Any, AuditDestination]:
    env = {"RUNTIME_ENVIRONMENT": "development", "AWS_REGION": REGION}
    if endpoint is not None:
        env["PANASA_AWS_ENDPOINT_URL"] = endpoint
    settings = load_aws_settings(env)
    s3 = _sdk.client("s3", settings)
    kms_key = _sdk.client("kms", settings).create_key()["KeyMetadata"]["Arn"]
    s3.create_bucket(
        Bucket=BUCKET,
        CreateBucketConfiguration={"LocationConstraint": REGION},
        ObjectLockEnabledForBucket=True,
    )
    s3.put_object_lock_configuration(
        Bucket=BUCKET,
        ObjectLockConfiguration={
            "ObjectLockEnabled": "Enabled",
            "Rule": {"DefaultRetention": {"Mode": "COMPLIANCE", "Days": 1}},
        },
    )
    s3.put_bucket_encryption(
        Bucket=BUCKET,
        ServerSideEncryptionConfiguration={
            "Rules": [
                {
                    "ApplyServerSideEncryptionByDefault": {
                        "SSEAlgorithm": "aws:kms",
                        "KMSMasterKeyID": kms_key,
                    },
                    "BucketKeyEnabled": True,
                }
            ]
        },
    )
    return s3, AuditDestination(BUCKET, LOGGING, WORKLOAD, kms_key)


async def _exporter_source(world: PgWorld) -> tuple[PgRunAuditSource, str]:
    provisioner = await connect(
        admin_settings("panasa_provisioner", world.name), application_name="test"
    )
    try:
        credential = await provision(provisioner, world.tenant, "exporter")
    finally:
        await provisioner.close()
    world.credentials["exporter"] = credential  # dropped with the world
    return PgRunAuditSource(world.settings("exporter"), world.tenant), credential.role


async def test_committed_audit_evidence_reaches_the_object_lock_store_and_reconciles(
    world: PgWorld, data_dir: Path, aws: str | None, tmp_path: Path
) -> None:
    composition = await compose_runtime(local_env(data_dir, **world.env()))
    app = create_app(composition)
    token = local_token(data_dir / "developer_token")
    try:
        for i in range(3):
            status, _ = await call(
                app, "POST", "/chat", body={"message": LOOKUP, "session_id": f"s-{i}"}, token=token
            )
            assert status == 200
    finally:
        await composition.aclose()
    committed = await world.query(
        "SELECT sequence, event_hash FROM panasa.audit_events WHERE tenant_id = $1 "
        "ORDER BY sequence",
        world.tenant,
    )
    assert len(committed) >= 6  # tool and final events of three runs, at least
    s3, destination = _destination(aws)
    source, role = await _exporter_source(world)
    store = S3ObjectLockAuditStore(s3, destination)
    published: list[tuple[str, str, float]] = []
    exporter = RunAuditExporter(
        source,
        store,
        FileExportProgress(tmp_path / "progress"),
        tenant_id=world.tenant,
        environment=ENVIRONMENT,
        metrics=lambda *m: published.append(m),
    )
    report = await drain(exporter, max_passes=5)
    assert report.alert is None
    assert report.delivered == [r["sequence"] for r in committed]
    head = committed[-1]["sequence"]
    verifier = TrustAuditVerifier(s3, destination)
    verified = verifier.verify(
        world.tenant, f"run-audit.{ENVIRONMENT}", await acknowledged(source, head)
    )
    assert verified.ok, verified.findings
    assert verified.objects == len(committed)
    assert "ExportLagSeconds" in {name for _, name, _ in published}

    # a second instance with no progress of its own: idempotent, nothing written twice
    again = await drain(
        RunAuditExporter(
            source,
            store,
            FileExportProgress(tmp_path / "progress-2"),
            tenant_id=world.tenant,
            environment=ENVIRONMENT,
        ),
        max_passes=3,
    )
    assert again.alert is None and again.delivered == []
    assert again.already_present == [r["sequence"] for r in committed]
    versions = s3.list_object_versions(Bucket=BUCKET, Prefix=f"panasa-trust-audit/{world.tenant}/")
    assert len(versions.get("Versions", [])) == len(committed)  # one version per record

    # a committed record not yet exported is reported MISSING by the independent verifier
    composition = await compose_runtime(local_env(data_dir, **world.env()))
    app = create_app(composition)
    try:
        status, _ = await call(
            app, "POST", "/chat", body={"message": "hello", "session_id": "s-late"}, token=token
        )
        assert status == 200
    finally:
        await composition.aclose()
    newest = (
        await world.query(
            "SELECT max(sequence) AS s FROM panasa.audit_events WHERE tenant_id = $1", world.tenant
        )
    )[0]["s"]
    lagging = verifier.verify(
        world.tenant, f"run-audit.{ENVIRONMENT}", await acknowledged(source, newest)
    )
    assert {f.code for f in lagging.findings} == {"missing"}
    assert (await drain(exporter, max_passes=3)).alert is None
    assert verifier.verify(
        world.tenant, f"run-audit.{ENVIRONMENT}", await acknowledged(source, newest)
    ).ok

    # custody of the live bucket policy for this tenant's exporter role (structure only here)
    tenant_role = f"arn:aws:iam::{WORKLOAD}:role/panasa-dev-evidence-exporter-{world.tenant}"
    expected = iam_policies(
        destination,
        f"arn:aws:iam::{WORKLOAD}:role/panasa-dev-trust-audit-exporter",
        tenant_exporter_role_arns={world.tenant: tenant_role},
    )["bucket"]
    s3.put_bucket_policy(Bucket=BUCKET, Policy=json.dumps(expected))
    assert bucket_policy_findings(s3, destination, expected) == []
    assert role.endswith("_exporter")
