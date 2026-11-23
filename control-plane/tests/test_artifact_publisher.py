"""D16F-R3-R1 (AR-1123-1): the Factory's S3 artifact publisher, without AWS.

Proven: ``s3`` is accepted only with artifact-store delivery and complete, tenant-keyed
configuration; each tenant gets its OWN store (its prefix and its key) and an unconfigured
tenant is refused; AWS store errors become core reason codes; the real builder binds each
tenant's location without contacting AWS; the boundary exception is exactly one module importing
exactly one providers-aws module. End-to-end S3 publishing through ``platform_store`` is proven in
providers-aws (moto); real-AWS validation is separately gated."""

import ast
import json
from pathlib import Path
from typing import Any

import pytest
from panasa_runtime_core.config.artifact_store import ArtifactStoreError, FileArtifactStore

from panasa_factory_api.artifact_publisher import TenantS3Publisher, artifact_store_for
from panasa_factory_api.settings import ArtifactS3Settings, SettingsError, load_settings
from tests.conftest import factory_env

SOURCE = Path(__file__).resolve().parents[1] / "src" / "panasa_factory_api"
ACCOUNT = "123456789012"
KEYS = {
    "tenant-a": f"arn:aws:kms:eu-west-2:{ACCOUNT}:key/a",
    "tenant-b": f"arn:aws:kms:eu-west-2:{ACCOUNT}:key/b",
}
S3 = {
    "PANASA_FACTORY_RUNTIME_TOPOLOGY": "per-tenant",
    "PANASA_FACTORY_ARTIFACT_DELIVERY": "artifact-store",
    "PANASA_FACTORY_ARTIFACT_STORE": "s3",
    "PANASA_FACTORY_ARTIFACT_BUCKET": "panasa-nonprod-artifacts",
    "PANASA_FACTORY_ARTIFACT_BUCKET_OWNER": ACCOUNT,
    "PANASA_FACTORY_ARTIFACT_REGION": "eu-west-2",
    "PANASA_FACTORY_ARTIFACT_KMS_KEYS": json.dumps(KEYS),
}


def _env(tmp_path: Path, **extra: str) -> dict[str, str]:
    return factory_env(
        tmp_path,
        PANASA_TENANT_CREDENTIALS_DIR=str(tmp_path / "creds"),
        PANASA_DB_HOST="127.0.0.1",
        PANASA_DB_NAME="unused",
        **extra,
    )


def test_s3_needs_artifact_store_delivery_and_complete_configuration(tmp_path: Path) -> None:
    settings = load_settings(_env(tmp_path, **S3))
    assert settings.artifact_store == "s3" and settings.artifact_s3 is not None
    assert settings.artifact_s3.key_for("tenant-b") == KEYS["tenant-b"]
    assert settings.artifact_s3.retention_days == 30
    refusals = [
        ({"PANASA_FACTORY_ARTIFACT_DELIVERY": "control"}, "PANASA_FACTORY_ARTIFACT_STORE"),
        ({"PANASA_FACTORY_ARTIFACT_STORE": "gcs"}, "PANASA_FACTORY_ARTIFACT_STORE"),
        ({"PANASA_FACTORY_ARTIFACT_BUCKET": ""}, "PANASA_FACTORY_ARTIFACT_BUCKET"),
        ({"PANASA_FACTORY_ARTIFACT_REGION": ""}, "PANASA_FACTORY_ARTIFACT_REGION"),
        ({"PANASA_FACTORY_ARTIFACT_KMS_KEYS": "not json"}, "PANASA_FACTORY_ARTIFACT_KMS_KEYS"),
        ({"PANASA_FACTORY_ARTIFACT_KMS_KEYS": "{}"}, "PANASA_FACTORY_ARTIFACT_KMS_KEYS"),
        ({"PANASA_FACTORY_ARTIFACT_RETENTION_DAYS": "0"}, "RETENTION_DAYS"),
        ({"PANASA_FACTORY_ARTIFACT_RETENTION_DAYS": "4000"}, "RETENTION_DAYS"),
    ]
    for change, reason in refusals:
        with pytest.raises(SettingsError, match=reason):
            load_settings(_env(tmp_path, **{**S3, **change}))


def test_file_delivery_still_uses_the_local_store(tmp_path: Path) -> None:
    settings = load_settings(
        _env(
            tmp_path,
            PANASA_FACTORY_RUNTIME_TOPOLOGY="per-tenant",
            PANASA_FACTORY_ARTIFACT_DELIVERY="artifact-store",
        )
    )
    assert isinstance(artifact_store_for(settings), FileArtifactStore)
    assert artifact_store_for(load_settings(_env(tmp_path))) is None  # delivery off


class FakeStore:
    def __init__(self, tenant: str, fail: BaseException | None = None) -> None:
        self.tenant = tenant
        self.fail = fail
        self.calls: list[tuple[str, str, str]] = []

    async def put(self, tenant_id: str, kind: str, digest: str, raw: bytes) -> str:
        if self.fail is not None:
            raise self.fail
        self.calls.append((tenant_id, kind, digest))
        return f"tenants/{tenant_id}/{kind}/sha256-{digest}.json"

    async def get(self, tenant_id: str, kind: str, digest: str) -> bytes:
        if self.fail is not None:
            raise self.fail
        return b"{}"


def _config() -> ArtifactS3Settings:
    return ArtifactS3Settings(
        "panasa-nonprod-artifacts", ACCOUNT, "eu-west-2", tuple(sorted(KEYS.items()))
    )


async def test_each_tenant_gets_its_own_store_and_unconfigured_tenants_are_refused() -> None:
    built: dict[str, FakeStore] = {}

    def factory(tenant: str) -> FakeStore:
        built[tenant] = FakeStore(tenant)
        return built[tenant]

    publisher = TenantS3Publisher(_config(), store_factory=factory)
    digest = "a" * 64
    await publisher.put("tenant-a", "artifacts", digest, b"{}")
    await publisher.put("tenant-a", "catalogs", digest, b"{}")
    await publisher.put("tenant-b", "artifacts", digest, b"{}")
    assert sorted(built) == ["tenant-a", "tenant-b"]  # one store per tenant, reused
    assert [c[0] for c in built["tenant-a"].calls] == ["tenant-a", "tenant-a"]
    assert [c[0] for c in built["tenant-b"].calls] == ["tenant-b"]
    with pytest.raises(ArtifactStoreError, match="tenant_not_configured"):
        await publisher.put("tenant-c", "artifacts", digest, b"{}")
    assert "tenant-c" not in built


async def test_store_errors_become_core_reason_codes() -> None:
    class AwsError(Exception):
        reason = "artifact_conflict"

    publisher = TenantS3Publisher(_config(), store_factory=lambda t: FakeStore(t, fail=AwsError()))
    with pytest.raises(ArtifactStoreError, match="artifact_conflict"):
        await publisher.put("tenant-a", "artifacts", "a" * 64, b"{}")
    opaque = TenantS3Publisher(_config(), store_factory=lambda t: FakeStore(t, fail=OSError()))
    with pytest.raises(ArtifactStoreError, match="artifact_store_unavailable"):
        await opaque.get("tenant-a", "artifacts", "a" * 64)


def test_the_real_builder_binds_each_tenants_location_without_contacting_aws(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import panasa_providers_aws.artifact_store as aws_store

    seen: list[Any] = []
    monkeypatch.setattr(
        aws_store, "platform_store", lambda location, region: seen.append((location, region))
    )
    publisher = TenantS3Publisher(_config())
    publisher._store("tenant-b")
    [(location, region)] = seen
    assert (location.tenant_id, location.kms_key_arn, region) == (
        "tenant-b",
        KEYS["tenant-b"],
        "eu-west-2",
    )
    assert location.bucket == "panasa-nonprod-artifacts"
    assert location.owner_account_id == ACCOUNT


def test_the_boundary_exception_is_one_module_importing_one_aws_module() -> None:
    importers: dict[str, set[str]] = {}
    for path in SOURCE.glob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            names = (
                [a.name for a in node.names]
                if isinstance(node, ast.Import)
                else [node.module]
                if isinstance(node, ast.ImportFrom) and node.module
                else []
            )
            for name in names:
                if name.startswith("panasa_providers_aws"):
                    importers.setdefault(path.name, set()).add(name)
    assert importers == {
        "aws_identity.py": {"panasa_providers_aws.cognito_sign_out"},
        "artifact_publisher.py": {"panasa_providers_aws.artifact_store"},
    }
