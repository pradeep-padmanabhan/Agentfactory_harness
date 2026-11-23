"""The Factory's artifact publisher (D16F-R3-R1, AR-1123-1; D-R3-1).

Artifact-store delivery publishes each version's immutable artifact and catalog to:

* ``file`` (default, local): ``panasa_runtime_core``'s ``FileArtifactStore``;
* ``s3`` (Panasa non-production only, D-R3-1): the AWS artifact bucket, ONE store per tenant
  bound to that tenant's prefix and its own KMS key (D-R3-3), through
  ``panasa_providers_aws.artifact_store.platform_store`` (task-role credentials only).

This module is the SECOND approved exception to the Factory's import boundary (AR-1123-1,
``tests/test_boundaries.py``): it may import ``panasa_providers_aws.artifact_store`` and
nothing else from that package; no other Factory module may. A publisher identity can write
objects; it can never activate anything (activation still needs the customer-signed record,
verified by the Harness) and never delete or bypass retention (bucket policy and IAM).

A tenant without a configured key is refused (``tenant_not_configured``); store errors become
``panasa_runtime_core.config.artifact_store.ArtifactStoreError`` reason codes. With ``s3``
configured but the slim ``panasa-providers-aws`` not installed, the Factory refuses to start."""

from typing import Any

from panasa_runtime_core.config.artifact_store import (
    ArtifactStore,
    ArtifactStoreError,
    FileArtifactStore,
    Kind,
)

from panasa_factory_api.settings import ArtifactS3Settings, FactorySettings, SettingsError


class TenantS3Publisher:
    """Routes each tenant to its own S3 store (lazily built, never shared across tenants)."""

    def __init__(self, config: ArtifactS3Settings, *, store_factory: Any = None) -> None:
        if store_factory is None:
            try:
                import panasa_providers_aws.artifact_store as aws_store
            except ImportError:
                raise SettingsError("artifact_store_s3_not_installed") from None
            store_factory = _aws_factory(aws_store, config)
        self._config = config
        self._factory = store_factory
        self._stores: dict[str, Any] = {}

    def _store(self, tenant_id: str) -> Any:
        store = self._stores.get(tenant_id)
        if store is None:
            if self._config.key_for(tenant_id) is None:
                raise ArtifactStoreError("tenant_not_configured")
            store = self._stores[tenant_id] = self._factory(tenant_id)
        return store

    async def put(self, tenant_id: str, kind: Kind, digest: str, raw: bytes) -> str:
        try:
            key: str = await self._store(tenant_id).put(tenant_id, kind, digest, raw)
        except ArtifactStoreError:
            raise
        except Exception as error:
            raise ArtifactStoreError(_reason(error)) from None
        return key

    async def get(self, tenant_id: str, kind: Kind, digest: str) -> bytes:
        try:
            raw: bytes = await self._store(tenant_id).get(tenant_id, kind, digest)
        except ArtifactStoreError:
            raise
        except Exception as error:
            raise ArtifactStoreError(_reason(error)) from None
        return raw


def _aws_factory(aws_store: Any, config: ArtifactS3Settings) -> Any:
    from datetime import timedelta

    def build(tenant_id: str) -> Any:
        key = config.key_for(tenant_id)
        try:
            location = aws_store.ArtifactLocation(
                config.bucket,
                config.owner_account_id,
                tenant_id,
                key,
                timedelta(days=config.retention_days),
            )
        except aws_store.ArtifactStoreError as error:
            raise ArtifactStoreError(error.reason) from None
        return aws_store.platform_store(location, config.region)

    return build


def _reason(error: BaseException) -> str:
    reason = getattr(error, "reason", None)
    return reason if isinstance(reason, str) else "artifact_store_unavailable"


def artifact_store_for(settings: FactorySettings) -> ArtifactStore | None:
    """The configured publisher, or ``None`` when artifact-store delivery is off."""
    if settings.artifact_delivery != "artifact-store":
        return None
    if settings.artifact_store == "s3":
        if settings.artifact_s3 is None:
            raise SettingsError("invalid_or_missing:artifact_s3")
        return TenantS3Publisher(settings.artifact_s3)
    if settings.artifact_store_dir is None:
        raise SettingsError("invalid_or_missing:artifact_store_dir")
    settings.artifact_store_dir.mkdir(parents=True, exist_ok=True)
    return FileArtifactStore(settings.artifact_store_dir)


__all__ = ["TenantS3Publisher", "artifact_store_for"]
