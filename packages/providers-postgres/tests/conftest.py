"""Production-equivalent integration fixtures (D16-B).

The tests run against the REAL PostgreSQL + pgvector container (``deploy/local``), never
SQLite. Each session provisions an ISOLATED database with the same provisioning file the
container uses at first start, applies the real migrations with the migration role and
connects as TENANT-BOUND login roles created by the real provisioner (D16-C decision 1).
If the database is not reachable the tests FAIL
(production-equivalent evidence is mandatory, not optional).
"""

import asyncio
import os
import secrets
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

import pytest

from panasa_providers_postgres.connection import connect, create_pool
from panasa_providers_postgres.disposable import mark_disposable
from panasa_providers_postgres.migrations import migrate
from panasa_providers_postgres.pytest_redaction import (  # noqa: F401 - pytest hooks (D16F B7-A)
    pytest_collectreport,
    pytest_runtest_logreport,
    register_local_secret_directory,
)
from panasa_providers_postgres.redaction import register_secret
from panasa_providers_postgres.settings import DatabaseSettings
from panasa_providers_postgres.shared_cluster_lock import claim_shared_cluster
from panasa_providers_postgres.tenancy import TenantCredential, Workload, provision, role_name

REPO: Final = Path(__file__).resolve().parents[3]
LOCAL: Final = REPO / "deploy" / "local"
SECRETS: Final = LOCAL / "secrets"
PROVISION: Final = LOCAL / "postgres" / "initdb" / "20_provision_database.sql"
HOST: Final = os.environ.get("PANASA_PG_HOST", "127.0.0.1")
PORT: Final = int(os.environ.get("PANASA_PG_PORT", "55432"))
SECRET_OF: Final = {
    "postgres": "pg_bootstrap",
    "panasa_migrator": "pg_migrator",
    "panasa_provisioner": "pg_provisioner",
    "panasa_ops": "pg_ops",
    "panasa_secadmin_login": "pg_secadmin",  # security administration (D-B / K-2a)
}
# Tenant role passwords generated in this test process (roles are cluster-wide and reused
# across the isolated test databases; never written anywhere).
_PASSWORDS: dict[tuple[str, str], str] = {}
CREATED_ROLES: set[str] = set()


def role_password(role: str) -> str:
    """Deterministic per local cluster (derived from the local provisioner secret), so every
    test suite computes the SAME password for a shared test tenant role."""
    import hashlib

    seed = (SECRETS / "pg_provisioner").read_text(encoding="utf-8").strip()
    derived = hashlib.sha256(f"{seed}:{role}".encode()).hexdigest()[:48]
    register_secret(derived)  # D16F B7-A: scrubbed from test output
    return derived


def role_settings(user: str, database: str) -> DatabaseSettings:
    password = (SECRETS / SECRET_OF[user]).read_text(encoding="utf-8").strip()
    return DatabaseSettings(
        host=HOST, port=PORT, database=database, user=user, password=password, sslmode="disable"
    )


@dataclass
class ProvisionedDatabase:
    name: str
    pools: dict[str, Any] = field(default_factory=dict)
    bound: dict[tuple[str, str], TenantCredential] = field(default_factory=dict)
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)

    def settings(self, user: str) -> DatabaseSettings:
        return role_settings(user, self.name)

    async def pool(self, user: str, *, max_size: int = 5) -> Any:
        if user not in self.pools:
            self.pools[user] = await create_pool(
                self.settings(user), application_name=f"test-{user}", min_size=1, max_size=max_size
            )
        return self.pools[user]

    async def tenant(self, tenant_id: str, workload: Workload) -> TenantCredential:
        """Provision (once per process) and bind the tenant's login role in THIS database."""
        async with self.lock:
            known = self.bound.get((tenant_id, workload))
            if known is not None:
                return known
            provisioner = await self.connection("panasa_provisioner")
            try:
                credential = await provision(
                    provisioner,
                    tenant_id,
                    workload,
                    password=role_password(role_name(tenant_id, workload)),
                )
            finally:
                await provisioner.close()
            self.bound[(tenant_id, workload)] = credential
        _PASSWORDS[(tenant_id, workload)] = credential.password
        CREATED_ROLES.add(credential.role)
        return credential

    async def tenant_settings(self, tenant_id: str, workload: Workload) -> DatabaseSettings:
        credential = await self.tenant(tenant_id, workload)
        return self.settings("panasa_ops").with_user(credential.role, credential.password)

    async def tenant_pool(self, tenant_id: str, workload: Workload, *, max_size: int = 5) -> Any:
        key = f"{tenant_id}/{workload}"
        if key not in self.pools:
            self.pools[key] = await create_pool(
                await self.tenant_settings(tenant_id, workload),
                application_name=f"test-{workload}",
                min_size=1,
                max_size=max_size,
            )
        return self.pools[key]

    async def tenant_connection(self, tenant_id: str, workload: Workload) -> Any:
        return await connect(
            await self.tenant_settings(tenant_id, workload), application_name=f"test-{workload}"
        )

    async def connection(self, user: str) -> Any:
        return await connect(self.settings(user), application_name=f"test-{user}")

    async def close(self) -> None:
        for pool in self.pools.values():
            await pool.close()
        self.pools.clear()


async def create_database(*, migrated: bool = True) -> ProvisionedDatabase:
    name = "panasa_test_" + secrets.token_hex(6)
    # one runner at a time on the shared cluster (shared_cluster_lock)
    claim_shared_cluster(role_settings("postgres", "panasa"))
    admin = await connect(role_settings("postgres", "panasa"), application_name="test-admin")
    try:
        await admin.execute(f'CREATE DATABASE "{name}"')
        await mark_disposable(admin, name, "providers-postgres")  # gate cleanup can find it
    finally:
        await admin.close()
    bootstrap = await connect(role_settings("postgres", name), application_name="test-admin")
    try:
        await bootstrap.execute(PROVISION.read_text(encoding="utf-8"))
    finally:
        await bootstrap.close()
    database = ProvisionedDatabase(name)
    if migrated:
        migrator = await database.connection("panasa_migrator")
        try:
            await migrate(migrator)
        finally:
            await migrator.close()
    return database


async def drop_database(database: ProvisionedDatabase) -> None:
    await database.close()
    admin = await connect(role_settings("postgres", "panasa"), application_name="test-admin")
    try:
        await admin.execute(f'DROP DATABASE IF EXISTS "{database.name}" WITH (FORCE)')
    finally:
        await admin.close()


async def security_admin(database: ProvisionedDatabase, sql: str, *args: Any) -> Any:
    """One statement as the security-administration login (K-2a key status, per-tenant
    decision enforcement): only its SECURITY DEFINER functions write those."""
    connection = await database.connection("panasa_secadmin_login")
    try:
        return await connection.fetchval(sql, *args)
    finally:
        await connection.close()


TEST_ISSUER: Final = "panasa-factory:test"
TEST_KID: Final = "oa-test"


@pytest.fixture(scope="session")
async def database() -> AsyncIterator[ProvisionedDatabase]:
    db = await create_database()
    # K-2a: a decision's signing key must be registered ACTIVE before first use
    await security_admin(db, "SELECT panasa.register_signing_key($1, $2)", TEST_ISSUER, TEST_KID)
    yield db
    await drop_database(db)


@pytest.fixture
async def fresh_database() -> AsyncIterator[ProvisionedDatabase]:
    """Provisioned but NOT migrated."""
    db = await create_database(migrated=False)
    yield db
    await drop_database(db)


@pytest.fixture(scope="session", autouse=True)
async def drop_tenant_roles() -> AsyncIterator[None]:
    yield
    if not CREATED_ROLES:
        return  # never touched the shared cluster
    claim_shared_cluster(role_settings("postgres", "panasa"))
    provisioner = await connect(
        role_settings("panasa_provisioner", "panasa"), application_name="test-cleanup"
    )
    try:
        for role in sorted(CREATED_ROLES):
            await provisioner.execute(f"DROP ROLE IF EXISTS {role}")
    finally:
        await provisioner.close()


def pytest_collection_modifyitems(items: list[pytest.Item]) -> None:
    """Tests that restart the database always run last."""
    items.sort(key=lambda item: item.get_closest_marker("docker") is not None)


register_local_secret_directory(SECRETS)  # D16F B7-A


def compose_isolation() -> Any:
    """The disposable-stack guard (deploy/local/compose_isolation.py, P2-R1): every Docker
    Compose call made by a test goes through its ``compose_run``, which refuses anything not
    provably owned by this test run (never the persistent project)."""
    import importlib.util
    import sys

    path = Path(__file__).resolve().parents[3] / "deploy" / "local" / "compose_isolation.py"
    name = "panasa_compose_isolation"
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, path)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
    return sys.modules[name]
