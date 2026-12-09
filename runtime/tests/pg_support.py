"""TEST SUPPORT (D16-C C4): REAL runtime processes with EVERY durable store on PostgreSQL.

``PgWorld`` provisions an isolated database (the same provisioning file and migrations as
the container), binds the tenant's OWN runtime and Factory login roles, and gives the
runtime processes only the runtime credential (a password FILE). ``PgCluster`` is the
local cluster with ``PANASA_STORE_BACKEND=postgres`` for every process; it reads audit
events from PostgreSQL (through the read-only administrative role) and approves pins with
the tenant's Factory credential, as the Factory deployer does (runtimes can only read
approvals)."""

import asyncio
import json
import os
import secrets
from pathlib import Path
from typing import Any, Final

from panasa_providers_postgres.connection import connect
from panasa_providers_postgres.coordination_stores import PgAgentRegistry
from panasa_providers_postgres.disposable import mark_disposable
from panasa_providers_postgres.migrations import migrate
from panasa_providers_postgres.pools import StaticTenantPools, tenant_tx
from panasa_providers_postgres.redaction import register_secret
from panasa_providers_postgres.settings import DatabaseSettings
from panasa_providers_postgres.shared_cluster_lock import claim_shared_cluster
from panasa_providers_postgres.tenancy import TenantCredential, provision, role_name
from panasa_runtime_core.config import FileDefinitionSource

from tests.cluster import TENANT, Cluster

LOCAL: Final = Path(__file__).resolve().parents[2] / "deploy" / "local"
SECRETS: Final = LOCAL / "secrets"
PORT: Final = int(os.environ.get("PANASA_PG_PORT", "55432"))  # as in providers-postgres
_ADMIN_SECRETS: Final = {
    "postgres": "pg_bootstrap",
    "panasa_migrator": "pg_migrator",
    "panasa_provisioner": "pg_provisioner",
    "panasa_ops": "pg_ops",
    "panasa_secadmin_login": "pg_secadmin",
}
# the cluster's Factory signing key (tests.cluster.Cluster), registered per database (K-2a)
CLUSTER_ISSUER: Final = "panasa-factory:test-cluster"
CLUSTER_KID: Final = "oa-test-cluster"


def admin_settings(user: str, database: str) -> DatabaseSettings:
    password = (SECRETS / _ADMIN_SECRETS[user]).read_text(encoding="utf-8").strip()
    return DatabaseSettings(
        host="127.0.0.1",
        port=PORT,
        database=database,
        user=user,
        password=password,
        sslmode="disable",
    )


def role_password(role: str) -> str:
    """Deterministic per local cluster (derived from the local provisioner secret), so every
    test suite computes the SAME password for a shared test tenant role."""
    import hashlib

    seed = (SECRETS / "pg_provisioner").read_text(encoding="utf-8").strip()
    derived = hashlib.sha256(f"{seed}:{role}".encode()).hexdigest()[:48]
    register_secret(derived)  # D16F B7-A: scrubbed from test output
    return derived


class PgWorld:
    def __init__(
        self, root: Path, tenant: str = TENANT, activate: frozenset[str] = frozenset()
    ) -> None:
        self.root = root
        self.tenant = tenant
        self.activate = activate
        """GATED migrations to activate on this DISPOSABLE database (e.g. F3T-E1's 0024)."""
        self.name = "panasa_rt_" + secrets.token_hex(6)
        self.credentials: dict[str, TenantCredential] = {}
        self.runtime_secret = root / "runtime_db_password"

    async def create(self) -> None:
        # one runner at a time on the shared cluster (shared_cluster_lock)
        claim_shared_cluster(admin_settings("postgres", "panasa"))
        admin = await connect(admin_settings("postgres", "panasa"), application_name="test")
        try:
            await admin.execute(f'CREATE DATABASE "{self.name}"')
            await mark_disposable(admin, self.name, "runtime")
        finally:
            await admin.close()
        bootstrap = await connect(admin_settings("postgres", self.name), application_name="test")
        try:
            sql = (LOCAL / "postgres" / "initdb" / "20_provision_database.sql").read_text("utf-8")
            await bootstrap.execute(sql)
        finally:
            await bootstrap.close()
        migrator = await connect(admin_settings("panasa_migrator", self.name), application_name="t")
        try:
            await migrate(migrator, activate=set(self.activate))
        finally:
            await migrator.close()
        # K-2a: the cluster's signing key is registered ACTIVE before any decision
        secadmin = await connect(
            admin_settings("panasa_secadmin_login", self.name), application_name="test"
        )
        try:
            await secadmin.execute(
                "SELECT panasa.register_signing_key($1, $2)", CLUSTER_ISSUER, CLUSTER_KID
            )
        finally:
            await secadmin.close()
        provisioner = await connect(
            admin_settings("panasa_provisioner", self.name), application_name="test"
        )
        try:
            for workload in ("runtime", "factory"):
                self.credentials[workload] = await provision(
                    provisioner,
                    self.tenant,
                    workload,  # type: ignore[arg-type]
                    password=role_password(role_name(self.tenant, workload)),  # type: ignore[arg-type]
                )
        finally:
            await provisioner.close()
        self.root.mkdir(parents=True, exist_ok=True)
        self.runtime_secret.write_text(self.credentials["runtime"].password, encoding="utf-8")

    def settings(self, workload: str) -> DatabaseSettings:
        credential = self.credentials[workload]
        return admin_settings("panasa_ops", self.name).with_user(
            credential.role, credential.password
        )

    def env(self) -> dict[str, str]:
        """What a runtime process receives: its OWN tenant's runtime credential only."""
        return {
            "PANASA_STORE_BACKEND": "postgres",
            "PANASA_DB_HOST": "127.0.0.1",
            "PANASA_DB_PORT": str(PORT),
            "PANASA_DB_NAME": self.name,
            "PANASA_DB_USER": self.credentials["runtime"].role,
            "PANASA_DB_PASSWORD_FILE": str(self.runtime_secret),
            "PANASA_DB_SSLMODE": "disable",
        }

    async def drop(self) -> None:
        admin = await connect(admin_settings("postgres", "panasa"), application_name="test")
        try:
            await admin.execute(f'DROP DATABASE IF EXISTS "{self.name}" WITH (FORCE)')
        finally:
            await admin.close()
        provisioner = await connect(
            admin_settings("panasa_provisioner", "panasa"), application_name="test"
        )
        try:
            for credential in self.credentials.values():
                await provisioner.execute(f"DROP ROLE IF EXISTS {credential.role}")
        finally:
            await provisioner.close()

    async def query(self, sql: str, *args: Any) -> list[dict[str, Any]]:
        ops = await connect(admin_settings("panasa_ops", self.name), application_name="test")
        try:
            return [dict(r) for r in await ops.fetch(sql, *args)]
        finally:
            await ops.close()

    async def grant_reviewer(self, user_id: str, agent_id: str, version: int = 0) -> None:
        """D-1: a tenant admin's review grant, written by the FACTORY role (as in the
        Factory); runtimes read it through migration 0012's read-only column grant."""
        pools = StaticTenantPools({self.tenant: self.settings("factory")}, application_name="t")
        try:
            async with tenant_tx(pools, self.tenant) as db:
                await db.execute(
                    "INSERT INTO panasa.review_grants (tenant_id, user_id, agent_id, version, "
                    "granted_by, granted_at) VALUES ($1, $2, $3, $4, 'admin-grantor', 'now') "
                    "ON CONFLICT DO NOTHING",
                    self.tenant,
                    user_id,
                    agent_id,
                    version,
                )
        finally:
            await pools.close()

    async def revoke_reviewer(self, user_id: str) -> None:
        pools = StaticTenantPools({self.tenant: self.settings("factory")}, application_name="t")
        try:
            async with tenant_tx(pools, self.tenant) as db:
                await db.execute(
                    "DELETE FROM panasa.review_grants WHERE tenant_id = $1 AND user_id = $2",
                    self.tenant,
                    user_id,
                )
        finally:
            await pools.close()

    async def approve(self, definitions: Path, agent_id: str, version: int) -> None:
        pools = StaticTenantPools({self.tenant: self.settings("factory")}, application_name="t")
        try:
            await PgAgentRegistry(pools, FileDefinitionSource(definitions)).approve(
                self.tenant, agent_id, version
            )
        finally:
            await pools.close()


class PgCluster(Cluster):
    def __init__(self, root: Path, world: PgWorld, *, engine: str = "local", **kw: Any) -> None:
        super().__init__(root, engine=engine, **kw)
        self.world = world

    def env(self, agent_id: str, **extra: str) -> dict[str, str]:
        return super().env(agent_id, **{**self.world.env(), **extra})

    def approve_orchestra(self) -> None:
        """The Factory deployer approves every pinned version (runtimes cannot)."""
        for agent_id, artifact in self.artifacts.items():
            asyncio.run(
                self.world.approve(self.data(agent_id) / "definitions", agent_id, artifact.version)
            )

    def audit(self, agent_id: str) -> list[dict[str, Any]]:
        rows = asyncio.run(
            self.world.query(
                "SELECT event FROM panasa.audit_events WHERE tenant_id = $1 ORDER BY sequence",
                self.world.tenant,
            )
        )
        events = [json.loads(r["event"]) for r in rows]
        return [e for e in events if e["agent_id"] == agent_id]

    def decide_detail(
        self,
        agent_id: str,
        review_id: str,
        decision: str = "approved",
        reviewer: str = "reviewer-1",
    ) -> tuple[int, Any]:
        asyncio.run(self.world.grant_reviewer(reviewer, agent_id))
        return super().decide_detail(agent_id, review_id, decision, reviewer)

    def resolve(
        self, agent_id: str, item_id: str, resolution: str, resolver: str = "reviewer-1"
    ) -> tuple[int, Any]:
        asyncio.run(self.world.grant_reviewer(resolver, agent_id))
        return super().resolve(agent_id, item_id, resolution, resolver)

    def no_local_database(self) -> bool:
        """Proof that no durable SQLite store was created by any runtime process."""
        return not any(self.root.rglob("*.sqlite")) and not any(self.root.rglob("*.jsonl"))


def compose_isolation() -> Any:
    """The disposable-stack guard (deploy/local/compose_isolation.py, P2-R1): every Docker
    Compose call made by a test goes through its ``compose_run``, which refuses anything not
    provably owned by this test run (never the persistent project)."""
    import importlib.util
    import sys

    path = Path(__file__).resolve().parents[2] / "deploy" / "local" / "compose_isolation.py"
    name = "panasa_compose_isolation"
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, path)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        sys.modules[name] = module
        spec.loader.exec_module(module)
    return sys.modules[name]
