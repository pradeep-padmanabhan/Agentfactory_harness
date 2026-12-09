"""TEST SUPPORT (D16-C C1d): every Factory test runs on the REAL PostgreSQL container.

``FactoryDatabase.create`` provisions an isolated database (the container's own provisioning
file and the real migrations), binds the test tenants' OWN runtime and Factory login roles
and writes their passwords to ``<root>/credentials/<tenant>/{runtime,factory}`` (the layout
a VPC secret mount uses). The Factory reads only ``factory`` files; each runtime process it
starts receives only its own tenant's ``runtime`` file."""

import asyncio
import json
import os
import secrets
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

from panasa_providers_postgres.connection import connect
from panasa_providers_postgres.disposable import mark_disposable
from panasa_providers_postgres.migrations import migrate
from panasa_providers_postgres.redaction import register_secret
from panasa_providers_postgres.settings import DatabaseSettings
from panasa_providers_postgres.shared_cluster_lock import claim_shared_cluster
from panasa_providers_postgres.tenancy import provision, role_name

LOCAL: Final = Path(__file__).resolve().parents[2] / "deploy" / "local"
SECRETS: Final = LOCAL / "secrets"
PORT: Final = int(os.environ.get("PANASA_PG_PORT", "55432"))  # as in providers-postgres
TENANTS: Final = ("tenant-a", "tenant-b")
_ADMIN: Final = {
    "postgres": "pg_bootstrap",
    "panasa_migrator": "pg_migrator",
    "panasa_provisioner": "pg_provisioner",
    "panasa_ops": "pg_ops",
    "panasa_secadmin_login": "pg_secadmin",
}
_PASSWORDS: dict[tuple[str, str], str] = {}
ROLES: set[str] = set()
DATABASES: list["FactoryDatabase"] = []


def admin(user: str, database: str) -> DatabaseSettings:
    password = (SECRETS / _ADMIN[user]).read_text(encoding="utf-8").strip()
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


@dataclass
class FactoryDatabase:
    root: Path
    name: str = field(default_factory=lambda: "panasa_f_" + secrets.token_hex(6))
    activate: frozenset[str] = frozenset()
    """GATED migrations to activate on this DISPOSABLE database (e.g. 0027 for R3)."""

    @property
    def credentials(self) -> Path:
        return self.root / "credentials"

    def env(self) -> dict[str, str]:
        return {
            "PANASA_DB_HOST": "127.0.0.1",
            "PANASA_DB_PORT": str(PORT),
            "PANASA_DB_NAME": self.name,
            "PANASA_DB_SSLMODE": "disable",
            "PANASA_TENANT_CREDENTIALS_DIR": str(self.credentials),
        }

    async def register_signing_keys(self, issuer: str, kids: list[str]) -> None:
        """K-2a (migration 0016): a decision's signing key must be registered ACTIVE by the
        security-administration login before first use, as in production."""
        secadmin = await connect(admin("panasa_secadmin_login", self.name), application_name="test")
        try:
            for kid in kids:
                await secadmin.execute("SELECT panasa.register_signing_key($1, $2)", issuer, kid)
        finally:
            await secadmin.close()

    async def create(self) -> None:
        # one runner at a time on the shared cluster (shared_cluster_lock)
        claim_shared_cluster(admin("postgres", "panasa"))
        bootstrap = await connect(admin("postgres", "panasa"), application_name="test")
        try:
            await bootstrap.execute(f'CREATE DATABASE "{self.name}"')
            await mark_disposable(bootstrap, self.name, "control-plane")
        finally:
            await bootstrap.close()
        db = await connect(admin("postgres", self.name), application_name="test")
        try:
            sql = (LOCAL / "postgres" / "initdb" / "20_provision_database.sql").read_text("utf-8")
            await db.execute(sql)
        finally:
            await db.close()
        migrator = await connect(admin("panasa_migrator", self.name), application_name="test")
        try:
            await migrate(migrator, activate=set(self.activate))
        finally:
            await migrator.close()
        provisioner = await connect(admin("panasa_provisioner", self.name), application_name="t")
        try:
            for tenant in TENANTS:
                folder = self.credentials / tenant
                folder.mkdir(parents=True, exist_ok=True)
                for workload in ("runtime", "factory"):
                    credential = await provision(
                        provisioner,
                        tenant,
                        workload,  # type: ignore[arg-type]
                        password=role_password(role_name(tenant, workload)),
                    )
                    _PASSWORDS[(tenant, workload)] = credential.password
                    ROLES.add(credential.role)
                    (folder / workload).write_text(credential.password, encoding="utf-8")
        finally:
            await provisioner.close()
        DATABASES.append(self)

    async def drop(self) -> None:
        bootstrap = await connect(admin("postgres", "panasa"), application_name="test")
        try:
            await bootstrap.execute(f'DROP DATABASE IF EXISTS "{self.name}" WITH (FORCE)')
        finally:
            await bootstrap.close()

    async def decider(self, tenant: str) -> Path:
        """D16-C D-B: provision the tenant's Decision Authority login; returns the password
        FILE (the only credential the Decision Authority receives)."""
        provisioner = await connect(admin("panasa_provisioner", self.name), application_name="t")
        try:
            credential = await provision(
                provisioner,
                tenant,
                "decider",
                password=role_password(role_name(tenant, "decider")),
            )
        finally:
            await provisioner.close()
        ROLES.add(credential.role)
        # outside the Factory's credentials directory, which runtimes are given paths into:
        # only the Decision Authority receives this file
        folder = self.root / "decision-authority-secrets" / tenant
        folder.mkdir(parents=True, exist_ok=True)
        path = folder / "decider"
        path.write_text(credential.password, encoding="utf-8")
        return path

    async def relay(self, tenant: str) -> str:
        """D16-C D3 (0022): provision the tenant's customer approval relay login (the only
        writer of customer-signed approvals); returns its password. Kept out of the Factory's
        credentials directory: neither the Factory nor a runtime receives it."""
        provisioner = await connect(admin("panasa_provisioner", self.name), application_name="t")
        try:
            credential = await provision(
                provisioner,
                tenant,
                "relay",
                password=role_password(role_name(tenant, "relay")),
            )
        finally:
            await provisioner.close()
        ROLES.add(credential.role)
        return credential.password

    async def beat(self, tenant: str) -> None:
        """One Decision Authority heartbeat for ``tenant`` through its OWN decider login
        (what its authority process does every beat)."""
        role = role_name(tenant, "decider")
        settings = admin("postgres", self.name).with_user(role, role_password(role))
        connection = await connect(settings, application_name="test")
        try:
            async with connection.transaction():
                await connection.execute("SELECT set_config('app.tenant_id', $1, true)", tenant)
                await connection.fetchval("SELECT panasa.decision_authority_heartbeat()")
        finally:
            await connection.close()

    async def apply_contract(self) -> None:
        """ACTIVATE the bundled, gated global contract (0019) on this throwaway database
        only, exactly as `panasa-db migrate --activate decision_authority_contract` does:
        the runtime role loses every decision-writing privilege."""
        migrator = await connect(admin("panasa_migrator", self.name), application_name="test")
        try:
            await migrate(migrator, activate={"decision_authority_contract"})
        finally:
            await migrator.close()

    async def security_admin(self, sql: str, *args: Any) -> Any:
        """One statement as the security-administration login (its functions only)."""
        secadmin = await connect(admin("panasa_secadmin_login", self.name), application_name="t")
        try:
            return await secadmin.fetchval(sql, *args)
        finally:
            await secadmin.close()

    async def as_owner(self, sql: str, *args: Any) -> None:
        """A platform-administrator change (the schema owner), e.g. the global catalogue."""
        owner = await connect(admin("panasa_migrator", self.name), application_name="test")
        try:
            await owner.execute(sql, *args)
        finally:
            await owner.close()

    async def query(self, sql: str, *args: Any) -> list[dict[str, Any]]:
        ops = await connect(admin("panasa_ops", self.name), application_name="test")
        try:
            return [dict(r) for r in await ops.fetch(sql, *args)]
        finally:
            await ops.close()

    async def audit(self, tenant: str) -> list[dict[str, Any]]:
        """EVERY audit event of the tenant (runtimes and Factory), in chain order."""
        rows = await self.query(
            "SELECT event FROM panasa.audit_events WHERE tenant_id = $1 ORDER BY sequence", tenant
        )
        return [json.loads(r["event"]) for r in rows]

    def runtime_events(self, tenant: str, agent: str) -> list[dict[str, Any]]:
        """Synchronous (for sync helpers inside async tests): the runtime audit events of
        one agent, from PostgreSQL (runtimes write no local audit file)."""
        with ThreadPoolExecutor(max_workers=1) as pool:
            events = pool.submit(asyncio.run, self.audit(tenant)).result()
        return [e for e in events if e.get("source") != "factory" and e.get("agent_id") == agent]

    def tree_attempts(self, tenant: str) -> list[dict[str, Any]]:
        with ThreadPoolExecutor(max_workers=1) as pool:
            return pool.submit(
                asyncio.run,
                self.query(
                    "SELECT run_ref, state FROM panasa.model_tree_attempts WHERE tenant_id = $1",
                    tenant,
                ),
            ).result()


async def drop_roles() -> None:
    # one runner at a time on the shared cluster (shared_cluster_lock)
    claim_shared_cluster(admin("postgres", "panasa"))
    provisioner = await connect(admin("panasa_provisioner", "panasa"), application_name="test")
    try:
        for role in sorted(ROLES):
            await provisioner.execute(f"DROP ROLE IF EXISTS {role}")
    finally:
        await provisioner.close()


def run(coroutine: Any) -> Any:
    return asyncio.run(coroutine)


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
