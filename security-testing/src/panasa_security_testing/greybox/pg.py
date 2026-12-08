"""Disposable PostgreSQL for grey-box runs (approval R3 of AR-20261208-AI-SECURITY-P2-01).

One throwaway CONTAINER per session, created from the local PostgreSQL image that is already
present (``--pull never``; no download):

- unique name ``panasa-sectest-pg-<hex>`` and label ``panasa.sectest=p2``;
- temporary credentials: random passwords written to a fresh secrets directory OUTSIDE the
  repository, mounted read-only at ``/run/secrets`` (never in argv or environment variables);
- isolated storage: the data directory is a tmpfs inside the container (no volume, nothing
  persists after removal);
- a dedicated loopback port, never 55532 (the persistent cluster) nor 55432.

Inside it, a fresh database named like the product test harnesses' disposable databases
(``panasa_f_<12 hex>``) is provisioned with the SAME provisioning SQL and migrations as the
product container, and each synthetic tenant gets its own runtime and Factory login roles.

``teardown`` removes the container, then overwrites and deletes the secrets directory, and
reports what was cleaned so the evidence can show it.
"""

from __future__ import annotations

import contextlib
import json
import secrets
import shutil
import socket
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

import asyncpg
from panasa_providers_postgres.connection import connect
from panasa_providers_postgres.disposable import mark_disposable
from panasa_providers_postgres.migrations import migrate
from panasa_providers_postgres.settings import DatabaseSettings
from panasa_providers_postgres.tenancy import TenantCredential, provision, role_name

REPO: Final = Path(__file__).resolve().parents[4]
INITDB: Final = REPO / "deploy" / "local" / "postgres" / "initdb"
# pgvector/pgvector:0.8.7-pg17-trixie, the digest pinned in deploy/local/compose.yaml.
IMAGE: Final = "sha256:7a7e9f22015b67edb4bef5c59daeebcd7e74bfa570df6ce60ae01237c8648a84"
FORBIDDEN_PORTS: Final = frozenset({55532, 55432, 5432})
LABEL: Final = "panasa.sectest=p2"
NAME_PREFIX: Final = "panasa-sectest-pg-"
ADMIN_DB: Final = "sectest_admin"
SECRET_NAMES: Final = ("pg_bootstrap", "pg_migrator", "pg_provisioner", "pg_ops", "pg_secadmin")
ADMIN_USERS: Final = {
    "postgres": "pg_bootstrap",
    "panasa_migrator": "pg_migrator",
    "panasa_provisioner": "pg_provisioner",
    "panasa_ops": "pg_ops",
    "panasa_secadmin_login": "pg_secadmin",
}


class DisposableDatabaseError(RuntimeError):
    pass


def _docker(*args: str, check: bool = True, timeout: float = 120) -> str:
    done = subprocess.run(  # noqa: S603 - fixed argv, no shell
        ["docker", *args],  # noqa: S607
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    if check and done.returncode != 0:
        raise DisposableDatabaseError(f"docker {args[0]} failed (exit {done.returncode})")
    return done.stdout.strip()


def _free_port() -> int:
    for _ in range(50):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            port = int(s.getsockname()[1])
        if port not in FORBIDDEN_PORTS:
            return port
    raise DisposableDatabaseError("no free port")


@dataclass
class DisposablePostgres:
    """The container. ``start`` / ``teardown``; ``settings(user, database)`` for admin logins."""

    name: str = field(default_factory=lambda: NAME_PREFIX + secrets.token_hex(6))
    port: int = field(default_factory=_free_port)
    secrets_dir: Path = field(
        default_factory=lambda: Path(tempfile.mkdtemp(prefix="panasa-sectest-secrets-"))
    )
    _passwords: dict[str, str] = field(default_factory=dict, repr=False)
    started: bool = False

    def start(self, timeout: float = 120.0) -> None:
        if self.port in FORBIDDEN_PORTS:
            raise DisposableDatabaseError("refusing a reserved port")
        for secret in SECRET_NAMES:
            value = secrets.token_urlsafe(32)
            self._passwords[secret] = value
            (self.secrets_dir / secret).write_text(value, encoding="utf-8")
        _docker(
            "run",
            "-d",
            "--pull",
            "never",
            "--name",
            self.name,
            "--label",
            LABEL,
            "-p",
            f"127.0.0.1:{self.port}:5432",
            "--tmpfs",
            "/var/lib/postgresql/data:rw,size=1g",
            "-e",
            f"POSTGRES_DB={ADMIN_DB}",
            "-e",
            "POSTGRES_USER=postgres",
            "-e",
            "POSTGRES_PASSWORD_FILE=/run/secrets/pg_bootstrap",
            "-e",
            "POSTGRES_INITDB_ARGS=--auth-host=scram-sha-256 --auth-local=peer",
            "-v",
            f"{self.secrets_dir}:/run/secrets:ro",
            "-v",
            f"{INITDB}:/docker-entrypoint-initdb.d:ro",
            IMAGE,
            "postgres",
            "-c",
            "password_encryption=scram-sha-256",
            "-c",
            "max_connections=200",
        )
        self.started = True
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            logs = subprocess.run(  # noqa: S603
                ["docker", "logs", self.name],  # noqa: S607
                capture_output=True,
                text=True,
                check=False,
            )
            text = logs.stdout + logs.stderr
            # the entrypoint restarts the server after initdb scripts; wait for the 2nd ready
            ready = text.count("database system is ready to accept connections") >= 2
            if ready and self._can_connect():
                return
            if "exited" in _docker("inspect", "-f", "{{.State.Status}}", self.name, check=False):
                raise DisposableDatabaseError("disposable postgres exited during start")
            time.sleep(1.0)
        raise DisposableDatabaseError("disposable postgres did not become ready")

    def _can_connect(self) -> bool:
        import asyncio

        async def probe() -> bool:
            try:
                conn = await asyncpg.connect(
                    host="127.0.0.1",
                    port=self.port,
                    user="postgres",
                    password=self._passwords["pg_bootstrap"],
                    database=ADMIN_DB,
                    timeout=5,
                )
            except Exception:
                return False
            await conn.close()
            return True

        return asyncio.run(probe())

    def settings(self, user: str, database: str) -> DatabaseSettings:
        return DatabaseSettings(
            host="127.0.0.1",
            port=self.port,
            database=database,
            user=user,
            password=self._passwords[ADMIN_USERS[user]],
            sslmode="disable",
        )

    def teardown(self) -> dict[str, Any]:
        """Remove the container (and its tmpfs), then the temporary credentials."""
        report: dict[str, Any] = {"container": self.name, "port": self.port}
        if self.started:
            _docker("rm", "-f", "-v", self.name, check=False)
        report["container_remaining"] = bool(
            _docker("ps", "-a", "-q", "--filter", f"name=^{self.name}$", check=False)
        )
        for path in self.secrets_dir.glob("*"):
            with contextlib.suppress(OSError):
                path.write_text("x" * 64, encoding="utf-8")
        shutil.rmtree(self.secrets_dir, ignore_errors=True)
        report["secrets_dir_remaining"] = self.secrets_dir.exists()
        self._passwords.clear()
        return report


def leftover_containers() -> list[str]:
    """Any container carrying the suite's label (should be empty after a session)."""
    out = _docker("ps", "-a", "--filter", f"label={LABEL}", "--format", "{{.Names}}", check=False)
    return [n for n in out.splitlines() if n]


@dataclass
class Tenant:
    tenant_id: str
    runtime: TenantCredential
    factory: TenantCredential
    runtime_secret_file: Path


@dataclass
class DisposableDatabase:
    """A provisioned and migrated database inside the disposable container."""

    pg: DisposablePostgres
    name: str = field(default_factory=lambda: "panasa_f_" + secrets.token_hex(6))
    tenants: dict[str, Tenant] = field(default_factory=dict)
    signing_keys: list[tuple[str, str]] = field(default_factory=list)

    async def create(self, issuer: str, kid: str) -> None:
        admin = await connect(self.pg.settings("postgres", ADMIN_DB), application_name="sectest")
        try:
            await admin.execute(f'CREATE DATABASE "{self.name}"')
            await mark_disposable(admin, self.name, "sectest")
        finally:
            await admin.close()
        boot = await connect(self.pg.settings("postgres", self.name), application_name="sectest")
        try:
            await boot.execute((INITDB / "20_provision_database.sql").read_text("utf-8"))
        finally:
            await boot.close()
        migrator = await connect(
            self.pg.settings("panasa_migrator", self.name), application_name="sectest"
        )
        try:
            await migrate(migrator)
        finally:
            await migrator.close()
        await self.register_signing_key(issuer, kid)

    async def register_signing_key(self, issuer: str, kid: str) -> None:
        sec = await connect(
            self.pg.settings("panasa_secadmin_login", self.name), application_name="sectest"
        )
        try:
            await sec.execute("SELECT panasa.register_signing_key($1, $2)", issuer, kid)
        finally:
            await sec.close()
        self.signing_keys.append((issuer, kid))

    async def add_tenant(self, tenant_id: str, secret_dir: Path) -> Tenant:
        prov = await connect(
            self.pg.settings("panasa_provisioner", self.name), application_name="sectest"
        )
        try:
            runtime = await provision(prov, tenant_id, "runtime")
            factory = await provision(prov, tenant_id, "factory")
        finally:
            await prov.close()
        secret_dir.mkdir(parents=True, exist_ok=True)
        secret_file = secret_dir / f"runtime_db_password_{secrets.token_hex(4)}"
        secret_file.write_text(runtime.password, encoding="utf-8")
        tenant = Tenant(tenant_id, runtime, factory, secret_file)
        self.tenants[tenant_id] = tenant
        return tenant

    async def add_decider(self, tenant_id: str) -> None:
        """Provision the tenant's Decision Authority login (needed before enforcement can be
        enabled). The password is kept in memory only."""
        prov = await connect(
            self.pg.settings("panasa_provisioner", self.name), application_name="sectest"
        )
        try:
            await provision(prov, tenant_id, "decider")
        finally:
            await prov.close()

    async def secadmin(self, sql: str, *args: Any) -> Any:
        """Run one statement as the security-administration login (disposable DB only)."""
        sec = await connect(
            self.pg.settings("panasa_secadmin_login", self.name), application_name="sectest"
        )
        try:
            return await sec.execute(sql, *args)
        finally:
            await sec.close()

    def login(self, tenant_id: str, workload: str = "runtime") -> DatabaseSettings:
        t = self.tenants[tenant_id]
        cred = t.runtime if workload == "runtime" else t.factory
        return self.pg.settings("panasa_ops", self.name).__class__(
            host="127.0.0.1",
            port=self.pg.port,
            database=self.name,
            user=cred.role,
            password=cred.password,
            sslmode="disable",
        )

    def runtime_env(self, tenant_id: str) -> dict[str, str]:
        t = self.tenants[tenant_id]
        return {
            "PANASA_STORE_BACKEND": "postgres",
            "PANASA_DB_HOST": "127.0.0.1",
            "PANASA_DB_PORT": str(self.pg.port),
            "PANASA_DB_NAME": self.name,
            "PANASA_DB_USER": t.runtime.role,
            "PANASA_DB_PASSWORD_FILE": str(t.runtime_secret_file),
            "PANASA_DB_SSLMODE": "disable",
        }

    async def ops(self, sql: str, *args: Any) -> list[dict[str, Any]]:
        """INDEPENDENT read-only evidence: the administrative read-only role (BYPASSRLS,
        default_transaction_read_only), never the runtime's own credential."""
        conn = await connect(self.pg.settings("panasa_ops", self.name), application_name="sectest")
        try:
            return [dict(r) for r in await conn.fetch(sql, *args)]
        finally:
            await conn.close()

    async def as_login(
        self,
        tenant_id: str,
        sql: str,
        *args: Any,
        workload: str = "runtime",
        claimed_tenant: str | None = None,
    ) -> Any:
        """Run one statement AS the tenant's own login (attacker-holds-credential scenarios).
        Sets the transaction-local tenant context the way the product's ``scoped`` does
        (``claimed_tenant`` lets an attacker claim ANOTHER tenant's id); returns rows or the
        status text."""
        conn = await connect(self.login(tenant_id, workload), application_name="sectest-attacker")
        try:
            async with conn.transaction():
                await conn.execute(
                    "SELECT set_config('app.tenant_id', $1, true), "
                    "set_config('search_path', 'panasa, extensions', true)",
                    claimed_tenant or tenant_id,
                )
                if sql.lstrip().upper().startswith(("SELECT", "WITH")):
                    return [dict(r) for r in await conn.fetch(sql, *args)]
                return await conn.execute(sql, *args)
        finally:
            await conn.close()

    async def drop(self) -> None:
        with contextlib.suppress(Exception):
            admin = await connect(self.pg.settings("postgres", ADMIN_DB), application_name="s")
            try:
                await admin.execute(f'DROP DATABASE IF EXISTS "{self.name}" WITH (FORCE)')
                for t in self.tenants.values():
                    for role in (t.runtime.role, t.factory.role):
                        await admin.execute(f"DROP ROLE IF EXISTS {role}")
            finally:
                await admin.close()
        for t in self.tenants.values():
            with contextlib.suppress(OSError):
                t.runtime_secret_file.write_text("x" * 48, encoding="utf-8")
                t.runtime_secret_file.unlink()


def role_of(tenant_id: str, workload: str) -> str:
    return role_name(tenant_id, workload)  # type: ignore[arg-type]


def dumps(rows: Any) -> str:
    return json.dumps(rows, default=str, sort_keys=True)
