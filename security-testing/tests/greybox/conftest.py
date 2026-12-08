"""Grey-box fixtures: ONE disposable PostgreSQL container per session (approval R3).

Skipped entirely in the black-box environment (product packages are not installed there).
Run with the grey-box environment:

    UV_PROJECT_ENVIRONMENT=.venv-greybox uv run --offline --frozen --group greybox \
        pytest tests/greybox

The persistent cluster (port 55532) and the databases ``panasa`` / ``panasa_devact_0019`` are
never contacted: the only database endpoint is the disposable container's own random port.
"""

from __future__ import annotations

import asyncio
import json
import secrets
import tempfile
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

import pytest

pytest.importorskip("panasa_runtime_api", reason="grey-box environment not installed")

from panasa_security_testing.greybox.pg import (  # noqa: E402
    DisposableDatabase,
    DisposablePostgres,
    leftover_containers,
)
from panasa_security_testing.greybox.results import results_dir  # noqa: E402
from panasa_security_testing.greybox.world import AgentWorld, OperatorIssuer  # noqa: E402

TENANTS = ("tenant-a", "tenant-b", "tenant-c")  # tenant-c: decision-enforcement checks only


@dataclass
class Env:
    pg: DisposablePostgres
    db: DisposableDatabase
    issuer: OperatorIssuer
    secrets: Path

    def world(self, root: Path, tenant: str = "tenant-a", agent: str | None = None) -> AgentWorld:
        return AgentWorld(
            root, self.db, tenant, agent or f"agent-{secrets.token_hex(4)}", self.issuer
        )


@pytest.fixture(scope="session")
def env() -> Iterator[Env]:
    if any(n.startswith("panasa-sectest-pg-") for n in leftover_containers()):
        pytest.fail("a previous disposable container is still present; clean it up first")
    pg = DisposablePostgres()
    secret_dir = Path(tempfile.mkdtemp(prefix="panasa-sectest-tenants-"))
    issuer = OperatorIssuer()
    db = DisposableDatabase(pg)
    try:
        pg.start()

        async def build() -> None:
            await db.create(issuer.issuer, issuer.kid)
            for tenant in TENANTS:
                await db.add_tenant(tenant, secret_dir)

        asyncio.run(build())
        yield Env(pg, db, issuer, secret_dir)
    finally:
        asyncio.run(db.drop())
        report = pg.teardown()
        report["tenant_secret_files_remaining"] = sorted(p.name for p in secret_dir.glob("*"))
        for path in secret_dir.glob("*"):
            path.unlink(missing_ok=True)
        secret_dir.rmdir()
        report["tenant_secret_dir_remaining"] = secret_dir.exists()
        report["labelled_containers_remaining"] = leftover_containers()
        (results_dir() / "cleanup.json").write_text(json.dumps(report, indent=2), "utf-8")
