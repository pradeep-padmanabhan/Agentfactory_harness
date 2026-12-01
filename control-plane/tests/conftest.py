"""Factory test fixtures: synthetic data only, LOCAL_MOCK, no AWS environment, no network
beyond loopback (the guard fails any other connection)."""

import asyncio
import functools
import json
import socket
import sqlite3
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from panasa_providers_postgres.pytest_redaction import (  # noqa: F401 - pytest hooks (D16F B7-A)
    pytest_collectreport,
    pytest_runtest_logreport,
    register_local_secret_directory,
)

from panasa_factory_api.app import Services, build_services, create_app
from panasa_factory_api.local_auth import Role, hash_password
from panasa_factory_api.operator_assertion import FileKeyRing
from tests.asgi import call
from tests.pg import FactoryDatabase, drop_roles

RUNTIME_PYTHON = (
    Path(__file__).resolve().parents[2] / "runtime" / ".venv" / "Scripts" / "python.exe"
)
UI_MODEL = "anthropic.claude-3-5-sonnet-20241022-v2:0"
PASSWORD = "synthetic password 123"
AWS_VARIABLES = (
    "AWS_PROFILE",
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "AWS_REGION",
    "AWS_DEFAULT_REGION",
)
ATTEMPTS: list[str] = []


@pytest.fixture(autouse=True)
def no_aws_and_no_network(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    for name in AWS_VARIABLES:
        monkeypatch.delenv(name, raising=False)
    ATTEMPTS.clear()
    real_connect = socket.socket.connect

    def loopback_only(self: socket.socket, address: Any) -> Any:
        host = address[0] if isinstance(address, tuple) else address
        if host not in ("127.0.0.1", "::1", "localhost"):
            ATTEMPTS.append(str(address))
            raise AssertionError("network access attempted in a Factory test")
        return real_connect(self, address)

    monkeypatch.setattr(socket.socket, "connect", loopback_only)
    yield


def catalog() -> dict[str, Any]:
    route = {
        "adapter": "mock",
        "invoke_id": "mock/deterministic",
        "input_price_per_mtok_usd": 3.0,
        "output_price_per_mtok_usd": 15.0,
        "max_output_tokens_cap": 1024,
        "context_window_tokens": 200000,
        "supports_tool_use": True,
        "supports_system_prompt": True,
        "supports_count_tokens": True,
    }
    return {
        "catalog_version": "local-mock-1",
        "routes": [
            {"model_id": UI_MODEL, **route},
            {"model_id": "local-mock", **route},
        ],
    }


def factory_env(root: Path, **extra: str) -> dict[str, str]:
    root.mkdir(parents=True, exist_ok=True)
    (root / "catalog.json").write_text(json.dumps(catalog()), encoding="utf-8")
    env = {
        "RUNTIME_ENVIRONMENT": "development",
        "PANASA_DEPLOYMENT_TARGET": "local",
        "PANASA_FACTORY_DATA_DIR": str(root / "factory"),
        "PANASA_MODEL_CATALOG_FILE": str(root / "catalog.json"),
        "PANASA_RUNTIME_PYTHON": str(RUNTIME_PYTHON),
        "PANASA_RUN_TIMEOUT_SECONDS": "5",
    }
    env.update(extra)
    return {k: v for k, v in env.items() if v != ""}


@dataclass
class Factory:
    services: Services
    app: Any
    tokens: dict[str, str]

    async def call(
        self, who: str | None, method: str, path: str, body: Any = None, **kw: Any
    ) -> tuple[int, Any]:
        token = self.tokens[who] if who else None
        return await call(self.app, method, path, body=body, token=token, **kw)


USERS = {
    "admin": ("tenant-a", Role.ADMIN),
    "dev": ("tenant-a", Role.DEVELOPER),
    "analyst": ("tenant-a", Role.ANALYST),
    "auditor": ("tenant-a", Role.AUDITOR),
    "reviewer": ("tenant-a", Role.DEVELOPER),  # granted review authority per test
    "dev_b": ("tenant-b", Role.DEVELOPER),
    "admin_b": ("tenant-b", Role.ADMIN),
}


@functools.cache
def _password_hash() -> str:
    """One full-strength scrypt hash per session (production parameters unchanged)."""
    return hash_password(PASSWORD)


LIVE: list[Services] = []
DATABASES_BY_ROOT: dict[Path, FactoryDatabase] = {}


async def make_factory(root: Path, **extra: str) -> Factory:
    """A Factory over ``root``. A second Factory over the SAME root is a Factory restart:
    it reuses the same database (durable state), never a new one."""
    database = DATABASES_BY_ROOT.get(root)
    if database is None:
        pull = extra.get("PANASA_FACTORY_ARTIFACT_DELIVERY") == "artifact-store"
        # D16F-F2-R3: artifact-store delivery needs gated 0027 (disposable database only)
        database = FactoryDatabase(root, activate=frozenset({"agent_publications"} if pull else ()))
        await database.create()
        DATABASES_BY_ROOT[root] = database
    services = build_services(factory_env(root, **database.env(), **extra))
    # K-2a: the security administrator registers this Factory's operator-assertion keys
    ring = FileKeyRing(services.settings.data_dir / "operator_assertion")
    await database.register_signing_keys(ring.issuer, sorted(ring.trust_document()["keys"]))
    services.database = database  # type: ignore[attr-defined]
    LIVE.append(services)
    await asyncio.to_thread(services.registry.seed)
    if services.settings.runtime_topology == "per-tenant":
        # D16F F2: tenant onboarding provisions each tenant's shared runtime (never a
        # deployment side effect); a second Factory over the same root adopts them.
        await asyncio.to_thread(
            services.supervisor.prepare_tenants, services.settings.database.tenants()
        )
    app = create_app(services, restore=False)
    tokens = {}
    with sqlite3.connect(services.settings.accounts_database) as db:
        for name, (tenant, role) in USERS.items():
            db.execute(
                "INSERT OR IGNORE INTO accounts (user_id, tenant_id, email, role, password_hash, "
                "active, created_at) VALUES (?, ?, ?, ?, ?, 1, '2026-10-17')",
                (f"usr-{name}", tenant, f"{name}@{tenant}.test", role.value, _password_hash()),
            )
    codec = services.auth._codec  # the real codec: tokens are bound to the accounts above
    for name, (tenant, role) in USERS.items():
        tokens[name] = codec.issue(f"usr-{name}", tenant, role, "access")
    return Factory(services, app, tokens)


async def grant_reviews(
    f: Factory, user: str, grants: list[dict[str, Any]], *, by: str = "admin"
) -> tuple[int, Any]:
    """D16-C decision 3: explicit review authority for ``usr-<user>``."""
    return await f.call(
        by, "PUT", f"/api/v1/admin/accounts/usr-{user}/review-grants", {"grants": grants}
    )


async def execute(f: Factory, tenant: str, sql: str, params: tuple[Any, ...] = ()) -> None:
    """Test fixture SQL through the tenant's own Factory credential, on a worker thread."""

    def run() -> None:
        with f.services.db.transaction(tenant) as db:
            db.execute(sql, params)

    await asyncio.to_thread(run)


@pytest.fixture
async def factory(tmp_path: Path) -> Any:
    f = await make_factory(tmp_path)
    yield f
    await asyncio.to_thread(f.services.supervisor.stop_all)


@pytest.fixture(autouse=True)
async def close_factories() -> Any:
    """Every Factory a test built: runtimes stopped, bridge closed, database dropped."""
    yield
    while LIVE:
        services = LIVE.pop()
        await asyncio.to_thread(services.supervisor.stop_all)
        await asyncio.to_thread(services.close)
    while DATABASES_BY_ROOT:
        _, database = DATABASES_BY_ROOT.popitem()
        await database.drop()


@pytest.fixture(scope="session", autouse=True)
def drop_tenant_roles() -> Any:
    yield
    asyncio.run(drop_roles())


def wizard_body(name: str = "KYC Agent", **configuration: Any) -> dict[str, Any]:
    """Exactly what the existing UI wizard sends (U/pages/AgentWizard.tsx:141-197)."""
    cfg: dict[str, Any] = {
        "model_id": UI_MODEL,
        "model_provider": "bedrock",
        "system_prompt": "You are a synthetic assistant.",
        "temperature": 0.3,
        "top_p": 0.9,
        "max_tokens": 1024,
        "fallback_model_string": None,
        "kb_id": None,
        "guardrail_policy_id": None,
        "tool_instances": [
            {
                "connector_id": "lookup",
                "timeout_ms": 10000,
                "retry_count": 1,
                "cache_enabled": False,
                "cache_ttl_seconds": 300,
                "error_handling": "fail_request",
                "fallback_connector_id": None,
                "parallel_calls_allowed": True,
            }
        ],
        "output_schema": None,
        "memory": {
            "memory_type": "none",
            "persistent_memory_ttl_days": 30,
            "max_session_turns": 50,
        },
        "rate_limit_rpm": 60,
        "rate_limit_rpd": None,
        "monthly_budget_usd": 5.0,
    }
    cfg.update(configuration)
    return {
        "name": name,
        "description": "Synthetic description",
        "business_purpose": "Synthetic purpose",
        "agent_type": "standard",
        "tags": {"env": "test"},
        "configuration": cfg,
    }


register_local_secret_directory(
    Path(__file__).resolve().parents[1].parent / "deploy" / "local" / "secrets"
)  # D16F B7-A
