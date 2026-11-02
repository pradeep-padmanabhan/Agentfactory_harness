"""Factory settings from the environment only. LOCAL development/test only (refused
anywhere else, like the local authentication it uses)."""

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from panasa_factory_api.decision_authority_client import (
    DecisionAuthoritySettings,
    DecisionAuthoritySettingsError,
)
from panasa_factory_api.local_auth import ensure_local

ENV_DATA_DIR: Final = "PANASA_FACTORY_DATA_DIR"
ENV_CATALOG: Final = "PANASA_MODEL_CATALOG_FILE"
ENV_RUNTIME_PYTHON: Final = "PANASA_RUNTIME_PYTHON"
ENV_ENGINE: Final = "PANASA_ENGINE"
ENV_TEST_ACTIVATION: Final = "PANASA_ORCHESTRATOR_TEST_ACTIVATION"
TEST_ACTIVATION_VALUE: Final = "enabled-incomplete"
ENV_RUN_TIMEOUT: Final = "PANASA_RUN_TIMEOUT_SECONDS"
ENV_CORS_ORIGINS: Final = "PANASA_FACTORY_CORS_ORIGINS"
DEFAULT_CORS_ORIGINS: Final = ("http://localhost:5173", "http://127.0.0.1:5173")


ENV_TENANT_CREDENTIALS: Final = "PANASA_TENANT_CREDENTIALS_DIR"
DB_ENDPOINT_KEYS: Final = (
    "PANASA_DB_HOST",
    "PANASA_DB_PORT",
    "PANASA_DB_NAME",
    "PANASA_DB_SSLMODE",
    "PANASA_DB_SSLROOTCERT",
)


# Connection-pool and server-side session bounds (defaults; each overridable, bounded).
# Statement and idle-transaction bounds can only be TIGHTER than the Factory role's own
# defaults set at provisioning (60 s / 30 s, ``panasa_providers_postgres.tenancy``).
DB_LIMITS: Final = {
    "PANASA_DB_POOL_MAX_SIZE": ("pool_max_size", 8, 1, 64),
    "PANASA_DB_ACQUIRE_TIMEOUT_MS": ("acquire_timeout_ms", 10_000, 100, 60_000),
    "PANASA_DB_STATEMENT_TIMEOUT_MS": ("statement_timeout_ms", 30_000, 100, 60_000),
    "PANASA_DB_LOCK_TIMEOUT_MS": ("lock_timeout_ms", 10_000, 100, 120_000),
    "PANASA_DB_IDLE_TX_TIMEOUT_MS": ("idle_in_transaction_timeout_ms", 30_000, 1_000, 30_000),
}


class SettingsError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class DatabaseLimits:
    pool_max_size: int = 8
    acquire_timeout_ms: int = 10_000
    statement_timeout_ms: int = 30_000
    lock_timeout_ms: int = 10_000
    idle_in_transaction_timeout_ms: int = 30_000


def database_limits(env: Mapping[str, str]) -> DatabaseLimits:
    values: dict[str, int] = {}
    for key, (field, _default, low, high) in DB_LIMITS.items():
        raw = env.get(key)
        if raw is None or raw == "":
            continue
        if not raw.isdigit() or not low <= int(raw) <= high:
            raise SettingsError(f"invalid_or_missing:{key}")
        values[field] = int(raw)
    return DatabaseLimits(**values)


@dataclass(frozen=True, slots=True)
class FactoryDatabaseSettings:
    """The shared PostgreSQL endpoint plus per-tenant credentials (D16-C decision 1).

    ``credentials_dir/<tenant>/factory`` and ``…/runtime`` hold each tenant's role passwords
    (written by the tenant provisioning tool; a secret-manager mount in a VPC). The Factory
    reads only ``factory`` files; a runtime is given only its own tenant's ``runtime`` file."""

    endpoint: tuple[tuple[str, str], ...]
    credentials_dir: Path
    limits: DatabaseLimits = DatabaseLimits()

    def credential_file(self, tenant_id: str, workload: str) -> Path:
        if not tenant_id or "/" in tenant_id or "\\" in tenant_id or tenant_id.startswith("."):
            raise SettingsError("invalid_tenant")
        return self.credentials_dir / tenant_id / workload

    def runtime_env(self, tenant_id: str) -> dict[str, str]:
        from panasa_providers_postgres.tenancy import role_name

        return {
            **dict(self.endpoint),
            "PANASA_DB_USER": role_name(tenant_id, "runtime"),
            "PANASA_DB_PASSWORD_FILE": str(self.credential_file(tenant_id, "runtime")),
        }

    def factory_settings(self, tenant_id: str) -> Any:
        """``DatabaseSettings`` for the tenant's Factory role, or ``None`` (unknown tenant)."""
        from panasa_providers_postgres.settings import DatabaseSettings
        from panasa_providers_postgres.tenancy import role_name

        path = self.credential_file(tenant_id, "factory")
        if not path.is_file():
            return None
        env = {
            **dict(self.endpoint),
            "PANASA_DB_USER": role_name(tenant_id, "factory"),
            "PANASA_DB_PASSWORD_FILE": str(path),
        }
        return DatabaseSettings.from_env(env)

    def tenants(self) -> list[str]:
        if not self.credentials_dir.is_dir():
            return []
        return sorted(p.name for p in self.credentials_dir.iterdir() if (p / "factory").is_file())


@dataclass(frozen=True, slots=True)
class FactorySettings:
    environment: str
    data_dir: Path
    catalog_file: Path
    runtime_python: Path | None
    engine: str
    orchestrator_test_activation: bool
    run_timeout_seconds: str | None
    database: FactoryDatabaseSettings
    cors_origins: tuple[str, ...] = DEFAULT_CORS_ORIGINS
    # D16-C D-B: the Decision Authority (mutual TLS); None = not configured
    decision_authority: DecisionAuthoritySettings | None = None

    @property
    def accounts_database(self) -> Path:
        return self.data_dir / "accounts.sqlite"

    @property
    def token_key(self) -> Path:
        return self.data_dir / "token_key"

    @property
    def runtimes_dir(self) -> Path:
        return self.data_dir / "runtimes"

    @property
    def tenants_dir(self) -> Path:
        return self.data_dir / "tenants"

    @property
    def platform_security_log(self) -> Path:
        """Pre-authentication events only (no tenant); tenant audit is in PostgreSQL."""
        return self.data_dir / "platform_security.jsonl"


def load_settings(env: Mapping[str, str]) -> FactorySettings:
    ensure_local(env)
    problems = []
    data = env.get(ENV_DATA_DIR)
    if not data:
        problems.append(ENV_DATA_DIR)
    catalog = env.get(ENV_CATALOG)
    if not catalog:
        problems.append(ENV_CATALOG)
    engine = env.get(ENV_ENGINE, "local")
    if engine not in ("local", "langgraph"):
        problems.append(ENV_ENGINE)
    activation = env.get(ENV_TEST_ACTIVATION, "")
    if activation not in ("", TEST_ACTIVATION_VALUE):
        problems.append(ENV_TEST_ACTIVATION)
    credentials = env.get(ENV_TENANT_CREDENTIALS)
    if not credentials:
        problems.append(ENV_TENANT_CREDENTIALS)
    for key in ("PANASA_DB_HOST", "PANASA_DB_NAME"):
        if not env.get(key):
            problems.append(key)
    if problems or data is None or catalog is None or credentials is None:
        raise SettingsError("invalid_or_missing:" + ",".join(problems))
    python = env.get(ENV_RUNTIME_PYTHON)
    origins = tuple(o.strip() for o in env.get(ENV_CORS_ORIGINS, "").split(",") if o.strip())
    if any(
        o == "*" or not o.startswith(("http://localhost:", "http://127.0.0.1:")) for o in origins
    ):
        raise SettingsError(f"invalid_or_missing:{ENV_CORS_ORIGINS}")  # local origins only
    try:
        decision_authority = DecisionAuthoritySettings.from_env(env)
    except DecisionAuthoritySettingsError as error:
        raise SettingsError(str(error)) from None
    return FactorySettings(
        environment=env["RUNTIME_ENVIRONMENT"],
        data_dir=Path(data),
        catalog_file=Path(catalog),
        runtime_python=Path(python) if python else None,
        engine=engine,
        orchestrator_test_activation=activation == TEST_ACTIVATION_VALUE,
        run_timeout_seconds=env.get(ENV_RUN_TIMEOUT),
        database=FactoryDatabaseSettings(
            endpoint=tuple((k, env[k]) for k in DB_ENDPOINT_KEYS if env.get(k)),
            credentials_dir=Path(credentials),
            limits=database_limits(env),
        ),
        cors_origins=origins or DEFAULT_CORS_ORIGINS,
        decision_authority=decision_authority,
    )
