"""Factory settings from the environment only. LOCAL development/test only (refused
anywhere else, like the local authentication it uses)."""

from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final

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


class SettingsError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class FactorySettings:
    environment: str
    data_dir: Path
    catalog_file: Path
    runtime_python: Path | None
    engine: str
    orchestrator_test_activation: bool
    run_timeout_seconds: str | None
    cors_origins: tuple[str, ...] = DEFAULT_CORS_ORIGINS

    @property
    def database(self) -> Path:
        return self.data_dir / "factory.sqlite"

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
    def audit_file(self) -> Path:
        return self.data_dir / "factory_audit.jsonl"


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
    if problems or data is None or catalog is None:
        raise SettingsError("invalid_or_missing:" + ",".join(problems))
    python = env.get(ENV_RUNTIME_PYTHON)
    origins = tuple(o.strip() for o in env.get(ENV_CORS_ORIGINS, "").split(",") if o.strip())
    if any(
        o == "*" or not o.startswith(("http://localhost:", "http://127.0.0.1:")) for o in origins
    ):
        raise SettingsError(f"invalid_or_missing:{ENV_CORS_ORIGINS}")  # local origins only
    return FactorySettings(
        environment=env["RUNTIME_ENVIRONMENT"],
        data_dir=Path(data),
        catalog_file=Path(catalog),
        runtime_python=Path(python) if python else None,
        engine=engine,
        orchestrator_test_activation=activation == TEST_ACTIVATION_VALUE,
        run_timeout_seconds=env.get(ENV_RUN_TIMEOUT),
        cors_origins=origins or DEFAULT_CORS_ORIGINS,
    )
