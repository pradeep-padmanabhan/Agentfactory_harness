"""Factory settings from the environment only. LOCAL development/test only (refused
anywhere else, like the local authentication it uses).

G3 (D16-E): ``PANASA_FACTORY_AUTH`` selects the authentication mode:

* ``local`` (default): the LOCAL_MOCK accounts and tokens, unchanged (``ensure_local``);
* ``cognito``: bearer access tokens from an AWS Cognito User Pool (``oidc_auth``). Refused if
  any LOCAL_MOCK auth configuration is also present (local account store or signing key in
  the data directory, a local bootstrap password). The rest of the Factory composition (local
  deployer, loopback CORS) is still LOCAL-only in this change: lifting that gate for an AWS
  deployment target is a separate decision (see the G3 design note)."""

import json
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path
from typing import Any, Final

from panasa_factory_api.decision_authority_client import (
    DecisionAuthoritySettings,
    DecisionAuthoritySettingsError,
)
from panasa_factory_api.local_auth import Role, ensure_local
from panasa_factory_api.oidc_auth import (
    DEFAULT_JWKS_TTL,
    DEFAULT_MAX_LIFETIME,
    DEFAULT_ROLE_GROUPS,
    OidcConfigurationError,
    OidcProfile,
    cognito_profile,
)

ENV_DATA_DIR: Final = "PANASA_FACTORY_DATA_DIR"
ENV_CATALOG: Final = "PANASA_MODEL_CATALOG_FILE"
ENV_RUNTIME_PYTHON: Final = "PANASA_RUNTIME_PYTHON"
ENV_ENGINE: Final = "PANASA_ENGINE"
ENV_TEST_ACTIVATION: Final = "PANASA_ORCHESTRATOR_TEST_ACTIVATION"
TEST_ACTIVATION_VALUE: Final = "enabled-incomplete"
ENV_RUN_TIMEOUT: Final = "PANASA_RUN_TIMEOUT_SECONDS"
ENV_CORS_ORIGINS: Final = "PANASA_FACTORY_CORS_ORIGINS"
DEFAULT_CORS_ORIGINS: Final = ("http://localhost:5173", "http://127.0.0.1:5173")


ENV_AUTH: Final = "PANASA_FACTORY_AUTH"
AUTH_MODES: Final = ("local", "cognito")
ENV_COGNITO_REGION: Final = "PANASA_COGNITO_REGION"
ENV_COGNITO_POOL: Final = "PANASA_COGNITO_USER_POOL_ID"
ENV_COGNITO_CLIENTS: Final = "PANASA_COGNITO_APP_CLIENT_IDS"
ENV_COGNITO_JWKS_URL: Final = "PANASA_COGNITO_JWKS_URL"
ENV_COGNITO_JWKS_FILE: Final = "PANASA_COGNITO_JWKS_FILE"
ENV_COGNITO_JWKS_TTL: Final = "PANASA_COGNITO_JWKS_TTL_SECONDS"
ENV_COGNITO_MAX_LIFETIME: Final = "PANASA_COGNITO_MAX_TOKEN_LIFETIME_SECONDS"
ENV_COGNITO_SKEW: Final = "PANASA_COGNITO_CLOCK_SKEW_SECONDS"
ENV_COGNITO_POOL_MFA: Final = "PANASA_COGNITO_REQUIRE_POOL_MFA"
ENV_COGNITO_ROLE_GROUPS: Final = "PANASA_COGNITO_ROLE_GROUPS"
ENV_ENVIRONMENT_SCOPE: Final = "PANASA_FACTORY_ENVIRONMENT_SCOPE"
# D16F-C3/C4: the persistent account directory and revocation list (gated migration 0026).
# Identity-provider mode only; unset keeps the earlier refusal (no directory, no start).
ENV_ACCOUNT_DIRECTORY: Final = "PANASA_FACTORY_ACCOUNT_DIRECTORY"
# D16F F2 (AR-1118-16): how agent versions are hosted. "per-agent" (the default, unchanged
# local supervision: one runtime process per agent version) or "per-tenant" (one shared
# runtime per tenant, provisioned separately from deployment; agents are published into it).
ENV_RUNTIME_TOPOLOGY: Final = "PANASA_FACTORY_RUNTIME_TOPOLOGY"
RUNTIME_TOPOLOGIES: Final = ("per-agent", "per-tenant")
# D16F-F2-R3 (AR-1120-1): how a published version reaches the shared tenant runtime.
# "control" (default; F2): the control channel. "artifact-store" (per-tenant only): the
# Factory writes the immutable artifact to a content-addressed store and the authoritative
# desired version to PostgreSQL (gated migration 0027); the tenant runtime pulls and verifies.
ENV_ARTIFACT_DELIVERY: Final = "PANASA_FACTORY_ARTIFACT_DELIVERY"
ARTIFACT_DELIVERIES: Final = ("control", "artifact-store")
ENV_ARTIFACT_STORE_DIR: Final = "PANASA_FACTORY_ARTIFACT_STORE_DIR"
# D16F-R3-R1 (AR-1123-1): where artifact-store delivery publishes. "file" (default; local) or
# "s3" (Panasa non-production artifact bucket, one tenant-scoped KMS key per tenant; the
# Factory's ``artifact_publisher`` module is the one approved importer of the AWS store).
ENV_ARTIFACT_STORE: Final = "PANASA_FACTORY_ARTIFACT_STORE"
ARTIFACT_STORES: Final = ("file", "s3")
ENV_ARTIFACT_BUCKET: Final = "PANASA_FACTORY_ARTIFACT_BUCKET"
ENV_ARTIFACT_BUCKET_OWNER: Final = "PANASA_FACTORY_ARTIFACT_BUCKET_OWNER"
ENV_ARTIFACT_REGION: Final = "PANASA_FACTORY_ARTIFACT_REGION"
ENV_ARTIFACT_KMS_KEYS: Final = "PANASA_FACTORY_ARTIFACT_KMS_KEYS"
ENV_ARTIFACT_RETENTION_DAYS: Final = "PANASA_FACTORY_ARTIFACT_RETENTION_DAYS"
ACCOUNT_DIRECTORIES: Final = ("postgres",)
IDP_KEYS: Final = (
    ENV_ACCOUNT_DIRECTORY,
    "PANASA_FACTORY_IDP_SIGN_OUT",  # aws_identity (D16F-C4)
    ENV_COGNITO_REGION,
    ENV_COGNITO_POOL,
    ENV_COGNITO_CLIENTS,
    ENV_COGNITO_JWKS_URL,
    ENV_COGNITO_JWKS_FILE,
    ENV_COGNITO_JWKS_TTL,
    ENV_COGNITO_MAX_LIFETIME,
    ENV_COGNITO_SKEW,
    ENV_COGNITO_POOL_MFA,
    ENV_COGNITO_ROLE_GROUPS,
    ENV_ENVIRONMENT_SCOPE,
)
# LOCAL_MOCK auth configuration that must not coexist with identity-provider mode
LOCAL_AUTH_ENV: Final = ("PANASA_NEW_USER_PASSWORD",)
LOCAL_AUTH_FILES: Final = ("accounts.sqlite", "token_key")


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
class CognitoSettings:
    """Identity-provider mode: the profile plus where the signing keys come from."""

    profile: OidcProfile
    jwks_url: str | None
    jwks_file: Path | None
    jwks_ttl_seconds: int


def _bounded(env: Mapping[str, str], key: str, default: int, low: int, high: int) -> int:
    raw = env.get(key)
    if raw is None or raw == "":
        return default
    if not raw.isdigit() or not low <= int(raw) <= high:
        raise SettingsError(f"invalid_or_missing:{key}")
    return int(raw)


def _role_groups(raw: str | None) -> dict[str, Role]:
    """``admin=<group>,developer=<group>,analyst=<group>,auditor=<group>`` (all four)."""
    if not raw:
        return dict(DEFAULT_ROLE_GROUPS)
    groups: dict[str, Role] = {}
    for item in raw.split(","):
        role, _, group = item.strip().partition("=")
        try:
            groups[group.strip()] = Role(role.strip())
        except ValueError:
            raise SettingsError(f"invalid_or_missing:{ENV_COGNITO_ROLE_GROUPS}") from None
    return groups


def load_cognito_settings(env: Mapping[str, str], data_dir: Path) -> CognitoSettings:
    active = [k for k in LOCAL_AUTH_ENV if env.get(k)]
    active += [name for name in LOCAL_AUTH_FILES if (data_dir / name).exists()]
    if active:
        raise SettingsError("local_auth_configuration_active:" + ",".join(active))
    problems = [
        k
        for k in (ENV_COGNITO_REGION, ENV_COGNITO_POOL, ENV_COGNITO_CLIENTS, ENV_ENVIRONMENT_SCOPE)
        if not env.get(k)
    ]
    if env.get(ENV_COGNITO_POOL_MFA) != "true":
        # Cognito access tokens carry no ``amr``: MFA is a POOL setting
        # (``mfa_configuration = "ON"``) that the deployment must explicitly assert.
        problems.append(ENV_COGNITO_POOL_MFA)
    url, file = env.get(ENV_COGNITO_JWKS_URL), env.get(ENV_COGNITO_JWKS_FILE)
    if url and file:
        problems.append(ENV_COGNITO_JWKS_FILE)
    if url and not url.startswith("https://"):
        problems.append(ENV_COGNITO_JWKS_URL)
    if problems:
        raise SettingsError("invalid_or_missing:" + ",".join(problems))
    clients = frozenset(c.strip() for c in env[ENV_COGNITO_CLIENTS].split(",") if c.strip())
    max_lifetime = int(DEFAULT_MAX_LIFETIME.total_seconds())
    try:
        profile = cognito_profile(
            env[ENV_COGNITO_REGION],
            env[ENV_COGNITO_POOL],
            clients,
            env[ENV_ENVIRONMENT_SCOPE],
            role_groups=_role_groups(env.get(ENV_COGNITO_ROLE_GROUPS)),
            max_token_lifetime=timedelta(
                seconds=_bounded(env, ENV_COGNITO_MAX_LIFETIME, max_lifetime, 300, max_lifetime)
            ),
            clock_skew=timedelta(seconds=_bounded(env, ENV_COGNITO_SKEW, 30, 0, 120)),
            require_pool_mfa=True,
        )
    except OidcConfigurationError as error:
        raise SettingsError(str(error)) from None
    return CognitoSettings(
        profile=profile,
        jwks_url=None if file else (url or f"{profile.issuer}/.well-known/jwks.json"),
        jwks_file=Path(file) if file else None,
        jwks_ttl_seconds=_bounded(
            env, ENV_COGNITO_JWKS_TTL, int(DEFAULT_JWKS_TTL.total_seconds()), 60, 86_400
        ),
    )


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
class ArtifactS3Settings:
    """The non-production artifact bucket and each tenant's own KMS key (D-R3-3). Values come
    from the platform stack (Terraform outputs); nothing defaults to an account or key."""

    bucket: str
    owner_account_id: str
    region: str
    kms_keys: tuple[tuple[str, str], ...]
    retention_days: int = 30

    def key_for(self, tenant_id: str) -> str | None:
        return dict(self.kms_keys).get(tenant_id)


def load_artifact_s3_settings(env: Mapping[str, str]) -> ArtifactS3Settings:
    problems = [
        k
        for k in (ENV_ARTIFACT_BUCKET, ENV_ARTIFACT_BUCKET_OWNER, ENV_ARTIFACT_REGION)
        if not env.get(k)
    ]
    try:
        keys = json.loads(env.get(ENV_ARTIFACT_KMS_KEYS) or "")
    except ValueError:
        keys = None
    if (
        not isinstance(keys, dict)
        or not keys
        or not all(isinstance(k, str) and isinstance(v, str) and v for k, v in keys.items())
    ):
        problems.append(ENV_ARTIFACT_KMS_KEYS)
    retention = env.get(ENV_ARTIFACT_RETENTION_DAYS) or "30"
    if not retention.isdigit() or not 1 <= int(retention) <= 3650:
        problems.append(ENV_ARTIFACT_RETENTION_DAYS)
    if problems or not isinstance(keys, dict):
        raise SettingsError("invalid_or_missing:" + ",".join(problems))
    return ArtifactS3Settings(
        bucket=env[ENV_ARTIFACT_BUCKET],
        owner_account_id=env[ENV_ARTIFACT_BUCKET_OWNER],
        region=env[ENV_ARTIFACT_REGION],
        kms_keys=tuple(sorted(keys.items())),
        retention_days=int(retention),
    )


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
    # G3: "local" (LOCAL_MOCK accounts) or "cognito" (identity-provider bearer tokens)
    auth_mode: str = "local"
    cognito: CognitoSettings | None = None
    account_directory: str | None = None
    runtime_topology: str = "per-agent"
    artifact_delivery: str = "control"
    artifact_store_dir: Path | None = None
    artifact_store: str = "file"
    artifact_s3: ArtifactS3Settings | None = None

    @property
    def accounts_database(self) -> Path:
        return self.data_dir / "accounts.sqlite"

    @property
    def token_key(self) -> Path:
        return self.data_dir / "token_key"

    @property
    def cursor_key(self) -> Path:
        """Pagination-cursor HMAC key in identity-provider mode (no local signing key)."""
        return self.data_dir / "cursor_key"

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
    mode = env.get(ENV_AUTH, "local")
    if mode not in AUTH_MODES:
        raise SettingsError(f"invalid_or_missing:{ENV_AUTH}")
    # The Factory composition stays LOCAL development/test in BOTH modes (this change does
    # not open an AWS deployment target); local auth keeps its own refusal unchanged.
    ensure_local(env)
    if mode == "local" and any(env.get(k) for k in IDP_KEYS):
        raise SettingsError("auth_mode_ambiguous:identity_provider_settings_in_local_mode")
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
    cognito = load_cognito_settings(env, Path(data)) if mode == "cognito" else None
    directory = env.get(ENV_ACCOUNT_DIRECTORY) or None
    topology = env.get(ENV_RUNTIME_TOPOLOGY) or "per-agent"
    if topology not in RUNTIME_TOPOLOGIES:
        raise SettingsError(f"invalid_or_missing:{ENV_RUNTIME_TOPOLOGY}")
    if directory is not None and directory not in ACCOUNT_DIRECTORIES:
        raise SettingsError(f"invalid_or_missing:{ENV_ACCOUNT_DIRECTORY}")
    delivery = env.get(ENV_ARTIFACT_DELIVERY) or "control"
    if delivery not in ARTIFACT_DELIVERIES or (
        delivery == "artifact-store" and topology != "per-tenant"
    ):
        raise SettingsError(f"invalid_or_missing:{ENV_ARTIFACT_DELIVERY}")
    store_dir = env.get(ENV_ARTIFACT_STORE_DIR)
    store = env.get(ENV_ARTIFACT_STORE) or "file"
    if store not in ARTIFACT_STORES or (store == "s3" and delivery != "artifact-store"):
        raise SettingsError(f"invalid_or_missing:{ENV_ARTIFACT_STORE}")
    artifact_s3 = load_artifact_s3_settings(env) if store == "s3" else None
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
        auth_mode=mode,
        cognito=cognito,
        account_directory=directory,
        runtime_topology=topology,
        artifact_delivery=delivery,
        artifact_store_dir=(
            (Path(store_dir) if store_dir else Path(data) / "artifact-store")
            if delivery == "artifact-store"
            else None
        ),
        artifact_store=store,
        artifact_s3=artifact_s3,
    )
