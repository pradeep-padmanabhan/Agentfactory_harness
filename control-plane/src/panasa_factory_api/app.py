"""Factory API (``/api/v1``): legacy-compatible shapes for the existing UI, for SINGLE_AGENT
(``standard``) and ORCHESTRATOR_AGENT (``orchestrator``). LOCAL development/test only.

Authorization (decision 3, 2026-10-17):
- read (agents, versions, deployments, runs, HITL list, platform): admin, developer,
  analyst, auditor;
- write (create, update, deprecate, clone, validate, deploy, rollback, HITL decisions):
  admin, developer;
- playground execution: admin, developer, analyst (auditors are read-only);
- connector registry and audit log: admin.
Tenant and role ALWAYS come from the current account (``X-Tenant-Id`` is ignored).

Authentication mode (G3): LOCAL_MOCK accounts (default) or identity-provider bearer tokens
(``PANASA_FACTORY_AUTH=cognito``, ``oidc_auth``). In identity-provider mode the Factory never
issues tokens: ``/auth/login`` and ``/auth/refresh`` answer 410 ``login_via_identity_provider``.
"""

import base64
import contextlib
import hashlib
import hmac
import json
import time
from collections.abc import AsyncIterator, Awaitable, Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Final

from fastapi import FastAPI, Header, Query, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from panasa_providers_postgres.redaction import install_log_redaction
from panasa_runtime_core.config.catalog import ToolRegistryStatus, ToolRisk
from pydantic import BaseModel, ConfigDict, Field

from panasa_factory_api import __version__
from panasa_factory_api.account_directory import (
    STATUSES,
    AccountAdministration,
    AccountChangeRefusedError,
    IdentityProviderSignOut,
    PostgresAccountDirectory,
    PostgresRevocationList,
)
from panasa_factory_api.accounts import (
    ROLE_READ,
    ROLE_WRITE,
    LocalAccountStore,
    LocalAuthService,
    Principal,
)
from panasa_factory_api.agents import AgentService
from panasa_factory_api.audit import FactoryAudit
from panasa_factory_api.auth_context import bind_auth
from panasa_factory_api.catalog import ModelCatalog
from panasa_factory_api.delegation_policy import RUNTIME_SCOPES
from panasa_factory_api.deployer import Deployer
from panasa_factory_api.errors import (
    ApiError,
    FieldError,
    ValidationFailedError,
    forbidden,
    install_error_handlers,
    not_found,
    not_implemented,
    unauthorized,
)
from panasa_factory_api.knowledge import KnowledgeService
from panasa_factory_api.local_auth import InvalidTokenError, Role, TokenCodec, load_or_create_key
from panasa_factory_api.offload import bind_tenant, off
from panasa_factory_api.oidc_auth import (
    AccountDirectory,
    DirectoryUnavailableError,
    JwksFetcher,
    JwksKeySource,
    OidcAuthService,
    OidcTokenVerifier,
    RevocationList,
    file_fetcher,
    https_fetcher,
)
from panasa_factory_api.pgdb import PgBridge
from panasa_factory_api.proxies import Proxies, summary
from panasa_factory_api.registry import ConnectorRegistry
from panasa_factory_api.review_authority import ReviewAuthority, parse_grants
from panasa_factory_api.settings import FactorySettings, SettingsError, load_settings
from panasa_factory_api.supervisor import Supervisor
from panasa_factory_api.tenant_supervisor import TenantHostSupervisor
from panasa_factory_api.tool_capabilities import ToolCapabilityStore

AuthHeader = Annotated[str | None, Header()]
ROLE_PLAYGROUND: Final = frozenset({Role.ADMIN, Role.DEVELOPER, Role.ANALYST})
ROLE_ADMIN: Final = frozenset({Role.ADMIN})
MAX_BODY_BYTES: Final = 512 * 1024
LOGIN_WINDOW_SECONDS: Final = 15 * 60
LOGIN_MAX_FAILURES: Final = 5
LOGIN_VIA_IDP: Final = "login_via_identity_provider"


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=1, max_length=1024)


class RefreshRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    refresh_token: str = Field(min_length=1, max_length=2048)


@dataclass(frozen=True, slots=True)
class IdentityComponents:
    """Identity-provider mode collaborators that are NOT LOCAL_MOCK: the IdP-provisioned
    account directory and the revocation list (persistent implementations are deferred; see
    the G3 design note), optionally a JWKS fetcher and clock (tests: no network)."""

    directory: AccountDirectory
    revocations: RevocationList
    jwks_fetch: JwksFetcher | None = None
    clock: Callable[[], datetime] | None = None


@dataclass
class Services:
    settings: FactorySettings
    db: PgBridge
    auth: LocalAuthService | OidcAuthService
    accounts: AccountDirectory
    registry: ConnectorRegistry
    agents: AgentService
    supervisor: Supervisor
    deployer: Deployer
    proxies: Proxies
    audit: FactoryAudit
    knowledge: KnowledgeService
    authority: ReviewAuthority
    cursor_key: bytes
    capabilities: ToolCapabilityStore | None = None
    administration: AccountAdministration | None = None

    def close(self) -> None:
        self.db.close()


def factory_bridge(settings: FactorySettings) -> PgBridge:
    """The Factory's PostgreSQL bridge: each tenant through its OWN Factory credential
    (``PANASA_TENANT_CREDENTIALS_DIR``); the schema version is verified on first connect."""
    from panasa_providers_postgres.connection import SessionLimits
    from panasa_providers_postgres.pools import ResolvedTenantPools

    limits = settings.database.limits

    async def resolve(tenant_id: str) -> Any:
        return settings.database.factory_settings(tenant_id)

    return PgBridge(
        lambda: ResolvedTenantPools(
            resolve,
            application_name="panasa-factory",
            max_size=limits.pool_max_size,
            check_schema=True,
            limits=SessionLimits(
                statement_timeout_ms=limits.statement_timeout_ms,
                lock_timeout_ms=limits.lock_timeout_ms,
                idle_in_transaction_timeout_ms=limits.idle_in_transaction_timeout_ms,
            ),
        ),
        acquire_timeout_seconds=limits.acquire_timeout_ms / 1000,
    )


def _identity_provider_auth(
    settings: FactorySettings, identity: IdentityComponents
) -> OidcAuthService:
    cognito = settings.cognito
    if cognito is None:  # load_settings guarantees it in this mode
        raise SettingsError("invalid_or_missing:cognito")
    clock = identity.clock or (lambda: datetime.now(UTC))
    fetch = identity.jwks_fetch
    if fetch is None:
        fetch = (
            file_fetcher(cognito.jwks_file)
            if cognito.jwks_file is not None
            else https_fetcher(str(cognito.jwks_url))
        )
    keys = JwksKeySource(fetch, ttl=timedelta(seconds=cognito.jwks_ttl_seconds), clock=clock)
    return OidcAuthService(
        cognito.profile,
        OidcTokenVerifier(cognito.profile, keys, clock),
        identity.directory,
        identity.revocations,
    )


def build_services(
    env: Mapping[str, str],
    *,
    identity: IdentityComponents | None = None,
    sign_out: IdentityProviderSignOut | None = None,
) -> Services:
    settings = load_settings(env)
    auth: LocalAuthService | OidcAuthService
    accounts: AccountDirectory
    administration: AccountAdministration | None = None
    # Every configuration refusal happens BEFORE the database bridge exists.
    if settings.auth_mode == "cognito":
        if identity is not None and settings.account_directory is not None:
            raise SettingsError("account_directory_ambiguous:injected_and_configured")
        if identity is None and settings.account_directory is None:
            raise SettingsError("identity_provider_account_directory_not_configured")
    elif identity is not None or sign_out is not None:
        raise SettingsError("auth_mode_ambiguous:identity_components_in_local_mode")
    db = factory_bridge(settings)
    audit = FactoryAudit(db, settings.platform_security_log)
    if settings.auth_mode == "cognito":
        # No LOCAL_MOCK store or signing key is created in identity-provider mode.
        if identity is None:
            # D16F-C3/C4: persistent, tenant-scoped, read on every request (gated 0026).
            directory = PostgresAccountDirectory(db)
            revocations = PostgresRevocationList(db)
            identity = IdentityComponents(directory, revocations)
            administration = AccountAdministration(directory, revocations, audit, sign_out)
        auth = _identity_provider_auth(settings, identity)
        accounts = identity.directory
        key = load_or_create_key(settings.cursor_key)
    else:
        key = load_or_create_key(settings.token_key)
        local_accounts = LocalAccountStore(settings.accounts_database, env)
        auth = LocalAuthService(local_accounts, TokenCodec(key, env))
        accounts = local_accounts
    registry = ConnectorRegistry(db)
    knowledge = KnowledgeService(settings.tenants_dir, db, audit, env)
    capabilities = ToolCapabilityStore(db, registry)
    agents = AgentService(
        db, registry, ModelCatalog(settings.catalog_file), audit, knowledge, capabilities
    )
    # D16F F2 (AR-1118-16): one shared runtime per tenant, or (default) one per agent version
    supervisor = (
        TenantHostSupervisor(settings, db)
        if settings.runtime_topology == "per-tenant"
        else Supervisor(settings, db)
    )
    authority = ReviewAuthority(db)
    return Services(
        settings=settings,
        db=db,
        auth=auth,
        accounts=accounts,
        registry=registry,
        agents=agents,
        supervisor=supervisor,
        deployer=Deployer(settings, db, agents, supervisor, audit),
        proxies=Proxies(db, agents, supervisor, audit, authority, settings.decision_authority),
        audit=audit,
        knowledge=knowledge,
        authority=authority,
        cursor_key=hashlib.sha256(b"panasa-factory-cursor:" + key).digest(),
        capabilities=capabilities,
        administration=administration,
    )


def _ping(db: PgBridge, tenant_id: str) -> None:
    with db.connect(tenant_id) as connection:
        connection.execute("SELECT 1")


def _field_errors(errors: list[FieldError]) -> ValidationFailedError:
    return ValidationFailedError(errors)


def create_app(services: Services, *, restore: bool = True) -> FastAPI:
    s = services
    install_log_redaction()  # D16F B7-A: no credential in any log record
    failures: dict[str, list[float]] = {}

    @contextlib.asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        await off(s.registry.seed)
        if restore:
            await off(s.deployer.restore)
        yield

    app = FastAPI(
        title="Panasa Agent Factory",
        version=__version__,
        lifespan=lifespan,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
    )
    install_error_handlers(app)
    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(s.settings.cors_origins),  # exact local UI origins, never "*"
        allow_credentials=False,  # bearer tokens only; no cookies
        allow_methods=["GET", "POST", "PUT", "DELETE"],
        allow_headers=["Authorization", "Content-Type", "X-Tenant-Id"],
        max_age=600,
    )

    @app.middleware("http")
    async def bounded_body(request: Request, call_next: Callable[[Request], Awaitable[Any]]) -> Any:
        length = request.headers.get("content-length")
        if length is not None and (not length.isdigit() or int(length) > MAX_BODY_BYTES):
            return JSONResponse({"detail": "Request too large"}, status_code=413)
        return await call_next(request)

    def principal(authorization: str | None, allowed: frozenset[Role]) -> Principal:
        if not authorization or not authorization.startswith("Bearer "):
            raise unauthorized()
        try:
            who = s.auth.authenticate(authorization.removeprefix("Bearer ").strip())
        except InvalidTokenError:
            raise unauthorized() from None
        except DirectoryUnavailableError:  # D16F-C4: fail closed, never admit on the token
            raise ApiError(503, "identity_directory_unavailable") from None
        if who.role not in allowed:
            raise forbidden()
        return who

    async def authorize(authorization: str | None, allowed: frozenset[Role]) -> Principal:
        """Authenticate (on a worker), then admit the rest of the request's work through
        the principal's TENANT slots (decision 2: fairness between tenants)."""
        who = await off(principal, authorization, allowed)
        bind_tenant(who.tenant_id)
        bind_auth(who.auth)  # G3: IdP correlation ids for this request's audit events
        return who

    def local_auth() -> LocalAuthService:
        """The Factory issues tokens only in LOCAL_MOCK mode."""
        if not isinstance(s.auth, LocalAuthService):
            raise ApiError(410, LOGIN_VIA_IDP)
        return s.auth

    async def json_body(request: Request, *, required: bool = True) -> dict[str, Any]:
        raw = await request.body()
        if len(raw) > MAX_BODY_BYTES:
            raise ApiError(413, "Request too large")
        if not raw:
            if required:
                raise _field_errors([FieldError("body", "a JSON object is required", "required")])
            return {}
        try:
            document = json.loads(raw)
        except ValueError:
            raise _field_errors([FieldError("body", "invalid JSON", "invalid_json")]) from None
        if not isinstance(document, dict):
            raise _field_errors([FieldError("body", "must be an object", "invalid_type")])
        return document

    # --- auth ----------------------------------------------------------------------------

    @app.post("/api/v1/auth/login")
    async def login(body: LoginRequest, request: Request) -> dict[str, Any]:
        auth = local_auth()
        client = request.client.host if request.client else "unknown"
        key = f"{body.email.lower()}|{client}"
        now = time.monotonic()
        recent = [t for t in failures.get(key, []) if now - t < LOGIN_WINDOW_SECONDS]
        if len(recent) >= LOGIN_MAX_FAILURES:
            raise ApiError(429, "Too many attempts")
        pair = await off(auth.login, body.email, body.password)
        if pair is None:
            failures[key] = [*recent, now]
            await off(
                s.audit.write, "factory.login.failed", tenant_id="-", actor="-", result="denied"
            )
            raise ApiError(401, "Incorrect email or password")  # FC-12: one answer for all
        failures.pop(key, None)
        who = auth.authenticate(pair.access_token)
        await off(
            s.audit.write,
            "factory.login.succeeded",
            tenant_id=who.tenant_id,
            actor=who.user_id,
            result="success",
        )
        return {
            "access_token": pair.access_token,
            "refresh_token": pair.refresh_token,
            "expires_in": pair.expires_in,
        }

    @app.post("/api/v1/auth/refresh")
    async def refresh(body: RefreshRequest) -> dict[str, Any]:
        auth = local_auth()
        try:
            pair = auth.refresh(body.refresh_token)
        except InvalidTokenError:
            raise unauthorized() from None
        return {
            "access_token": pair.access_token,
            "refresh_token": pair.refresh_token,
            "expires_in": pair.expires_in,
        }

    @app.get("/api/v1/auth/me")
    async def me(authorization: AuthHeader = None) -> dict[str, Any]:
        who = await authorize(authorization, ROLE_READ)
        return {
            "id": who.user_id,
            "email": who.email,
            "role": who.role.value,
            "tenant_id": who.tenant_id,
            "is_active": True,
        }

    # --- agents --------------------------------------------------------------------------

    def _cursor(offset: int) -> str:
        raw = str(offset).encode()
        sig = hmac.new(s.cursor_key, raw, hashlib.sha256).digest()[:16]
        return base64.urlsafe_b64encode(raw + b"." + sig).decode().rstrip("=")

    def _offset(cursor: str | None) -> int:
        if not cursor:
            return 0
        try:
            raw = base64.urlsafe_b64decode(cursor + "=" * (-len(cursor) % 4))
            number, sig = raw.split(b".", 1)
            expected = hmac.new(s.cursor_key, number, hashlib.sha256).digest()[:16]
            if not hmac.compare_digest(sig, expected):
                raise ValueError
            return int(number)
        except ValueError:
            raise _field_errors([FieldError("cursor", "invalid cursor", "invalid_value")]) from None

    @app.post("/api/v1/agents", status_code=201)
    async def create_agent(request: Request, authorization: AuthHeader = None) -> dict[str, Any]:
        who = await authorize(authorization, ROLE_WRITE)
        return await off(s.agents.create, who, await json_body(request))

    @app.get("/api/v1/agents")
    async def list_agents(
        authorization: AuthHeader = None,
        status: str | None = None,
        limit: Annotated[int, Query(ge=1, le=200)] = 50,
        cursor: str | None = None,
    ) -> dict[str, Any]:
        who = await authorize(authorization, ROLE_READ)
        items, following = await off(
            s.agents.list_agents, who.tenant_id, status, limit, _offset(cursor)
        )
        return {"items": items, "next_cursor": None if following is None else _cursor(following)}

    @app.get("/api/v1/agents/{agent_id}")
    async def get_agent(agent_id: str, authorization: AuthHeader = None) -> dict[str, Any]:
        who = await authorize(authorization, ROLE_READ)
        return await off(s.agents.detail, who.tenant_id, agent_id)

    @app.put("/api/v1/agents/{agent_id}")
    async def update_agent(
        agent_id: str, request: Request, authorization: AuthHeader = None
    ) -> dict[str, Any]:
        who = await authorize(authorization, ROLE_WRITE)
        return await off(s.agents.update, who, agent_id, await json_body(request))

    @app.delete("/api/v1/agents/{agent_id}")
    async def delete_agent(agent_id: str, authorization: AuthHeader = None) -> dict[str, Any]:
        who = await authorize(authorization, ROLE_WRITE)
        return await off(s.agents.deprecate, who, agent_id)

    @app.post("/api/v1/agents/{agent_id}/clone", status_code=201)
    async def clone_agent(
        agent_id: str, request: Request, authorization: AuthHeader = None
    ) -> dict[str, Any]:
        who = await authorize(authorization, ROLE_WRITE)
        body = await json_body(request)
        return await off(s.agents.clone, who, agent_id, body.get("name"))

    @app.get("/api/v1/agents/{agent_id}/versions")
    async def versions(agent_id: str, authorization: AuthHeader = None) -> dict[str, Any]:
        who = await authorize(authorization, ROLE_READ)
        return {"items": await off(s.agents.versions, who.tenant_id, agent_id)}

    @app.get("/api/v1/agents/{agent_id}/versions/{version}")
    async def version(
        agent_id: str, version: int, authorization: AuthHeader = None
    ) -> dict[str, Any]:
        who = await authorize(authorization, ROLE_READ)
        row = await off(s.agents.version, who.tenant_id, agent_id, version)
        return {
            "agent_id": agent_id,
            "version": row["version"],
            "version_status": row["version_status"],
            "change_description": row["change_description"],
            "changed_by": row["changed_by"],
            "created_at": row["created_at"],
            "configuration": row["configuration"],
            "definition_hash": row["definition_hash"],
            "validated": row["validated_hash"] == row["definition_hash"],
            "deployment_result": row["deployment_result"],
            "rolled_back_from_version": row["rolled_back_from_version"],
            "specialist_pins": [
                {"agent_id": p.agent_id, "version": p.version, "definition_hash": p.definition_hash}
                for p in await off(s.agents.pins, who.tenant_id, agent_id, version)
            ],
        }

    @app.get("/api/v1/agents/{agent_id}/versions/{version}/diff")
    async def diff(agent_id: str, version: int, authorization: AuthHeader = None) -> dict[str, Any]:
        who = await authorize(authorization, ROLE_READ)
        return await off(s.agents.diff, who.tenant_id, agent_id, version)

    @app.post("/api/v1/agents/{agent_id}/rollback")
    async def rollback(
        agent_id: str, request: Request, authorization: AuthHeader = None
    ) -> dict[str, Any]:
        who = await authorize(authorization, ROLE_WRITE)
        body = await json_body(request)
        return await off(
            s.agents.rollback, who, agent_id, body.get("target_version"), body.get("reason")
        )

    @app.post("/api/v1/agents/{agent_id}/generate-iac")
    async def generate_iac(
        agent_id: str, authorization: AuthHeader = None, validation_mode: str = "local"
    ) -> Any:
        who = await authorize(authorization, ROLE_WRITE)
        if validation_mode != "local":
            raise forbidden()  # panasa_vpc / customer_vpc are disabled locally
        passed, response = await off(s.agents.validate, who, agent_id)
        if not passed:
            return JSONResponse({"detail": response["validation_report"]}, status_code=422)
        return response

    @app.get("/api/v1/agents/{agent_id}/iac/status")
    async def iac_status(agent_id: str, authorization: AuthHeader = None) -> dict[str, Any]:
        who = await authorize(authorization, ROLE_READ)
        return await off(s.agents.iac_status, who.tenant_id, agent_id)

    @app.post("/api/v1/agents/{agent_id}/deploy")
    async def deploy(agent_id: str, authorization: AuthHeader = None) -> dict[str, Any]:
        who = await authorize(authorization, ROLE_WRITE)
        return await s.deployer.deploy(who, agent_id)

    @app.get("/api/v1/agents/{agent_id}/deployments")
    async def deployments(agent_id: str, authorization: AuthHeader = None) -> dict[str, Any]:
        who = await authorize(authorization, ROLE_READ)
        await off(s.agents.agent, who.tenant_id, agent_id)
        return {"items": await off(s.deployer.records, who.tenant_id, agent_id)}

    @app.get("/api/v1/deployments/{deployment_id}")
    async def deployment(deployment_id: str, authorization: AuthHeader = None) -> dict[str, Any]:
        who = await authorize(authorization, ROLE_READ)
        record = await off(s.deployer.record, who.tenant_id, deployment_id)
        if record is None:
            raise not_found()
        return record

    @app.post("/api/v1/agents/{agent_id}/deployments/{deployment_id}/approve")
    async def approve_deployment(
        agent_id: str, deployment_id: str, authorization: AuthHeader = None
    ) -> Any:
        await authorize(authorization, ROLE_WRITE)
        raise ApiError(409, "manual_approval_not_used")  # F1/R06: no manual gate

    for path in (
        "/api/v1/agents/{agent_id}/credentials/rotate",
        "/api/v1/agents/{agent_id}/credentials/revoke",
        "/api/v1/agents/{agent_id}/integration/reveal-api-key",
    ):

        @app.post(path)
        async def credentials(agent_id: str, authorization: AuthHeader = None) -> Any:
            await authorize(authorization, ROLE_WRITE)
            raise not_implemented()  # local runtime credentials never leave through the API

    # --- playground ----------------------------------------------------------------------

    @app.post("/api/v1/agents/{agent_id}/playground")
    async def playground(
        agent_id: str, request: Request, authorization: AuthHeader = None, mock: bool = False
    ) -> dict[str, Any]:
        who = await authorize(authorization, ROLE_PLAYGROUND)
        return await s.proxies.playground(who, agent_id, await json_body(request), mock)

    # --- runs ----------------------------------------------------------------------------

    @app.get("/api/v1/agents/{agent_id}/runs/summary")
    async def runs_summary(
        agent_id: str,
        authorization: AuthHeader = None,
        window_days: Annotated[int, Query(ge=1, le=90)] = 7,
    ) -> dict[str, Any]:
        who = await authorize(authorization, ROLE_READ)
        return summary(await s.proxies.runs(who, agent_id), window_days)

    @app.get("/api/v1/agents/{agent_id}/runs")
    async def runs(
        agent_id: str,
        authorization: AuthHeader = None,
        status_filter: str | None = None,
        trigger: str | None = None,
        version: int | None = None,
        limit: Annotated[int, Query(ge=1, le=200)] = 50,
    ) -> dict[str, Any]:
        who = await authorize(authorization, ROLE_READ)
        records = await s.proxies.runs(who, agent_id)
        records = [
            r
            for r in records
            if (status_filter is None or r["status"] == status_filter)
            and (trigger is None or r["trigger"] == trigger)
            and (version is None or r["version"] == version)
        ]
        return {"items": records[:limit]}

    @app.get("/api/v1/agents/{agent_id}/runs/{run_id}")
    async def run(agent_id: str, run_id: str, authorization: AuthHeader = None) -> dict[str, Any]:
        who = await authorize(authorization, ROLE_READ)
        for record in await s.proxies.runs(who, agent_id):
            if record["run_id"] == run_id:
                return record
        raise not_found()

    @app.get("/api/v1/agents/{agent_id}/runs/{run_id}/logs")
    async def run_logs(
        agent_id: str, run_id: str, authorization: AuthHeader = None
    ) -> dict[str, Any]:
        who = await authorize(authorization, ROLE_READ)
        await off(s.agents.agent, who.tenant_id, agent_id)
        return {"lines": []}  # runtime logs stay in the runtime (codes via /runs)

    @app.post("/api/v1/agents/{agent_id}/runs/seed-demo")
    async def seed_demo(agent_id: str, authorization: AuthHeader = None) -> Any:
        await authorize(authorization, ROLE_WRITE)
        raise forbidden()  # never synthesize run history

    # --- HITL ----------------------------------------------------------------------------

    @app.get("/api/v1/hitl/reviews")
    async def hitl_reviews(
        authorization: AuthHeader = None, review_status: str | None = None
    ) -> dict[str, Any]:
        who = await authorize(authorization, ROLE_READ)
        items = await s.proxies.reviews(who)
        if review_status is not None:
            items = [i for i in items if i["status"] == review_status]
        return {"items": items}

    @app.get("/api/v1/hitl/reviews/{review_id}")
    async def hitl_review(review_id: str, authorization: AuthHeader = None) -> dict[str, Any]:
        who = await authorize(authorization, ROLE_READ)
        for item in await s.proxies.reviews(who):
            if item["review_id"] == review_id:
                return item
        raise not_found()

    @app.post("/api/v1/hitl/reviews/{review_id}/approve")
    async def hitl_approve(
        review_id: str, request: Request, authorization: AuthHeader = None
    ) -> dict[str, Any]:
        who = await authorize(authorization, ROLE_WRITE)
        body = await json_body(request, required=False)  # FC-10: the UI sends no body
        reason = body.get("decision_reason") or body.get("reason")
        return await s.proxies.decide(who, review_id, True, _reason(reason))

    @app.post("/api/v1/hitl/reviews/{review_id}/reject")
    async def hitl_reject(
        review_id: str, request: Request, authorization: AuthHeader = None
    ) -> dict[str, Any]:
        who = await authorize(authorization, ROLE_WRITE)
        body = await json_body(request, required=False)
        reason = body.get("reason") or body.get("decision_reason")
        return await s.proxies.decide(who, review_id, False, _reason(reason))

    @app.post("/api/v1/agents/{agent_id}/reconciliations/{item_id}/resolution")
    async def reconciliation_resolution(
        agent_id: str, item_id: str, request: Request, authorization: AuthHeader = None
    ) -> dict[str, Any]:
        """D-1: the only way a human resolves an unknown tool outcome (API only; the
        protected console UI is unchanged)."""
        who = await authorize(authorization, ROLE_WRITE)
        body = await json_body(request)
        resolution = body.get("resolution")
        if not isinstance(resolution, str):
            raise ApiError(422, "invalid_resolution")
        return await s.proxies.resolve(who, agent_id, item_id, resolution)

    @app.post("/api/v1/hitl/reviews/{review_id}/request-info")
    async def hitl_request_info(review_id: str, authorization: AuthHeader = None) -> Any:
        await authorize(authorization, ROLE_WRITE)
        raise not_implemented()

    @app.post("/api/v1/hitl/reviews")
    async def hitl_create(authorization: AuthHeader = None) -> Any:
        await authorize(authorization, ROLE_WRITE)
        raise not_implemented()  # reviews are created only by the Harness

    # --- platform and lists ----------------------------------------------------------------

    @app.get("/api/v1/platform/health")
    async def health(authorization: AuthHeader = None) -> dict[str, Any]:
        await authorize(authorization, ROLE_READ)
        services = {
            "database": "ok",
            "cache": "disabled",
            "storage": "ok",
            "model_router": "ok",
            "observability": "disabled",
        }
        tenants = s.settings.database.tenants()
        try:
            if not tenants:
                services["database"] = "not_configured"
            else:  # reachable through a configured tenant's own credential
                await off(_ping, s.db, tenants[0])
        except Exception:
            services["database"] = "error"
        try:
            ModelCatalog(s.settings.catalog_file).routes()
        except Exception:
            services["model_router"] = "error"
        degraded = any(v == "error" for v in services.values())
        return {
            "status": "degraded" if degraded else "ok",
            "version": __version__,
            "mode": "prototype",
            "services": services,
        }

    @app.get("/api/v1/platform/models")
    async def models(authorization: AuthHeader = None) -> dict[str, Any]:
        await authorize(authorization, ROLE_READ)
        return {"models": ModelCatalog(s.settings.catalog_file).models()}

    @app.get("/api/v1/connectors")
    async def connectors(authorization: AuthHeader = None) -> dict[str, Any]:
        who = await authorize(authorization, ROLE_READ)
        return {"items": await off(s.registry.list_connectors, who.tenant_id)}

    @app.get("/api/v1/connectors/{connector_id}")
    async def connector(connector_id: str, authorization: AuthHeader = None) -> dict[str, Any]:
        who = await authorize(authorization, ROLE_READ)
        for item in await off(s.registry.list_connectors, who.tenant_id):
            if item["connector_id"] == connector_id:
                return item
        raise not_found()

    @app.get("/api/v1/platform/guardrail-policies")
    async def guardrail_policies(authorization: AuthHeader = None) -> dict[str, Any]:
        await authorize(authorization, ROLE_READ)
        return {
            "items": [
                {
                    "policy_id": "local-rules",
                    "name": "Local rules",
                    "description": "Local rules guardrail (development)",
                    "status": "active",
                }
            ]
        }

    for list_path in (
        "/api/v1/platform/skills",
        "/api/v1/platform/prompts",
        "/api/v1/projects",
    ):

        @app.get(list_path)
        async def empty_list(authorization: AuthHeader = None) -> dict[str, Any]:
            await authorize(authorization, ROLE_READ)
            return {"items": []}

    for unsupported in (
        "/api/v1/connectors",
        "/api/v1/platform/skills",
        "/api/v1/platform/prompts",
        "/api/v1/platform/guardrail-policies",
        "/api/v1/projects",
        "/api/v1/platform/task-planner/analyze-architecture",
    ):

        @app.post(unsupported)
        async def unsupported_write(authorization: AuthHeader = None) -> Any:
            await authorize(authorization, ROLE_READ)
            raise not_implemented()

    # --- knowledge bases (Step 6.1) -------------------------------------------------------

    kb_base = "/api/v1/platform/knowledge-bases"

    @app.get(kb_base)
    async def kb_list(authorization: AuthHeader = None) -> dict[str, Any]:
        who = await authorize(authorization, ROLE_READ)
        return {"items": await off(s.knowledge.list_records, who.tenant_id)}

    @app.post(kb_base, status_code=201)
    async def kb_create(request: Request, authorization: AuthHeader = None) -> dict[str, Any]:
        who = await authorize(authorization, ROLE_WRITE)
        return await off(s.knowledge.create, who, await json_body(request))

    @app.get(kb_base + "/{kb_id}")
    async def kb_get(kb_id: str, authorization: AuthHeader = None) -> dict[str, Any]:
        who = await authorize(authorization, ROLE_READ)
        return await off(s.knowledge.record, who.tenant_id, kb_id)

    @app.delete(kb_base + "/{kb_id}", status_code=204)
    async def kb_delete(kb_id: str, authorization: AuthHeader = None) -> None:
        who = await authorize(authorization, ROLE_ADMIN)
        await off(
            s.knowledge.delete, who, kb_id, await off(s.agents.kb_references, who.tenant_id, kb_id)
        )

    @app.put(kb_base + "/{kb_id}/configuration")
    async def kb_configure(
        kb_id: str, request: Request, authorization: AuthHeader = None
    ) -> dict[str, Any]:
        who = await authorize(authorization, ROLE_WRITE)
        return await off(s.knowledge.configure, who, kb_id, await json_body(request))

    @app.post(kb_base + "/{kb_id}/reindex")
    async def kb_reindex(kb_id: str, authorization: AuthHeader = None) -> dict[str, Any]:
        who = await authorize(authorization, ROLE_WRITE)
        return await s.knowledge.reindex(who, kb_id)

    @app.put(kb_base + "/{kb_id}/access")
    async def kb_access(
        kb_id: str, request: Request, authorization: AuthHeader = None
    ) -> dict[str, Any]:
        who = await authorize(authorization, ROLE_ADMIN)
        return await off(s.knowledge.set_access, who, kb_id, await json_body(request))

    @app.get(kb_base + "/{kb_id}/documents")
    async def kb_documents(kb_id: str, authorization: AuthHeader = None) -> dict[str, Any]:
        who = await authorize(authorization, ROLE_READ)
        return {"items": await off(s.knowledge.documents, who.tenant_id, kb_id)}

    @app.post(kb_base + "/{kb_id}/documents", status_code=201)
    async def kb_upload(
        kb_id: str, request: Request, authorization: AuthHeader = None
    ) -> dict[str, Any]:
        who = await authorize(authorization, ROLE_WRITE)
        return await s.knowledge.upload(who, kb_id, await json_body(request))

    @app.put(kb_base + "/{kb_id}/documents/{document_id}")
    async def kb_replace(
        kb_id: str, document_id: str, request: Request, authorization: AuthHeader = None
    ) -> dict[str, Any]:
        who = await authorize(authorization, ROLE_WRITE)
        return await s.knowledge.upload(who, kb_id, await json_body(request), document_id)

    @app.delete(kb_base + "/{kb_id}/documents/{document_id}", status_code=204)
    async def kb_delete_document(
        kb_id: str, document_id: str, authorization: AuthHeader = None
    ) -> None:
        who = await authorize(authorization, ROLE_WRITE)
        await off(s.knowledge.delete_document, who, kb_id, document_id)

    @app.put(kb_base + "/{kb_id}/documents/{document_id}/access")
    async def kb_document_access(
        kb_id: str, document_id: str, request: Request, authorization: AuthHeader = None
    ) -> dict[str, Any]:
        who = await authorize(authorization, ROLE_ADMIN)
        return await off(
            s.knowledge.set_document_access, who, kb_id, document_id, await json_body(request)
        )

    for s3_path in (kb_base + "/{kb_id}/presigned-upload", kb_base + "/{kb_id}/validate-s3"):

        @app.post(s3_path)
        async def kb_s3_unavailable(kb_id: str, authorization: AuthHeader = None) -> Any:
            await authorize(authorization, ROLE_WRITE)
            raise ApiError(
                409,
                {
                    "error": "s3_not_configured",
                    "message": "S3 sources are not available locally; upload documents instead.",
                },
            )

    # --- admin ---------------------------------------------------------------------------

    @app.get("/api/v1/admin/connector-operations")
    async def connector_operations(authorization: AuthHeader = None) -> dict[str, Any]:
        who = await authorize(authorization, ROLE_ADMIN)
        return {"items": await off(s.registry.list_operations, who.tenant_id)}

    @app.post("/api/v1/admin/connector-operations", status_code=201)
    async def register_operation(
        request: Request, authorization: AuthHeader = None
    ) -> dict[str, Any]:
        who = await authorize(authorization, ROLE_ADMIN)
        body = await json_body(request)
        connector_id, risk = body.get("connector_id"), body.get("risk_level")
        if not isinstance(connector_id, str) or risk not in {r.value for r in ToolRisk}:
            raise _field_errors(
                [FieldError("body", "connector_id and risk_level are required", "required")]
            )
        try:
            result = await off(
                s.registry.register, who.tenant_id, connector_id, ToolRisk(risk), who.email
            )
        except ValueError as error:
            raise _field_errors([FieldError("connector_id", "refused", str(error))]) from None
        await off(
            s.audit.write,
            "connector.operation.approved",
            tenant_id=who.tenant_id,
            actor=who.user_id,
            result="success",
            connector_id=connector_id,
            risk=str(risk),
        )
        return result

    @app.post("/api/v1/admin/connector-operations/{connector_id}/status")
    async def operation_status(
        connector_id: str, request: Request, authorization: AuthHeader = None
    ) -> dict[str, Any]:
        who = await authorize(authorization, ROLE_ADMIN)
        body = await json_body(request)
        value = body.get("status")
        if value not in {v.value for v in ToolRegistryStatus}:
            raise _field_errors(
                [FieldError("status", "APPROVED, DEPRECATED or REJECTED", "invalid")]
            )
        if not await off(
            s.registry.set_status, who.tenant_id, connector_id, ToolRegistryStatus(value), who.email
        ):
            raise not_found()  # the global catalog cannot be changed by a tenant
        await off(
            s.audit.write,
            "connector.operation.status_changed",
            tenant_id=who.tenant_id,
            actor=who.user_id,
            result="success",
            connector_id=connector_id,
            status=str(value),
        )
        return {"connector_id": connector_id, "status": value}

    @app.get("/api/v1/admin/runtimes")
    async def runtimes_retention(authorization: AuthHeader = None) -> dict[str, Any]:
        """Step 4: every running runtime and why it is retained (live, pinned, active
        runs, pending reviews, open specialist waits, unreachable)."""
        who = await authorize(authorization, ROLE_ADMIN)
        return {"items": await off(s.deployer.retention, who.tenant_id)}

    @app.post("/api/v1/admin/runtimes/reclaim")
    async def runtimes_reclaim(authorization: AuthHeader = None) -> dict[str, Any]:
        """Step 4: stop runtimes with NO retention reason; durable data is kept."""
        who = await authorize(authorization, ROLE_ADMIN)
        return await off(s.deployer.reclaim, who)

    @app.get("/api/v1/admin/accounts")
    async def accounts_list(authorization: AuthHeader = None) -> dict[str, Any]:
        who = await authorize(authorization, ROLE_ADMIN)
        return {
            "items": [
                {
                    "user_id": a.user_id,
                    "email": a.email,
                    "role": a.role.value,
                    "active": a.active,
                    "runtime_scopes": list(a.runtime_scopes),
                    "review_grants": [
                        g.as_dict() for g in await off(s.authority.grants, who.tenant_id, a.user_id)
                    ],
                }
                for a in await off(s.accounts.in_tenant, who.tenant_id)
            ]
        }

    @app.put("/api/v1/admin/accounts/{user_id}/status")
    async def account_status(
        user_id: str, request: Request, authorization: AuthHeader = None
    ) -> dict[str, Any]:
        """D16F-C4: a tenant admin suspends, reactivates or revokes ANOTHER account in the same
        tenant (persistent directory only). Suspension and revocation take effect on the next
        request regardless of token expiry; ``revoked`` is terminal; the identity provider's
        global sign-out is requested and its outcome reported, never relied on alone."""
        who = await authorize(authorization, ROLE_ADMIN)
        if s.administration is None:
            raise not_found()
        target = await off(s.accounts.get_in_tenant, who.tenant_id, user_id)
        if target is None:
            raise not_found()
        body = await json_body(request)
        status, reason = body.get("status"), body.get("reason")
        if status not in STATUSES or not isinstance(reason, str):
            raise _field_errors(
                [FieldError("status", "active, suspended or revoked, with a reason", "invalid")]
            )
        try:
            change = await off(
                s.administration.set_status, who.tenant_id, who.user_id, user_id, status, reason
            )
        except AccountChangeRefusedError as refused:
            code = 403 if refused.code == "self_status_change_refused" else 409
            raise ApiError(code, refused.code) from None
        return {
            "user_id": change.user_id,
            "previous_status": change.previous,
            "status": change.status,
            "idp_sign_out": change.sign_out,
        }

    @app.put("/api/v1/admin/accounts/{user_id}/runtime-scopes")
    async def account_runtime_scopes(
        user_id: str, request: Request, authorization: AuthHeader = None
    ) -> dict[str, Any]:
        """D13-11: a tenant admin grants or revokes runtime scopes for ANOTHER account in
        the same tenant. No role implies a runtime scope; self-grants are refused."""
        who = await authorize(authorization, ROLE_ADMIN)
        target = await off(s.accounts.get_in_tenant, who.tenant_id, user_id)
        if target is None or target.tenant_id != who.tenant_id:
            raise not_found()
        body = await json_body(request)
        scopes = body.get("scopes")
        if not isinstance(scopes, list) or not all(isinstance(x, str) for x in scopes):
            raise _field_errors([FieldError("scopes", "must be a list of strings", "invalid")])
        unknown = sorted(set(scopes) - RUNTIME_SCOPES)
        if unknown:
            raise _field_errors(
                [FieldError("scopes", "unknown runtime scope", "unknown_runtime_scope")]
            )
        if target.user_id == who.user_id and set(scopes) != set(target.runtime_scopes):
            await off(
                s.audit.write,
                "account.runtime_scopes.refused",
                tenant_id=who.tenant_id,
                actor=who.user_id,
                result="denied",
                target_user=target.user_id,
                reason_code="self_grant_refused",
            )
            raise ApiError(
                403,
                [
                    {
                        "field": "user_id",
                        "message": "an admin cannot change their own runtime scopes",
                        "code": "self_grant_refused",
                    }
                ],
            )
        await off(
            s.accounts.set_runtime_scopes_in_tenant, who.tenant_id, target.user_id, tuple(scopes)
        )
        await off(
            s.audit.write,
            "account.runtime_scopes.changed",
            tenant_id=who.tenant_id,
            actor=who.user_id,
            result="success",
            target_user=target.user_id,
            runtime_scopes=",".join(sorted(set(scopes))) or "none",
        )
        return {"user_id": target.user_id, "runtime_scopes": sorted(set(scopes))}

    @app.put("/api/v1/admin/accounts/{user_id}/review-grants")
    async def account_review_grants(
        user_id: str, request: Request, authorization: AuthHeader = None
    ) -> dict[str, Any]:
        """Decision 3: a tenant admin grants ANOTHER account in the same tenant the right to
        decide reviews of specific agents (one version, or ``version: null`` for all).
        Replaces the account's grants; self-grants are refused."""
        who = await authorize(authorization, ROLE_ADMIN)
        target = await off(s.accounts.get_in_tenant, who.tenant_id, user_id)
        if target is None or target.tenant_id != who.tenant_id:
            raise not_found()
        body = await json_body(request)
        grants = parse_grants(body.get("grants"))
        if grants is None:
            raise _field_errors([FieldError("grants", "a list of {agent_id, version?}", "invalid")])
        if target.user_id == who.user_id:
            await off(
                s.audit.write,
                "account.review_grants.refused",
                tenant_id=who.tenant_id,
                actor=who.user_id,
                result="denied",
                target_user=target.user_id,
                reason_code="self_grant_refused",
            )
            raise ApiError(
                403,
                [
                    {
                        "field": "user_id",
                        "message": "an admin cannot grant review authority to themselves",
                        "code": "self_grant_refused",
                    }
                ],
            )
        for grant in grants:  # unknown and other-tenant agents share one answer
            await off(s.agents.agent, who.tenant_id, grant.agent_id)
        await off(s.authority.replace, who.tenant_id, target.user_id, grants, who.user_id)
        await off(
            s.audit.write,
            "account.review_grants.changed",
            tenant_id=who.tenant_id,
            actor=who.user_id,
            result="success",
            target_user=target.user_id,
            grants=len(grants),
        )
        return {"user_id": target.user_id, "review_grants": [g.as_dict() for g in grants]}

    # --- draft.16: reviewed tool idempotency capability records (N6; API only) -------

    def capability_store() -> ToolCapabilityStore:
        if s.capabilities is None:
            raise ApiError(501, "Not implemented in this milestone")
        return s.capabilities

    @app.get("/api/v1/tool-capabilities")
    async def list_capabilities(authorization: AuthHeader = None) -> dict[str, Any]:
        who = await authorize(authorization, ROLE_READ)
        return {"items": await off(capability_store().list, who.tenant_id)}

    @app.post("/api/v1/tool-capabilities", status_code=201)
    async def draft_capability(request: Request, authorization: AuthHeader = None) -> Any:
        who = await authorize(authorization, ROLE_WRITE)
        body = await json_body(request)
        created = await off(capability_store().create_draft, who.tenant_id, who.user_id, body)
        await off(
            s.audit.write,
            "tool_capability.drafted",
            tenant_id=who.tenant_id,
            actor=who.user_id,
            result="success",
            capability_id=str(created["capability_id"]),
            version=int(created["version"]),
        )
        return created

    @app.post("/api/v1/tool-capabilities/{capability_id}/versions/{version}/approve")
    async def approve_capability(
        capability_id: str, version: int, request: Request, authorization: AuthHeader = None
    ) -> Any:
        """Four eyes: an approver grant (issued by another admin) and not the author."""
        who = await authorize(authorization, ROLE_READ)
        store = capability_store()
        body = await json_body(request)
        if not await off(store.is_approver, who.tenant_id, who.user_id):
            await off(
                s.audit.write,
                "tool_capability.approval_refused",
                tenant_id=who.tenant_id,
                actor=who.user_id,
                result="denied",
                capability_id=capability_id,
                version=version,
                reason_code="no_approver_grant",
            )
            raise ApiError(403, "Forbidden")
        try:
            approved = await off(
                store.approve,
                who.tenant_id,
                capability_id,
                version,
                who.user_id,
                body.get("valid_until"),
            )
        except ApiError as error:
            await off(
                s.audit.write,
                "tool_capability.approval_refused",
                tenant_id=who.tenant_id,
                actor=who.user_id,
                result="denied",
                capability_id=capability_id,
                version=version,
                reason_code=str(error.detail) if isinstance(error.detail, str) else "invalid",
            )
            raise
        await off(
            s.audit.write,
            "tool_capability.approved",
            tenant_id=who.tenant_id,
            actor=who.user_id,
            result="success",
            capability_id=capability_id,
            version=version,
            digest=str(approved["digest"]),
        )
        return approved

    @app.post("/api/v1/tool-capabilities/{capability_id}/versions/{version}/revoke")
    async def revoke_capability(
        capability_id: str, version: int, authorization: AuthHeader = None
    ) -> Any:
        who = await authorize(authorization, ROLE_ADMIN)
        if not await off(
            capability_store().revoke, who.tenant_id, capability_id, version, who.user_id
        ):
            raise ApiError(409, "capability_not_approved")
        await off(
            s.audit.write,
            "tool_capability.revoked",
            tenant_id=who.tenant_id,
            actor=who.user_id,
            result="success",
            capability_id=capability_id,
            version=version,
        )
        return {"capability_id": capability_id, "version": version, "status": "revoked"}

    @app.put("/api/v1/admin/accounts/{user_id}/capability-approver")
    async def account_capability_approver(
        user_id: str, request: Request, authorization: AuthHeader = None
    ) -> dict[str, Any]:
        """A tenant admin grants ANOTHER account in the same tenant the right to approve
        capability records. Self-grants are refused (and by the database)."""
        who = await authorize(authorization, ROLE_ADMIN)
        target = await off(s.accounts.get_in_tenant, who.tenant_id, user_id)
        if target is None or target.tenant_id != who.tenant_id:
            raise not_found()
        body = await json_body(request)
        grant = body.get("approver")
        if not isinstance(grant, bool):
            raise _field_errors([FieldError("approver", "true or false", "invalid")])
        if target.user_id == who.user_id:
            raise ApiError(403, "self_grant_refused")
        await off(
            capability_store().set_approver, who.tenant_id, target.user_id, grant, who.user_id
        )
        await off(
            s.audit.write,
            "account.capability_approver.changed",
            tenant_id=who.tenant_id,
            actor=who.user_id,
            result="success",
            target_user=target.user_id,
            approver=grant,
        )
        return {"user_id": target.user_id, "capability_approver": grant}

    @app.get("/api/v1/admin/audit-log")
    async def audit_log(authorization: AuthHeader = None) -> dict[str, Any]:
        who = await authorize(authorization, ROLE_ADMIN)
        items = [
            {
                "occurred_at": e["occurred_at"],
                "actor": e["actor"],
                "event_type": e["event_type"],
                "agent_id": e.get("agent_id"),
                "summary": e["result"],
            }
            for e in await off(s.audit.events, who.tenant_id)
        ]
        return {"items": list(reversed(items))}

    return app


def _reason(value: Any) -> str | None:
    return value[:500] if isinstance(value, str) and value.strip() else None


def create_app_from_env(env: Mapping[str, str]) -> FastAPI:
    return create_app(build_services(env))
