"""Shared Harness runtime for ONE tenant (D16F F2, D16F-C1, AR-1118-16).

One process serves many agents of ONE tenant. Each active agent version is an independent
``RuntimeComposition`` built by exactly the same path as the single-agent runtime
(``compose_runtime``): the Harness verifies the pinned artifact, its definition hash and its
activation (signed activation in production, pin-only in development) for EVERY agent, and
each agent keeps its own credentials, operator trust, stores and audit binding. Nothing in
an agent's security path is shared or relaxed by sharing the process.

Tenant boundary (fixed at start-up, never taken from a request):
- ``TENANT_ID`` and the tenant's own database credential come from the deployment
  environment only. Per-agent keys (``AGENT_ID``, the pin, the data directory, trust and
  endpoint files) are REFUSED in that environment; the host derives them per activation.
- No request carries a tenant. Activation requests name only an agent, a version and the
  exact definition hash; unknown fields are refused. An agent's data directory is always
  ``<root>/<agent_id>/v<version>`` inside this tenant's root (path-safe identifiers only).
- Definitions are loaded only for this tenant (``FileDefinitionSource`` keyed by the host
  tenant) and every composition is re-checked against the requested pin before it serves.

Control channel (Factory -> host): ``/control/*`` with this tenant's control credential
(a file, compared in constant time). It activates, replaces and deactivates agent versions;
it never executes an agent and never reaches an agent route. Agent routes
(``/agents/<agent_id>/v<version>/...``) are the unchanged single-agent API, authenticated by
that agent's own credential. ``POST /delegations`` at the root is routed by the assertion's
exact audience pin (agent, version, hash) to this tenant's matching agent, whose own
``DelegationReceiver`` verifies it independently.

Limits (fail closed, no queue): active agents per tenant, in-flight requests per tenant and
per agent. A refused or failed activation leaves every other agent, and the previous
activation of the same version, untouched.

Database connections (D16F-F2-R4/R5): with PostgreSQL stores the host OWNS one pool set for
its tenant (the tenant's own runtime login; never another tenant's) with a hard budget
(``PANASA_TENANT_DB_MAX_CONNECTIONS``; a caller waits at most
``PANASA_TENANT_DB_ACQUIRE_TIMEOUT_SECONDS`` for a connection, then the operation fails before
it starts). Every agent composition BORROWS it, so the tenant's connection count is bounded by
the budget whatever the number of active agents, and deactivating, replacing or failing an
activation never closes connections other agents are using. The host closes the pool once,
after every composition has drained. ``GET /control/resources`` reports agents, in-flight
requests and open/idle/in-use/waiting connections (counts only).

H-6 is unchanged: the orchestrator test switch is deployment environment only and is passed
only to orchestrator compositions, which still refuse to start without it and in production."""

import asyncio
import contextlib
import hashlib
import hmac
import json
import re
import secrets
import sys
import time
import uuid
from collections.abc import Awaitable, Callable, Mapping, MutableMapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

from agent_harness.errors import HarnessStartupError
from fastapi import FastAPI, Header
from fastapi.responses import JSONResponse
from panasa_providers_local.delegation import decode_call
from panasa_providers_local.stores import store_backend, tenant_pools
from pydantic import BaseModel, ConfigDict, Field

from panasa_runtime_api import __version__, aws_delivery
from panasa_runtime_api.app import MAX_BODY_BYTES, create_app
from panasa_runtime_api.composition import (
    ENV_APPROVED_ORCHESTRATORS,
    ENV_SPECIALIST_ENDPOINTS,
    ENV_TRUST_FILES,
    RuntimeComposition,
    _artifact,
    compose_runtime,
)

ENV_MODE: Final = "PANASA_RUNTIME_MODE"
TENANT_HOST: Final = "tenant-host"
ENV_ROOT: Final = "PANASA_TENANT_RUNTIME_ROOT"
ENV_CONTROL_TOKEN_FILE: Final = "PANASA_TENANT_CONTROL_TOKEN_FILE"  # noqa: S105 - a variable name
ENV_MAX_AGENTS: Final = "PANASA_TENANT_MAX_AGENTS"
ENV_MAX_INFLIGHT: Final = "PANASA_TENANT_MAX_INFLIGHT"
ENV_MAX_AGENT_INFLIGHT: Final = "PANASA_TENANT_MAX_AGENT_INFLIGHT"
ENV_ORCHESTRATOR_ACTIVATION: Final = "PANASA_ORCHESTRATOR_TEST_ACTIVATION"

TRUST_FILE: Final = "trust.json"
"""The tenant's delegation PUBLIC key, written by the deployer into the agent's directory."""
ENDPOINTS_FILE: Final = "specialist_endpoints.json"
CATALOG_FILE: Final = "catalog.json"

PER_AGENT_KEYS: Final = frozenset(
    {
        "AGENT_ID",
        "AGENT_DEFINITION_VERSION",
        "AGENT_DEFINITION_HASH",
        "PANASA_LOCAL_DATA_DIR",
        "PANASA_MODEL_CATALOG_FILE",
        ENV_TRUST_FILES,
        ENV_APPROVED_ORCHESTRATORS,
        ENV_SPECIALIST_ENDPOINTS,
    }
)
"""Never in the host's deployment environment: derived per activation by the host."""

SAFE_ID: Final = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,127}")
"""Path-safe identifiers (stricter than Core identifiers: they name directories)."""
HASH: Final = re.compile(r"sha256:[0-9a-f]{64}")
PIN: Final = re.compile(r"(?P<agent>[A-Za-z0-9][A-Za-z0-9_-]{0,127})@(?P<version>[1-9][0-9]{0,6})")
MAX_VERSION: Final = 9_999_999
MIN_CONTROL_TOKEN_CHARS: Final = 32
DEFAULT_LIMITS: Final = {ENV_MAX_AGENTS: 32, ENV_MAX_INFLIGHT: 64, ENV_MAX_AGENT_INFLIGHT: 16}
LIMIT_RANGES: Final = {ENV_MAX_AGENTS: 256, ENV_MAX_INFLIGHT: 1024, ENV_MAX_AGENT_INFLIGHT: 256}
DRAIN_SECONDS: Final = 30.0
ENV_DB_MAX_CONNECTIONS: Final = "PANASA_TENANT_DB_MAX_CONNECTIONS"
ENV_DB_ACQUIRE_TIMEOUT: Final = "PANASA_TENANT_DB_ACQUIRE_TIMEOUT_SECONDS"
ENV_DB_RESERVED: Final = "PANASA_TENANT_DB_RESERVED_CONNECTIONS"
ENV_DB_CRITICAL_TIMEOUT: Final = "PANASA_TENANT_DB_CRITICAL_ACQUIRE_TIMEOUT_SECONDS"
DEFAULT_DB_MAX_CONNECTIONS: Final = 10
MAX_DB_CONNECTIONS: Final = 100
DEFAULT_DB_ACQUIRE_TIMEOUT: Final = 2.0
"""D16F F7.2 (F72-D6, provisional): admission waits at most 2 s for a connection."""
MIN_DB_ACQUIRE_TIMEOUT: Final = 0.5
"""F7.1 performance finding 6: shorter acquire timeouts starve the pool."""
MAX_DB_ACQUIRE_TIMEOUT: Final = 10.0
"""A longer wait only delays the refusal while the request holds its slot."""
DEFAULT_DB_RESERVED: Final = 2
"""Connections of the SAME budget kept for critical writes (mandatory audit, final state,
journal settlement, lease renewal, sweeps); normal admissions can never take them."""
DEFAULT_DB_CRITICAL_TIMEOUT: Final = 5.0
MIN_DB_CRITICAL_TIMEOUT: Final = 1.0
MAX_DB_CRITICAL_TIMEOUT: Final = 15.0
# D16F-F2-R3 (AR-1120-1): how agent versions reach this runtime.
#   control   (default; local F2): the Factory publishes through the control channel.
#   reconcile: this runtime PULLS: desired versions from PostgreSQL (gated migration 0027),
#              artifacts from the artifact store, verified against the exact pin; the control
#              channel's PUT/DELETE are disabled (the Factory never pushes).
ENV_DELIVERY: Final = "PANASA_TENANT_DELIVERY"
DELIVERY_MODES: Final = ("control", "reconcile")
ENV_ARTIFACT_STORE: Final = "PANASA_ARTIFACT_STORE"
ENV_ARTIFACT_STORE_DIR: Final = "PANASA_ARTIFACT_STORE_DIR"
ENV_RECONCILE_SECONDS: Final = "PANASA_TENANT_RECONCILE_SECONDS"
DEFAULT_RECONCILE_SECONDS: Final = 5.0
RETRY_AFTER_SECONDS: Final = "1"
STARTUP_WINDOW_SECONDS: Final = 120.0
"""F7.1 (D4): in control delivery, after a (re)start the Factory re-publishes the tenant's
agents; during this window a request for an agent the host has data for answers 503
``agent_initializing`` (retry later) instead of 404."""

Scope = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[MutableMapping[str, Any]]]
Send = Callable[[MutableMapping[str, Any]], Awaitable[None]]


class ActivationRefusedError(Exception):
    """An activation the host refused. ``reasons`` are codes only (no content, no paths)."""

    def __init__(self, reasons: list[str], status: int = 409) -> None:
        super().__init__(",".join(reasons))
        self.reasons = reasons
        self.status = status


@dataclass(frozen=True, slots=True)
class HostLimits:
    max_agents: int
    max_inflight: int
    max_agent_inflight: int
    db_max_connections: int = DEFAULT_DB_MAX_CONNECTIONS
    db_acquire_timeout: float = DEFAULT_DB_ACQUIRE_TIMEOUT
    db_reserved_connections: int = DEFAULT_DB_RESERVED
    db_critical_acquire_timeout: float = DEFAULT_DB_CRITICAL_TIMEOUT


def _default_reserved(connections: int) -> int:
    """The default reserve: 2, but never more than half the budget (none for a budget of 1)."""
    return min(DEFAULT_DB_RESERVED, connections // 2)


@dataclass(eq=False)
class Activation:
    agent_id: str
    version: int
    definition_hash: str
    role: str
    fingerprint: str
    composition: RuntimeComposition
    app: Any
    instance_id: str = field(default_factory=lambda: "ins-" + uuid.uuid4().hex[:16])
    inflight: int = 0
    idle: asyncio.Event = field(default_factory=asyncio.Event)
    """Set whenever no request is in flight (drained before the composition closes)."""

    def __post_init__(self) -> None:
        self.idle.set()

    def summary(self) -> dict[str, Any]:
        return {
            "agent_id": self.agent_id,
            "version": self.version,
            "definition_hash": self.definition_hash,
            "role": self.role,
            "instance_id": self.instance_id,
            "inflight": self.inflight,
        }


class ActivationRequest(BaseModel):
    """Factory -> host. No tenant, no paths, no environment: the host derives all of them."""

    model_config = ConfigDict(extra="forbid")
    definition_hash: str = Field(pattern=HASH.pattern)
    approved_orchestrators: list[str] = Field(default_factory=list, max_length=64)


def _limits(env: Mapping[str, str]) -> tuple[HostLimits | None, list[str]]:
    values: dict[str, int] = {}
    for key, default in DEFAULT_LIMITS.items():
        raw = env.get(key)
        if raw is None or raw == "":
            values[key] = default
            continue
        if not raw.isdigit() or not 1 <= int(raw) <= LIMIT_RANGES[key]:
            return None, ["tenant_host_limit_invalid"]
        values[key] = int(raw)
    connections = env.get(ENV_DB_MAX_CONNECTIONS) or str(DEFAULT_DB_MAX_CONNECTIONS)
    try:
        seconds = float(env.get(ENV_DB_ACQUIRE_TIMEOUT) or DEFAULT_DB_ACQUIRE_TIMEOUT)
        critical = float(env.get(ENV_DB_CRITICAL_TIMEOUT) or DEFAULT_DB_CRITICAL_TIMEOUT)
    except ValueError:
        seconds = critical = -1.0
    if (
        not connections.isdigit()
        or not 1 <= int(connections) <= MAX_DB_CONNECTIONS
        or not MIN_DB_ACQUIRE_TIMEOUT <= seconds <= MAX_DB_ACQUIRE_TIMEOUT
        or not MIN_DB_CRITICAL_TIMEOUT <= critical <= MAX_DB_CRITICAL_TIMEOUT
        or critical < seconds
    ):
        return None, ["tenant_host_db_budget_invalid"]
    budget = int(connections)
    raw_reserved = env.get(ENV_DB_RESERVED)
    if raw_reserved is None or raw_reserved == "":
        reserved = _default_reserved(budget)
    elif not raw_reserved.isdigit() or not 1 <= int(raw_reserved) <= budget // 2:
        # D16F F7.2 (F72-D6): [1, budget/2]; at least one normal connection always remains
        return None, ["tenant_host_db_budget_invalid"]
    else:
        reserved = int(raw_reserved)
    return (
        HostLimits(
            values[ENV_MAX_AGENTS],
            values[ENV_MAX_INFLIGHT],
            values[ENV_MAX_AGENT_INFLIGHT],
            budget,
            seconds,
            reserved,
            critical,
        ),
        [],
    )


def _audit_counters() -> dict[str, int]:
    """D16F F7.2: mandatory-audit delivery counts (this process; counts only)."""
    from agent_harness.audit_integrity import MANDATORY_AUDIT_FAILURES

    counts = MANDATORY_AUDIT_FAILURES
    return {
        "mandatory_committed": counts.mandatory_committed,
        "mandatory_failed": counts.mandatory_failed,
        "best_effort": counts.best_effort,
    }


def _fingerprint(document: Mapping[str, Any]) -> str:
    raw = json.dumps(document, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


async def close_composition(composition: RuntimeComposition) -> None:
    """Release what a composition OWNS (``RuntimeComposition.aclose``; pools borrowed from the
    host stay open for the other agents). Best effort; never raises."""
    with contextlib.suppress(Exception):
        await composition.aclose()


class TenantRuntimeHost:
    """The shared runtime of one tenant. Construct with ``from_env``."""

    def __init__(
        self,
        base_env: Mapping[str, str],
        *,
        tenant_id: str,
        root: Path,
        control_token: str,
        limits: HostLimits,
        compose: Callable[..., Awaitable[RuntimeComposition]] = compose_runtime,
        pools: Any = None,
        delivery: str = "control",
        reconcile_seconds: float = DEFAULT_RECONCILE_SECONDS,
        activation: Any = None,
        revocations: Any = None,
        revocation_source: Any = None,
        revocation_poll_seconds: float = 60.0,
    ) -> None:
        """``pools``: the tenant's pool set, OWNED by this host (closed by ``close``) and lent
        to every composition. ``None`` with SQLite stores."""
        self.tenant_id = tenant_id
        self.root = root
        self.limits = limits
        self.pools = pools
        self._lent: Any = None
        if pools is not None:
            from panasa_providers_postgres.pools import BorrowedPools

            self._lent = BorrowedPools(pools)
        self._base = dict(base_env)
        self._token = control_token
        self._compose = compose
        self._active: dict[tuple[str, int], Activation] = {}
        self._lock = asyncio.Lock()
        self._inflight = 0
        self._draining: set[asyncio.Task[None]] = set()
        self.delivery = delivery
        self.reconcile_seconds = reconcile_seconds
        self.activation = activation
        """D16F F5-D2: the customer-signed activation path lent to every composition (``None``:
        pin-only where the Harness permits it, i.e. development/test only)."""
        self.revocations = revocations
        """D16F F7-D3: the host's ``RevocationState`` (signed mode only), shared by every
        agent through the bound verifier. Stale => every run is refused (503)."""
        self.revocation_source = revocation_source
        self.revocation_poll_seconds = revocation_poll_seconds
        self.reconciler: Any = None  # TenantReconciler in "reconcile" delivery (from_env)
        self.last_reconcile: dict[str, Any] | None = None
        self.rejected_busy = 0
        self.control = self._control_app()
        self._started = time.monotonic()
        self._handled: set[tuple[str, int]] = set()
        """Versions activated or deactivated since start: never "initialising" again."""
        self._closed = False

    # --- construction ----------------------------------------------------------------------

    @classmethod
    def from_env(
        cls,
        env: Mapping[str, str],
        *,
        compose: Callable[..., Awaitable[RuntimeComposition]] = compose_runtime,
    ) -> "TenantRuntimeHost":
        """Raises ``HarnessStartupError`` (reason codes only) when the host refuses."""
        reasons: list[str] = []
        tenant = env.get("TENANT_ID", "")
        if not SAFE_ID.fullmatch(tenant):
            reasons.append("tenant_host_tenant_invalid")
        if PER_AGENT_KEYS & set(env):
            reasons.append("tenant_host_agent_pin_forbidden")
        raw_root = env.get(ENV_ROOT, "")
        root = Path(raw_root) if raw_root else None
        if root is None or not root.is_dir():
            reasons.append("tenant_host_root_missing")
        token = ""
        token_file = env.get(ENV_CONTROL_TOKEN_FILE, "")
        if not token_file:
            reasons.append("tenant_host_control_token_missing")
        else:
            try:
                token = Path(token_file).read_text(encoding="utf-8").strip()
            except OSError:
                reasons.append("tenant_host_control_token_unreadable")
            else:
                if len(token) < MIN_CONTROL_TOKEN_CHARS:
                    reasons.append("tenant_host_control_token_weak")
        limits, problems = _limits(env)
        reasons.extend(problems)
        backend = ""
        try:
            backend = store_backend(env)
        except ValueError:
            reasons.append("tenant_host_store_backend_invalid")
        delivery = env.get(ENV_DELIVERY) or "control"
        store_dir = env.get(ENV_ARTIFACT_STORE_DIR, "")
        reconcile_seconds = DEFAULT_RECONCILE_SECONDS
        if delivery not in DELIVERY_MODES:
            reasons.append("tenant_host_delivery_invalid")
        elif delivery == "reconcile":
            if backend != "postgres":  # D-R3-5: the desired state is PostgreSQL only
                reasons.append("tenant_host_reconcile_requires_postgres")
            store = env.get(ENV_ARTIFACT_STORE) or "file"
            if store == "s3":  # D16F F5-D1: read-only, tenant prefix and key (aws_delivery)
                if store_dir:
                    reasons.append("tenant_host_artifact_store_ambiguous")
                reasons.extend(aws_delivery.s3_configuration_problems(env))
            elif store != "file":
                reasons.append("tenant_host_artifact_store_invalid")
            elif not store_dir or not Path(store_dir).is_dir():
                reasons.append("tenant_host_artifact_store_missing")
            try:
                reconcile_seconds = float(
                    env.get(ENV_RECONCILE_SECONDS) or DEFAULT_RECONCILE_SECONDS
                )
            except ValueError:
                reconcile_seconds = -1.0
            if not 0.1 <= reconcile_seconds <= 300:
                reasons.append("tenant_host_reconcile_interval_invalid")
        store = env.get(ENV_ARTIFACT_STORE) or "file"
        if delivery != "reconcile" and (
            env.get(ENV_ARTIFACT_STORE) or any(env.get(n) for n in aws_delivery.S3_VARIABLES)
        ):  # no silent half-configuration: artifact settings only with pull delivery
            reasons.append("tenant_host_artifact_store_without_reconcile")
        try:  # F7-D2: the mode is explicit (no implicit pin-only)
            activation_mode = aws_delivery.activation_mode(env)
        except ValueError as invalid:
            reasons.append(str(invalid))
            activation_mode = "pin-only"  # only for the checks below; start-up is refused
        if activation_mode == "pin-only" and any(
            env.get(n) for n in (*aws_delivery.SIGNED_VARIABLES, *aws_delivery.REVOCATION_VARIABLES)
        ):  # signed-activation settings without the signed mode: refuse, never ignore
            reasons.append("tenant_host_signed_activation_settings_without_mode")
        profile = None
        try:  # F7-D2 L1: the AWS release image refuses pin-only whatever the environment says
            profile = aws_delivery.image_profile()
        except ValueError as invalid:
            reasons.append(str(invalid))
        required = aws_delivery.signed_required(env, profile)
        if required and activation_mode != "signed":  # F6-D2 / F7-D2: AWS never runs pin-only
            reasons.append("tenant_host_signed_activation_required")
        settings = None
        if activation_mode == "signed":  # F6-D1: exactly the approved anchor document
            reasons.extend(aws_delivery.anchor_digest_problems(env, required=bool(required)))
            settings, problems = aws_delivery.revocation_settings(env)
            reasons.extend(problems)  # F7.1: the revocation ledger is mandatory in signed mode
        if reasons or root is None or limits is None:
            _log("tenant_host.start_refused", reasons=sorted(set(reasons)), triggers=required)
            raise HarnessStartupError(sorted(set(reasons)))
        activation = None
        revocations = None
        revocation_source = None
        poll_seconds = 60.0
        if activation_mode == "signed" and settings is not None:
            from agent_harness.trust_revocation import RevocationState

            poll_seconds = settings.poll_seconds
            revocations = RevocationState(
                tenant,
                min_sequence=settings.min_sequence,
                max_stale_seconds=settings.max_stale_seconds,
                max_validity_seconds=settings.max_validity_seconds,
                checkpoint_interval=settings.checkpoint_interval,
            )
            try:
                activation = aws_delivery.signed_activation(env, revocations)
                revocation_source = aws_delivery.ledger_source(env)
            except ValueError as refused:
                _log("tenant_host.start_refused", reasons=[str(refused)], triggers=required)
                raise HarnessStartupError([str(refused)]) from None
            usage = aws_delivery.usage_problems(activation.verifier, env, required=bool(required))
            if usage:  # F71-D2: separate activation and revocation authorities
                _log("tenant_host.start_refused", reasons=usage, triggers=required)
                raise HarnessStartupError(usage)
        artifacts: Any = None
        if delivery == "reconcile" and store == "s3":
            from panasa_runtime_core.config.artifact_store import ArtifactStoreError

            try:  # preflight NOW: an unsafe or unreachable bucket refuses the host
                artifacts = aws_delivery.s3_artifact_store(env, tenant)
            except ArtifactStoreError as refused:
                raise HarnessStartupError(
                    [f"tenant_host_artifact_store:{refused.reason}"]
                ) from None
        pools = None
        if backend == "postgres":
            try:  # lazy: no connection until the first agent needs one
                pools = tenant_pools(
                    env,
                    application_name=f"panasa-tenant-runtime-{tenant}",
                    max_size=limits.db_max_connections,
                    acquire_timeout=limits.db_acquire_timeout,
                    reserved_connections=limits.db_reserved_connections,
                    critical_acquire_timeout=limits.db_critical_acquire_timeout,
                )
            except Exception:
                raise HarnessStartupError(["tenant_host_database_config_invalid"]) from None
        excluded = {
            ENV_CONTROL_TOKEN_FILE,
            ENV_MODE,
            ENV_ROOT,
            ENV_DB_MAX_CONNECTIONS,
            ENV_DB_ACQUIRE_TIMEOUT,
            ENV_DB_RESERVED,
            ENV_DB_CRITICAL_TIMEOUT,
            ENV_DELIVERY,
            ENV_ARTIFACT_STORE,
            ENV_ARTIFACT_STORE_DIR,
            ENV_RECONCILE_SECONDS,
            *aws_delivery.HOST_ONLY,
            *DEFAULT_LIMITS,
        }
        host = cls(
            {k: v for k, v in env.items() if k not in excluded},
            tenant_id=tenant,
            root=root.resolve(),
            control_token=token,
            limits=limits,
            compose=compose,
            pools=pools,
            delivery=delivery,
            reconcile_seconds=reconcile_seconds,
            activation=activation,
            revocations=revocations,
            revocation_source=revocation_source,
            revocation_poll_seconds=poll_seconds,
        )
        # F7-D2 L4: one structured start-up line (no values, no paths); an alarm in the
        # deployment watches for mode=pin-only in AWS log groups.
        _log(
            "tenant_host.activation_mode",
            mode=activation_mode,
            triggers=required,
            image_profile=profile,
            runtime_revocation=revocations is not None,
        )
        if delivery == "reconcile":
            from panasa_providers_postgres.publications import PgPublicationStore
            from panasa_runtime_core.config.artifact_store import FileArtifactStore

            from panasa_runtime_api.reconciler import TenantReconciler

            host.reconciler = TenantReconciler(
                host,
                PgPublicationStore(host._lent),
                artifacts if artifacts is not None else FileArtifactStore(Path(store_dir)),
            )
        return host

    # --- activations -------------------------------------------------------------------------

    def get(self, agent_id: str, version: int) -> Activation | None:
        return self._active.get((agent_id, version))

    def by_pin(self, agent_id: str, version: int, definition_hash: str) -> Activation | None:
        found = self._active.get((agent_id, version))
        return found if found is not None and found.definition_hash == definition_hash else None

    def activations(self) -> list[Activation]:
        return sorted(self._active.values(), key=lambda a: (a.agent_id, a.version))

    def _data_dir(self, agent_id: str, version: int) -> Path:
        data = (self.root / agent_id / f"v{version}").resolve()
        if not data.is_relative_to(self.root) or not data.is_dir():
            raise ActivationRefusedError(["agent_data_not_prepared"])
        return data

    def _agent_env(
        self, agent_id: str, version: int, request: ActivationRequest, data: Path
    ) -> dict[str, str]:
        env = dict(self._base)
        env.update(
            {
                "TENANT_ID": self.tenant_id,  # never from a request
                "AGENT_ID": agent_id,
                "AGENT_DEFINITION_VERSION": str(version),
                "AGENT_DEFINITION_HASH": request.definition_hash,
                "PANASA_LOCAL_DATA_DIR": str(data),
            }
        )
        if (data / CATALOG_FILE).is_file():
            env["PANASA_MODEL_CATALOG_FILE"] = str(data / CATALOG_FILE)
        if request.approved_orchestrators:
            if not (data / TRUST_FILE).is_file():
                raise ActivationRefusedError(["delegation_trust_missing"])
            env[ENV_TRUST_FILES] = str(data / TRUST_FILE)
            env[ENV_APPROVED_ORCHESTRATORS] = ",".join(request.approved_orchestrators)
        if (data / ENDPOINTS_FILE).is_file():
            env[ENV_SPECIALIST_ENDPOINTS] = str(data / ENDPOINTS_FILE)
        return env

    async def activate(
        self, agent_id: str, version: int, request: ActivationRequest
    ) -> tuple[Activation, str]:
        """Compose and start serving one agent version; ``(activation, outcome)`` where the
        outcome is ``activated``, ``replaced`` or ``unchanged``. Raises
        ``ActivationRefusedError``; on refusal nothing that was serving changes."""
        if not SAFE_ID.fullmatch(agent_id) or not 1 <= version <= MAX_VERSION:
            raise ActivationRefusedError(["agent_pin_invalid"], status=422)
        approved = sorted(set(request.approved_orchestrators))
        if any(PIN.fullmatch(p) is None for p in approved):
            raise ActivationRefusedError(["approved_orchestrator_invalid"], status=422)
        request = ActivationRequest(
            definition_hash=request.definition_hash, approved_orchestrators=approved
        )
        async with self._lock:
            data = self._data_dir(agent_id, version)
            env = self._agent_env(agent_id, version, request, data)
            artifact = await _artifact(env)
            role = (
                "orchestrator"
                if artifact is not None and artifact.definition.role == "orchestrator"
                else "standard"
            )
            if role != "orchestrator":
                env.pop(ENV_ORCHESTRATOR_ACTIVATION, None)  # H-6: never for a standard agent
            fingerprint = _fingerprint(
                {
                    "agent": agent_id,
                    "version": version,
                    "hash": request.definition_hash,
                    "approved": approved,
                    "spec": self._spec_digest(data),
                }
            )
            existing = self._active.get((agent_id, version))
            if existing is not None and existing.fingerprint == fingerprint:
                return existing, "unchanged"
            if existing is None and len(self._active) >= self.limits.max_agents:
                raise ActivationRefusedError(["tenant_runtime_agent_limit"], status=429)
            try:
                extra: dict[str, Any] = {}
                if self._lent is not None:
                    extra["pools"] = self._lent
                if self.activation is not None:
                    extra["activation"] = self.activation
                composition = await self._compose(env, **extra)
            except HarnessStartupError as refused:
                raise ActivationRefusedError(sorted(set(refused.reasons))) from None
            except Exception:
                raise ActivationRefusedError(["activation_failed"]) from None
            d = composition.runtime.definition
            if (
                composition.tenant_id != self.tenant_id
                or composition.agent_id != agent_id
                or d.definition.version != version
                or d.definition_hash != request.definition_hash
            ):
                await close_composition(composition)
                raise ActivationRefusedError(["activation_pin_mismatch"])
            activation = Activation(
                agent_id=agent_id,
                version=version,
                definition_hash=request.definition_hash,
                role=composition.role,
                fingerprint=fingerprint,
                composition=composition,
                app=create_app(composition, recovery_interval=None),
            )
            self._active[(agent_id, version)] = activation
            self._handled.add((agent_id, version))
            if existing is not None:
                self._retire(existing)
            return activation, "replaced" if existing is not None else "activated"

    def _spec_digest(self, data: Path) -> str:
        """The deployer's inputs in the agent directory that change what is composed."""
        digest = hashlib.sha256()
        for name in (TRUST_FILE, ENDPOINTS_FILE):
            path = data / name
            digest.update(name.encode() + b"\0")
            with contextlib.suppress(OSError):
                digest.update(path.read_bytes())
        definitions = data / "definitions"
        if definitions.is_dir():
            for path in sorted(definitions.rglob("*.json")):
                digest.update(path.relative_to(definitions).as_posix().encode() + b"\0")
                digest.update(path.read_bytes())
        return digest.hexdigest()

    async def deactivate(self, agent_id: str, version: int) -> bool:
        async with self._lock:
            self._handled.add((agent_id, version))
            existing = self._active.pop((agent_id, version), None)
        if existing is None:
            return False
        self._retire(existing)
        return True

    def _retire(self, activation: Activation) -> None:
        """New requests no longer reach it; in-flight ones finish (bounded), then it closes."""

        async def drain() -> None:
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(activation.idle.wait(), DRAIN_SECONDS)
            await close_composition(activation.composition)

        task = asyncio.get_running_loop().create_task(drain())
        self._draining.add(task)
        task.add_done_callback(self._draining.discard)

    async def close(self) -> None:
        """Stop serving every agent: in-flight requests drain (each bounded by
        ``DRAIN_SECONDS``, concurrently), every composition closes, then the tenant pool
        closes once (D16F-F2-R4)."""
        self._closed = True
        async with self._lock:
            active = list(self._active.values())
            self._active.clear()
        for activation in active:
            self._retire(activation)
        for task in list(self._draining):
            with contextlib.suppress(Exception):
                await task
        if self.pools is not None:
            with contextlib.suppress(Exception):
                await self.pools.close()

    async def reconcile(self) -> dict[str, Any] | None:
        """One pull pass ("reconcile" delivery); never raises. The summary (labels and reason
        codes only) is kept for ``GET /control/resources``."""
        if self.reconciler is None:
            return None
        try:
            result = await self.reconciler.reconcile_once()
            summary: dict[str, Any] = {
                "activated": result.activated,
                "retired": result.retired,
                "refused": result.refused,
                "serving": len(self._active),
                "error": result.error,
            }
        except Exception:
            summary = {"error": "reconcile_failed"}
        self.last_reconcile = summary
        return summary

    def expected(self, agent_id: str, version: int) -> bool:
        """F7.1 (D4): the agent version is expected to serve but is not active yet: desired
        active at the reconciler's last successful read, or (before that read, and in control
        delivery during the start-up window) the host holds its data directory."""
        if self._closed:
            return False
        desired = self.reconciler.desired if self.reconciler is not None else None
        if desired is not None:
            return (agent_id, version) in desired
        if (agent_id, version) in self._handled:
            return False
        if time.monotonic() - self._started > STARTUP_WINDOW_SECONDS:
            return False
        if SAFE_ID.fullmatch(agent_id) is None:
            return False
        data = (self.root / agent_id / f"v{version}").resolve()
        return data.is_relative_to(self.root) and data.is_dir()

    @property
    def revocation_stale(self) -> bool:
        """F7-D3: signed mode and the revocation information is missing or too old."""
        return self.revocations is not None and self.revocations.stale

    async def poll_revocations(self) -> str:
        """Read and apply the customer-signed revocation document once. Returns the outcome
        code (``applied``, ``unchanged`` or a failure reason). A failure never un-revokes;
        it only lets staleness advance (``RevocationState``)."""
        if self.revocations is None or self.revocation_source is None:
            return "not_configured"
        from agent_harness.trust_revocation import TrustRevocationError

        source, tenant = self.revocation_source, self.tenant_id
        try:
            listing = await source.list(tenant)
        except Exception as exc:
            reason = getattr(exc, "reason", None) or "ledger_unavailable"
            self.revocations.record_failure(reason)
            _log("trust.revocation_poll.failed", reason=reason, stale=self.revocations.stale)
            return reason

        async def fetch(keys: list[str]) -> Any:
            return await source.fetch(tenant, keys)

        try:
            outcome: str = await self.revocations.reconcile(
                listing.objects, listing.complete, fetch, self.activation.verifier
            )
        except TrustRevocationError as refused:
            _log(
                "trust.revocation_poll.failed", reason=refused.reason, stale=self.revocations.stale
            )
            return refused.reason
        if outcome == "applied":
            _log(
                "trust.revocation_poll.applied",
                sequence=self.revocations.sequence,
                revoked=len(self.revocations.revoked),
            )
        return outcome

    def resources(self) -> dict[str, Any]:
        """Counts only: no connection details, nothing about another tenant."""
        database: dict[str, Any] | None = None
        if self.pools is not None:
            stats = self.pools.stats().get(self.tenant_id)
            database = {
                "budget": self.limits.db_max_connections,
                "acquire_timeout_seconds": self.limits.db_acquire_timeout,
                "critical_acquire_timeout_seconds": self.limits.db_critical_acquire_timeout,
                **(
                    stats
                    or {
                        "open": 0,
                        "idle": 0,
                        "in_use": 0,
                        "waiting": 0,
                        "exhausted": 0,
                        "cluster_exhausted": 0,
                        "critical_exhausted": 0,
                        "reserved": self.limits.db_reserved_connections,
                    }
                ),
            }
        return {
            "tenant_id": self.tenant_id,
            "agents": len(self._active),
            "draining": len(self._draining),
            "inflight": self._inflight,
            "rejected_busy": self.rejected_busy,
            "delivery": self.delivery,
            "last_reconcile": self.last_reconcile,
            "limits": {
                "max_agents": self.limits.max_agents,
                "max_inflight": self.limits.max_inflight,
                "max_agent_inflight": self.limits.max_agent_inflight,
            },
            "database": database,
            "audit": _audit_counters(),
            "trust_revocation": None if self.revocations is None else self.revocations.snapshot(),
        }

    async def sweep(self) -> None:
        """One recovery + reconciliation pass over every active agent (each its own
        composition, exactly as the single-agent runtime's sweep). One failure never stops
        the others."""
        for activation in self.activations():
            c = activation.composition
            if (
                c.orchestrator is None
                and c.providers.stores.reconciliation is None
                and not hasattr(c.providers.state, "run_states")
            ):
                continue
            with contextlib.suppress(Exception):
                await c.recovery_sweep()
            with contextlib.suppress(Exception):
                await c.reconciliation_sweep()
            with contextlib.suppress(Exception):  # D16F F7.2: terminal-state sweep
                await c.terminal_sweep()

    # --- control API (Factory -> host) -------------------------------------------------------

    def _authorised(self, authorization: str | None) -> bool:
        if not authorization or not authorization.startswith("Bearer "):
            return False
        presented = authorization.removeprefix("Bearer ").strip()
        return bool(presented) and hmac.compare_digest(
            presented.encode("utf-8"), self._token.encode("utf-8")
        )

    def _control_app(self) -> FastAPI:
        app = FastAPI(
            title="Panasa Tenant Runtime Control",
            version=__version__,
            docs_url=None,
            redoc_url=None,
            openapi_url=None,
        )
        unauthorized = JSONResponse({"detail": "Unauthorized"}, status_code=401)
        # D-R3-2: in "reconcile" delivery the runtime pulls; the Factory never pushes.
        disabled = JSONResponse(
            {"detail": {"reasons": ["control_channel_disabled"]}}, status_code=409
        )

        @app.get("/control/agents")
        async def agents(authorization: str | None = Header(default=None)) -> Any:
            if not self._authorised(authorization):
                return unauthorized
            return {
                "tenant_id": self.tenant_id,
                "items": [a.summary() for a in self.activations()],
            }

        @app.get("/control/resources")
        async def resources(authorization: str | None = Header(default=None)) -> Any:
            if not self._authorised(authorization):
                return unauthorized
            return self.resources()

        @app.put("/control/agents/{agent_id}/versions/{version}")
        async def activate(
            agent_id: str,
            version: int,
            body: ActivationRequest,
            authorization: str | None = Header(default=None),
        ) -> Any:
            if not self._authorised(authorization):
                return unauthorized
            if self.delivery == "reconcile":
                return disabled
            try:
                activation, outcome = await self.activate(agent_id, version, body)
            except ActivationRefusedError as refused:
                return JSONResponse(
                    {"detail": {"reasons": refused.reasons}}, status_code=refused.status
                )
            return {**activation.summary(), "outcome": outcome}

        @app.delete("/control/agents/{agent_id}/versions/{version}")
        async def deactivate(
            agent_id: str, version: int, authorization: str | None = Header(default=None)
        ) -> Any:
            if not self._authorised(authorization):
                return unauthorized
            if self.delivery == "reconcile":
                return disabled
            if not await self.deactivate(agent_id, version):
                return JSONResponse({"detail": "Not found"}, status_code=404)
            return {"agent_id": agent_id, "version": version, "deactivated": True}

        return app


async def _json(
    send: Send, status: int, body: Any, headers: tuple[tuple[bytes, bytes], ...] = ()
) -> None:
    raw = json.dumps(body).encode("utf-8")
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(raw)).encode()),
                *headers,
            ],
        }
    )
    await send({"type": "http.response.body", "body": raw})


async def _read_body(receive: Receive, limit: int) -> bytes | None:
    chunks: list[bytes] = []
    size = 0
    while True:
        message = await receive()
        if message["type"] != "http.request":
            return None
        chunk = message.get("body", b"")
        size += len(chunk)
        if size > limit:
            return None
        chunks.append(chunk)
        if not message.get("more_body", False):
            return b"".join(chunks)


def _replay(body: bytes) -> Receive:
    sent = False

    async def receive() -> MutableMapping[str, Any]:
        nonlocal sent
        if sent:
            return {"type": "http.disconnect"}
        sent = True
        return {"type": "http.request", "body": body, "more_body": False}

    return receive


AGENT_ROUTE: Final = re.compile(
    r"/agents/(?P<agent>[A-Za-z0-9][A-Za-z0-9_-]{0,127})/v(?P<version>[1-9][0-9]{0,6})(?P<rest>/.*)?"
)


class TenantHostApp:
    """ASGI entry point of the shared tenant runtime."""

    def __init__(self, host: TenantRuntimeHost, *, recovery_interval: float | None) -> None:
        self.host = host
        self._interval = recovery_interval
        self._sweeper: asyncio.Task[None] | None = None
        self._reconciling: asyncio.Task[None] | None = None
        self._revocation_polling: asyncio.Task[None] | None = None

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "lifespan":
            await self._lifespan(receive, send)
            return
        if scope["type"] != "http":
            return
        path: str = scope.get("path", "")
        host = self.host
        if path == "/health":
            await _json(
                send, 200, {"status": "ok", "mode": TENANT_HOST, "tenant_id": host.tenant_id}
            )
            return
        if path == "/ready":
            if host.revocation_stale:  # F7-D3: not ready while trust information is stale
                await _json(send, 503, {"status": "not_ready", "detail": "trust_revocation_stale"})
                return
            await _json(
                send,
                200,
                {
                    "status": "ready",
                    "mode": TENANT_HOST,
                    "tenant_id": host.tenant_id,
                    "agents": len(host.activations()),
                },
            )
            return
        if path.startswith("/control/"):
            await host.control(scope, receive, send)
            return
        if host.revocation_stale and (
            path == "/delegations" or AGENT_ROUTE.fullmatch(path) is not None
        ):  # F7-D3: no run, resume or delegation while revocation information is stale
            await _json(
                send,
                503,
                {"detail": "trust_revocation_stale"},
                ((b"retry-after", RETRY_AFTER_SECONDS.encode()),),
            )
            return
        if path == "/delegations" and scope.get("method") == "POST":
            await self._delegation(scope, receive, send)
            return
        match = AGENT_ROUTE.fullmatch(path)
        if match is None:
            await _json(send, 404, {"detail": "Not found"})
            return
        activation = host.get(match["agent"], int(match["version"]))
        if activation is None:
            if host.expected(match["agent"], int(match["version"])):
                await _initializing(send)
                return
            await _json(send, 404, {"detail": "Not found"})
            return
        rest = match["rest"] or "/"
        prefix = path[: len(path) - len(rest)] if match["rest"] else path
        inner = dict(scope)
        inner["path"] = rest
        inner["raw_path"] = rest.encode("utf-8")
        inner["root_path"] = scope.get("root_path", "") + prefix
        await self._dispatch(activation, inner, receive, send)

    async def _dispatch(
        self, activation: Activation, scope: Scope, receive: Receive, send: Send
    ) -> None:
        host = self.host
        if (
            host._inflight >= host.limits.max_inflight
            or activation.inflight >= host.limits.max_agent_inflight
        ):
            host.rejected_busy += 1
            await _json(
                send,
                429,
                {"detail": "runtime_busy"},
                ((b"retry-after", RETRY_AFTER_SECONDS.encode()),),
            )
            return
        host._inflight += 1
        activation.inflight += 1
        activation.idle.clear()
        try:
            await activation.app(scope, receive, send)
        finally:
            activation.inflight -= 1
            host._inflight -= 1
            if activation.inflight == 0:
                activation.idle.set()

    async def _delegation(self, scope: Scope, receive: Receive, send: Send) -> None:
        body = await _read_body(receive, MAX_BODY_BYTES)
        if body is None:
            await _json(send, 413, {"detail": "Request too large"})
            return
        try:
            _, assertion, _ = decode_call(body)
            audience = assertion.claims.audience
        except Exception:
            await _json(send, 400, {"detail": "Malformed delegation"})
            return
        # Only this tenant's agents are ever candidates; the receiver re-verifies everything.
        activation = self.host.by_pin(audience.agent_id, audience.version, audience.definition_hash)
        if activation is None and self.host.expected(audience.agent_id, audience.version):
            await _initializing(send)
            return
        if activation is None or activation.composition.receiver is None:
            await _json(send, 404, {"detail": "Not found"})
            return
        inner = dict(scope)
        inner["path"] = "/delegations"
        inner["raw_path"] = b"/delegations"
        await self._dispatch(activation, inner, _replay(body), send)

    async def _lifespan(self, receive: Receive, send: Send) -> None:
        while True:
            message = await receive()
            if message["type"] == "lifespan.startup":
                if self.host.revocations is not None:
                    # F7-D3: read the revocation document BEFORE any agent is (re)activated;
                    # until a valid one is applied every run is refused (fail closed)
                    await self.host.poll_revocations()
                    self._revocation_polling = asyncio.get_running_loop().create_task(
                        self._revocation_loop()
                    )
                if self._interval:
                    self._sweeper = asyncio.get_running_loop().create_task(self._sweep_loop())
                if self.host.reconciler is not None:
                    # restart / recovery: the active set is rebuilt from the desired state
                    # (no Factory involvement), then kept in step every interval
                    await self.host.reconcile()
                    self._reconciling = asyncio.get_running_loop().create_task(
                        self._reconcile_loop()
                    )
                await send({"type": "lifespan.startup.complete"})
            elif message["type"] == "lifespan.shutdown":
                for task in (self._sweeper, self._reconciling, self._revocation_polling):
                    if task is not None:
                        task.cancel()
                        with contextlib.suppress(asyncio.CancelledError):
                            await task
                await self.host.close()
                await send({"type": "lifespan.shutdown.complete"})
                return

    async def _sweep_loop(self) -> None:
        if not self._interval:  # explicit (still enforced under python -O)
            raise AssertionError("sweep loop started without an interval")
        while True:
            with contextlib.suppress(Exception):
                await self.host.sweep()
            await asyncio.sleep(self._interval)

    async def _reconcile_loop(self) -> None:
        while True:
            await asyncio.sleep(self.host.reconcile_seconds)
            await self.host.reconcile()

    async def _revocation_loop(self) -> None:
        while True:
            await asyncio.sleep(self.host.revocation_poll_seconds)
            with contextlib.suppress(Exception):  # poll_revocations records its own failures
                await self.host.poll_revocations()


async def _initializing(send: Send) -> None:
    await _json(
        send,
        503,
        {"detail": "agent_initializing"},
        ((b"retry-after", RETRY_AFTER_SECONDS.encode()),),
    )


def _log(event: str, **fields: Any) -> None:
    """One JSON line on stderr (shipped to the log group). Codes and counts only."""
    with contextlib.suppress(Exception):
        print(json.dumps({"event": event, **fields}, sort_keys=True), file=sys.stderr, flush=True)


def new_control_token() -> str:
    """For deployers that create a tenant's control credential (local supervision)."""
    return secrets.token_urlsafe(48)


__all__ = [
    "ENV_CONTROL_TOKEN_FILE",
    "ENV_DB_ACQUIRE_TIMEOUT",
    "ENV_DB_MAX_CONNECTIONS",
    "ENV_MAX_AGENTS",
    "ENV_MAX_AGENT_INFLIGHT",
    "ENV_MAX_INFLIGHT",
    "ENV_MODE",
    "ENV_ROOT",
    "PER_AGENT_KEYS",
    "TENANT_HOST",
    "Activation",
    "ActivationRefusedError",
    "ActivationRequest",
    "HostLimits",
    "TenantHostApp",
    "TenantRuntimeHost",
    "close_composition",
    "new_control_token",
]
