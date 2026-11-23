"""Local runner: composes the REAL Harness (``compose_harness``) over the local providers,
the model gateway and the local test engine. Nothing here bypasses a Harness control:
activation (pin-only, development), authentication context, guardrails, quota, tool
policy, argument validation, HITL, checkpoints and audit all run as in any deployment.

The local developer is the authenticated principal (JWT-type, subject ``local-developer``);
there is no other caller in local modes.
"""

import contextlib
import json
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

from agent_harness.composition import ComposedHarness, compose_harness
from agent_harness.errors import HarnessStartupError
from agent_harness.loop import LoopRequest, LoopResult
from panasa_model_gateway.ledger import SpendLedger
from panasa_model_gateway.service import ModelGatewayService
from panasa_runtime_core.config import AgentDefinition, DefinitionArtifact
from panasa_runtime_core.contracts import (
    AgentIdentity,
    Credentials,
    ExecutionSettings,
    ReviewStatus,
    SecurityContext,
    utc_now,
)
from panasa_runtime_core.errors import AuthenticationError
from pydantic import SecretStr

from panasa_providers_local.auth_context import LOCAL_PRINCIPAL, local_token
from panasa_providers_local.engine import local_engine_factory
from panasa_providers_local.factory import LocalProviderFactory, LocalProviders
from panasa_providers_local.faults import precheck_failures, with_model_faults
from panasa_providers_local.hitl import ReviewSummary
from panasa_providers_local.model import build_model_gateway
from panasa_providers_local.settings import load_local_settings
from panasa_providers_local.standard_recovery import (
    database_refusals,
    environment_refusals,
    requested,
)
from panasa_providers_local.stores import store_backend, tenant_pools

SETTINGS: Final = ExecutionSettings(max_iterations=8, timeout_seconds=120.0)
ENV_RUN_TIMEOUT: Final = "PANASA_RUN_TIMEOUT_SECONDS"


def run_settings(env: Mapping[str, str], base: ExecutionSettings = SETTINGS) -> ExecutionSettings:
    """``PANASA_RUN_TIMEOUT_SECONDS`` (local modes): per engine call timeout, 5..600 s. It
    also sets the crash-recovery lease (timeout plus a fixed 30 s margin)."""
    raw = env.get(ENV_RUN_TIMEOUT)
    if raw is None:
        return base
    seconds = float(raw)
    if not 5.0 <= seconds <= 600.0:
        raise ValueError("PANASA_RUN_TIMEOUT_SECONDS must be between 5 and 600")
    return base.model_copy(update={"timeout_seconds": seconds})


RUNNER_FILE: Final = "runner.json"


def example_definition(
    tenant_id: str = "tenant-local", agent_id: str = "agent-local", model_id: str = "local-mock"
) -> AgentDefinition:
    """A synthetic agent: a LOW-risk lookup and a HIGH-risk transfer (HITL), local rules
    guardrails, a budget and a rate limit."""
    review = {"origin": "customer_authored", "reviewed_by_ref": LOCAL_PRINCIPAL}
    review["reviewed_at"] = utc_now().isoformat()

    def tool_policy(name: str, risk: str) -> dict[str, Any]:
        return {
            "tool_name": name,
            "effect": "allow",
            "operations": [
                {
                    "operation": "invoke",
                    "registry_tool_id": f"local-{name}",
                    "declared_risk": risk,
                    "effective_risk": risk,
                    "requires_human_approval": False,
                }
            ],
            "review": review,
        }

    return AgentDefinition.model_validate(
        {
            "tenant_id": tenant_id,
            "agent_id": agent_id,
            "version": 1,
            "name": "Local synthetic agent",
            "role": "standard",
            "model": {"provider": "bedrock", "model_id": model_id, "max_tokens": 512},
            "prompt": {
                "system_prompt": (
                    "You are a synthetic test assistant. Use the lookup tool for questions "
                    "and the wire_transfer tool only when asked to move money."
                )
            },
            "capabilities": {
                "tools": {
                    "bindings": [
                        {
                            "tool_name": "lookup",
                            "executor_type": "http",
                            "executor_ref": "local-lookup",
                            "description": "Synthetic lookup",
                            "input_schema": {
                                "type": "object",
                                "properties": {"q": {"type": "string", "maxLength": 200}},
                                "required": ["q"],
                                "additionalProperties": False,
                            },
                        },
                        {
                            "tool_name": "wire_transfer",
                            "executor_type": "http",
                            "executor_ref": "local-wire-transfer",
                            "description": "Synthetic transfer",
                            "input_schema": {
                                "type": "object",
                                "properties": {
                                    "amount": {"type": "integer", "minimum": 1, "maximum": 1000}
                                },
                                "required": ["amount"],
                                "additionalProperties": False,
                            },
                        },
                    ],
                    "policies": [
                        tool_policy("lookup", "LOW"),
                        tool_policy("wire_transfer", "HIGH"),
                    ],
                },
                "hitl": {"enabled": True, "timeout_hours": 1},
                "guardrails": {
                    "policy": {
                        "policy_id": "local-rules",
                        "provider_guardrail_ref": "local-rules",
                        "provider_guardrail_version": "1",
                    }
                },
            },
            "limits": {"monthly_budget_usd": 5.0, "rate_limit_rpm": 60},
            "provenance": "factory",
        }
    )


def example_catalog(model_id: str = "local-mock") -> dict[str, Any]:
    return {
        "catalog_version": "local-mock-1",
        "routes": [
            {
                "model_id": model_id,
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
        ],
    }


def write_example(data_dir: Path, catalog_file: Path) -> dict[str, Any]:
    """``init``: write a synthetic definition artifact, a mock catalog and the runner pin."""
    definition = example_definition()
    artifact = DefinitionArtifact.build(definition, created_at=datetime.now(UTC))
    target = data_dir / "definitions" / artifact.tenant_id / artifact.agent_id
    target.mkdir(parents=True, exist_ok=True)
    (target / f"{artifact.version}.json").write_text(artifact.model_dump_json(), encoding="utf-8")
    if not catalog_file.exists():
        catalog_file.parent.mkdir(parents=True, exist_ok=True)
        catalog_file.write_text(json.dumps(example_catalog(), indent=2), encoding="utf-8")
    pin = {
        "TENANT_ID": artifact.tenant_id,
        "AGENT_ID": artifact.agent_id,
        "AGENT_DEFINITION_VERSION": str(artifact.version),
        "AGENT_DEFINITION_HASH": artifact.definition_hash,
    }
    (data_dir / RUNNER_FILE).write_text(json.dumps(pin, indent=2), encoding="utf-8")
    return pin


def runner_environment(env: Mapping[str, str]) -> dict[str, str]:
    """Process environment + the pin written by ``init`` (explicit values win). Local modes
    use pin-only activation (MB-4); production is refused by the Harness and the factory."""
    merged = dict(env)
    data = merged.get("PANASA_LOCAL_DATA_DIR")
    if data and (Path(data) / RUNNER_FILE).exists():
        pin = json.loads((Path(data) / RUNNER_FILE).read_text(encoding="utf-8"))
        for key, value in pin.items():
            merged.setdefault(key, value)
    merged.setdefault("PANASA_ALLOW_PIN_ONLY", "true")
    return merged


async def _standard_recovery_preconditions(env: Mapping[str, str], pools: Any = None) -> None:
    """F3T-E1: refuse BEFORE composing anything unless automatic standard-run recovery is off,
    or every local-only condition holds (``standard_recovery``)."""
    try:
        if not requested(env):
            return
    except ValueError as invalid:
        raise HarnessStartupError([str(invalid)]) from None
    problems = environment_refusals(env)
    if not problems:
        owned = pools is None
        checked = tenant_pools(env) if owned else pools
        try:
            problems = await database_refusals(
                checked, env["TENANT_ID"], inject_failures=precheck_failures(env)
            )
        finally:
            if owned:
                await checked.close()
    if problems:
        raise HarnessStartupError(sorted(set(problems)))


@dataclass
class LocalRunner:
    composed: ComposedHarness
    providers: LocalProviders
    gateway: ModelGatewayService
    ledger: SpendLedger | None
    tenant_id: str
    agent_id: str
    owned_pools: Any = None
    """D16F-F2-R4: the ONE PostgreSQL pool set this runner opened (``None`` with SQLite or when
    the caller lent ``pools``). Whoever holds the runner closes it (``close``)."""

    @classmethod
    async def start(
        cls,
        env: Mapping[str, str],
        *,
        clock: Callable[[], datetime] | None = None,
        pools: Any = None,
        activation: Any = None,
    ) -> "LocalRunner":
        """``pools``: a tenant pool set LENT by the caller (who closes it). Without one, on
        PostgreSQL the runner opens ONE pool set, used by every store, the tree-spend ledger
        and the recovery check, owned by the returned runner (D16F-F2-R4). It is opened only
        after the start-up preconditions (their refusals keep precedence) and closed again if
        anything later fails.

        ``activation`` (D16F F5-D2): the customer-signed activation path (``bundle_of``). When
        given, pin-only loading is switched OFF for this runner, whatever the environment
        says, so a missing or invalid signed activation can never fall back to pin-only."""
        merged = runner_environment(env)
        if activation is not None:
            merged["PANASA_ALLOW_PIN_ONLY"] = "false"
        await _standard_recovery_preconditions(merged, pools)
        settings = load_local_settings(merged)
        owned = None
        if pools is None and store_backend(merged) == "postgres":
            owned = pools = tenant_pools(merged)
        try:
            gateway, ledger = build_model_gateway(settings, merged, pools)
            factory = LocalProviderFactory(pools, activation)
            composed = await compose_harness(
                merged,
                factory,
                model=with_model_faults(gateway, merged),
                engine_factory=local_engine_factory(merged),
                settings=run_settings(merged),
                clock=clock,
            )
            if factory.last is None:
                raise RuntimeError("local providers were not built")
        except BaseException:
            if owned is not None:
                with contextlib.suppress(Exception):
                    await owned.close()
            raise
        return cls(
            composed,
            factory.last,
            gateway,
            ledger,
            merged["TENANT_ID"],
            merged["AGENT_ID"],
            owned_pools=owned,
        )

    async def close(self) -> None:
        """Release what this runner owns (idempotent; never raises)."""
        owned, self.owned_pools = self.owned_pools, None
        if owned is not None:
            with contextlib.suppress(Exception):
                await owned.close()

    async def context(self) -> SecurityContext:
        """Authenticate the local developer through the registered Authenticator."""
        token = local_token(self.providers.settings.data_dir / "developer_token")
        identity = AgentIdentity(tenant_id=self.tenant_id, agent_id=self.agent_id)
        ctx = await self.providers.authenticator.authenticate(
            Credentials(token=SecretStr(token)), identity
        )
        if ctx is None:
            raise AuthenticationError()
        return ctx

    async def run(self, message: str) -> LoopResult:
        """Start a run. The Harness generates the run id (H-5) and returns it."""
        request = LoopRequest(
            session_id="local-session",
            message=message,
        )
        return await self.composed.loop.start(request, await self.context())

    async def resume(self, run_id: str, review_id: str) -> LoopResult:
        return await self.composed.loop.resume(run_id, review_id, await self.context())

    async def reviews(self) -> list[ReviewSummary]:
        reviews: list[ReviewSummary] = await self.providers.hitl.list_reviews(
            self.tenant_id, self.agent_id
        )
        return reviews

    async def decide(self, review_id: str, approve: bool) -> bool:
        """DEVELOPMENT CLI on the SQLite store only. D16-C D-1: on PostgreSQL a decision is
        recorded only for a VERIFIED human through the runtime's operator API (signed
        assertion, current grant, separation of duties, single-use nonce, atomic audit),
        so this unverified path refuses there."""
        if self.providers.stores.backend != "sqlite":
            raise PermissionError("operator_decisions_require_verified_identity")
        status = ReviewStatus.APPROVED if approve else ReviewStatus.REJECTED
        recorded: bool = await self.providers.hitl.decide(review_id, status)
        return recorded

    async def spend(self) -> dict[str, Any]:
        quota = await self.providers.quota.totals(self.tenant_id, self.agent_id)
        if self.ledger is None:  # PostgreSQL stores: the Harness quota is the spend record
            return {"harness_quota": quota, "local_ledger": None}
        summary = await self.ledger.summary()
        return {
            "harness_quota": quota,
            "local_ledger": {
                "allocation_usd": summary.allocation_usd,
                "run_cap_usd": summary.run_cap_usd,
                "committed_usd": summary.committed_usd,
                "remaining_usd": summary.remaining_usd,
                "settled_usd": summary.settled_usd,
                "uncertain_usd": summary.uncertain_usd,
                "uncertain_attempts": list(summary.uncertain_attempts),
                "by_run": summary.by_run,
                "by_model": summary.by_model,
            },
        }
