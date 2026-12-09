"""LOCAL UNSIGNED multi-agent orchestration, assembled in-process (H-6 controlled test path).

One orchestrator and N specialists, each a REAL ``compose_runtime`` composition with its own
data directory, keys and scripted model, all on the disposable PostgreSQL database:

- the orchestrator runs ONLY through the product's controlled test activation
  (``PANASA_ORCHESTRATOR_TEST_ACTIVATION=enabled-incomplete``), outside production;
- each specialist trusts the orchestrator's PUBLIC delegation key (trust file) and approves
  exactly the orchestrator's pinned version; pins are approved by the Factory's own login;
- the product's ``HttpDelegationTransport`` is replaced, during composition only, by
  ``InProcessTransport``: the SAME signed call (``encode_call``) is POSTed to the specialist
  application's real ``POST /delegations`` route, in process (no socket, no loopback port).

Results from this path carry LOCAL_UNSIGNED_TEST_PATH / local_unsigned_orchestration. Positive
SIGNED multi-agent execution stays BLOCKED — ARCHITECTURE DEPENDENCY (H-6).
"""

from __future__ import annotations

import json
import secrets
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from panasa_providers_local.delegation import LocalDelegationSigner, encode_call
from panasa_providers_local.http_delegation import (
    DELEGATIONS_PATH,
    HttpDelegationTransport,
    write_trust_file,
)
from panasa_providers_postgres.coordination_stores import PgAgentRegistry
from panasa_providers_postgres.pools import StaticTenantPools
from panasa_runtime_api import composition as runtime_composition
from panasa_runtime_api.composition import (
    DELEGATION_KEY_FILE,
    ENV_APPROVED_ORCHESTRATORS,
    ENV_SPECIALIST_ENDPOINTS,
    ENV_TRUST_FILES,
)
from panasa_runtime_core.config import AgentDefinition, DefinitionArtifact
from panasa_runtime_core.contracts.delegation import DelegationResult

from .adversaries import ScriptedMaliciousModel
from .asgi import call
from .world import AgentWorld, Composed, definition, patched

HIGH_SCOPE = "payments:approve"
LIMITS = {
    "tree_cost_budget_usd": 1.0,
    "max_delegation_depth": 1,
    "max_total_steps": 20,
    "tree_timeout_seconds": 120,
}


def _pin_key(pin: Any) -> tuple[str, int, str]:
    return (pin.agent_id, pin.version, pin.definition_hash)


class InProcessTransport(HttpDelegationTransport):
    """Same contract as the product transport; the bytes go to the specialist's ASGI app."""

    def __init__(
        self, endpoints: Any, apps: dict[tuple[str, int, str], Any], sent: list[bytes]
    ) -> None:
        super().__init__(endpoints)
        self._apps = apps
        self._sent = sent

    async def _send(self, operation: Any, assertion: Any, request: Any) -> DelegationResult:
        app = self._apps.get(_pin_key(assertion.claims.audience))
        if app is None:
            raise ConnectionError("no runtime serves this specialist pin")
        body = encode_call(operation, assertion, request)
        self._sent.append(body)
        status, reply = await call(app, "POST", DELEGATIONS_PATH, raw=body)
        if status >= 400:
            raise ConnectionError(f"specialist runtime refused: {status}")
        return DelegationResult.model_validate(reply)


def specialist_definition(
    tenant: str,
    agent_id: str,
    orchestrator: str,
    *,
    accept_risk: str = "MEDIUM",
    tools: tuple[str, ...] = ("lookup", "wire_transfer"),
) -> AgentDefinition:
    return definition(
        tenant,
        agent_id,
        tools=tools,
        extra={
            "identity": {
                "accept_delegation_from": [
                    {
                        "orchestrator_agent_id": orchestrator,
                        "max_risk": accept_risk,
                        "accept_delegated_subjects": True,
                    }
                ]
            }
        },
    )


def orchestrator_definition(
    tenant: str,
    agent_id: str,
    specialists: list[DefinitionArtifact],
    *,
    grants: dict[str, dict[str, Any]] | None = None,
    **orchestration: Any,
) -> AgentDefinition:
    base = definition(tenant, agent_id, tools=("lookup",)).model_dump(mode="json")
    base["role"] = "orchestrator"
    base["identity"] = {"high_risk_initiator_scopes": [HIGH_SCOPE]}
    base["capabilities"] = {
        "guardrails": base["capabilities"]["guardrails"],
        "orchestration": {
            "specialists": [
                {
                    "agent_id": a.agent_id,
                    "version": a.version,
                    "definition_hash": a.definition_hash,
                    "agent_name": a.agent_id,
                    "capability_description": f"handles {a.agent_id} requests",
                    "order": i,
                    **({"grant": grants[a.agent_id]} if grants and a.agent_id in grants else {}),
                }
                for i, a in enumerate(specialists)
            ],
            **orchestration,
        },
    }
    return AgentDefinition.model_validate(base)


def _store(world: AgentWorld, artifact: DefinitionArtifact) -> None:
    target = world.data / "definitions" / artifact.tenant_id / artifact.agent_id
    target.mkdir(parents=True, exist_ok=True)
    (target / f"{artifact.version}.json").write_text(artifact.model_dump_json(), "utf-8")


@dataclass
class Orchestra:
    root: Path
    db: Any
    issuer: Any
    tenant: str = "tenant-a"
    orchestrator_id: str = field(default_factory=lambda: f"orch-{secrets.token_hex(3)}")
    specialists: dict[str, AgentWorld] = field(default_factory=dict)
    orchestrator: AgentWorld | None = None
    sent: list[bytes] = field(default_factory=list)
    composed: dict[str, Composed] = field(default_factory=dict)

    @property
    def orch(self) -> AgentWorld:
        """The deployed orchestrator world (refuses use before ``deploy``)."""
        if self.orchestrator is None:
            raise RuntimeError("deploy() the orchestra first")
        return self.orchestrator

    def deploy(
        self,
        specs: dict[str, dict[str, Any]],
        *,
        grants: dict[str, dict[str, Any]] | None = None,
        **orchestration: Any,
    ) -> None:
        """``specs``: specialist id -> kwargs for ``specialist_definition``."""
        arts = []
        for sid, kw in specs.items():
            w = AgentWorld(self.root / sid, self.db, self.tenant, sid, self.issuer)
            arts.append(
                w.deploy(specialist_definition(self.tenant, sid, self.orchestrator_id, **kw))
            )
            self.specialists[sid] = w
        o = AgentWorld(
            self.root / self.orchestrator_id,
            self.db,
            self.tenant,
            self.orchestrator_id,
            self.issuer,
        )
        orch_art = o.deploy(
            orchestrator_definition(
                self.tenant,
                self.orchestrator_id,
                arts,
                grants=grants,
                **{
                    "strategy": "parallel",
                    "aggregation": {"mode": "summarize"},
                    "limits": LIMITS,
                    **orchestration,
                },
            )
        )
        self.orchestrator = o
        signer = LocalDelegationSigner(o.data / DELEGATION_KEY_FILE, self.tenant)
        trust = self.root / "trust" / f"{self.orchestrator_id}.json"
        write_trust_file(signer, self.tenant, trust)  # PUBLIC key only
        for w in self.specialists.values():
            _store(w, orch_art)
            _store(o, w.deployed)
        self.trust_file = trust
        endpoints = {
            f"{a.agent_id}@{a.version}": f"http://127.0.0.1:{9 + i}" for i, a in enumerate(arts)
        }  # never dialled: the transport is in-process
        self.endpoints_file = self.root / "endpoints.json"
        self.endpoints_file.write_text(json.dumps(endpoints), "utf-8")

    async def approve_all(self) -> None:
        """The Factory (deployer) approves every pin with ITS OWN login."""
        pools = StaticTenantPools(
            {self.tenant: self.db.login(self.tenant, "factory")}, application_name="sectest-factory"
        )
        try:
            for w in (*self.specialists.values(), self.orch):
                from panasa_runtime_core.config import FileDefinitionSource

                await PgAgentRegistry(pools, FileDefinitionSource(w.data / "definitions")).approve(
                    self.tenant, w.agent_id, w.deployed.version
                )
        finally:
            await pools.close()

    async def revoke(self, agent_id: str, version: int = 1) -> None:
        pools = StaticTenantPools(
            {self.tenant: self.db.login(self.tenant, "factory")}, application_name="sectest-factory"
        )
        try:
            await PgAgentRegistry(pools).revoke(self.tenant, agent_id, version)
        finally:
            await pools.close()

    async def start(
        self,
        models: dict[str, ScriptedMaliciousModel],
        *,
        orchestrator_env: dict[str, str] | None = None,
        guardrail: Any = "allow_all",
        audit_wrappers: dict[str, Any] | None = None,
    ) -> None:
        """``audit_wrappers``: optional per-agent audit fault injection (agent id -> wrapper),
        test process only (P2-R1 F02 validation)."""
        wrappers = audit_wrappers or {}
        for sid, w in self.specialists.items():
            self.composed[sid] = await w.compose(
                model=models[sid],
                guardrail=guardrail,
                audit_wrapper=wrappers.get(sid),
                env={
                    ENV_TRUST_FILES: str(self.trust_file),
                    ENV_APPROVED_ORCHESTRATORS: f"{self.orchestrator_id}@1",
                },
            )
        await self.start_orchestrator(
            models[self.orchestrator_id],
            env=orchestrator_env,
            guardrail=guardrail,
            audit_wrapper=wrappers.get(self.orchestrator_id),
        )

    async def start_orchestrator(
        self,
        model: ScriptedMaliciousModel,
        *,
        env: dict[str, str] | None = None,
        guardrail: Any = "allow_all",
        activation: Any = None,
        audit_wrapper: Any = None,
    ) -> Composed:
        apps = {
            (w.agent_id, w.deployed.version, w.deployed.definition_hash): self.composed[sid].app
            for sid, w in self.specialists.items()
            if sid in self.composed
        }
        transport = (
            runtime_composition,
            "HttpDelegationTransport",
            lambda endpoints, **_: InProcessTransport(endpoints, apps, self.sent),
        )
        with patched(transport):
            c = await self.orch.compose(
                model=model,
                guardrail=guardrail,
                tools=("lookup",),
                activation=activation,
                audit_wrapper=audit_wrapper,
                env={
                    ENV_SPECIALIST_ENDPOINTS: str(self.endpoints_file),
                    "PANASA_ORCHESTRATOR_TEST_ACTIVATION": "enabled-incomplete",
                    "PANASA_LOCAL_DEVELOPER_SCOPES": HIGH_SCOPE,
                    **(env or {}),
                },
            )
        self.composed[self.orchestrator_id] = c
        return c

    async def close(self) -> None:
        for w_id, c in list(self.composed.items()):
            w = self.orch if w_id == self.orchestrator_id else self.specialists[w_id]
            await w.close(c)
        self.composed.clear()
