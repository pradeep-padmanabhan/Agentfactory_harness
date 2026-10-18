"""TEST SUPPORT (development only): a LOCAL_MOCK orchestra of one orchestrator and N pinned
specialists, each a separate local runtime with its OWN data directory, SQLite database,
subject keys and audit log, connected only through the delegation transport.

The orchestrator starts through the H-6 controlled test activation path. Used by the
providers-local and LangGraph adapter end-to-end tests (the engine follows
``PANASA_ENGINE``). Synthetic data only; no AWS, credentials or network.
"""

import json
from collections.abc import Awaitable, Callable, Mapping
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from agent_harness.delegation_receiver import DelegationReceiver
from panasa_runtime_core.config import AgentDefinition, DefinitionArtifact, FileDefinitionSource
from panasa_runtime_core.contracts import utc_now
from panasa_runtime_core.contracts.lineage import SpecialistPin
from panasa_runtime_core.registry import RuntimeEnvironment

from panasa_providers_local.delegation import (
    LocalAgentRegistry,
    LocalDelegationSigner,
    LocalDelegationTransport,
    SqliteDelegationLedger,
    SqliteNonceCache,
    local_delegation_trust,
)
from panasa_providers_local.factory import build_local_providers
from panasa_providers_local.orchestrator import LocalOrchestrator
from panasa_providers_local.runner import LocalRunner, example_catalog, example_definition

TENANT = "tenant-local"
ORCHESTRATOR = "orchestrator-local"
TEST_ACTIVATION = {"PANASA_ORCHESTRATOR_TEST_ACTIVATION": "enabled-incomplete"}


class ProcessCrash(BaseException):
    """A simulated parent process crash (not an ``Exception``: nothing converts it)."""


class SharedClock:
    """One wall clock for every local process in a scenario (moved together)."""

    def __init__(self) -> None:
        self.now = utc_now()

    def __call__(self) -> datetime:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += timedelta(seconds=seconds)


def _env(data: Path, artifact: DefinitionArtifact, **extra: str) -> dict[str, str]:
    return {
        "RUNTIME_ENVIRONMENT": "development",
        "PANASA_DEPLOYMENT_TARGET": "local",
        "PANASA_MODEL_MODE": "mock",
        "PANASA_LOCAL_DATA_DIR": str(data),
        "PANASA_MODEL_CATALOG_FILE": str(data / "catalog.json"),
        "TENANT_ID": artifact.tenant_id,
        "AGENT_ID": artifact.agent_id,
        "AGENT_DEFINITION_VERSION": str(artifact.version),
        "AGENT_DEFINITION_HASH": artifact.definition_hash,
        "PANASA_ALLOW_PIN_ONLY": "true",
        # G-O1: the parent and every specialist share one run-tree ledger.
        "PANASA_TREE_LEDGER_FILE": str(data.parent / "tree_spend.sqlite"),
        **extra,
    }


def _store(data: Path, *definitions: AgentDefinition) -> list[DefinitionArtifact]:
    artifacts = []
    for definition in definitions:
        artifact = DefinitionArtifact.build(definition, created_at=utc_now())
        target = data / "definitions" / artifact.tenant_id / artifact.agent_id
        target.mkdir(parents=True, exist_ok=True)
        (target / f"{artifact.version}.json").write_text(
            artifact.model_dump_json(), encoding="utf-8"
        )
        artifacts.append(artifact)
    data.joinpath("catalog.json").write_text(json.dumps(example_catalog()), encoding="utf-8")
    return artifacts


def _specialist(agent_id: str, accept_subjects: bool) -> AgentDefinition:
    data = example_definition(TENANT, agent_id).model_dump(mode="json")
    data["identity"] = {
        "accept_delegation_from": [
            {"orchestrator_agent_id": ORCHESTRATOR, "accept_delegated_subjects": accept_subjects}
        ]
    }
    return AgentDefinition.model_validate(data)


def _orchestrator(
    specialists: list[DefinitionArtifact], orchestration: Mapping[str, Any]
) -> AgentDefinition:
    data = example_definition(TENANT, ORCHESTRATOR).model_dump(mode="json")
    data["role"] = "orchestrator"
    data["capabilities"] = {
        "guardrails": data["capabilities"]["guardrails"],
        "orchestration": {
            "specialists": [
                {
                    "agent_id": a.agent_id,
                    "version": a.version,
                    "definition_hash": a.definition_hash,
                    "agent_name": a.agent_id,
                    "capability_description": f"handles {a.agent_id} requests",
                    "order": i,
                }
                for i, a in enumerate(specialists)
            ],
            **orchestration,
        },
    }
    return AgentDefinition.model_validate(data)


class LocalOrchestra:
    def __init__(
        self, root: Path, clock: SharedClock | None = None, *, engine: str = "local"
    ) -> None:
        """``engine``: ``PANASA_ENGINE`` for EVERY process (``local`` or ``langgraph``)."""
        self.root = root
        self.engine = engine
        self.clock = clock or SharedClock()
        self.transport = LocalDelegationTransport()
        self.runners: dict[str, LocalRunner] = {}
        self.receivers: dict[str, DelegationReceiver] = {}
        self.artifacts: dict[str, DefinitionArtifact] = {}
        self.orchestrator: LocalOrchestrator | None = None

    def data(self, agent_id: str) -> Path:
        return self.root / agent_id

    async def setup(
        self, specialist_ids: list[str], *, accept_subjects: bool = True, **orchestration: Any
    ) -> "LocalOrchestra":
        """``accept_subjects``: the local developer's authenticated subject is forwarded;
        each specialist must explicitly accept delegated subjects (X11 rule 13)."""
        definitions = {sid: _specialist(sid, accept_subjects) for sid in specialist_ids}
        for sid, definition in definitions.items():
            [self.artifacts[sid]] = _store(self.data(sid), definition)
        orch = _orchestrator([self.artifacts[s] for s in specialist_ids], orchestration)
        [self.artifacts[ORCHESTRATOR]] = _store(self.data(ORCHESTRATOR), orch)
        for sid, definition in definitions.items():
            _store(self.data(sid), orch)  # each specialist approves the orchestrator pin
            _store(self.data(ORCHESTRATOR), definition)  # and the orchestrator each pin
        self.signer = LocalDelegationSigner(self.data(ORCHESTRATOR) / "delegation_key.pem", TENANT)
        for sid in specialist_ids:
            await self.start_specialist(sid)
        return self

    async def start_specialist(self, agent_id: str) -> None:
        """(Re)start one specialist process over its durable local data directory."""
        artifact = self.artifacts[agent_id]
        runner = await LocalRunner.start(
            _env(self.data(agent_id), artifact, PANASA_ENGINE=self.engine), clock=self.clock
        )
        providers = runner.providers
        registry = LocalAgentRegistry(
            providers.db, FileDefinitionSource(providers.settings.definitions_dir)
        )
        await registry.approve(TENANT, ORCHESTRATOR, 1)
        receiver = DelegationReceiver(
            runtime=runner.composed.runtime,
            loop=runner.composed.loop,
            trust=local_delegation_trust(self.signer, TENANT, RuntimeEnvironment.DEVELOPMENT),
            nonces=SqliteNonceCache(providers.db, clock=self.clock),
            ledger=SqliteDelegationLedger(providers.db),
            audit=providers.audit,
            issuers=registry,
        )
        self.transport.register(
            SpecialistPin(
                agent_id=agent_id,
                version=artifact.version,
                definition_hash=artifact.definition_hash,
            ),
            receiver,
        )
        self.runners[agent_id], self.receivers[agent_id] = runner, receiver

    async def start_orchestrator(self, **env: str) -> LocalOrchestrator:
        """(Re)start the orchestrator process. ``env`` overrides (e.g. drop activation)."""
        artifact = self.artifacts[ORCHESTRATOR]
        data = self.data(ORCHESTRATOR)
        merged = _env(data, artifact, **{**TEST_ACTIVATION, "PANASA_ENGINE": self.engine, **env})
        merged = {k: v for k, v in merged.items() if v != ""}
        db = build_local_providers(merged).db  # the orchestrator process's own database
        registry = LocalAgentRegistry(db, FileDefinitionSource(data / "definitions"))
        for sid, a in self.artifacts.items():
            if sid != ORCHESTRATOR:
                await registry.approve(TENANT, sid, a.version)
        self.registry = registry
        self.orchestrator = await LocalOrchestrator.start_test(
            merged,
            signer=self.signer,
            transport=self.transport,
            specialists=registry,
            clock=self.clock,
        )
        return self.orchestrator

    def crash_after(self, deliveries: int) -> None:
        """The parent process dies right after the N-th delivered DELEGATE call."""
        original: Callable[[bytes], Awaitable[bytes]] = self.transport._deliver
        remaining = [deliveries]

        async def deliver(wire: bytes) -> bytes:
            reply: bytes = await original(wire)
            if json.loads(wire)["operation"] == "delegate":
                remaining[0] -= 1
                if remaining[0] == 0:
                    self.transport._deliver = original  # type: ignore[method-assign,assignment]
                    raise ProcessCrash()
            return reply

        self.transport._deliver = deliver  # type: ignore[method-assign]

    def audit(self, agent_id: str) -> list[dict[str, Any]]:
        path = self.data(agent_id) / "audit.jsonl"
        if not path.exists():
            return []
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]

    def invoked(self, agent_id: str) -> int:
        return sum(1 for e in self.audit(agent_id) if e["event_type"] == "agent.invoked")


__all__ = ["ORCHESTRATOR", "TENANT", "LocalOrchestra", "ProcessCrash", "SharedClock"]
