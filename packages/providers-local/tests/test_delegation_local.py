"""draft.11 delegation slice with the LOCAL providers: durable SQLite nonce cache and
ledger (contract kit), the admin agent registry, the local Ed25519 signer, and LOCAL_MOCK
end to end between two separate local runtimes (separate data directories, databases,
subject keys and audit logs). No AWS environment, credentials or network."""

import builtins
import json
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from agent_harness.delegation_issuer import DelegationIssuer, ParentRun
from agent_harness.delegation_receiver import DelegationReceiver
from agent_harness.runtime import HarnessDependencies, start_delegation_issuer_runtime
from panasa_model_gateway.tree_ledger import TreeSpendLedger
from panasa_runtime_core.config import (
    AgentDefinition,
    DefinitionArtifact,
    DefinitionNotFoundError,
    FileDefinitionSource,
    SignatureAlgorithm,
)
from panasa_runtime_core.contracts import PrincipalType, SecurityContext, utc_now
from panasa_runtime_core.contracts.delegation import (
    DelegationOperation,
    DelegationReason,
    DelegationRequest,
    DelegationStatus,
)
from panasa_runtime_core.contracts.lineage import SpecialistPin
from panasa_runtime_core.registry import RuntimeEnvironment
from panasa_runtime_core.testing import delegation_kit as kit

from panasa_providers_local.db import LocalDatabase
from panasa_providers_local.delegation import (
    LocalAgentRegistry,
    LocalDelegationSigner,
    LocalDelegationTransport,
    SqliteDelegationLedger,
    SqliteNonceCache,
    decode_call,
    encode_call,
    local_delegation_trust,
)
from panasa_providers_local.factory import build_local_providers
from panasa_providers_local.runner import LocalRunner, example_catalog, example_definition
from tests.conftest import local_env

TENANT = "tenant-local"
_BLOCKED = ("panasa_providers_aws", "boto3", "botocore")
NOW = datetime(2026, 10, 16, 12, 0, tzinfo=UTC)


@pytest.fixture(autouse=True)
def block_aws_sdk(monkeypatch: pytest.MonkeyPatch) -> None:
    real_import = builtins.__import__

    def guarded(name: str, *args: Any, **kwargs: Any) -> Any:
        if name.split(".")[0] in _BLOCKED:
            raise ImportError(f"{name} is blocked in local delegation tests")
        return real_import(name, *args, **kwargs)

    for module in list(sys.modules):
        if module.split(".")[0] in _BLOCKED:
            monkeypatch.delitem(sys.modules, module)
    monkeypatch.setattr(builtins, "__import__", guarded)


# --- contract kit -----------------------------------------------------------------------


@pytest.mark.parametrize(
    "check",
    [
        kit.check_nonce_single_use,
        kit.check_nonce_concurrent_single_winner,
        kit.check_nonce_tenant_scoped,
    ],
)
async def test_sqlite_nonce_cache_passes_the_kit(tmp_path: Path, check: Any) -> None:
    await check(SqliteNonceCache(LocalDatabase(tmp_path / "db.sqlite"), clock=lambda: NOW), NOW)


@pytest.mark.parametrize(
    "check",
    [
        kit.check_ledger_idempotency,
        kit.check_ledger_concurrent_begin_single_new,
        kit.check_ledger_namespaced,
        kit.check_ledger_abandon_stale_settles_once,
    ],
)
async def test_sqlite_ledger_passes_the_kit(tmp_path: Path, check: Any) -> None:
    await check(SqliteDelegationLedger(LocalDatabase(tmp_path / "db.sqlite")))


async def test_nonces_and_ledger_survive_a_restart(tmp_path: Path) -> None:
    path = tmp_path / "db.sqlite"
    until = datetime(2026, 10, 16, 12, 5, tzinfo=UTC)
    assert await SqliteNonceCache(LocalDatabase(path), clock=lambda: NOW).remember(
        TENANT, "a" * 32, until
    )
    restarted = SqliteNonceCache(LocalDatabase(path), clock=lambda: NOW)
    assert not await restarted.remember(TENANT, "a" * 32, until)


def test_local_trust_domain_is_tenant_bound(tmp_path: Path) -> None:
    signer = LocalDelegationSigner(tmp_path / "delegation_key.pem", TENANT)
    kit.check_trust_domain_binding(
        local_delegation_trust(signer, TENANT, RuntimeEnvironment.DEVELOPMENT),
        key_id=signer.key_id,
        tenant_id=TENANT,
        algorithm=SignatureAlgorithm.ED25519,
    )
    assert signer.is_production_grade is False
    same = LocalDelegationSigner(tmp_path / "delegation_key.pem", TENANT)
    assert same.anchor().verify  # the key file is reused, not regenerated


def test_wire_format_round_trips_exactly_the_signed_call() -> None:
    from panasa_runtime_core.testing.delegation import make_claims, sign_delegation

    assertion = sign_delegation(make_claims(now=NOW))
    request = DelegationRequest(input="q", input_trust="user")
    operation, decoded, body = decode_call(
        encode_call(DelegationOperation.DELEGATE, assertion, request)
    )
    assert (operation, decoded, body) == (DelegationOperation.DELEGATE, assertion, request)
    with pytest.raises(ValueError):
        decode_call(json.dumps({"operation": "delegate"}).encode())


# --- LOCAL_MOCK end to end between two separate local runtimes ---------------------------


def _specialist_definition() -> AgentDefinition:
    data = example_definition(TENANT, "specialist-local").model_dump(mode="json")
    data["identity"] = {"accept_delegation_from": [{"orchestrator_agent_id": "orchestrator-local"}]}
    return AgentDefinition.model_validate(data)


def _orchestrator_definition(specialist: DefinitionArtifact) -> AgentDefinition:
    data = example_definition(TENANT, "orchestrator-local").model_dump(mode="json")
    data["role"] = "orchestrator"
    data["capabilities"] = {
        "guardrails": data["capabilities"]["guardrails"],
        "orchestration": {
            "specialists": [
                {
                    "agent_id": specialist.agent_id,
                    "version": specialist.version,
                    "definition_hash": specialist.definition_hash,
                    "agent_name": "Local specialist",
                    "order": 0,
                }
            ]
        },
    }
    return AgentDefinition.model_validate(data)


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


def _pin_env(data: Path, artifact: DefinitionArtifact) -> dict[str, str]:
    return local_env(
        data,
        TENANT_ID=artifact.tenant_id,
        AGENT_ID=artifact.agent_id,
        AGENT_DEFINITION_VERSION=str(artifact.version),
        AGENT_DEFINITION_HASH=artifact.definition_hash,
        PANASA_ALLOW_PIN_ONLY="true",
        PANASA_TREE_LEDGER_FILE=str(data.parent / "tree_spend.sqlite"),  # G-O1: shared
    )


class LocalPair:
    """Two separate local runtimes. The orchestrator only ISSUES (H-6 refuses its runs)."""

    async def start(self, root: Path) -> "LocalPair":
        self.spec_data, self.orch_data = root / "specialist", root / "orchestrator"
        spec_def = _specialist_definition()
        [self.spec_artifact] = _store(self.spec_data, spec_def)
        orch_def = _orchestrator_definition(self.spec_artifact)
        [self.orch_artifact] = _store(self.orch_data, orch_def)
        _store(self.spec_data, orch_def)  # the specialist's registry approves this pin
        _store(self.orch_data, spec_def)  # the orchestrator's registry approves this pin
        self.signer = LocalDelegationSigner(self.orch_data / "delegation_key.pem", TENANT)
        self.transport = LocalDelegationTransport()
        await self.start_specialist()
        orch_providers = build_local_providers(_pin_env(self.orch_data, self.orch_artifact))
        orch_registry = LocalAgentRegistry(
            orch_providers.db, FileDefinitionSource(orch_providers.settings.definitions_dir)
        )
        await orch_registry.approve(TENANT, self.spec_artifact.agent_id, 1)
        self.orch_registry = orch_registry
        runtime = await start_delegation_issuer_runtime(
            _pin_env(self.orch_data, self.orch_artifact),
            HarnessDependencies(
                definition_source=FileDefinitionSource(orch_providers.settings.definitions_dir),
                activation_source=None,
                verifier=None,
                key_store=orch_providers.keys,
                audit=orch_providers.audit,
            ),
        )
        self.issuer = DelegationIssuer(
            runtime=runtime,
            signer=self.signer,
            transport=self.transport,
            specialists=orch_registry,
        )
        return self

    async def start_specialist(self) -> None:
        """(Re)start the specialist process over its durable local data directory."""
        self.runner = await LocalRunner.start(_pin_env(self.spec_data, self.spec_artifact))
        providers = self.runner.providers
        registry = LocalAgentRegistry(
            providers.db, FileDefinitionSource(providers.settings.definitions_dir)
        )
        await registry.approve(TENANT, self.orch_artifact.agent_id, 1)
        self.receiver = DelegationReceiver(
            runtime=self.runner.composed.runtime,
            loop=self.runner.composed.loop,
            trust=local_delegation_trust(self.signer, TENANT, RuntimeEnvironment.DEVELOPMENT),
            nonces=SqliteNonceCache(providers.db),
            ledger=SqliteDelegationLedger(providers.db),
            audit=providers.audit,
            issuers=registry,
        )
        self.transport.register(
            SpecialistPin(
                agent_id=self.spec_artifact.agent_id,
                version=1,
                definition_hash=self.spec_artifact.definition_hash,
            ),
            self.receiver,
        )

    async def begin(self, cap_usd: float | None = 1.0) -> ParentRun:
        """The issuer-only parent opens its run tree in the shared ledger first, exactly
        as a root orchestrator does in ``prepare`` (G-O1)."""
        parent = await self.issuer.begin(_initiator())
        await TreeSpendLedger(self.spec_data.parent / "tree_spend.sqlite").open_tree(
            parent.run_ref, cap_usd
        )
        return parent

    def audit(self, data: Path) -> list[dict[str, Any]]:
        path = data / "audit.jsonl"
        return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]


def _initiator() -> SecurityContext:
    return SecurityContext.issue(
        tenant_id=TENANT,
        agent_id="orchestrator-local",
        principal_id="local-app",
        principal_type=PrincipalType.JWT,
        authenticated_at=utc_now(),
    )


async def test_local_mock_delegation_end_to_end_without_aws(tmp_path: Path) -> None:
    pair = await LocalPair().start(tmp_path)
    parent = await pair.begin()
    request = DelegationRequest(input="What is the status of order 42?", input_trust="user")
    outcome = await pair.issuer.delegate(parent, "specialist-local", request)
    assert outcome.result.status is DelegationStatus.COMPLETED
    assert outcome.result.output == "mock answer (31 characters received)"
    child = [
        e for e in pair.audit(pair.spec_data) if e["event_type"].startswith("agent.delegation")
    ]
    assert [e["event_type"] for e in child] == [
        "agent.delegation.received",
        "agent.delegation.completed",
    ]
    assert child[0]["attributes"]["root_run_id"] == parent.run_id
    parent_events = [
        e for e in pair.audit(pair.orch_data) if e["event_type"].startswith("agent.delegation")
    ]
    assert {e["attributes"]["delegation_key"] for e in parent_events} == {
        outcome.result.delegation_key
    }
    assert not {m.split(".")[0] for m in sys.modules} & set(_BLOCKED)


async def test_g_o1_specialist_charges_the_shared_tree_ledger(tmp_path: Path) -> None:
    pair = await LocalPair().start(tmp_path)
    parent = await pair.begin(cap_usd=1.0)
    request = DelegationRequest(input="What is the status of order 42?", input_trust="user")
    outcome = await pair.issuer.delegate(parent, "specialist-local", request)
    assert outcome.result.status is DelegationStatus.COMPLETED
    summary = await TreeSpendLedger(tmp_path / "tree_spend.sqlite").summary(parent.run_ref)
    assert summary is not None and summary.attempts == 1
    assert summary.settled_usd == pytest.approx(outcome.result.usage.cost_usd)
    assert summary.held_usd == 0 and summary.uncertain_usd == 0
    assert parent.run_ref not in summary.by_run  # charged under the specialist's own run


async def test_g_o1_unopened_tree_fails_closed_without_a_model_call(tmp_path: Path) -> None:
    pair = await LocalPair().start(tmp_path)
    parent = await pair.issuer.begin(_initiator())  # the tree was never opened
    outcome = await pair.issuer.delegate(
        parent, "specialist-local", DelegationRequest(input="q", input_trust="user")
    )
    assert outcome.result.status is DelegationStatus.FAILED
    assert outcome.result.usage.cost_usd == 0
    summary = await TreeSpendLedger(tmp_path / "tree_spend.sqlite").summary(parent.run_ref)
    assert summary is None


async def test_g_o1_exhausted_tree_refuses_the_specialist_call(tmp_path: Path) -> None:
    pair = await LocalPair().start(tmp_path)
    parent = await pair.begin(cap_usd=1e-9)  # below one call's worst case
    outcome = await pair.issuer.delegate(
        parent, "specialist-local", DelegationRequest(input="q", input_trust="user")
    )
    assert outcome.result.status is DelegationStatus.FAILED
    summary = await TreeSpendLedger(tmp_path / "tree_spend.sqlite").summary(parent.run_ref)
    assert summary is not None and summary.attempts == 0 and summary.committed_usd == 0


async def test_restart_never_re_executes_or_re_admits(tmp_path: Path) -> None:
    pair = await LocalPair().start(tmp_path)
    parent = await pair.begin()
    request = DelegationRequest(input="What is the status of order 42?", input_trust="user")
    sent: list[bytes] = []
    original = pair.transport._deliver

    async def recording(wire: bytes) -> bytes:
        sent.append(wire)
        return await original(wire)

    pair.transport._deliver = recording  # type: ignore[method-assign]
    first = await pair.issuer.delegate(parent, "specialist-local", request)
    await pair.start_specialist()  # the specialist process restarts on the same data
    pair.transport._deliver = recording  # type: ignore[method-assign]
    again = await pair.issuer.delegate(parent, "specialist-local", request)
    assert again.result == first.result
    invoked = [e for e in pair.audit(pair.spec_data) if e["event_type"] == "agent.invoked"]
    assert len(invoked) == 1  # one execution across the restart
    _, replay, body = decode_call(sent[0])
    replayed = await pair.receiver.receive(DelegationOperation.DELEGATE, replay, body)
    assert replayed.reason is DelegationReason.ASSERTION_REPLAYED  # durable nonce


async def test_revoked_specialist_approval_is_refused_before_sending(tmp_path: Path) -> None:
    pair = await LocalPair().start(tmp_path)
    await pair.orch_registry.revoke(TENANT, "specialist-local", 1)
    parent = await pair.begin()
    outcome = await pair.issuer.delegate(
        parent, "specialist-local", DelegationRequest(input="q", input_trust="user")
    )
    assert outcome.result.reason is DelegationReason.PIN_MISMATCH
    events = pair.audit(pair.spec_data) if (pair.spec_data / "audit.jsonl").exists() else []
    assert not any(e["event_type"].startswith("agent.delegation") for e in events)


async def test_registry_records_the_exact_artifact(tmp_path: Path) -> None:
    pair = await LocalPair().start(tmp_path)
    providers = pair.runner.providers
    registry = LocalAgentRegistry(
        providers.db, FileDefinitionSource(providers.settings.definitions_dir)
    )
    record = await registry.resolve_specialist_pin(TENANT, "orchestrator-local", 1)
    assert record is not None and record.approved
    assert record.definition_hash == pair.orch_artifact.definition_hash
    assert await registry.resolve_specialist_pin(TENANT, "orchestrator-local", 2) is None
    assert await registry.resolve_specialist_pin("tenant-other", "orchestrator-local", 1) is None
    with pytest.raises(DefinitionNotFoundError):
        await registry.approve(TENANT, "missing-agent", 1)  # only stored artifacts
