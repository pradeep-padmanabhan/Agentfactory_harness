"""draft.11 additions for the runtime delegation slice (Core 0.5.1): checkpoint-metadata
lineage written and verified by the engine, origin-bound ledger lookup, and specialist
output as assemblable (never providable, never system) context."""

import json
from pathlib import Path
from typing import Any

import pytest

from panasa_runtime_core.contracts import (
    ASSEMBLABLE_TRUST,
    OPTIONAL_TRUST,
    Checkpoint,
    ContentTrust,
    ContextSegment,
    StateProvider,
    assemble_model_context,
)
from panasa_runtime_core.contracts.delegation import delegation_origin
from panasa_runtime_core.contracts.lineage import RunLineage, SpecialistPin
from panasa_runtime_core.framework import CheckpointPayloadStore, ExecutionEngine
from panasa_runtime_core.testing import engine_kit
from panasa_runtime_core.testing.builders import NOW
from panasa_runtime_core.testing.delegation import make_claims, pin
from panasa_runtime_core.testing.kits import ContractViolationError
from panasa_runtime_core.testing.reference_engine import ReferenceEngine

PARENT = SpecialistPin(agent_id="orchestrator-a", version=1, definition_hash="sha256:" + "a" * 64)
CHILD = RunLineage.root("run-root").child(PARENT, "run-root")
FIXTURES = Path(__file__).parent.parent / "fixtures" / "draft10_checkpoints"


def _checkpoint(**overrides: Any) -> Checkpoint:
    data: dict[str, Any] = {
        "run_id": "run-1",
        "tenant_id": "tenant-a",
        "agent_id": "agent-a",
        "agent_version": "1",
        "definition_hash": "sha256:" + "b" * 64,
        "schema_version": 1,
        "created_at": NOW,
        "payload_ref": "payloads/run-1/0",
        "sequence": 0,
    }
    return Checkpoint.model_validate(data | overrides)


def test_root_checkpoint_metadata_is_byte_identical_to_draft10() -> None:
    root = _checkpoint()
    assert root.lineage is None and "lineage" not in root.model_dump_json()
    child = _checkpoint(lineage=CHILD)
    assert json.loads(child.model_dump_json())["lineage"]["parent_run_id"] == "run-root"
    assert Checkpoint.model_validate_json(child.model_dump_json()) == child


class _NoLineageMetadataEngine(ReferenceEngine):
    """Broken: never writes lineage into checkpoint metadata."""

    async def _save(self, ctx: Any, state: Any, expected: int | None) -> Any:
        saved = await super()._save(ctx, state, expected)
        stored = await self.state_provider.load(state.execution.run_id, ctx.security_context)
        self.state_provider.tamper(stored.model_copy(update={"lineage": None}))  # type: ignore[attr-defined]
        return saved


class _IgnoresLineageEngine(ReferenceEngine):
    """Broken: writes lineage but never compares it on resume."""

    def _resume_mismatches(self, *args: Any) -> list[str]:
        return [m for m in super()._resume_mismatches(*args) if m != "checkpoint_lineage"]


async def test_reference_engine_passes_the_lineage_check() -> None:
    await engine_kit.check_engine_checkpoint_lineage_bound(ReferenceEngine)


@pytest.mark.parametrize(
    ("engine", "match"),
    [
        (_NoLineageMetadataEngine, "carry the run's lineage"),
        (_IgnoresLineageEngine, "changed lineage"),
    ],
    ids=["not-written", "not-verified"],
)
async def test_lineage_check_catches_broken_engines(
    engine: type[ReferenceEngine], match: str
) -> None:
    def make(state: StateProvider, payloads: CheckpointPayloadStore) -> ExecutionEngine:
        return engine(state, payloads)

    with pytest.raises(ContractViolationError, match=match):
        await engine_kit.check_engine_checkpoint_lineage_bound(make)


def test_origin_binds_issuer_pin_and_parent_run() -> None:
    claims = make_claims(now=NOW)
    base = delegation_origin(claims)
    assert base == delegation_origin(make_claims(now=NOW, nonce="1" * 32))  # not the nonce
    other_issuer = make_claims(now=NOW, issuer=pin("orchestrator-a", fill="c"))
    assert delegation_origin(other_issuer) != base
    other_run = claims.model_copy(
        update={"lineage": RunLineage.root("run-other").child(claims.issuer, "run-other")}
    )
    assert delegation_origin(other_run) != base


def test_specialist_output_is_assemblable_but_never_providable() -> None:
    assert ContentTrust.UNTRUSTED_AGENT in ASSEMBLABLE_TRUST
    assert ContentTrust.UNTRUSTED_AGENT not in OPTIONAL_TRUST  # Context providers cannot
    segment = ContextSegment(trust=ContentTrust.UNTRUSTED_AGENT, content="specialist says")
    assembled = assemble_model_context(system_prompt="sys", user_message="q", optional=[segment])
    assert assembled.system.content == "sys"
    assert segment in assembled.segments
    dropped = assemble_model_context(
        system_prompt="sys", user_message="q", optional=[segment], max_untrusted_chars=3
    )
    assert [d.trust for d in dropped.dropped] == [ContentTrust.UNTRUSTED_AGENT]
    system_text = ContextSegment(trust=ContentTrust.TRUSTED_SYSTEM, content="x")
    with pytest.raises(ValueError, match="optional context"):
        assemble_model_context(system_prompt="sys", user_message="q", optional=[system_text])
