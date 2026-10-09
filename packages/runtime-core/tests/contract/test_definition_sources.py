"""Reusable AgentDefinitionSource contract kit, run against the Core sources.

Cloud adapters (S3, legacy registry adapter DT-20) must pass the same kit.
"""

from collections.abc import Awaitable, Callable
from pathlib import Path

import pytest

from panasa_runtime_core.config import (
    AgentDefinitionSource,
    DefinitionArtifact,
    DefinitionNotFoundError,
    FileDefinitionSource,
    InMemoryDefinitionSource,
)
from panasa_runtime_core.contracts import AgentIdentity
from panasa_runtime_core.registry import conformance_problems
from panasa_runtime_core.testing.builders import make_artifact

PutFn = Callable[[DefinitionArtifact], Awaitable[None]]


async def check_definition_source(source: AgentDefinitionSource, put: PutFn) -> None:
    v1 = make_artifact(version=1)
    v2 = make_artifact(version=2)
    other_tenant = make_artifact(tenant_id="tenant-b", version=1)
    for artifact in (v1, v2, other_tenant):
        await put(artifact)
    identity = AgentIdentity(tenant_id="tenant-a", agent_id="agent-a")

    assert conformance_problems(source, AgentDefinitionSource) == []
    assert (await source.load(identity, 1)) == v1
    assert (await source.load(identity, 2)) == v2  # exact version, never "latest"
    with pytest.raises(DefinitionNotFoundError):
        await source.load(identity, 3)
    with pytest.raises(DefinitionNotFoundError):
        await source.load(AgentIdentity(tenant_id="tenant-a", agent_id="agent-zzz"), 1)
    loaded_other = await source.load(AgentIdentity(tenant_id="tenant-b", agent_id="agent-a"), 1)
    assert loaded_other.tenant_id == "tenant-b"  # tenants are separate namespaces


async def test_in_memory_source_passes_kit() -> None:
    source = InMemoryDefinitionSource()

    async def put(artifact: DefinitionArtifact) -> None:
        source.put(artifact)

    await check_definition_source(source, put)


async def test_file_source_passes_kit(tmp_path: Path) -> None:
    async def put(artifact: DefinitionArtifact) -> None:
        path = tmp_path / artifact.tenant_id / artifact.agent_id / f"{artifact.version}.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(artifact.model_dump_json(), encoding="utf-8")

    await check_definition_source(FileDefinitionSource(tmp_path), put)
