"""Shared AgentDefinition builders for config tests (test-only)."""

from typing import Any

from panasa_runtime_core.config import AgentDefinition, DefinitionArtifact, KnowledgeBaseRef
from tests.factories import NOW


def definition_data(**overrides: Any) -> dict[str, Any]:
    data: dict[str, Any] = {
        "tenant_id": "tenant-a",
        "agent_id": "agent-a",
        "version": 1,
        "name": "Agent A",
        "role": "standard",
        "model": {"provider": "bedrock", "model_id": "anthropic.claude-3-5-sonnet"},
        "prompt": {"system_prompt": "You are a helpful agent."},
    }
    data.update(overrides)
    return data


def make_definition(**overrides: Any) -> AgentDefinition:
    return AgentDefinition.model_validate(definition_data(**overrides))


def make_artifact(**overrides: Any) -> DefinitionArtifact:
    return DefinitionArtifact.build(make_definition(**overrides), created_at=NOW)


KB_REF = KnowledgeBaseRef(kb_id="kb-1", provider_kb_ref="BDRKB0001")


def tool_binding(name: str = "lookup", **overrides: Any) -> dict[str, Any]:
    return {
        "tool_name": name,
        "executor_type": "http",
        "executor_ref": f"panasa-agent-a-tool-{name}",
        **overrides,
    }


def orchestration(*sub_agents: str) -> dict[str, Any]:
    return {
        "sub_agents": [
            {"agent_id": a, "agent_name": a.title(), "capability_description": "does things"}
            for a in sub_agents or ("sub-1",)
        ]
    }
