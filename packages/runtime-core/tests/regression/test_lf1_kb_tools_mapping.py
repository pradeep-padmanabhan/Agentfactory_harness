"""LF-1 regression (R-MAP-01, R-MAP-02).

Legacy defect: the Factory wizard and Task Planner write ``kb_id`` / ``tool_instances``,
but the legacy runtime reads ``knowledge_base`` / ``tools``, so those agents deployed with
no RAG and no tools. The projection must give them their knowledge bases and tools, and
must reject any reference it cannot resolve.
"""

from typing import Any

import pytest

from panasa_runtime_core.config import ExecutorType, ProjectionError, to_requirements
from panasa_runtime_core.registry import CapabilityName, RequirementLevel
from tests.legacy_parity.fake_catalog import FakeCatalog, project, stored_dict

WIZARD_AND_PLANNER = ["wizard_kb_tools", "task_planner"]


def _legacy_runtime_view(configuration: dict[str, Any]) -> tuple[Any, list[Any]]:
    """What legacy services/agent-runtime/orchestrator.py:59-64 reads."""
    return configuration.get("knowledge_base"), configuration.get("tools") or []


@pytest.mark.parametrize("fixture", WIZARD_AND_PLANNER)
def test_lf1_defect_documented_legacy_runtime_sees_no_kb_or_tools(fixture: str) -> None:
    knowledge_base, tools = _legacy_runtime_view(stored_dict(fixture))
    assert knowledge_base is None and tools == []
    assert stored_dict(fixture)["kb_id"] and stored_dict(fixture)["tool_instances"]


@pytest.mark.parametrize(
    ("fixture", "kb_ref"),
    [("wizard_kb_tools", "BDRKB0001"), ("task_planner", "BDRKB0002")],
)
def test_r_map_01_wizard_kb_id_enables_rag(fixture: str, kb_ref: str) -> None:
    definition = project(fixture).definition
    rag = definition.capabilities.rag
    assert rag is not None
    assert rag.knowledge_base.kb_id == stored_dict(fixture)["kb_id"]
    assert rag.knowledge_base.provider_kb_ref == kb_ref
    level = to_requirements(definition).for_capability(CapabilityName.RAG).level
    assert level is RequirementLevel.REQUIRED


def test_r_map_02_wizard_tool_instances_become_tools() -> None:
    definition = project("wizard_kb_tools").definition
    tools = definition.capabilities.tools
    assert tools is not None
    by_name = {b.tool_name: b for b in tools.bindings}
    assert set(by_name) == {"conn-companies-house", "conn-jira"}
    companies = by_name["conn-companies-house"]
    assert companies.executor_type is ExecutorType.HTTP
    assert companies.executor_ref == "panasa-kyc-assistant-a1b2c3-tool-conn-companies-house"
    assert companies.input_schema == {
        "type": "object",
        "properties": {"number": {"type": "string"}},
    }
    assert (companies.timeout_ms, companies.retry_count, companies.error_handling) == (
        10000,
        1,
        "fail_request",
    )
    level = to_requirements(definition).for_capability(CapabilityName.TOOLS).level
    assert level is RequirementLevel.REQUIRED


def test_r_map_02_task_planner_tool_instances_become_tools() -> None:
    tools = project("task_planner").definition.capabilities.tools
    assert tools is not None
    (binding,) = tools.bindings
    assert binding.tool_name == "conn-payroll-api"
    assert binding.executor_type is ExecutorType.LAMBDA


def test_r_map_02_unresolved_connector_rejected() -> None:
    with pytest.raises(ProjectionError) as info:
        project("wizard_kb_tools", catalog=FakeCatalog(missing=frozenset({"conn-jira"})))
    assert ("unresolved:connector", "tool_instances[1].connector_id") in info.value.problems


def test_r_map_02_missing_tool_executor_rejected() -> None:
    with pytest.raises(ProjectionError) as info:
        project("task_planner", catalog=FakeCatalog(no_executor=frozenset({"conn-payroll-api"})))
    assert ("unresolved:tool_executor", "tool_instances[0]") in info.value.problems


def test_r_map_02_missing_connector_id_rejected() -> None:
    configuration = {**stored_dict("task_planner"), "tool_instances": [{"timeout_ms": 10}]}
    with pytest.raises(ProjectionError) as info:
        project("task_planner", configuration)
    assert ("missing_reference", "tool_instances[0].connector_id") in info.value.problems


def test_r_map_01_unresolved_knowledge_base_rejected() -> None:
    with pytest.raises(ProjectionError) as info:
        project("wizard_kb_tools", catalog=FakeCatalog(missing=frozenset({"kb-kyc-policies"})))
    assert ("unresolved:knowledge_base", "kb_id") in info.value.problems


def test_unresolved_references_never_silently_dropped() -> None:
    catalog = FakeCatalog(
        missing=frozenset({"kb-kyc-policies", "conn-companies-house", "gp-kyc-strict"})
    )
    with pytest.raises(ProjectionError) as info:
        project("wizard_kb_tools", catalog=catalog)
    codes = {code for code, _ in info.value.problems}
    assert codes == {
        "unresolved:knowledge_base",
        "unresolved:connector",
        "unresolved:guardrail_policy",
    }
