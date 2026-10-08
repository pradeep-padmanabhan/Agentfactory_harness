"""D3 runtime configuration: pin from the environment, no registry tables, no secrets."""

import pytest

from panasa_runtime_core.config import RuntimeConfig, RuntimeConfigError
from panasa_runtime_core.config.runtime_config import READ_VARIABLES
from panasa_runtime_core.registry import RuntimeEnvironment

HASH = "sha256:" + "1" * 64
VALID = {
    "AGENT_ID": "agent-a",
    "TENANT_ID": "tenant-a",
    "AGENT_DEFINITION_VERSION": "3",
    "AGENT_DEFINITION_HASH": HASH,
}


def test_valid_environment_produces_pin() -> None:
    config = RuntimeConfig.from_env(VALID)
    assert (config.pin.tenant_id, config.pin.agent_id, config.pin.version) == (
        "tenant-a",
        "agent-a",
        3,
    )
    assert config.pin.definition_hash == HASH
    assert config.environment is RuntimeEnvironment.PRODUCTION  # fail-closed default


def test_legacy_hash_carried_into_pin() -> None:
    config = RuntimeConfig.from_env({**VALID, "AGENT_CONFIG_HASH": "f" * 64})
    assert config.pin.legacy_config_hash == "f" * 64


def test_all_problems_reported_together() -> None:
    with pytest.raises(RuntimeConfigError) as info:
        RuntimeConfig.from_env({"AGENT_DEFINITION_VERSION": "zero", "RUNTIME_ENVIRONMENT": "x"})
    assert set(info.value.problems) == {
        ("missing", "AGENT_ID"),
        ("missing", "TENANT_ID"),
        ("missing", "AGENT_DEFINITION_HASH"),
        ("invalid", "AGENT_DEFINITION_VERSION"),
        ("invalid", "RUNTIME_ENVIRONMENT"),
    }


def test_legacy_only_environment_needs_registry_adapter() -> None:
    legacy = {"AGENT_ID": "agent-a", "TENANT_ID": "tenant-a", "AGENT_CONFIG_HASH": "f" * 64}
    with pytest.raises(RuntimeConfigError) as info:
        RuntimeConfig.from_env(legacy)
    assert ("legacy_registry_adapter_required", "AGENT_DEFINITION_VERSION") in info.value.problems


def test_invalid_values_never_echoed() -> None:
    secretish = "sk-live-NEVER-ECHO"
    with pytest.raises(RuntimeConfigError) as info:
        RuntimeConfig.from_env({**VALID, "AGENT_DEFINITION_HASH": secretish})
    assert secretish not in str(info.value)


def test_registry_table_variables_are_ignored() -> None:
    noisy = {
        **VALID,
        "DYNAMODB_AGENTS_TABLE": "panasa-agents",
        "DYNAMODB_VERSIONS_TABLE": "panasa-agent-versions",
        "DYNAMODB_KNOWLEDGE_BASES_TABLE": "panasa-knowledge-bases",
        "DYNAMODB_GUARDRAIL_POLICIES_TABLE": "panasa-guardrail-policies",
    }
    assert RuntimeConfig.from_env(noisy) == RuntimeConfig.from_env(VALID)
    assert not any(v.startswith("DYNAMODB") for v in READ_VARIABLES)


@pytest.mark.parametrize("version", ["0", "-1", "1.5", ""])
def test_version_must_be_positive_integer(version: str) -> None:
    with pytest.raises(RuntimeConfigError):
        RuntimeConfig.from_env({**VALID, "AGENT_DEFINITION_VERSION": version})
