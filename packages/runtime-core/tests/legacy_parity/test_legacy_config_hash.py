"""R-MAP-10: the legacy AGENT_CONFIG_HASH is preserved exactly.

Each fixture's ``legacy_config_hash`` was produced by the LEGACY control plane's own
``compute_config_hash`` (see fixtures README). The new code must reproduce it byte for
byte from the stored configuration, and projection must never alter it.
"""

import json

import pytest

from panasa_runtime_core.config import legacy_config_hash
from tests.legacy_parity.fake_catalog import (
    FIXTURE_NAMES,
    load_fixture,
    project,
    projected_source_hash,
)


@pytest.mark.parametrize("fixture", FIXTURE_NAMES)
def test_r_map_10_legacy_hash_reproduced_exactly(fixture: str) -> None:
    document = load_fixture(fixture)
    stored = json.loads(document["stored_configuration"])
    assert legacy_config_hash(stored) == document["legacy_config_hash"]


@pytest.mark.parametrize("fixture", FIXTURE_NAMES)
def test_r_map_10_projection_preserves_source_hash(fixture: str) -> None:
    result = project(fixture)
    assert result.source_config_hash == projected_source_hash(fixture)


@pytest.mark.parametrize("fixture", FIXTURE_NAMES)
def test_r_map_10_artifact_carries_legacy_hash(fixture: str) -> None:
    from panasa_runtime_core.testing.builders import NOW

    artifact = project(fixture).to_artifact(created_at=NOW)
    assert artifact.source_config_hash == projected_source_hash(fixture)


def test_r_map_10_any_stored_change_changes_legacy_hash() -> None:
    stored = json.loads(load_fixture("wizard_kb_tools")["stored_configuration"])
    original = legacy_config_hash(stored)
    stored["temperature"] = 0.21
    assert legacy_config_hash(stored) != original
