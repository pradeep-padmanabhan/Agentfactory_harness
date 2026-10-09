from dataclasses import dataclass, field
from typing import Any

import pytest

from panasa_runtime_core import CONTRACT_VERSION
from panasa_runtime_core.registry import (
    ENTRY_POINT_GROUP,
    AllowedDistribution,
    CapabilityName,
    CapabilityRegistrationError,
    CapabilityRegistry,
    ProviderDescriptor,
    ProviderOrigin,
    RegistryFrozenError,
    RuntimeEnvironment,
)
from panasa_runtime_core.registry import discovery as discovery_module
from panasa_runtime_core.testing.reference_fakes import InMemoryMemoryProvider
from tests.unit.registry.conftest import requirements


@dataclass
class FakeDist:
    name: str
    version: str


@dataclass
class FakeEntryPoint:
    name: str
    dist: FakeDist | None
    target: Any
    loads: list[str] = field(default_factory=list)

    def load(self) -> Any:
        self.loads.append(self.name)
        if isinstance(self.target, Exception):
            raise self.target
        return self.target


def _memory_plugin(origin: ProviderOrigin = ProviderOrigin.DISCOVERED) -> Any:
    def factory() -> tuple[ProviderDescriptor, object]:
        descriptor = ProviderDescriptor(
            capability=CapabilityName.MEMORY,
            provider_id="plugin-memory",
            provider_version="2.0.0",
            contract_version=CONTRACT_VERSION,
            production_ready=True,
            origin=origin,
        )
        return descriptor, InMemoryMemoryProvider()

    return factory


ALLOW = [AllowedDistribution(name="panasa-memory-plugin", version="2.0.0")]


def test_allowlisted_entry_point_loaded_and_registered() -> None:
    ep = FakeEntryPoint("memory", FakeDist("Panasa_Memory.Plugin", "2.0.0"), _memory_plugin())
    registry = CapabilityRegistry()
    report = registry.discover(ALLOW, source=lambda: [ep])
    assert report.loaded == ("memory",)
    assert ("plugin-memory", ProviderOrigin.DISCOVERED) in {
        (d.provider_id, d.origin) for d in registry.registered()
    }


def test_non_allowlisted_is_never_imported() -> None:
    ep = FakeEntryPoint("evil", FakeDist("other-dist", "1.0.0"), _memory_plugin())
    report = CapabilityRegistry().discover(ALLOW, source=lambda: [ep])
    assert ep.loads == []
    assert report.loaded == ()
    assert report.skipped[0].reason_code == "not_allowlisted"


def test_version_mismatch_is_never_imported() -> None:
    ep = FakeEntryPoint("memory", FakeDist("panasa-memory-plugin", "2.0.1"), _memory_plugin())
    report = CapabilityRegistry().discover(ALLOW, source=lambda: [ep])
    assert ep.loads == []
    assert report.skipped[0].reason_code == "version_not_allowlisted"


def test_entry_point_without_distribution_skipped() -> None:
    ep = FakeEntryPoint("orphan", None, _memory_plugin())
    report = CapabilityRegistry().discover(ALLOW, source=lambda: [ep])
    assert ep.loads == []
    assert report.skipped[0].reason_code == "no_distribution"


def test_broken_entry_point_raises_registration_error() -> None:
    ep = FakeEntryPoint(
        "memory", FakeDist("panasa-memory-plugin", "2.0.0"), ImportError("SECRET path")
    )
    with pytest.raises(CapabilityRegistrationError, match="failed to load") as info:
        CapabilityRegistry().discover(ALLOW, source=lambda: [ep])
    assert "SECRET" not in str(info.value)
    assert isinstance(info.value.__cause__, ImportError)


def test_wrong_return_shape_rejected() -> None:
    ep = FakeEntryPoint("memory", FakeDist("panasa-memory-plugin", "2.0.0"), lambda: object())
    with pytest.raises(CapabilityRegistrationError, match="must return"):
        CapabilityRegistry().discover(ALLOW, source=lambda: [ep])


def test_discovered_provider_must_declare_discovered_origin() -> None:
    ep = FakeEntryPoint(
        "memory",
        FakeDist("panasa-memory-plugin", "2.0.0"),
        _memory_plugin(ProviderOrigin.REGISTERED),
    )
    with pytest.raises(CapabilityRegistrationError, match="origin=discovered"):
        CapabilityRegistry().discover(ALLOW, source=lambda: [ep])


def test_discover_after_freeze_rejected() -> None:
    registry = CapabilityRegistry()
    registry.freeze()
    with pytest.raises(RegistryFrozenError):
        registry.discover(ALLOW, source=lambda: [])


def test_default_source_reads_panasa_group(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []

    def fake_entry_points(*, group: str) -> list[Any]:
        calls.append(group)
        return []

    monkeypatch.setattr(discovery_module, "entry_points", fake_entry_points)
    CapabilityRegistry().discover(ALLOW)
    assert calls == [ENTRY_POINT_GROUP] == ["panasa.capabilities"]


async def test_discovery_is_disabled_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    def forbidden(**_: Any) -> list[Any]:
        raise AssertionError("entry points must not be read unless discover() is called")

    monkeypatch.setattr(discovery_module, "entry_points", forbidden)
    registry = CapabilityRegistry()
    registry.resolve(requirements(), RuntimeEnvironment.PRODUCTION)
    await registry.start()
    await registry.health()
    await registry.stop()
