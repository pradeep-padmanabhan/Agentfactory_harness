import pytest
from pydantic import ValidationError

from panasa_runtime_core import CONTRACT_VERSION
from panasa_runtime_core.registry import (
    CapabilityName,
    CapabilityRegistrationError,
    CapabilityRegistry,
    IncompatibleProviderError,
    ProviderDescriptor,
    ProviderOrigin,
    RegistryFrozenError,
    RuntimeEnvironment,
)
from panasa_runtime_core.testing.reference_fakes import DictToolProvider, InMemoryMemoryProvider
from tests.unit.registry.conftest import desc, register, requirements


def test_valid_registration_is_listed() -> None:
    registry = CapabilityRegistry()
    register(registry, CapabilityName.MEMORY)
    ids = {(d.capability, d.provider_id) for d in registry.registered()}
    assert (CapabilityName.MEMORY, "test-memory") in ids


def test_duplicate_registration_rejected() -> None:
    registry = CapabilityRegistry()
    register(registry, CapabilityName.MEMORY)
    with pytest.raises(CapabilityRegistrationError, match="already registered"):
        register(registry, CapabilityName.MEMORY, provider_id="second")


def test_provider_for_wrong_capability_rejected() -> None:
    with pytest.raises(CapabilityRegistrationError, match="does not conform"):
        CapabilityRegistry().register(desc(CapabilityName.MEMORY), DictToolProvider({}))


@pytest.mark.parametrize("version", ["1.0.0", "1.0.0-draft.1", "9.9.9-other"])
def test_incompatible_contract_version_rejected(version: str) -> None:
    if version == CONTRACT_VERSION:
        pytest.skip("same as current contract")
    with pytest.raises(IncompatibleProviderError):
        CapabilityRegistry().register(
            desc(CapabilityName.MEMORY, contract_version=version), InMemoryMemoryProvider()
        )


def test_builtin_origin_is_reserved() -> None:
    descriptor = ProviderDescriptor(
        capability=CapabilityName.MEMORY,
        provider_id="fake-builtin",
        provider_version="1.0.0",
        contract_version=CONTRACT_VERSION,
        production_ready=True,
        origin=ProviderOrigin.BUILTIN,
    )
    with pytest.raises(CapabilityRegistrationError, match="reserved"):
        CapabilityRegistry().register(descriptor, InMemoryMemoryProvider())


def test_sync_lifecycle_hook_rejected() -> None:
    provider = InMemoryMemoryProvider()
    provider.start = lambda: None  # type: ignore[attr-defined]
    with pytest.raises(CapabilityRegistrationError, match="lifecycle hook start"):
        CapabilityRegistry().register(desc(CapabilityName.MEMORY), provider)


def test_registration_after_freeze_rejected() -> None:
    registry = CapabilityRegistry()
    registry.freeze()
    assert registry.is_frozen
    with pytest.raises(RegistryFrozenError):
        register(registry, CapabilityName.MEMORY)


def test_registration_after_resolve_rejected() -> None:
    registry = CapabilityRegistry()
    registry.resolve(requirements(), RuntimeEnvironment.TEST)
    with pytest.raises(RegistryFrozenError):
        register(registry, CapabilityName.MEMORY)


async def test_registration_after_start_rejected() -> None:
    registry = CapabilityRegistry()
    registry.resolve(requirements(), RuntimeEnvironment.TEST)
    await registry.start()
    with pytest.raises(RegistryFrozenError):
        register(registry, CapabilityName.MEMORY)
    await registry.stop()


def test_descriptor_rejects_bad_values() -> None:
    with pytest.raises(ValidationError):
        desc(CapabilityName.MEMORY, provider_id=" spaced ")
    with pytest.raises(ValidationError):
        desc(CapabilityName.MEMORY, contract_version="latest")
