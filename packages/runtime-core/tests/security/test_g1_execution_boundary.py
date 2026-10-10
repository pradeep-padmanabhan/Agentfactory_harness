"""G1 (0.4.2): an unsigned or pin-only definition never reaches a PRODUCTION engine, even
when ``load_runtime_definition`` is bypassed. Enforced by ``StepContext`` (the only way an
engine receives a definition), using the registry-resolved environment and the signed
activation record, never a caller-supplied environment argument.
"""

from datetime import timedelta
from typing import Any

import pytest

from panasa_runtime_core.config import (
    ActivationRecord,
    ActivationVerificationError,
    DefinitionPin,
    InMemoryDefinitionSource,
    RuntimeConfig,
    VerifiedDefinition,
    load_pinned_definition,
    load_runtime_definition,
)
from panasa_runtime_core.contracts.auth import AgentIdentity
from panasa_runtime_core.errors import AuthorizationError
from panasa_runtime_core.framework import StepContext
from panasa_runtime_core.registry import (
    CapabilityName,
    CapabilityRegistry,
    CapabilityRequirement,
    CapabilityRequirements,
    RequirementLevel,
    ResolvedCapabilities,
    RuntimeEnvironment,
)
from panasa_runtime_core.testing.activation import TEST_KEY_ID, TestSignatureVerifier, sign
from panasa_runtime_core.testing.builders import NOW, make_artifact, make_ctx
from panasa_runtime_core.testing.subject import make_binder

PROD, DEV, TEST = (
    RuntimeEnvironment.PRODUCTION,
    RuntimeEnvironment.DEVELOPMENT,
    RuntimeEnvironment.TEST,
)
ARTIFACT = make_artifact()
PIN = DefinitionPin(
    tenant_id=ARTIFACT.tenant_id,
    agent_id=ARTIFACT.agent_id,
    version=ARTIFACT.version,
    definition_hash=ARTIFACT.definition_hash,
)


def _capabilities(environment: RuntimeEnvironment) -> ResolvedCapabilities:
    return CapabilityRegistry().resolve(
        CapabilityRequirements(
            requirements={
                CapabilityName.TELEMETRY: CapabilityRequirement(level=RequirementLevel.OPTIONAL)
            },
            default_level=RequirementLevel.DISABLED,
        ),
        environment,
    )


def _source() -> InMemoryDefinitionSource:
    source = InMemoryDefinitionSource()
    source.put(ARTIFACT)
    return source


class _Records:
    def __init__(self, record: ActivationRecord) -> None:
        self.signed = sign(record)

    async def load(self, identity: AgentIdentity, version: int) -> Any:
        return self.signed


class _Audit:
    async def write(self, event: Any) -> None:
        return None


def _record(environment: RuntimeEnvironment, **overrides: Any) -> ActivationRecord:
    data: dict[str, Any] = {
        "tenant_id": PIN.tenant_id,
        "agent_id": PIN.agent_id,
        "version": PIN.version,
        "definition_hash": PIN.definition_hash,
        "environment": environment,
        "approved_by_ref": "customer-approval-1",
        "approved_at": NOW - timedelta(hours=1),
        "key_id": TEST_KEY_ID,
    }
    data.update(overrides)
    return ActivationRecord.model_validate(data)


async def _signed(environment: RuntimeEnvironment, **overrides: Any) -> VerifiedDefinition:
    return await load_runtime_definition(
        RuntimeConfig(pin=PIN, environment=environment),
        source=_source(),
        activation_source=_Records(_record(environment, **overrides)),
        verifier=TestSignatureVerifier(production_grade=True),
        audit=_Audit(),
        now=NOW,
    )


async def _pin_only() -> VerifiedDefinition:
    return await load_pinned_definition(_source(), PIN)


def _ctx(definition: VerifiedDefinition, environment: RuntimeEnvironment, **kw: Any) -> StepContext:
    binder, _ = make_binder()
    return StepContext(make_ctx(**kw), _capabilities(environment), definition, binder)


def _reasons(info: pytest.ExceptionInfo[ActivationVerificationError]) -> tuple[str, ...]:
    return info.value.reasons


async def test_bypassing_startup_with_a_pin_only_definition_is_refused_in_production() -> None:
    with pytest.raises(ActivationVerificationError) as info:
        _ctx(await _pin_only(), PROD)
    assert _reasons(info) == ("activation_required",)


async def test_signed_production_definition_is_executable() -> None:
    ctx = _ctx(await _signed(PROD), PROD)
    assert ctx.definition.activation is not None


@pytest.mark.parametrize("environment", [DEV, TEST])
async def test_pin_only_allowed_outside_production(environment: RuntimeEnvironment) -> None:
    assert _ctx(await _pin_only(), environment).definition.activation is None


@pytest.mark.parametrize(
    ("signed_for", "resolved"),
    [(PROD, DEV), (PROD, TEST), (DEV, PROD), (TEST, PROD)],
)
async def test_signed_environment_must_match_resolved_environment(
    signed_for: RuntimeEnvironment, resolved: RuntimeEnvironment
) -> None:
    """A production approval cannot run a development resolution, and a development
    approval cannot run in production (P3-F5), whatever the caller claims."""
    with pytest.raises(ActivationVerificationError) as info:
        _ctx(await _signed(signed_for), resolved)
    assert "environment_mismatch" in _reasons(info)


async def test_expired_activation_cannot_start_or_resume() -> None:
    """Valid when loaded (``now=NOW``) but past ``not_after`` by the time a run starts or a
    paused run resumes: refused at the boundary."""
    definition = await _signed(PROD, not_after=NOW + timedelta(minutes=5))
    with pytest.raises(ActivationVerificationError) as info:
        _ctx(definition, PROD)
    assert _reasons(info) == ("activation_expired",)


async def test_security_context_must_belong_to_the_definition() -> None:
    definition = await _signed(PROD)
    for other in ({"tenant_id": "tenant-b"}, {"agent_id": "agent-b"}):
        with pytest.raises(AuthorizationError):
            _ctx(definition, PROD, **other)


async def test_capabilities_must_come_from_the_registry() -> None:
    binder, _ = make_binder()
    with pytest.raises(TypeError, match="ResolvedCapabilities"):
        StepContext(make_ctx(), object(), await _signed(PROD), binder)  # type: ignore[arg-type]
