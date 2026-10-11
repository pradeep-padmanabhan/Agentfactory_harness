"""DT-26: Harness start-up is fail-closed (I-3, I-6, I-9; Phase 4A security requirements 1-5)."""

from datetime import timedelta
from typing import Any

import pytest
from panasa_runtime_core.config import SignatureAlgorithm
from panasa_runtime_core.contracts import AuditEventType
from panasa_runtime_core.registry import RuntimeEnvironment
from panasa_runtime_core.testing.activation import TestSignatureVerifier
from panasa_runtime_core.testing.builders import NOW

from agent_harness.errors import HarnessStartupError
from agent_harness.runtime import HarnessDependencies, start_harness
from tests.helpers import DEV, EC_KEY_ID, TEST, World, environment, make_artifact


def _world(**kw: Any) -> World:
    world = World()
    world.activate(world.artifact, **kw)
    return world


async def _refused(world: World, env: dict[str, str], **deps: Any) -> tuple[str, ...]:
    with pytest.raises(HarnessStartupError) as info:
        await start_harness(env, world.deps(**deps))
    return info.value.reasons


# --- happy paths --------------------------------------------------------------------------


@pytest.mark.parametrize("algorithm", list(SignatureAlgorithm))
async def test_production_start_with_customer_signed_activation(
    algorithm: SignatureAlgorithm,
) -> None:
    world = World()
    world.activate(
        world.artifact,
        algorithm=algorithm,
        **({"key_id": EC_KEY_ID} if algorithm is SignatureAlgorithm.ECDSA_P256_SHA256 else {}),
    )
    runtime = await start_harness(environment(world.artifact), world.deps())
    assert runtime.environment is RuntimeEnvironment.PRODUCTION
    assert runtime.definition.activation is not None
    assert world.audit.events == []


async def test_development_signed_start() -> None:
    world = _world(environment=DEV)
    runtime = await start_harness(environment(world.artifact, DEV), world.deps())
    assert runtime.definition.activation is not None


async def test_pin_only_only_with_explicit_flag_outside_production() -> None:
    world = World()
    env = environment(world.artifact, TEST, PANASA_ALLOW_PIN_ONLY="true")
    runtime = await start_harness(env, world.deps(verifier=None, activation_source=None))
    assert runtime.definition.activation is None
    reasons = await _refused(
        world, environment(world.artifact, TEST), verifier=None, activation_source=None
    )
    assert reasons == ("activation:verifier_missing", "activation:activation_record_source_missing")


# --- environment misconfiguration never defaults to DEVELOPMENT/TEST ---------------------


@pytest.mark.parametrize(
    ("value", "reason"),
    [
        (None, "missing:RUNTIME_ENVIRONMENT"),
        ("", "missing:RUNTIME_ENVIRONMENT"),
        ("Production", "invalid:RUNTIME_ENVIRONMENT"),
        (" production", "invalid:RUNTIME_ENVIRONMENT"),
        ("dev", "invalid:RUNTIME_ENVIRONMENT"),
        ("staging", "invalid:RUNTIME_ENVIRONMENT"),
    ],
)
async def test_missing_or_invalid_environment_refused(value: str | None, reason: str) -> None:
    world = _world()
    env = environment(world.artifact, None)
    if value is not None:
        env["RUNTIME_ENVIRONMENT"] = value
    assert reason in await _refused(world, env)


@pytest.mark.parametrize("flag", ["true", "false", "yes"])
async def test_pin_only_flag_is_forbidden_in_production(flag: str) -> None:
    world = _world()
    reasons = await _refused(world, environment(world.artifact, PANASA_ALLOW_PIN_ONLY=flag))
    assert reasons == ("forbidden_in_production:PANASA_ALLOW_PIN_ONLY",)


async def test_invalid_pin_only_flag_refused() -> None:
    world = World()
    env = environment(world.artifact, DEV, PANASA_ALLOW_PIN_ONLY="TRUE")
    assert "invalid:PANASA_ALLOW_PIN_ONLY" in await _refused(world, env)


@pytest.mark.parametrize(
    ("variable", "value"),
    [
        ("SUBJECT_KEY_MAX_APPROVAL_HOURS", "721"),
        ("SUBJECT_KEY_MAX_APPROVAL_HOURS", "0"),
        ("SUBJECT_KEY_SAFETY_MARGIN_HOURS", "23"),
        ("SUBJECT_KEY_MAX_CHECKPOINT_HOURS", "-1"),
        ("SUBJECT_KEY_RESUME_WINDOW_HOURS", "1.5"),
    ],
)
async def test_invalid_retention_configuration_refused(variable: str, value: str) -> None:
    world = _world()
    reasons = await _refused(world, environment(world.artifact, **{variable: value}))
    assert any("SUBJECT_KEY" in r or "retention" in r for r in reasons)


async def test_missing_pin_refused() -> None:
    world = _world()
    env = environment(world.artifact)
    del env["AGENT_DEFINITION_HASH"]
    assert "missing:AGENT_DEFINITION_HASH" in await _refused(world, env)


# --- production signature verification -----------------------------------------------------


async def test_production_requires_trust_anchors_and_activation_source() -> None:
    world = _world()
    env = environment(world.artifact)
    assert "activation:verifier_missing" in await _refused(world, env, verifier=None)
    assert "activation:activation_record_source_missing" in await _refused(
        world, env, activation_source=None
    )
    refusals = [e for e in world.audit.events if e.event_type is AuditEventType.ACTIVATION_REFUSED]
    assert len(refusals) == 2


async def test_test_verifier_refused_even_if_it_claims_production_grade() -> None:
    world = _world()
    reasons = await _refused(
        world, environment(world.artifact), verifier=TestSignatureVerifier(production_grade=True)
    )
    assert reasons == ("verifier_not_customer_anchored",)


@pytest.mark.parametrize(
    ("setup", "reason"),
    [
        (lambda w: w.activate(w.artifact, environment=DEV), "activation:environment_mismatch"),
        (
            lambda w: w.activate(w.artifact, not_after=NOW - timedelta(seconds=1)),
            "activation:expired",
        ),
        (
            lambda w: w.activate(w.artifact, key_id="unknown-key"),
            "activation:untrusted_key_or_algorithm",
        ),
        (
            lambda w: w.activate(w.artifact, definition_hash="sha256:" + "0" * 64),
            "activation:definition_hash_mismatch",
        ),
        (lambda w: w.activations.records.clear(), "activation:activation_record_missing"),
    ],
)
async def test_invalid_activation_refused_and_audited(setup: Any, reason: str) -> None:
    world = World()
    setup(world)
    assert reason in await _refused(world, environment(world.artifact))
    assert [e.event_type for e in world.audit.events] == [AuditEventType.ACTIVATION_REFUSED]


async def test_tampered_signature_refused() -> None:
    world = _world()
    signed = world.activations.records[1]
    record = signed.record.model_copy(update={"approved_by_ref": "someone-else"})
    world.activations.records[1] = signed.model_copy(update={"record": record})
    assert "activation:invalid_signature" in await _refused(world, environment(world.artifact))


async def test_signature_from_another_customer_key_refused() -> None:
    world = _world()
    other = World()
    world.activations.records[1] = other.signer.sign(world.activations.records[1].record)
    assert "activation:invalid_signature" in await _refused(world, environment(world.artifact))


# --- lifetimes and key store ---------------------------------------------------------------


async def test_definition_approval_lifetime_must_be_covered_by_key_retention() -> None:
    artifact = make_artifact(capabilities={"hitl": {"enabled": True, "timeout_hours": 72}})
    world = World(artifact)
    world.activate(artifact)
    env = environment(artifact, SUBJECT_KEY_MAX_APPROVAL_HOURS="48")
    assert await _refused(world, env) == ("approval_lifetime_exceeds_key_retention",)
    assert await start_harness(environment(artifact), world.deps())  # default policy covers it


@pytest.mark.parametrize(
    ("break_store", "reason"),
    [
        (lambda s: setattr(s, "fail_load", True), "subject_key_store:store_unavailable"),
        (lambda s: s.versions[1].update(material=b"short"), "subject_key_store:key_too_short"),
        (
            lambda s: s.versions[1].update(superseded_at=s.clock()),
            "subject_key_store:exactly_one_current_version_required",
        ),
    ],
)
async def test_unusable_key_store_refused(break_store: Any, reason: str) -> None:
    world = _world()
    break_store(world.store)
    assert await _refused(world, environment(world.artifact)) == (reason,)


async def test_dependencies_must_be_typed() -> None:
    world = _world()
    with pytest.raises(TypeError):
        await start_harness(environment(world.artifact), {"verifier": None})  # type: ignore[arg-type]
    assert isinstance(world.deps(), HarnessDependencies)
