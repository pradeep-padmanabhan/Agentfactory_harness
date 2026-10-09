"""draft.4 §5: customer-signed activation verification (mandatory before production).

Every refusal row of the proposal is covered. Trust comes only from the verifier's
configuration; a key id or anything else in the payload never establishes trust.
"""

import copy
import pickle
from datetime import timedelta
from typing import Any

import pytest

from panasa_runtime_core.config import (
    ActivationRecord,
    ActivationVerificationError,
    DefinitionIntegrityError,
    DefinitionPin,
    InMemoryDefinitionSource,
    RuntimeConfig,
    SignatureAlgorithm,
    SignedActivationRecord,
    VerifiedActivation,
    canonical_activation_payload,
    load_active_definition,
    verify_activation,
)
from panasa_runtime_core.registry import RuntimeEnvironment
from tests.contract.activation_fakes import TEST_KEY_ID, TestSignatureVerifier, sign
from tests.factories import NOW
from tests.unit.config.conftest import make_artifact

ENV = RuntimeEnvironment.PRODUCTION
ARTIFACT = make_artifact(version=3)
PIN = DefinitionPin(
    tenant_id=ARTIFACT.tenant_id,
    agent_id=ARTIFACT.agent_id,
    version=ARTIFACT.version,
    definition_hash=ARTIFACT.definition_hash,
)
PROD_VERIFIER = TestSignatureVerifier(production_grade=True)


def _config(environment: RuntimeEnvironment = ENV) -> RuntimeConfig:
    return RuntimeConfig(pin=PIN, environment=environment)


def _record(**overrides: Any) -> ActivationRecord:
    data: dict[str, Any] = {
        "tenant_id": PIN.tenant_id,
        "agent_id": PIN.agent_id,
        "version": PIN.version,
        "definition_hash": PIN.definition_hash,
        "environment": ENV,
        "approved_by_ref": "customer-approval-77",
        "approved_at": NOW - timedelta(hours=1),
        "key_id": TEST_KEY_ID,
    }
    data.update(overrides)
    return ActivationRecord.model_validate(data)


async def _refused(signed: SignedActivationRecord, **kw: Any) -> tuple[str, ...]:
    verifier = kw.pop("verifier", PROD_VERIFIER)
    config = kw.pop("config", _config())
    with pytest.raises(ActivationVerificationError) as info:
        await verify_activation(signed, verifier, config, kw.pop("now", NOW))
    return info.value.reasons


async def test_valid_record_verifies_and_loads_exact_definition() -> None:
    activation = await verify_activation(sign(_record()), PROD_VERIFIER, _config(), NOW)
    source = InMemoryDefinitionSource()
    source.put(ARTIFACT)
    verified = await load_active_definition(source, activation)
    assert verified.definition.version == PIN.version
    assert verified.activation is activation
    assert verified.pin == PIN


async def test_missing_verifier_refused() -> None:
    assert await _refused(sign(_record()), verifier=None) == ("verifier_missing",)


async def test_test_verifier_refused_in_production() -> None:
    reasons = await _refused(sign(_record()), verifier=TestSignatureVerifier())
    assert reasons == ("verifier_not_production_grade",)


async def test_untrusted_key_named_in_payload_is_refused() -> None:
    """Naming a key in the record never makes it trusted."""
    record = _record(key_id="attacker-key")
    assert await _refused(sign(record)) == ("untrusted_key_or_algorithm",)


async def test_valid_signature_from_untrusted_key_is_refused() -> None:
    other = TestSignatureVerifier(
        {"other-key": (b"\x01" * 32, SignatureAlgorithm.ED25519)}, production_grade=True
    )
    signed = sign(_record(key_id="other-key"), secret=b"\x01" * 32)
    # The signature is valid for "other-key", but PROD_VERIFIER does not trust that key.
    assert await verify_activation(signed, other, _config(), NOW)
    assert await _refused(signed) == ("untrusted_key_or_algorithm",)


async def test_algorithm_must_be_the_one_configured_for_the_key() -> None:
    signed = sign(_record(), algorithm=SignatureAlgorithm.ECDSA_P256_SHA256)
    assert await _refused(signed) == ("untrusted_key_or_algorithm",)


async def test_tampered_record_signature_invalid() -> None:
    signed = sign(_record())
    tampered = signed.model_copy(update={"record": _record(approved_by_ref="someone-else")})
    assert await _refused(tampered) == ("invalid_signature",)


async def test_wrong_secret_signature_invalid() -> None:
    assert await _refused(sign(_record(), secret=b"\x02" * 32)) == ("invalid_signature",)


async def test_verifier_error_fails_closed() -> None:
    erroring = TestSignatureVerifier(production_grade=True, raise_on_verify=True)
    assert await _refused(sign(_record()), verifier=erroring) == ("invalid_signature",)


async def test_malformed_signature_refused() -> None:
    signed = sign(_record()).model_copy(update={"signature_b64": "abc"})
    assert await _refused(signed) == ("invalid_record",)


@pytest.mark.parametrize(
    ("override", "reason"),
    [
        ({"tenant_id": "tenant-z"}, "identity_mismatch"),
        ({"agent_id": "agent-z"}, "identity_mismatch"),
        ({"version": 4}, "identity_mismatch"),
        ({"definition_hash": "sha256:" + "0" * 64}, "definition_hash_mismatch"),
        ({"environment": RuntimeEnvironment.DEVELOPMENT}, "environment_mismatch"),
        ({"approved_at": NOW + timedelta(hours=1)}, "not_yet_valid"),
        ({"not_after": NOW}, "expired"),
        ({"not_after": NOW - timedelta(seconds=1)}, "expired"),
    ],
)
async def test_signed_but_mismatching_record_refused(override: dict[str, Any], reason: str) -> None:
    assert reason in await _refused(sign(_record(**override)))


async def test_environment_from_env_var_cannot_reuse_production_approval() -> None:
    """P3-F5: a development runtime cannot start with a production approval."""
    config = _config(RuntimeEnvironment.DEVELOPMENT)
    verifier = TestSignatureVerifier()
    reasons = await _refused(sign(_record()), verifier=verifier, config=config)
    assert reasons == ("environment_mismatch",)


async def test_small_clock_skew_tolerated() -> None:
    assert await verify_activation(
        sign(_record(approved_at=NOW + timedelta(minutes=4))), PROD_VERIFIER, _config(), NOW
    )


async def test_signed_hash_must_match_the_artifact() -> None:
    """Defence in depth: the loaded artifact is verified against the SIGNED pin."""
    activation = await verify_activation(sign(_record()), PROD_VERIFIER, _config(), NOW)
    source = InMemoryDefinitionSource()
    source.put(make_artifact(version=3, name="Different Agent"))
    with pytest.raises(DefinitionIntegrityError):
        await load_active_definition(source, activation)


def test_canonical_payload_is_stable_and_order_independent() -> None:
    record = _record()
    again = ActivationRecord.model_validate(dict(reversed(record.model_dump().items())))
    assert canonical_activation_payload(record) == canonical_activation_payload(again)
    assert b" " not in canonical_activation_payload(record)


async def test_verified_activation_cannot_be_forged_or_copied() -> None:
    with pytest.raises(TypeError):
        VerifiedActivation(object(), _record())
    activation = await verify_activation(sign(_record()), PROD_VERIFIER, _config(), NOW)
    with pytest.raises(AttributeError):
        activation._record = _record()  # type: ignore[misc]
    for attempt in (pickle.dumps, copy.copy, copy.deepcopy):
        with pytest.raises(TypeError):
            attempt(activation)


def test_errors_carry_codes_not_values() -> None:
    error = ActivationVerificationError(["identity_mismatch"])
    assert "customer-approval-77" not in str(error)
    assert error.reasons == ("identity_mismatch",)
