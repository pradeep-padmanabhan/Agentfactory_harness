"""Customer KMS ECDSA P-256 signing (emulated KMS) and local verification."""

import base64

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from panasa_runtime_core.config import SignatureAlgorithm, canonical_activation_payload

from panasa_providers_aws.kms_signing import ActivationSigningError, export_trust_anchor
from tests.conftest import KEY_1, ActivationWorld, record_for


async def test_kms_signature_is_der_ecdsa_p256_and_verifies_locally(world: ActivationWorld) -> None:
    record = record_for()
    signed = await world.signer().sign(record)
    assert signed.algorithm is SignatureAlgorithm.ECDSA_P256_SHA256
    signature = base64.b64decode(signed.signature_b64)
    assert signature[0] == 0x30  # DER SEQUENCE, the encoding the runtime accepts
    anchor = next(a for a in world.anchors if a["key_id"] == KEY_1)
    public_key = load_pem_public_key(anchor["public_key_pem"].encode())
    assert isinstance(public_key, ec.EllipticCurvePublicKey)
    public_key.verify(signature, canonical_activation_payload(record), ec.ECDSA(hashes.SHA256()))
    verifier = world.verifier()
    assert await verifier.verify(
        record.key_id, signed.algorithm, canonical_activation_payload(record), signature
    )


async def test_runtime_verification_never_calls_kms(world: ActivationWorld) -> None:
    signed = await world.signer().sign(record_for())
    verifier = world.verifier()  # built from the anchor document alone

    class NoKms:
        def __getattr__(self, name: str) -> object:
            raise AssertionError("the runtime must not call KMS")

    world.kms = NoKms()  # type: ignore[assignment]
    assert await verifier.verify(
        signed.record.key_id,
        signed.algorithm,
        canonical_activation_payload(signed.record),
        base64.b64decode(signed.signature_b64),
    )


async def test_unknown_key_id_is_refused_never_a_fallback(world: ActivationWorld) -> None:
    with pytest.raises(ActivationSigningError, match="unknown_key_id"):
        await world.signer().sign(record_for(key_id="not-configured"))


async def test_non_p256_kms_keys_cannot_become_anchors(world: ActivationWorld) -> None:
    rsa = world.create_key("rsa-key", spec="RSA_2048")
    with pytest.raises(ActivationSigningError, match="not_an_ecdsa_p256"):
        await export_trust_anchor(world.kms, rsa, "rsa-key")


async def test_kms_failures_are_reason_codes_only(world: ActivationWorld) -> None:
    signer = world.signer()
    signer._keys[KEY_1] = (
        "arn:aws:kms:eu-west-2:123456789012:key/00000000-0000-0000-0000-000000000000"
    )
    with pytest.raises(ActivationSigningError) as info:
        await signer.sign(record_for())
    assert "customer-approval-1" not in str(info.value)
