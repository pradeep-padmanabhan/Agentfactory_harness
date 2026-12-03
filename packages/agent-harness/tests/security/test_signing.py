"""I-3: customer-anchored asymmetric signature verification; no private keys in the runtime."""

import ast
import copy
import json
import pickle
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from panasa_runtime_core.config import (
    ActivationVerificationError,
    DefinitionPin,
    RuntimeConfig,
    SignatureAlgorithm,
    verify_activation,
)
from panasa_runtime_core.registry import RuntimeEnvironment
from panasa_runtime_core.testing.builders import NOW

import agent_harness
from agent_harness.errors import TrustAnchorError
from agent_harness.signing import AsymmetricSignatureVerifier, TrustAnchor, load_trust_anchors
from tests.helpers import EC_KEY_ID, ED_KEY_ID, Signer, make_artifact, record_for

ED, EC = SignatureAlgorithm.ED25519, SignatureAlgorithm.ECDSA_P256_SHA256
ARTIFACT = make_artifact()
CONFIG = RuntimeConfig(
    pin=DefinitionPin(
        tenant_id=ARTIFACT.tenant_id,
        agent_id=ARTIFACT.agent_id,
        version=ARTIFACT.version,
        definition_hash=ARTIFACT.definition_hash,
    ),
    environment=RuntimeEnvironment.PRODUCTION,
)
SIGNER = Signer()


def _pem(key: Any) -> bytes:
    return key.public_bytes(  # type: ignore[no-any-return]
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )


@pytest.mark.parametrize(("algorithm", "key_id"), [(ED, ED_KEY_ID), (EC, EC_KEY_ID)])
async def test_valid_signatures_verify_through_core(
    algorithm: SignatureAlgorithm, key_id: str
) -> None:
    signed = SIGNER.sign(record_for(ARTIFACT, key_id=key_id), algorithm)
    activation = await verify_activation(signed, SIGNER.verifier(), CONFIG, NOW)
    assert activation.record.definition_hash == ARTIFACT.definition_hash


@pytest.mark.parametrize(("algorithm", "key_id"), [(ED, ED_KEY_ID), (EC, EC_KEY_ID)])
async def test_tampering_and_wrong_keys_refused(algorithm: SignatureAlgorithm, key_id: str) -> None:
    verifier = SIGNER.verifier()
    signed = SIGNER.sign(record_for(ARTIFACT, key_id=key_id), algorithm)
    tampered = signed.model_copy(
        update={"record": signed.record.model_copy(update={"approved_by_ref": "attacker"})}
    )
    other_customer = Signer().sign(record_for(ARTIFACT, key_id=key_id), algorithm)
    for bad in (tampered, other_customer):
        with pytest.raises(ActivationVerificationError) as info:
            await verify_activation(bad, verifier, CONFIG, NOW)
        assert info.value.reasons == ("invalid_signature",)


async def test_algorithm_is_bound_to_the_anchor() -> None:
    verifier = SIGNER.verifier()
    assert verifier.trusts(ED_KEY_ID, ED) and not verifier.trusts(ED_KEY_ID, EC)
    assert not verifier.trusts("unknown", ED)
    signed = SIGNER.sign(record_for(ARTIFACT, key_id=ED_KEY_ID), EC)  # EC signature, ED anchor
    with pytest.raises(ActivationVerificationError) as info:
        await verify_activation(signed, verifier, CONFIG, NOW)
    assert info.value.reasons == ("untrusted_key_or_algorithm",)
    assert await verifier.verify(ED_KEY_ID, EC, b"x", b"y") is False


@pytest.mark.parametrize(
    ("algorithm", "pem", "reason"),
    [
        (ED, SIGNER.private_pem(), "private_key_not_allowed"),
        (ED, b"not a pem", "not_a_public_key_pem"),
        (
            ED,
            _pem(ec.generate_private_key(ec.SECP256R1()).public_key()),
            "key_type_does_not_match_algorithm",
        ),
        (EC, SIGNER.public_pem(ED), "key_type_does_not_match_algorithm"),
        (
            EC,
            _pem(ec.generate_private_key(ec.SECP384R1()).public_key()),
            "key_type_does_not_match_algorithm",
        ),
        (
            EC,
            _pem(rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()),
            "key_type_does_not_match_algorithm",
        ),
        (
            ED,
            b"-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n",
            "unparsable_public_key",
        ),
    ],
    # Explicit ids: the default ids would embed the PEMs, including a generated private key
    # (B1-B4 remediation, AR-20261203-RELEASE-SECURITY-02).
    ids=[
        "ed25519-private-key",
        "ed25519-not-pem",
        "ed25519-given-p256",
        "p256-given-ed25519",
        "p256-given-p384",
        "p256-given-rsa",
        "ed25519-unparsable",
    ],
)
def test_unusable_trust_anchors_refused(
    algorithm: SignatureAlgorithm, pem: bytes, reason: str
) -> None:
    with pytest.raises(TrustAnchorError) as info:
        TrustAnchor("k", algorithm, pem)
    assert info.value.reason == reason


def test_verifier_set_rules() -> None:
    anchor = TrustAnchor(ED_KEY_ID, ED, SIGNER.public_pem(ED))
    with pytest.raises(TrustAnchorError, match="no_trust_anchors"):
        AsymmetricSignatureVerifier([])
    with pytest.raises(TrustAnchorError, match="duplicate_key_id"):
        AsymmetricSignatureVerifier([anchor, anchor])
    verifier = AsymmetricSignatureVerifier([anchor])
    assert verifier.is_production_grade
    for operation in (pickle.dumps, copy.copy, copy.deepcopy):
        with pytest.raises(TypeError):
            operation(verifier)
    assert "BEGIN" not in repr(verifier) and "BEGIN" not in repr(anchor)


def test_trust_anchor_document() -> None:
    doc = {
        "anchors": [
            {
                "key_id": ED_KEY_ID,
                "algorithm": "ED25519",
                "public_key_pem": SIGNER.public_pem(ED).decode(),
            },
            {
                "key_id": EC_KEY_ID,
                "algorithm": "ECDSA_P256_SHA256",
                "public_key_pem": SIGNER.public_pem(EC).decode(),
            },
        ]
    }
    verifier = load_trust_anchors(json.dumps(doc).encode())
    assert verifier.trusts(ED_KEY_ID, ED) and verifier.trusts(EC_KEY_ID, EC)
    bad_documents: list[Any] = [
        b"not json",
        b"[]",
        json.dumps({"anchors": [], "extra": 1}).encode(),
        json.dumps(
            {"anchors": [{"key_id": "k", "algorithm": "RSA", "public_key_pem": "x"}]}
        ).encode(),
        json.dumps({"anchors": [{"key_id": "k", "algorithm": "ED25519"}]}).encode(),
        json.dumps(
            {
                "anchors": [
                    {
                        "key_id": "k",
                        "algorithm": "ED25519",
                        "public_key_pem": SIGNER.private_pem().decode(),
                    }
                ]
            }
        ).encode(),
    ]
    for bad in bad_documents:
        with pytest.raises(TrustAnchorError):
            load_trust_anchors(bad)


def test_harness_source_never_handles_private_keys() -> None:
    """Security requirement 4: the runtime never needs, loads, generates or uses a private
    signing key."""
    banned_names = {
        "load_pem_private_key",
        "load_der_private_key",
        "generate_private_key",
        "Ed25519PrivateKey",
        "EllipticCurvePrivateKey",
        "RSAPrivateKey",
        "sign",
    }
    offenders = []
    for path in Path(agent_harness.__file__).parent.rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            name = (
                node.attr
                if isinstance(node, ast.Attribute)
                else node.id
                if isinstance(node, ast.Name)
                else None
            )
            if name in banned_names:
                offenders.append(f"{path.name}:{name}")
            if isinstance(node, ast.alias) and node.name in banned_names:
                offenders.append(f"{path.name}:{node.name}")
    # draft.11 (delegation slice): the ONLY permitted ``sign`` is the call into the
    # customer's ``DelegationSigner`` (KMS/HSM in production) inside ``sign_assertion``.
    # The Harness still never holds, loads or generates a private key (names above).
    assert offenders == ["delegation_signing.py:sign"]


# --- C4A-4: ECDSA P-256 signatures are DER-encoded (KMS/HSM/OpenSSL compatible) -------------


def _ec_parts() -> tuple[bytes, int, int]:
    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

    payload = b"canonical activation payload"
    der = SIGNER.ec.sign(payload, ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der)
    return der, r, s


async def test_ecdsa_der_from_any_signer_verifies() -> None:
    """A signer that returns (r, s) integers (e.g. an HSM API) is compatible once encoded
    as DER, exactly as AWS KMS and OpenSSL return it."""
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

    payload = b"canonical activation payload"
    der, r, s = _ec_parts()
    verifier = SIGNER.verifier()
    assert await verifier.verify(EC_KEY_ID, EC, payload, der)
    assert await verifier.verify(EC_KEY_ID, EC, payload, encode_dss_signature(r, s))


async def test_ecdsa_raw_and_malformed_encodings_refused() -> None:
    payload = b"canonical activation payload"
    der, r, s = _ec_parts()
    raw = r.to_bytes(32, "big") + s.to_bytes(32, "big")  # IEEE P1363 / JOSE form
    verifier = SIGNER.verifier()
    for bad in (raw, der + b"\x00", der[:-1], b"", b"\x30\x00"):
        assert await verifier.verify(EC_KEY_ID, EC, payload, bad) is False


async def test_ed25519_signatures_are_raw_64_bytes() -> None:
    payload = b"canonical activation payload"
    signature = SIGNER.ed.sign(payload)
    verifier = SIGNER.verifier()
    assert len(signature) == 64
    assert await verifier.verify(ED_KEY_ID, ED, payload, signature)
    assert await verifier.verify(ED_KEY_ID, ED, payload, signature + b"\x00") is False
