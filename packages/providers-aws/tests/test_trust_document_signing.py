"""K2-D1: the customer trust-signing role signs operator-assertion trust documents
(``KmsBoundSigner.sign_trust_document``); the bootstrap verification file comes from the same
keys (``trust_root_document``). The Decision Authority's verifier
(``decision-authority/trust_signed.py``) checks a frozen envelope produced by this signer
(``tests/fixtures/k2_signed_envelope.json`` there)."""

import base64
import json
from datetime import timedelta
from typing import Any

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from panasa_runtime_core.registry.descriptors import RuntimeEnvironment

from panasa_providers_aws.kms_bound_signing import (
    TRUST_ENVELOPE_FORMAT,
    TRUST_SIGNED_DOMAIN,
    SigningRefusedError,
)
from tests.test_kms_bound_signing import NOW, PROD, TENANT, World, Z

ISSUER = "panasa-factory:tenant-a-production"


@pytest.fixture
def world(tmp_path: Any) -> World:
    return World(tmp_path)


def trust_document(version: int = 1, **overrides: Any) -> dict[str, Any]:
    pem = (
        ed25519.Ed25519PrivateKey.generate()
        .public_key()
        .public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
        .decode()
    )
    document: dict[str, Any] = {
        "format": "panasa.operator-assertion-trust.v2",
        "issuer": ISSUER,
        "version": version,
        "not_after": Z(NOW + timedelta(days=7)),
        "keys": {
            "oa-a": {
                "alg": "EdDSA",
                "public_key_pem": pem,
                "not_before": Z(NOW - timedelta(days=1)),
                "not_after": Z(NOW + timedelta(days=60)),
            }
        },
    }
    document.update(overrides)
    return document


def sign(world: World, document: dict[str, Any], **kwargs: Any) -> str:
    params: dict[str, Any] = {"key_id": "td-a", "tenant_id": TENANT, "environment": PROD}
    params.update(kwargs)
    return world.signer().sign_trust_document(document, **params)


def test_constants_match_the_decision_authority_verifier() -> None:
    """Pinned in decision-authority ``test_trust_signed.py`` too."""
    assert TRUST_ENVELOPE_FORMAT == "panasa.operator-assertion-trust.signed.v1"
    assert TRUST_SIGNED_DOMAIN == b"panasa.operator-assertion-trust.signed.v1\n"


def test_the_envelope_is_der_ecdsa_over_the_domain_separated_bound_payload(
    world: World,
) -> None:
    document = trust_document()
    envelope = json.loads(sign(world, document))
    assert set(envelope) == {"format", "key_id", "algorithm", "payload_b64", "signature_b64"}
    assert envelope["format"] == TRUST_ENVELOPE_FORMAT
    assert envelope["algorithm"] == "ECDSA_P256_SHA256"
    payload = base64.b64decode(envelope["payload_b64"])
    assert payload.startswith(TRUST_SIGNED_DOMAIN)
    body = json.loads(payload[len(TRUST_SIGNED_DOMAIN) :])
    assert body == {"environment": "production", "tenant_id": TENANT, "trust": document}
    signature = base64.b64decode(envelope["signature_b64"])
    assert signature[0] == 0x30
    world.public(world.signer(), "td-a").verify(signature, payload, ec.ECDSA(hashes.SHA256()))


def test_versions_never_go_back_or_conflict(world: World) -> None:
    first = trust_document(2)
    sign(world, first)
    sign(world, first)  # the same document again: idempotent
    with pytest.raises(SigningRefusedError, match="sequence_conflict"):
        sign(world, trust_document(2))  # other content, same version
    with pytest.raises(SigningRefusedError, match="sequence_rollback"):
        sign(world, trust_document(1))
    sign(world, trust_document(3))


@pytest.mark.parametrize(
    ("kwargs", "reason"),
    [
        ({"tenant_id": "tenant-other"}, "tenant_mismatch"),
        ({"environment": RuntimeEnvironment.TEST}, "environment_mismatch"),
        ({"key_id": "oa-a"}, "key_purpose_mismatch"),
        ({"key_id": "chk-a"}, "key_purpose_mismatch"),
        ({"key_id": "unknown"}, "unknown_key_id"),
    ],
)
def test_only_the_bound_trust_key_signs_for_its_own_scope(
    world: World, kwargs: dict[str, Any], reason: str
) -> None:
    with pytest.raises(SigningRefusedError, match=reason):
        sign(world, trust_document(), **kwargs)
    assert world.kms.sign_calls == 0


@pytest.mark.parametrize(
    ("overrides", "reason"),
    [
        ({"format": "panasa.operator-assertion-trust.v1"}, "trust_document_invalid"),
        ({"extra": 1}, "trust_document_invalid"),
        ({"version": 0}, "invalid_version"),
        ({"not_after": Z(NOW - timedelta(seconds=1))}, "trust_document_expired"),
        ({"keys": {}}, "trust_document_keys_invalid"),
        ({"keys": {"k": {"alg": "ES256"}}}, "trust_document_keys_invalid"),
        (
            {"keys": {"k": {"alg": "EdDSA", "public_key_pem": "-----BEGIN PRIVATE KEY-----"}}},
            "trust_document_keys_invalid",
        ),
    ],
)
def test_invalid_trust_documents_are_never_signed(
    world: World, overrides: dict[str, Any], reason: str
) -> None:
    with pytest.raises(SigningRefusedError, match=reason):
        sign(world, trust_document(**overrides))
    assert world.kms.sign_calls == 0


def test_the_bootstrap_file_holds_only_the_trust_keys_of_one_scope(world: World) -> None:
    root = json.loads(world.signer().trust_root_document(TENANT, PROD))
    assert root["format"] == "panasa.trust-root.v1"
    assert (root["tenant_id"], root["environment"]) == (TENANT, "production")
    assert [k["key_id"] for k in root["keys"]] == ["td-a"]
    assert root["keys"][0]["algorithm"] == "ECDSA_P256_SHA256"
    assert "PRIVATE" not in json.dumps(root)
    with pytest.raises(SigningRefusedError, match="no_trust_document_keys"):
        world.signer().trust_root_document("tenant-other", PROD)
