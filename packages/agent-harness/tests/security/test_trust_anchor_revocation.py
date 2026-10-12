"""Phase 4A.5-1: compromised customer signing keys (``revoked_key_ids``) are never trusted."""

import json

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from panasa_runtime_core.config import SignatureAlgorithm

from agent_harness.errors import TrustAnchorError
from agent_harness.signing import load_trust_anchors

ALG = SignatureAlgorithm.ECDSA_P256_SHA256


def _key() -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(ec.SECP256R1())


def _anchor(key_id: str, key: ec.EllipticCurvePrivateKey) -> dict[str, str]:
    pem = key.public_key().public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    return {"key_id": key_id, "algorithm": ALG.value, "public_key_pem": pem.decode()}


async def test_revoked_key_is_refused_even_while_listed() -> None:
    old, new = _key(), _key()
    verifier = load_trust_anchors(
        json.dumps(
            {"anchors": [_anchor("old", old), _anchor("new", new)], "revoked_key_ids": ["old"]}
        ).encode()
    )
    payload = b"activation"
    assert not verifier.trusts("old", ALG)
    assert not await verifier.verify(
        "old", ALG, payload, old.sign(payload, ec.ECDSA(hashes.SHA256()))
    )
    assert await verifier.verify("new", ALG, payload, new.sign(payload, ec.ECDSA(hashes.SHA256())))
    assert verifier.revoked_key_ids == frozenset({"old"})
    assert verifier.key_algorithms() == {"new": ALG}
    assert "old" in repr(verifier) and "-----BEGIN" not in repr(verifier)


@pytest.mark.parametrize(
    "document",
    [
        {"anchors": [], "revoked_key_ids": []},
        {"anchors": "x"},
        {"revoked_key_ids": []},
        {"anchors": [], "revoked_key_ids": "old"},
        {"anchors": [], "unexpected": 1},
    ],
)
def test_malformed_documents_are_refused(document: dict[str, object]) -> None:
    with pytest.raises(TrustAnchorError):
        load_trust_anchors(json.dumps(document).encode())


def test_revoking_every_anchor_leaves_nothing_trusted() -> None:
    with pytest.raises(TrustAnchorError, match="no_trust_anchors"):
        load_trust_anchors(
            json.dumps({"anchors": [_anchor("a", _key())], "revoked_key_ids": ["a"]}).encode()
        )


def test_blank_revoked_key_ids_are_refused() -> None:
    with pytest.raises(TrustAnchorError, match="invalid_revoked_key_id"):
        load_trust_anchors(
            json.dumps({"anchors": [_anchor("a", _key())], "revoked_key_ids": [""]}).encode()
        )
