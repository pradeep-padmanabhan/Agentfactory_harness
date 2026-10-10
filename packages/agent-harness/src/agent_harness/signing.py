"""Customer-anchored asymmetric verification of activation records (I-3, DT-24 runtime side).

Trust comes ONLY from the customer's configured trust anchors: public keys in
SubjectPublicKeyInfo PEM, each bound to exactly one algorithm. The runtime holds no private
key: a PEM containing a private key is refused, and nothing here can sign.

Signature encodings (as produced by customer KMS/HSM signers):
- ``ED25519``: raw 64-byte RFC 8032 signature.
- ``ECDSA_P256_SHA256``: DER-encoded ``ECDSA-Sig-Value`` over SHA-256 (P-256 curve only).
"""

import json
from collections.abc import Iterable, Mapping
from typing import Any, Final, NoReturn

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from panasa_runtime_core.config import SignatureAlgorithm

from agent_harness.errors import TrustAnchorError

MAX_ANCHORS: Final = 64
_PUBLIC_PEM_HEADER: Final = b"-----BEGIN PUBLIC KEY-----"

PublicKey = ed25519.Ed25519PublicKey | ec.EllipticCurvePublicKey


class _Immutable:
    __slots__ = ()

    def __setattr__(self, name: str, value: Any) -> NoReturn:
        raise AttributeError(f"{type(self).__name__} is immutable")

    def __reduce__(self) -> NoReturn:
        raise TypeError(f"{type(self).__name__} cannot be pickled")

    def __copy__(self) -> NoReturn:
        raise TypeError(f"{type(self).__name__} cannot be copied")

    def __deepcopy__(self, memo: dict[int, Any]) -> NoReturn:
        raise TypeError(f"{type(self).__name__} cannot be copied")


class TrustAnchor(_Immutable):
    """One customer public key, allowed for exactly one algorithm."""

    __slots__ = ("_algorithm", "_key_id", "_public_key")
    _key_id: str
    _algorithm: SignatureAlgorithm
    _public_key: PublicKey

    def __init__(self, key_id: str, algorithm: SignatureAlgorithm, public_key_pem: bytes) -> None:
        if not key_id or len(key_id) > 128:
            raise TrustAnchorError("invalid_key_id")
        if not isinstance(algorithm, SignatureAlgorithm):
            raise TrustAnchorError("unknown_algorithm")
        if b"PRIVATE KEY" in public_key_pem:
            raise TrustAnchorError("private_key_not_allowed")
        if not public_key_pem.lstrip().startswith(_PUBLIC_PEM_HEADER):
            raise TrustAnchorError("not_a_public_key_pem")
        try:
            key = load_pem_public_key(public_key_pem)
        except (ValueError, TypeError):
            raise TrustAnchorError("unparsable_public_key") from None
        if algorithm is SignatureAlgorithm.ED25519:
            if not isinstance(key, ed25519.Ed25519PublicKey):
                raise TrustAnchorError("key_type_does_not_match_algorithm")
        elif not (
            isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP256R1)
        ):
            raise TrustAnchorError("key_type_does_not_match_algorithm")
        object.__setattr__(self, "_key_id", key_id)
        object.__setattr__(self, "_algorithm", algorithm)
        object.__setattr__(self, "_public_key", key)

    @property
    def key_id(self) -> str:
        return self._key_id

    @property
    def algorithm(self) -> SignatureAlgorithm:
        return self._algorithm

    def verify(self, payload: bytes, signature: bytes) -> bool:
        try:
            if isinstance(self._public_key, ed25519.Ed25519PublicKey):
                self._public_key.verify(signature, payload)
            else:
                self._public_key.verify(signature, payload, ec.ECDSA(hashes.SHA256()))
        except (InvalidSignature, ValueError):
            return False
        return True

    def __repr__(self) -> str:
        return f"TrustAnchor(key_id={self._key_id!r}, algorithm={self._algorithm.value})"


class AsymmetricSignatureVerifier(_Immutable):
    """Production-grade ``SignatureVerifier`` over customer trust anchors."""

    __slots__ = ("_anchors",)
    _anchors: Mapping[str, TrustAnchor]

    def __init__(self, anchors: Iterable[TrustAnchor]) -> None:
        by_id: dict[str, TrustAnchor] = {}
        for anchor in anchors:
            if not isinstance(anchor, TrustAnchor):
                raise TrustAnchorError("not_a_trust_anchor")
            if anchor.key_id in by_id:
                raise TrustAnchorError("duplicate_key_id")
            by_id[anchor.key_id] = anchor
        if not by_id:
            raise TrustAnchorError("no_trust_anchors")
        if len(by_id) > MAX_ANCHORS:
            raise TrustAnchorError("too_many_trust_anchors")
        object.__setattr__(self, "_anchors", dict(by_id))

    @property
    def is_production_grade(self) -> bool:
        return True

    def trusts(self, key_id: str, algorithm: SignatureAlgorithm) -> bool:
        anchor = self._anchors.get(key_id)
        return anchor is not None and anchor.algorithm is algorithm

    async def verify(
        self, key_id: str, algorithm: SignatureAlgorithm, payload: bytes, signature: bytes
    ) -> bool:
        anchor = self._anchors.get(key_id)
        if anchor is None or anchor.algorithm is not algorithm:
            return False
        return anchor.verify(payload, signature)

    def __repr__(self) -> str:
        return f"AsymmetricSignatureVerifier(key_ids={sorted(self._anchors)!r})"


def load_trust_anchors(document: bytes) -> AsymmetricSignatureVerifier:
    """Build the verifier from the customer's trust-anchor document (JSON)::

        {"anchors": [{"key_id": "...", "algorithm": "ED25519", "public_key_pem": "..."}]}

    Unknown fields, private keys, duplicate ids and algorithm/key mismatches are refused.
    """
    try:
        data = json.loads(document)
    except (ValueError, UnicodeDecodeError):
        raise TrustAnchorError("invalid_document") from None
    if (
        not isinstance(data, dict)
        or set(data) != {"anchors"}
        or not isinstance(data["anchors"], list)
    ):
        raise TrustAnchorError("invalid_document")
    anchors: list[TrustAnchor] = []
    for entry in data["anchors"]:
        if not isinstance(entry, dict) or set(entry) != {"key_id", "algorithm", "public_key_pem"}:
            raise TrustAnchorError("invalid_anchor_entry")
        try:
            algorithm = SignatureAlgorithm(entry["algorithm"])
        except ValueError:
            raise TrustAnchorError("unknown_algorithm") from None
        key_id, pem = entry["key_id"], entry["public_key_pem"]
        if not isinstance(key_id, str) or not isinstance(pem, str):
            raise TrustAnchorError("invalid_anchor_entry")
        try:
            pem_bytes = pem.encode("ascii")
        except UnicodeEncodeError:
            raise TrustAnchorError("not_a_public_key_pem") from None
        anchors.append(TrustAnchor(key_id, algorithm, pem_bytes))
    return AsymmetricSignatureVerifier(anchors)
