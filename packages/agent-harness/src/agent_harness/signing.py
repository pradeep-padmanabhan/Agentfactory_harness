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
from datetime import datetime, timedelta
from typing import TYPE_CHECKING, Any, Final, NoReturn

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from panasa_runtime_core.config import SignatureAlgorithm

from agent_harness.errors import TrustAnchorError

if TYPE_CHECKING:
    from agent_harness.trust_revocation import RevocationGuard

MAX_ANCHORS: Final = 64
USAGE_ACTIVATION: Final = "activation"
USAGE_REVOCATION: Final = "revocation"
USAGES: Final = frozenset({USAGE_ACTIVATION, USAGE_REVOCATION})
"""D16F F7.1 (F71-D2): what a customer key may sign. A legacy anchor without ``usage`` may sign
both (COMBINED); the shared tenant runtime refuses combined anchors in AWS signed mode."""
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
    """One customer public key, allowed for exactly one algorithm.

    F7.1 (F71-D2): ``usage`` restricts what the key may sign (``activation`` records,
    ``revocation`` ledger entries, or both for a legacy anchor). ``retired_at`` marks a rotated
    key: it no longer signs anything new, but a REVOCATION key still verifies ledger entries
    issued at or before its retirement (historical verification across rotation)."""

    __slots__ = ("_algorithm", "_key_id", "_public_key", "_retired_at", "_usage")
    _key_id: str
    _algorithm: SignatureAlgorithm
    _public_key: PublicKey
    _usage: frozenset[str]
    _retired_at: datetime | None

    def __init__(
        self,
        key_id: str,
        algorithm: SignatureAlgorithm,
        public_key_pem: bytes,
        usage: Iterable[str] = USAGES,
        retired_at: datetime | None = None,
    ) -> None:
        usage_set = frozenset(usage)
        if not usage_set or not usage_set <= USAGES:
            raise TrustAnchorError("invalid_usage")
        if retired_at is not None and (
            retired_at.tzinfo is None or retired_at.utcoffset() != timedelta(0)
        ):
            raise TrustAnchorError("invalid_retired_at")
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
        object.__setattr__(self, "_usage", usage_set)
        object.__setattr__(self, "_retired_at", retired_at)

    @property
    def key_id(self) -> str:
        return self._key_id

    @property
    def usage(self) -> frozenset[str]:
        return self._usage

    @property
    def retired_at(self) -> datetime | None:
        return self._retired_at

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

    __slots__ = ("_anchors", "_revocations", "_revoked")
    _anchors: Mapping[str, TrustAnchor]
    _revoked: frozenset[str]
    _revocations: "RevocationGuard | None"

    def __init__(self, anchors: Iterable[TrustAnchor], revoked_key_ids: Iterable[str] = ()) -> None:
        """``revoked_key_ids`` (Phase 4A.5-1): compromised or retired customer keys. They are
        never trusted, even if still listed as anchors (revocation wins)."""
        revoked = frozenset(revoked_key_ids)
        if not all(isinstance(key_id, str) and key_id for key_id in revoked):
            raise TrustAnchorError("invalid_revoked_key_id")
        by_id: dict[str, TrustAnchor] = {}
        for anchor in anchors:
            if not isinstance(anchor, TrustAnchor):
                raise TrustAnchorError("not_a_trust_anchor")
            if anchor.key_id in by_id:
                raise TrustAnchorError("duplicate_key_id")
            by_id[anchor.key_id] = anchor
        by_id = {key_id: a for key_id, a in by_id.items() if key_id not in revoked}
        if not by_id:
            raise TrustAnchorError("no_trust_anchors")
        if len(by_id) > MAX_ANCHORS:
            raise TrustAnchorError("too_many_trust_anchors")
        object.__setattr__(self, "_anchors", dict(by_id))
        object.__setattr__(self, "_revoked", revoked)
        object.__setattr__(self, "_revocations", None)

    def bind_revocations(self, guard: "RevocationGuard") -> "AsymmetricSignatureVerifier":
        """D16F F7-D3: a verifier over the SAME anchors that also consults ``guard`` (runtime
        revocations, one-way). The guard can only REMOVE trust: a key it revokes, or every key
        while its revocation information is stale, is no longer trusted. Nothing here adds an
        anchor or an algorithm. Binding twice is refused."""
        if self._revocations is not None:
            raise TrustAnchorError("revocations_already_bound")
        bound = object.__new__(AsymmetricSignatureVerifier)
        object.__setattr__(bound, "_anchors", self._anchors)
        object.__setattr__(bound, "_revoked", self._revoked)
        object.__setattr__(bound, "_revocations", guard)
        return bound

    def revocation_denial(self, key_id: str) -> str | None:
        """Why ``key_id`` is not trusted because of revocation (``None``: not revoked).
        ``trust_key_revoked`` (anchor document or runtime revocation) or
        ``trust_revocation_stale`` (runtime revocation information missing or too old)."""
        if key_id in self._revoked:
            return "trust_key_revoked"
        guard = self._revocations
        if guard is None:
            return None
        return guard.denial(key_id)

    def activation_revocation_denial(self, activation_id: str) -> str | None:
        """F7.1 (F71-D4): ``trust_activation_revoked`` when the content-addressed activation id
        is revoked in the revocation ledger (whatever the activation table says)."""
        guard = self._revocations
        if guard is None:
            return None
        return guard.activation_denial(activation_id)

    def trusts_for_revocation_documents(
        self,
        key_id: str,
        algorithm: SignatureAlgorithm,
        issued_at: datetime | None = None,
        revoked: frozenset[str] = frozenset(),
    ) -> bool:
        """Trust for SIGNING REVOCATION LEDGER ENTRIES: an anchor with ``revocation`` usage, not
        revoked (statically, at run time, or by ``revoked``: keys revoked earlier in the ledger
        being verified), NOT blocked by staleness (otherwise a stale host could never become
        fresh again). A retired key verifies only entries issued at or before its retirement."""
        anchor = self._anchors.get(key_id)
        if anchor is None or anchor.algorithm is not algorithm:
            return False
        if USAGE_REVOCATION not in anchor.usage or key_id in revoked:
            return False
        if anchor.retired_at is not None and (issued_at is None or issued_at > anchor.retired_at):
            return False
        guard = self._revocations
        return guard is None or not guard.is_revoked(key_id)

    async def verify_revocation_document(
        self,
        key_id: str,
        algorithm: SignatureAlgorithm,
        payload: bytes,
        signature: bytes,
        issued_at: datetime | None = None,
        revoked: frozenset[str] = frozenset(),
    ) -> bool:
        if not self.trusts_for_revocation_documents(key_id, algorithm, issued_at, revoked):
            return False
        return self._anchors[key_id].verify(payload, signature)

    def anchor_algorithms(self) -> dict[str, SignatureAlgorithm]:
        """EVERY anchor (any usage, retired included) and its algorithm: for algorithm policy
        checks such as ECDSA P-256 only in production."""
        return {key_id: anchor.algorithm for key_id, anchor in self._anchors.items()}

    def usage_summary(self) -> dict[str, list[str]]:
        """Key ids by role (identifiers only): ``activation``, ``revocation``, ``combined``."""
        out: dict[str, list[str]] = {"activation": [], "revocation": [], "combined": []}
        for key_id, anchor in sorted(self._anchors.items()):
            if anchor.usage == USAGES:
                out["combined"].append(key_id)
            elif USAGE_ACTIVATION in anchor.usage:
                out["activation"].append(key_id)
            else:
                out["revocation"].append(key_id)
        return out

    @property
    def revoked_key_ids(self) -> frozenset[str]:
        return self._revoked

    def key_algorithms(self) -> dict[str, SignatureAlgorithm]:
        """Trusted key ids and their single allowed algorithm (no key material)."""
        return {
            key_id: anchor.algorithm
            for key_id, anchor in self._anchors.items()
            if self.trusts(key_id, anchor.algorithm)
        }

    @property
    def is_production_grade(self) -> bool:
        return True

    def trusts(self, key_id: str, algorithm: SignatureAlgorithm) -> bool:
        """Trust for ACTIVATION records: ``activation`` usage, not retired, not revoked. A
        revocation-only key never grants activation (F71-D2)."""
        anchor = self._anchors.get(key_id)
        return (
            anchor is not None
            and anchor.algorithm is algorithm
            and USAGE_ACTIVATION in anchor.usage
            and anchor.retired_at is None
            and self.revocation_denial(key_id) is None
        )

    async def verify(
        self, key_id: str, algorithm: SignatureAlgorithm, payload: bytes, signature: bytes
    ) -> bool:
        if not self.trusts(key_id, algorithm):
            return False
        return self._anchors[key_id].verify(payload, signature)

    def __repr__(self) -> str:
        return (
            f"AsymmetricSignatureVerifier(key_ids={sorted(self._anchors)!r}, "
            f"revoked={sorted(self._revoked)!r}, "
            f"runtime_revocations={self._revocations is not None})"
        )


def load_trust_anchors(document: bytes) -> AsymmetricSignatureVerifier:
    """Build the verifier from the customer's trust-anchor document (JSON)::

        {"anchors": [{"key_id": "...", "algorithm": "ED25519", "public_key_pem": "...",
                      "usage": ["activation"], "retired_at": "2026-11-24T00:00:00Z"}],
         "revoked_key_ids": ["..."]}

    ``revoked_key_ids`` is optional (compromised keys; never trusted). ``usage`` (F7.1) is
    optional: absent means a legacy COMBINED key. ``retired_at`` (F7.1) is optional. Unknown
    fields, private keys, duplicate ids and algorithm/key mismatches are refused.
    """
    try:
        data = json.loads(document)
    except (ValueError, UnicodeDecodeError):
        raise TrustAnchorError("invalid_document") from None
    if (
        not isinstance(data, dict)
        or "anchors" not in data
        or not set(data) <= {"anchors", "revoked_key_ids"}
        or not isinstance(data["anchors"], list)
        or not isinstance(data.get("revoked_key_ids", []), list)
    ):
        raise TrustAnchorError("invalid_document")
    anchors: list[TrustAnchor] = []
    for entry in data["anchors"]:
        if (
            not isinstance(entry, dict)
            or not {"key_id", "algorithm", "public_key_pem"} <= set(entry)
            or not set(entry) <= {"key_id", "algorithm", "public_key_pem", "usage", "retired_at"}
        ):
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
        usage = entry.get("usage", sorted(USAGES))
        if not isinstance(usage, list) or not all(isinstance(u, str) for u in usage):
            raise TrustAnchorError("invalid_usage")
        retired_at = None
        if "retired_at" in entry:
            raw = entry["retired_at"]
            if not isinstance(raw, str) or not raw.endswith("Z"):
                raise TrustAnchorError("invalid_retired_at")
            try:
                retired_at = datetime.fromisoformat(raw)
            except ValueError:
                raise TrustAnchorError("invalid_retired_at") from None
        anchors.append(TrustAnchor(key_id, algorithm, pem_bytes, usage, retired_at))
    return AsymmetricSignatureVerifier(anchors, data.get("revoked_key_ids", []))
