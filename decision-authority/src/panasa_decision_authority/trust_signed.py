"""K-2: CUSTOMER-SIGNED operator-assertion trust documents (decision K2-D1, approved
2026-11-11 for local development). LOCAL ONLY, NOT WIRED: no service module imports this (a
test asserts it); trust v2 stays disconnected from the live Decision Authority and runtimes.

Why (gap K2-G1): the unsigned v2 document's integrity rested on SSM write permissions alone,
so any principal able to write the parameter (an account administrator, a broad CI role) could
add a key and mint operator assertions. Now the document must be SIGNED by a customer
TRUST-ROOT key that SSM writers cannot use, and verified against a BOOTSTRAP key set that does
not come from SSM at all.

Trust chain::

    bootstrap root keys (read-only mounted file; its SHA-256 pinned in the deployment)
        -> verify the envelope signature (ECDSA P-256 / SHA-256, DER; KMS DIGEST mode)
            -> the trust document v2 (pa1 keys), judged by ``trust_v2.TrustCache``

* **Signing authority:** a customer KMS key (purpose ``trust_document``) whose ONLY signer is
  the customer's trust-signing role (``deploy/aws/k1_signing``). The SSM publisher role can
  write the parameter but cannot sign; the trust-signing role can sign but cannot write SSM
  (SCP and IAM, ``deploy/aws/k2_trust``). Forging a document needs both.
* **Bootstrap verification keys:** a separate, read-only, customer-mounted file. Never fetched
  from SSM, never written by any workload. Optionally pinned by SHA-256 in the deployment
  configuration (task definition), so changing the file without a redeploy fails closed.
  At most ``MAX_ROOT_KEYS`` keys (current and next, for rotation), public keys only.
* **Binding:** the signed payload names the tenant and environment; the workload refuses any
  other. The bootstrap file names them too.
* **Exact bytes:** the envelope carries the signed payload itself (base64), domain-separated
  (``panasa.operator-assertion-trust.signed.v1\\n``), so no re-serialisation can make
  signer and verifier disagree.
* **Monotonic version, expiry, freshness, rollback, conflict:** the inner document goes
  through the existing ``TrustCache`` unchanged (version never decreases; same version with
  other content refused; ``not_after``; 15-minute staleness).
* **Downgrade:** an unsigned v2 document, an unknown envelope format or a different algorithm
  is refused. A refused document never replaces the last good one and is a security alert.
* **Fail closed:** start-up raises until a signed document verifies; a bootstrap file that is
  missing, unparsable, holds a private key or fails its pinned digest refuses construction.

Root-key rotation: add the next root key to the bootstrap file (redeploy), then sign with it;
remove the old one later (redeploy). Root-key compromise: remove it from the bootstrap file
and redeploy: every document it signed stops verifying; workloads fail closed until a
document signed by a remaining root key is published."""

import base64
import binascii
import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Final

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import load_pem_public_key

from panasa_decision_authority.trust_v2 import FORMAT as UNSIGNED_FORMAT
from panasa_decision_authority.trust_v2 import (
    MAX_DOCUMENT_BYTES,
    Offer,
    TrustCache,
    TrustDocumentV2,
    TrustKey,
)

ENVELOPE_FORMAT: Final = "panasa.operator-assertion-trust.signed.v1"
SIGNED_DOMAIN: Final = b"panasa.operator-assertion-trust.signed.v1\n"
ROOT_FORMAT: Final = "panasa.trust-root.v1"
ROOT_ALGORITHM: Final = "ECDSA_P256_SHA256"
MAX_ROOT_KEYS: Final = 4
MAX_ENVELOPE_BYTES: Final = 2 * MAX_DOCUMENT_BYTES
PUBLIC_PEM_HEADER: Final = "-----BEGIN PUBLIC KEY-----"


class SignedTrustError(ValueError):
    """Refused (a reason code, never content)."""


@dataclass(frozen=True, slots=True)
class RootTrust:
    """The bootstrap verification keys for ONE tenant and environment."""

    tenant_id: str
    environment: str
    keys: dict[str, ec.EllipticCurvePublicKey] = field(repr=False)

    @classmethod
    def from_bytes(cls, raw: bytes, *, expected_sha256: str | None = None) -> "RootTrust":
        if expected_sha256 is not None and hashlib.sha256(raw).hexdigest() != expected_sha256:
            raise SignedTrustError("bootstrap_digest_mismatch")
        try:
            document = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise SignedTrustError("bootstrap_unparsable") from None
        if not isinstance(document, dict) or set(document) != {
            "format",
            "tenant_id",
            "environment",
            "keys",
        }:
            raise SignedTrustError("bootstrap_invalid")
        if document["format"] != ROOT_FORMAT:
            raise SignedTrustError("bootstrap_unknown_format")
        entries = document["keys"]
        if not isinstance(entries, list) or not 1 <= len(entries) <= MAX_ROOT_KEYS:
            raise SignedTrustError("bootstrap_key_count")
        keys: dict[str, ec.EllipticCurvePublicKey] = {}
        for entry in entries:
            if not isinstance(entry, dict) or set(entry) != {
                "key_id",
                "algorithm",
                "public_key_pem",
            }:
                raise SignedTrustError("bootstrap_invalid_key")
            pem = entry["public_key_pem"]
            if not isinstance(pem, str) or "PRIVATE KEY" in pem:
                raise SignedTrustError("bootstrap_private_key_refused")
            if entry["algorithm"] != ROOT_ALGORITHM or not pem.lstrip().startswith(
                PUBLIC_PEM_HEADER
            ):
                raise SignedTrustError("bootstrap_invalid_key")
            try:
                key = load_pem_public_key(pem.encode("ascii"))
            except (ValueError, TypeError, UnicodeEncodeError):
                raise SignedTrustError("bootstrap_invalid_key") from None
            if not (
                isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP256R1)
            ):
                raise SignedTrustError("bootstrap_invalid_key")
            key_id = entry["key_id"]
            if not isinstance(key_id, str) or not key_id or key_id in keys:
                raise SignedTrustError("bootstrap_invalid_key")
            keys[key_id] = key
        if not all(isinstance(document[k], str) for k in ("tenant_id", "environment")):
            raise SignedTrustError("bootstrap_invalid")
        return cls(document["tenant_id"], document["environment"], keys)

    @classmethod
    def from_file(cls, path: Path, *, expected_sha256: str | None = None) -> "RootTrust":
        try:
            raw = path.read_bytes()
        except OSError:
            raise SignedTrustError("bootstrap_unreadable") from None
        return cls.from_bytes(raw, expected_sha256=expected_sha256)


def signed_payload(trust_document: dict[str, Any], tenant_id: str, environment: str) -> bytes:
    """The exact signed bytes (what the customer's trust-signing tooling signs)."""
    return SIGNED_DOMAIN + json.dumps(
        {"environment": environment, "tenant_id": tenant_id, "trust": trust_document},
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def envelope(payload: bytes, key_id: str, signature: bytes) -> str:
    return json.dumps(
        {
            "format": ENVELOPE_FORMAT,
            "key_id": key_id,
            "algorithm": ROOT_ALGORITHM,
            "payload_b64": base64.b64encode(payload).decode("ascii"),
            "signature_b64": base64.b64encode(signature).decode("ascii"),
        },
        sort_keys=True,
        separators=(",", ":"),
    )


def verify_envelope(raw: bytes, root: RootTrust, *, tenant_id: str, environment: str) -> bytes:
    """The inner trust document bytes (for ``trust_v2``), or ``SignedTrustError``."""
    if (root.tenant_id, root.environment) != (tenant_id, environment):
        raise SignedTrustError("bootstrap_for_another_scope")
    if len(raw) > MAX_ENVELOPE_BYTES:
        raise SignedTrustError("envelope_too_large")
    try:
        document = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise SignedTrustError("envelope_unparsable") from None
    if isinstance(document, dict) and document.get("format") == UNSIGNED_FORMAT:
        raise SignedTrustError("unsigned_document_refused")  # downgrade
    if not isinstance(document, dict) or set(document) != {
        "format",
        "key_id",
        "algorithm",
        "payload_b64",
        "signature_b64",
    }:
        raise SignedTrustError("envelope_invalid")
    if document["format"] != ENVELOPE_FORMAT:
        raise SignedTrustError("envelope_unknown_format")
    if document["algorithm"] != ROOT_ALGORITHM:
        raise SignedTrustError("algorithm_not_allowed")
    key = root.keys.get(document["key_id"]) if isinstance(document["key_id"], str) else None
    if key is None:
        raise SignedTrustError("unknown_root_key")
    try:
        payload = base64.b64decode(document["payload_b64"], validate=True)
        signature = base64.b64decode(document["signature_b64"], validate=True)
    except (binascii.Error, ValueError, TypeError):
        raise SignedTrustError("envelope_invalid") from None
    if not signature.startswith(b"\x30"):  # DER only
        raise SignedTrustError("signature_invalid")
    try:
        key.verify(signature, payload, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        raise SignedTrustError("signature_invalid") from None
    if not payload.startswith(SIGNED_DOMAIN):
        raise SignedTrustError("wrong_domain")
    try:
        body = json.loads(payload[len(SIGNED_DOMAIN) :].decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise SignedTrustError("payload_unparsable") from None
    if not isinstance(body, dict) or set(body) != {"environment", "tenant_id", "trust"}:
        raise SignedTrustError("payload_invalid")
    if body["tenant_id"] != tenant_id:
        raise SignedTrustError("tenant_mismatch")
    if body["environment"] != environment:
        raise SignedTrustError("environment_mismatch")
    inner = json.dumps(body["trust"], sort_keys=True, separators=(",", ":")).encode("utf-8")
    if len(inner) > MAX_DOCUMENT_BYTES:
        raise SignedTrustError("document_too_large")
    return inner


class SignedTrustCache:
    """``TrustCache`` behind signature verification: the same interface the fetcher uses."""

    def __init__(
        self,
        expected_issuer: str,
        root: RootTrust,
        *,
        tenant_id: str,
        environment: str,
        min_version: int = 0,
    ) -> None:
        """``min_version`` (finding K2-F1): the version FLOOR pinned in the deployment next to
        the bootstrap digest. The cache's rollback protection lives in memory only, so a
        RESTARTED workload would otherwise accept any older genuine document an SSM writer
        puts back (until its ``not_after``). Raising the floor at a redeploy (routinely, and
        always after an emergency) closes that window."""
        if (root.tenant_id, root.environment) != (tenant_id, environment):
            raise SignedTrustError("bootstrap_for_another_scope")
        if min_version < 0:
            raise SignedTrustError("invalid_min_version")
        self._min_version = min_version
        self._inner = TrustCache(expected_issuer)
        self._root = root
        self._tenant = tenant_id
        self._environment = environment

    @property
    def version(self) -> int:
        return self._inner.version

    def offer(self, raw: bytes, now: datetime) -> Offer:
        try:
            inner = verify_envelope(
                raw, self._root, tenant_id=self._tenant, environment=self._environment
            )
        except SignedTrustError as refused:
            return Offer(False, str(refused), security_alert=True)
        try:
            version = json.loads(inner)["version"]
        except (ValueError, KeyError, TypeError):
            version = None
        if not isinstance(version, int) or version < self._min_version:
            return Offer(False, "version_below_deployment_floor", security_alert=True)
        return self._inner.offer(inner, now)

    def refresh_failed(self) -> None:
        self._inner.refresh_failed()

    def current(self, now: datetime) -> TrustDocumentV2:
        return self._inner.current(now)

    def key(self, kid: str, now: datetime) -> TrustKey | None:
        return self._inner.key(kid, now)

    def may_refresh_for_unknown_kid(self, now: datetime) -> bool:
        return self._inner.may_refresh_for_unknown_kid(now)

    def poll_due(self, now: datetime) -> bool:
        return self._inner.poll_due(now)


__all__ = [
    "ENVELOPE_FORMAT",
    "MAX_ROOT_KEYS",
    "ROOT_ALGORITHM",
    "ROOT_FORMAT",
    "SIGNED_DOMAIN",
    "RootTrust",
    "SignedTrustCache",
    "SignedTrustError",
    "envelope",
    "signed_payload",
    "verify_envelope",
]
