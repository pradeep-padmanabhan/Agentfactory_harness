"""The runtime's verifier for ``pa1`` operator assertions (D16-C D-1).

PUBLIC keys only: ``operator_assertion_trust.json`` in the runtime's data directory, written
by the deployer (the Factory supervisor) from the deployment's key ring::

    {"issuer": "panasa-factory:<deployment>", "keys": {"<kid>": "<Ed25519 public PEM>"}}

Rotation: the deployer publishes every current and still-accepted key; the file is reloaded
on every verification, so a retired key stops verifying without a restart. A missing or
malformed trust file verifies nothing (``identity_trust_unavailable``): fail closed.

LOCAL_MOCK / PET key distribution. Production distributes the same document from the
customer's own configuration store (production adapter: open).
"""

import json
import threading
from pathlib import Path
from typing import Final

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from panasa_runtime_core.contracts.operator_assertion import (
    AssertionRefusal,
    OperatorAssertionClaims,
    OperatorAssertionError,
    SignatureCheck,
    audience,
    verify_assertion,
)

TRUST_FILE: Final = "operator_assertion_trust.json"
MAX_KEYS: Final = 8


class _Trust:
    def __init__(self, issuer: str, keys: dict[str, ed25519.Ed25519PublicKey]) -> None:
        self.issuer = issuer
        self.keys = keys

    def check(self, kid: str, message: bytes, signature: bytes) -> bool:
        key = self.keys.get(kid)
        if key is None:
            return False
        try:
            key.verify(signature, message)
        except InvalidSignature:
            return False
        return True


def _load(raw: bytes) -> _Trust:
    document = json.loads(raw.decode("utf-8"))
    issuer, raw_keys = document["issuer"], document["keys"]
    if not isinstance(issuer, str) or not issuer or not isinstance(raw_keys, dict):
        raise ValueError("malformed trust document")
    if not 1 <= len(raw_keys) <= MAX_KEYS:
        raise ValueError("trust document key count")
    keys: dict[str, ed25519.Ed25519PublicKey] = {}
    for kid, pem in raw_keys.items():
        key = serialization.load_pem_public_key(str(pem).encode("ascii"))
        if not isinstance(key, ed25519.Ed25519PublicKey):
            raise ValueError("operator assertion keys are Ed25519")
        keys[str(kid)] = key
    return _Trust(issuer, keys)


class FileOperatorAssertionVerifier:
    def __init__(self, data_dir: Path, tenant_id: str, agent_id: str) -> None:
        self._path = data_dir / TRUST_FILE
        self._audience = audience(tenant_id, agent_id)
        self._lock = threading.Lock()
        self._raw: bytes | None = None
        self._trust: _Trust | None = None

    def _current(self) -> _Trust:
        """Re-read on every verification (a small file): any change, including a key
        swapped for one of the same size within the clock's resolution, is seen at once."""
        try:
            raw = self._path.read_bytes()
        except OSError:
            raise OperatorAssertionError(AssertionRefusal.TRUST_UNAVAILABLE) from None
        with self._lock:
            if raw != self._raw or self._trust is None:
                try:
                    self._trust = _load(raw)
                except (ValueError, KeyError, TypeError, UnicodeDecodeError):
                    self._trust, self._raw = None, None
                    raise OperatorAssertionError(AssertionRefusal.TRUST_UNAVAILABLE) from None
                self._raw = raw
            return self._trust

    def verify(self, token: str | None, now: float) -> OperatorAssertionClaims:
        """Signature, issuer, audience, lifetime (``OperatorAssertionError`` otherwise)."""
        if token is None or not token:
            raise OperatorAssertionError(AssertionRefusal.REQUIRED)
        trust = self._current()
        return verify_assertion(
            token,
            check_signature=trust.check,
            issuer=trust.issuer,
            expected_audience=self._audience,
            now=now,
        )

    def evidence_trust(self) -> tuple[str, SignatureCheck]:
        """P2-R1 D-F25-2: the CURRENT issuer and signature check, for re-verifying recorded
        decision evidence at resume (same public keys and rotation as live verification).
        Raises ``OperatorAssertionError`` when no trust is available (fail closed)."""
        trust = self._current()
        return trust.issuer, trust.check


__all__ = ["TRUST_FILE", "FileOperatorAssertionVerifier"]
