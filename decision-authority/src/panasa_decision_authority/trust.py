"""Operator-assertion verification for the Decision Authority: PUBLIC keys only.

The trust document is the same one the Factory publishes to runtimes (K-2 format today)::

    {"issuer": "panasa-factory:<deployment>", "keys": {"<kid>": "<Ed25519 public PEM>"}}

It is re-read on every verification (a small file), so a retired key stops verifying
without a restart. A missing or malformed document verifies nothing
(``identity_trust_unavailable``): fail closed. A key present here is only VERIFIABLE; whether
it is VALID is the authoritative K-2a registry, read in the decision's transaction.

Kept local to this service (rather than reusing ``providers-local``) so that the Decision
Authority's trust boundary does not include the Harness, model gateway or RAG adapters."""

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
    audience,
    verify_assertion,
)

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


class TrustFile:
    def __init__(self, path: Path) -> None:
        self._path = path
        self._lock = threading.Lock()
        self._raw: bytes | None = None
        self._trust: _Trust | None = None

    def _current(self) -> _Trust:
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

    def readable(self) -> bool:
        try:
            self._current()
        except OperatorAssertionError:
            return False
        return True

    def verify(
        self, token: str | None, tenant_id: str, agent_id: str, now: float
    ) -> OperatorAssertionClaims:
        """Signature, issuer, audience (this tenant and agent), lifetime."""
        if token is None or not token:
            raise OperatorAssertionError(AssertionRefusal.REQUIRED)
        trust = self._current()
        return verify_assertion(
            token,
            check_signature=trust.check,
            issuer=trust.issuer,
            expected_audience=audience(tenant_id, agent_id),
            now=now,
        )


__all__ = ["MAX_KEYS", "TrustFile"]
