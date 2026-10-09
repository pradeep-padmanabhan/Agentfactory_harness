"""Test-only activation signing doubles (draft.4 §5).

HMAC stands in for the customer's asymmetric signature so the tests need no crypto
dependency. ``TestSignatureVerifier`` is NOT production grade and is refused in
PRODUCTION unless a test explicitly sets ``production_grade=True`` to exercise the
signature/identity checks in that environment.
"""

import base64
import hashlib
import hmac
from collections.abc import Mapping

from panasa_runtime_core.config import (
    ActivationRecord,
    SignatureAlgorithm,
    SignedActivationRecord,
    canonical_activation_payload,
)

TEST_KEY_ID = "customer-key-1"
_TEST_SECRET = bytes(range(32))  # test-only key material, built at runtime


class TestSignatureVerifier:
    __test__ = False  # not a pytest test class

    def __init__(
        self,
        keys: Mapping[str, tuple[bytes, SignatureAlgorithm]] | None = None,
        *,
        production_grade: bool = False,
        raise_on_verify: bool = False,
    ) -> None:
        self._keys = dict(
            keys if keys is not None else {TEST_KEY_ID: (_TEST_SECRET, SignatureAlgorithm.ED25519)}
        )
        self._production_grade = production_grade
        self._raise = raise_on_verify

    @property
    def is_production_grade(self) -> bool:
        return self._production_grade

    def trusts(self, key_id: str, algorithm: SignatureAlgorithm) -> bool:
        entry = self._keys.get(key_id)
        return entry is not None and entry[1] is algorithm

    async def verify(
        self, key_id: str, algorithm: SignatureAlgorithm, payload: bytes, signature: bytes
    ) -> bool:
        if self._raise:
            raise RuntimeError("verifier backend unavailable")
        secret, _ = self._keys[key_id]
        expected = hmac.new(secret, payload, hashlib.sha256).digest()
        return hmac.compare_digest(expected, signature)


def sign(
    record: ActivationRecord,
    *,
    secret: bytes = _TEST_SECRET,
    algorithm: SignatureAlgorithm = SignatureAlgorithm.ED25519,
) -> SignedActivationRecord:
    signature = hmac.new(secret, canonical_activation_payload(record), hashlib.sha256).digest()
    return SignedActivationRecord(
        record=record,
        algorithm=algorithm,
        signature_b64=base64.b64encode(signature).decode("ascii"),
    )
