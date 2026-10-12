"""Test-only activation signing doubles (draft.4 §5).

HMAC stands in for the customer's asymmetric signature so the tests need no crypto
dependency. ``TestSignatureVerifier`` is NOT production grade and is refused in
PRODUCTION unless a test explicitly sets ``production_grade=True`` to exercise the
signature/identity checks in that environment.
"""

import base64
import hashlib
import hmac
from collections.abc import Callable, Mapping
from datetime import datetime

from panasa_runtime_core.config import (
    ActivationRecord,
    ActivationState,
    ActivationStatus,
    SignatureAlgorithm,
    SignedActivationRecord,
    activation_digest,
    canonical_activation_payload,
)
from panasa_runtime_core.contracts import AgentIdentity, utc_now
from panasa_runtime_core.registry.descriptors import RuntimeEnvironment

_ENVIRONMENTS = (RuntimeEnvironment.PRODUCTION,)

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


class InMemoryActivationStatusProvider:
    """Strongly consistent in-memory status (draft.9, D9-6). ``fail=True`` simulates an
    unreachable store; ``answer_for`` lets a test return a status for another record."""

    __test__ = False

    def __init__(self, clock: Callable[[], datetime] | None = None) -> None:
        self._records: dict[tuple[str, str, int], tuple[ActivationRecord, ActivationState]] = {}
        self._clock = clock or utc_now
        self.fail = False
        self.reads = 0

    def activate(self, record: ActivationRecord) -> None:
        self._records[(record.tenant_id, record.agent_id, record.version)] = (
            record,
            ActivationState.ACTIVE,
        )

    def revoke(self, tenant_id: str, agent_id: str, version: int) -> None:
        record, _ = self._records[(tenant_id, agent_id, version)]
        self._records[(tenant_id, agent_id, version)] = (record, ActivationState.REVOKED)

    def set_state(
        self, tenant_id: str, agent_id: str, version: int, state: ActivationState
    ) -> None:
        record, _ = self._records[(tenant_id, agent_id, version)]
        self._records[(tenant_id, agent_id, version)] = (record, state)

    def replace_record(self, record: ActivationRecord) -> None:
        """Report status for a DIFFERENT record under the same identity (mismatch tests)."""
        _, state = self._records[(record.tenant_id, record.agent_id, record.version)]
        self._records[(record.tenant_id, record.agent_id, record.version)] = (record, state)

    async def status(self, identity: AgentIdentity, version: int) -> ActivationStatus:
        self.reads += 1
        if self.fail:
            raise ConnectionError("activation status store unreachable")
        entry = self._records.get((identity.tenant_id, identity.agent_id, version))
        if entry is None:
            return ActivationStatus(
                tenant_id=identity.tenant_id,
                agent_id=identity.agent_id,
                version=version,
                definition_hash="sha256:" + "0" * 64,
                environment=next(iter(_ENVIRONMENTS)),
                activation_digest="0" * 64,
                state=ActivationState.UNKNOWN,
                checked_at=self._clock(),
            )
        record, state = entry
        return ActivationStatus(
            tenant_id=record.tenant_id,
            agent_id=record.agent_id,
            version=record.version,
            definition_hash=record.definition_hash,
            environment=record.environment,
            activation_digest=activation_digest(record),
            state=state,
            checked_at=self._clock(),
        )
