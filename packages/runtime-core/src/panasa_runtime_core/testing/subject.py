"""In-memory ``SubjectKeyRing`` for tests (R4-5, G2, G4). Keys are fixed, non-secret bytes.

Models the production semantics: rotation supersedes the current version, a superseded
version expires after ``retention_period()``, and ``revoke`` ends a version immediately.
The clock is injectable so expiry can be tested deterministically.
"""

from collections.abc import Callable
from datetime import datetime, timedelta

from panasa_runtime_core.contracts.common import utc_now
from panasa_runtime_core.contracts.subject import (
    HmacSubjectBinder,
    KeyRetentionPolicy,
    ProtectedKeyMaterial,
)

TEST_RETENTION_POLICY = KeyRetentionPolicy()
"""Platform defaults: covers every permitted approval lifetime."""


def _test_key(version: int) -> bytes:
    return bytes((version * 7 + i) % 256 for i in range(32))


class TestSubjectKeyRing(ProtectedKeyMaterial):
    """Versioned key ring with rotation, retention-based expiry and revocation."""

    __test__ = False  # not a pytest class

    __slots__ = ("_clock", "_current", "_keys", "_retention", "_revoked", "_superseded_at")

    def __init__(
        self,
        *,
        retention: timedelta | None = None,
        clock: Callable[[], datetime] = utc_now,
    ) -> None:
        self._keys: dict[int, bytes] = {1: _test_key(1)}
        self._current = 1
        self._retention = retention or TEST_RETENTION_POLICY.minimum_retention
        self._clock = clock
        self._superseded_at: dict[int, datetime] = {}
        self._revoked: set[int] = set()

    def current_version(self) -> int:
        return self._current

    def retention_period(self) -> timedelta:
        return self._retention

    def key(self, version: int) -> bytes | None:
        if version in self._revoked:
            return None
        superseded = self._superseded_at.get(version)
        if superseded is not None and self._clock() >= superseded + self._retention:
            return None  # expired
        return self._keys.get(version)

    def rotate(self) -> int:
        """Add a new current version; the old one is retained for ``retention_period()``."""
        self._superseded_at[self._current] = self._clock()
        self._current = max(self._keys) + 1
        self._keys[self._current] = _test_key(self._current)
        return self._current

    def revoke(self, version: int) -> None:
        self._revoked.add(version)

    def retire(self, version: int) -> None:
        """Remove a version outright (simulates loss of the key in the secret store)."""
        self._keys.pop(version, None)

    def put(self, version: int, key: bytes) -> None:
        self._keys[version] = key


def make_binder(
    policy: KeyRetentionPolicy = TEST_RETENTION_POLICY,
) -> tuple[HmacSubjectBinder, TestSubjectKeyRing]:
    keys = TestSubjectKeyRing()
    return HmacSubjectBinder(keys, retention=policy), keys
