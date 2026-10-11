"""Production subject-key ring over the customer's approved secret store (I-6, DT-30).

The Core ``SubjectKeyRing`` contract is synchronous, so the ring serves keys from a snapshot
that ``refresh()`` loads from the store. A snapshot older than ``cache_ttl`` (at most five
minutes, Section 11) serves NO keys: callers refresh before every run and resume
(``ensure_fresh``), and a failed refresh fails closed.

Version lifecycle (Task 1, item 2 — revocation is distinct from rotation and expiry):

- ``CURRENT``   — used for new bindings; never expires.
- ``RETAINED``  — superseded by a rotation; still verifies paused runs.
- ``EXPIRED``   — superseded longer ago than ``retention_period()``: normal end of life.
- ``REVOKED``   — explicitly revoked by the customer (audited); ends a version early.
- ``UNKNOWN``   — not in the store, or the snapshot is stale.

Authoritative status (RP-5): the store exposes a monotonic ``generation`` that changes on
every rotation and revocation (no key material). Before every NEW run the ring compares it
with its snapshot (``ensure_authoritative``) and reloads on any difference, so a missed or
delayed invalidation message can never leave a superseded or revoked version selected for
new bindings. Every RESUME reloads the snapshot outright. Invalidation messages
(``agent_harness.invalidation``) only drop the cache early; they never grant trust. If the
generation cannot be read, no key is served (fail closed).

Key bytes live only in this object's private slots; it cannot be pickled, copied or shown.
"""

from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Any, Final, NoReturn, Protocol, runtime_checkable

from panasa_runtime_core.contracts.common import utc_now
from panasa_runtime_core.contracts.subject import MIN_KEY_BYTES, ProtectedKeyMaterial

from agent_harness.errors import SubjectKeyStoreError

MAX_CACHE_TTL: Final = timedelta(minutes=5)
MAX_VERSIONS: Final = 1024


class KeyVersionState(StrEnum):
    CURRENT = "current"
    RETAINED = "retained"
    EXPIRED = "expired"
    REVOKED = "revoked"
    UNKNOWN = "unknown"


class StoredSubjectKey(ProtectedKeyMaterial):
    """One version as returned by the secret store. Not serialisable; redacted repr."""

    __slots__ = ("_material", "revoked_at", "superseded_at", "version")
    version: int
    superseded_at: datetime | None
    revoked_at: datetime | None
    _material: bytes

    def __init__(
        self,
        version: int,
        material: bytes,
        *,
        superseded_at: datetime | None = None,
        revoked_at: datetime | None = None,
    ) -> None:
        object.__setattr__(self, "version", version)
        object.__setattr__(self, "_material", bytes(material))
        object.__setattr__(self, "superseded_at", superseded_at)
        object.__setattr__(self, "revoked_at", revoked_at)

    def __setattr__(self, name: str, value: Any) -> NoReturn:
        raise AttributeError("StoredSubjectKey is immutable")

    def __repr__(self) -> str:
        return f"StoredSubjectKey(version={self.version}, material=<redacted>)"


@runtime_checkable
class SubjectKeySecretStore(Protocol):
    """Adapter over the customer's approved secret store (e.g. a versioned secret).

    ``load`` returns every version still held, with supersede/revoke timestamps.
    ``revoke`` durably records an explicit customer revocation.
    ``generation`` is a strongly consistent, monotonic counter that changes on every
    rotation or revocation (e.g. the secret's version/revision id); it carries no key
    material and is cheap to read.
    """

    async def generation(self) -> int: ...

    async def load(self) -> Sequence[StoredSubjectKey]: ...

    async def revoke(self, version: int, at: datetime) -> None: ...


@dataclass(frozen=True, slots=True)
class _Snapshot:
    keys: dict[int, StoredSubjectKey]
    current: int
    fetched_at: datetime
    generation: int


class SecretStoreKeyRing(ProtectedKeyMaterial):
    """``RevocableSubjectKeyRing`` backed by a ``SubjectKeySecretStore``."""

    __slots__ = ("_cache_ttl", "_clock", "_local_revocations", "_retention", "_snapshot", "_store")
    _store: SubjectKeySecretStore
    _retention: timedelta
    _cache_ttl: timedelta
    _clock: Callable[[], datetime]
    _snapshot: _Snapshot | None
    _local_revocations: set[int]

    def __init__(
        self,
        store: SubjectKeySecretStore,
        *,
        retention: timedelta,
        cache_ttl: timedelta = MAX_CACHE_TTL,
        clock: Callable[[], datetime] = utc_now,
    ) -> None:
        if not isinstance(store, SubjectKeySecretStore):
            raise TypeError("SecretStoreKeyRing requires a SubjectKeySecretStore")
        if not timedelta(0) < cache_ttl <= MAX_CACHE_TTL:
            raise SubjectKeyStoreError("cache_ttl_out_of_bounds")
        object.__setattr__(self, "_store", store)
        object.__setattr__(self, "_retention", retention)
        object.__setattr__(self, "_cache_ttl", cache_ttl)
        object.__setattr__(self, "_clock", clock)
        object.__setattr__(self, "_snapshot", None)
        object.__setattr__(self, "_local_revocations", set())

    def __setattr__(self, name: str, value: Any) -> NoReturn:
        raise AttributeError("SecretStoreKeyRing is immutable")

    # --- loading ------------------------------------------------------------------------

    async def refresh(self) -> None:
        """Load a new snapshot. On any store or validation failure the ring serves nothing."""
        object.__setattr__(self, "_snapshot", None)
        generation = await self._read_generation()
        try:
            stored = list(await self._store.load())
        except Exception:
            raise SubjectKeyStoreError("store_unavailable") from None
        keys: dict[int, StoredSubjectKey] = {}
        for item in stored:
            if not isinstance(item, StoredSubjectKey):
                raise SubjectKeyStoreError("invalid_entry")
            if not 0 < item.version < 10_000 or item.version in keys:
                raise SubjectKeyStoreError("invalid_or_duplicate_version")
            if len(item._material) < MIN_KEY_BYTES:
                raise SubjectKeyStoreError("key_too_short")
            keys[item.version] = item
        if not keys or len(keys) > MAX_VERSIONS:
            raise SubjectKeyStoreError("no_usable_versions")
        candidates = [
            v for v, k in keys.items() if k.superseded_at is None and k.revoked_at is None
        ]
        if len(candidates) != 1:
            raise SubjectKeyStoreError("exactly_one_current_version_required")
        object.__setattr__(
            self,
            "_snapshot",
            _Snapshot(
                keys=keys, current=candidates[0], fetched_at=self._clock(), generation=generation
            ),
        )

    async def _read_generation(self) -> int:
        try:
            generation = await self._store.generation()
        except Exception:
            raise SubjectKeyStoreError("store_unavailable") from None
        if type(generation) is not int or generation < 0:
            raise SubjectKeyStoreError("invalid_generation")
        return generation

    async def ensure_fresh(self) -> None:
        if self._fresh_snapshot() is None:
            await self.refresh()

    async def ensure_authoritative(self) -> None:
        """Before a NEW run: confirm the snapshot matches the store's current generation,
        reloading on any difference. Store unreachable → the ring serves nothing."""
        try:
            generation = await self._read_generation()
        except SubjectKeyStoreError:
            object.__setattr__(self, "_snapshot", None)
            raise
        snapshot = self._fresh_snapshot()
        if snapshot is None or snapshot.generation != generation:
            await self.refresh()

    def invalidate(self) -> None:
        """Drop the snapshot (an invalidation message arrived). The next use reloads from
        the authoritative store; until then no key is served."""
        object.__setattr__(self, "_snapshot", None)

    @property
    def snapshot_generation(self) -> int | None:
        snapshot = self._snapshot
        return None if snapshot is None else snapshot.generation

    def _fresh_snapshot(self) -> _Snapshot | None:
        snapshot = self._snapshot
        if snapshot is None or self._clock() - snapshot.fetched_at > self._cache_ttl:
            return None
        return snapshot

    # --- Core SubjectKeyRing ------------------------------------------------------------

    def current_version(self) -> int:
        snapshot = self._fresh_snapshot()
        if snapshot is None:
            return 0  # no key has version 0: binding fails closed
        return snapshot.current

    def retention_period(self) -> timedelta:
        return self._retention

    def version_state(self, version: int) -> KeyVersionState:
        snapshot = self._fresh_snapshot()
        if snapshot is None or version not in snapshot.keys:
            return KeyVersionState.UNKNOWN
        item = snapshot.keys[version]
        if item.revoked_at is not None or version in self._local_revocations:
            return KeyVersionState.REVOKED
        if version == snapshot.current:
            return KeyVersionState.CURRENT
        if item.superseded_at is None:
            return KeyVersionState.UNKNOWN  # inconsistent store entry: fail closed
        if self._clock() >= item.superseded_at + self._retention:
            return KeyVersionState.EXPIRED
        return KeyVersionState.RETAINED

    def key(self, version: int) -> bytes | None:
        if self.version_state(version) not in (KeyVersionState.CURRENT, KeyVersionState.RETAINED):
            return None
        snapshot = self._fresh_snapshot()
        return None if snapshot is None else snapshot.keys[version]._material

    def revoke(self, version: int) -> None:
        """Local, immediate effect (Core contract). The durable record is written by
        ``agent_harness.revocation.revoke_subject_key_version`` BEFORE this is called."""
        self._local_revocations.add(version)


__all__ = [
    "MAX_CACHE_TTL",
    "KeyVersionState",
    "SecretStoreKeyRing",
    "StoredSubjectKey",
    "SubjectKeySecretStore",
]
