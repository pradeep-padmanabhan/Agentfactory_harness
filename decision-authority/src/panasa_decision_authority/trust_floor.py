"""K2-F1 (approved 2026-11-12 for local design and testing): a CUSTOMER-CONTROLLED, DURABLE,
MONOTONIC version floor under the signed operator-assertion trust document. LOCAL ONLY, NOT
WIRED: no service imports this; trust v2 stays disconnected from production.

The gap it closes: ``SignedTrustCache`` refuses rollback only in memory, and the deployment-
pinned floor (kept) is only as new as the last redeploy. A restarted workload, or a redeploy
with an older configuration, could still accept an older GENUINE document that an SSM writer
restored.

The floor lives in the customer's own database (migration 0025, gated): workloads RAISE it
before accepting a verified document; nobody but security administration can lower it.

``FlooredTrustFetcher``:

* start: effective floor = max(deployment-pinned floor, durable floor). If the durable floor
  cannot be read: fail closed (``version_floor_unverifiable``), never start on the pinned
  floor alone.
* every fetch: verify the envelope (bootstrap root keys) and the document; refuse a version
  below the effective floor; RAISE the durable floor to the document's version (and digest)
  BEFORE the cache accepts it. ``below_floor`` (another workload already raised it higher) and
  ``conflict`` (same version, other document) are refusals and security alerts; a floor that
  cannot be raised means the document is NOT accepted (the last good one keeps serving until
  its staleness, then every lookup fails closed).
* artificially high versions: a compromised trust root can raise the floor (availability,
  never authorisation). Recovery: the customer signs a higher version with the replacement
  root, or security administration resets the floor (audited, with a reason). A version the
  floor cannot represent (beyond bigint) is never accepted."""

import contextlib
from datetime import datetime
from typing import Literal, Protocol

from panasa_decision_authority.trust_distribution import ParameterStore
from panasa_decision_authority.trust_signed import (
    RootTrust,
    SignedTrustCache,
    SignedTrustError,
    verify_envelope,
)
from panasa_decision_authority.trust_v2 import (
    TrustDocumentError,
    TrustKey,
    TrustUnavailableError,
    parse,
)

MAX_FLOOR_VERSION = 2**63 - 1  # bigint, the 0025 column type
FloorResult = Literal["raised", "unchanged", "below_floor", "conflict"]


class FloorStore(Protocol):
    """``panasa_providers_postgres.recovery_identity.PgTrustFloorStore`` (gated 0025)."""

    async def read(self, tenant_id: str, environment: str) -> int: ...

    async def raise_to(
        self, tenant_id: str, environment: str, version: int, document_digest: str
    ) -> FloorResult: ...


class InMemoryFloorStore:
    """TEST ONLY: the 0025 rules (raise-only, conflict on another digest, bigint bound,
    security-administration reset)."""

    def __init__(self) -> None:
        self.floors: dict[tuple[str, str], tuple[int, str | None]] = {}
        self.history: list[tuple[str, int, str]] = []
        self.down = False

    async def read(self, tenant_id: str, environment: str) -> int:
        if self.down:
            raise ConnectionError("floor store unavailable")
        return self.floors.get((tenant_id, environment), (0, None))[0]

    async def raise_to(
        self, tenant_id: str, environment: str, version: int, document_digest: str
    ) -> FloorResult:
        if self.down:
            raise ConnectionError("floor store unavailable")
        if not 1 <= version <= MAX_FLOOR_VERSION:
            raise OverflowError("version beyond the floor's range")
        current, digest = self.floors.get((tenant_id, environment), (0, None))
        if version < current:
            return "below_floor"
        if version == current:
            return "unchanged" if digest == document_digest else "conflict"
        self.floors[(tenant_id, environment)] = (version, document_digest)
        self.history.append(("raised", version, ""))
        return "raised"

    def reset(self, tenant_id: str, environment: str, version: int, reason: str) -> None:
        """Security administration only (``panasa.reset_trust_floor``)."""
        if len(reason) < 10:
            raise ValueError("a reason is required")
        self.floors[(tenant_id, environment)] = (version, None)
        self.history.append(("reset", version, reason))


class FlooredTrustFetcher:
    """A workload's read-only, signed, floored view of the trust parameter."""

    def __init__(
        self,
        store: ParameterStore,
        name: str,
        issuer: str,
        root: RootTrust,
        *,
        tenant_id: str,
        environment: str,
        floor_store: FloorStore,
        pinned_floor: int = 0,
    ) -> None:
        self._store = store
        self._name = name
        self._issuer = issuer
        self._root = root
        self._tenant = tenant_id
        self._environment = environment
        self._floors = floor_store
        self._pinned = pinned_floor
        self.floor = pinned_floor
        self.cache: SignedTrustCache | None = None
        self.alerts: list[str] = []

    async def start(self, now: datetime) -> None:
        try:
            durable = await self._floors.read(self._tenant, self._environment)
        except Exception:
            raise TrustUnavailableError("version_floor_unverifiable") from None
        self.floor = max(self._pinned, durable)
        self.cache = SignedTrustCache(
            self._issuer,
            self._root,
            tenant_id=self._tenant,
            environment=self._environment,
            min_version=self.floor,
        )
        await self.refresh(now)
        self.cache.current(now)  # raises TrustUnavailableError when nothing usable

    async def refresh(self, now: datetime) -> bool:
        """One fetch; True when a document was accepted or re-confirmed."""
        cache = self.cache
        if cache is None:
            raise TrustUnavailableError("not_started")
        try:
            raw = self._store.get(self._name).encode("utf-8")
        except Exception:
            cache.refresh_failed()
            return False
        try:
            inner = verify_envelope(
                raw, self._root, tenant_id=self._tenant, environment=self._environment
            )
            document = parse(inner, expected_issuer=self._issuer)
        except (SignedTrustError, TrustDocumentError) as refused:
            self.alerts.append(str(refused))
            return False
        if document.version < self.floor:
            self.alerts.append("version_below_floor")
            return False
        if document.version > MAX_FLOOR_VERSION:
            self.alerts.append("version_beyond_floor_range")
            return False
        try:
            result = await self._floors.raise_to(
                self._tenant, self._environment, document.version, document.digest
            )
        except Exception:
            self.alerts.append("version_floor_unverifiable")  # never accepted unrecorded
            return False
        if result == "below_floor":
            self.alerts.append("version_below_floor")
            with contextlib.suppress(Exception):
                self.floor = max(
                    self.floor, await self._floors.read(self._tenant, self._environment)
                )
            return False
        if result == "conflict":
            self.alerts.append("version_conflict")
            return False
        self.floor = max(self.floor, document.version)
        offer = cache.offer(raw, now)
        if not offer.accepted:
            if offer.reason:
                self.alerts.append(offer.reason)
            return False
        return True

    def key(self, kid: str, now: datetime) -> TrustKey | None:
        if self.cache is None:
            raise TrustUnavailableError("not_started")
        return self.cache.key(kid, now)


__all__ = [
    "MAX_FLOOR_VERSION",
    "FloorResult",
    "FloorStore",
    "FlooredTrustFetcher",
    "InMemoryFloorStore",
]
