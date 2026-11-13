"""K2-F1 (approved 2026-11-12 for local design and testing; revised 2026-11-13): a
CUSTOMER-CONTROLLED, DURABLE, MONOTONIC version floor under the signed operator-assertion trust
document, with PRIVILEGE SEPARATION and a controlled emergency reset. LOCAL ONLY, NOT WIRED: no
service imports this; trust v2 stays disconnected from production.

Principals (database rules: gated migration 0025):

* **Workloads** (runtimes, Decision Authority): ``FlooredTrustFetcher``, READ-ONLY. They read the
  floor state and the revoked trust-root key ids of their tenant and never raise anything.
* **The trust-update principal**: ``TrustFloorUpdater``, a separate login registered by security
  administration for ONE tenant and environment. It verifies the signed document (bootstrap
  root keys, tenant, environment, issuer), refuses revoked roots, and only then RAISES the
  floor. It cannot lower or reset it, and holds no signing key and no bootstrap trust.
* **Security administration**: a two-person reset (request, then approval by a DIFFERENT
  administrator), recorded with a reason; compromised roots are revoked irreversibly; the
  floor is left AWAITING A NEW DOCUMENT.

Workload rules (all fail closed):

* effective floor = max(deployment-pinned floor, durable floor); the durable state must be
  readable at start (``version_floor_unverifiable``);
* ``awaiting_new_document`` (an approved reset, recovery incomplete): accept nothing
  (``trust_recovery_incomplete``);
* a document signed by a REVOKED root is refused even when that key is still in the bootstrap
  file (no silent reactivation of revoked trust);
* a version below the floor is refused; the floor version with another digest is refused;
* a refresh that cannot read the floor state accepts no new document (the last good one keeps
  serving until its staleness)."""

import json
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timedelta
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
    TrustDocumentV2,
    TrustKey,
    TrustUnavailableError,
    parse,
)

MAX_FLOOR_VERSION = 2**63 - 1  # bigint, the 0025 column type
RaiseResult = Literal[
    "raised", "unchanged", "below_floor", "conflict", "root_revoked", "not_above_reset"
]


class FloorStateView(Protocol):
    @property
    def floor_version(self) -> int: ...

    @property
    def document_digest(self) -> str | None: ...

    @property
    def state(self) -> str: ...

    @property
    def revoked_roots(self) -> frozenset[str]: ...


class FloorReader(Protocol):
    """Workloads: ``panasa_providers_postgres.recovery_identity.PgTrustFloorReader``."""

    async def state(self, tenant_id: str, environment: str) -> FloorStateView: ...


class FloorUpdater(Protocol):
    """The trust-update principal: ``...recovery_identity.PgTrustUpdater``."""

    async def state(self, tenant_id: str, environment: str) -> FloorStateView: ...

    async def raise_to(
        self, tenant_id: str, environment: str, version: int, document_digest: str, root_key_id: str
    ) -> RaiseResult: ...


@dataclass(frozen=True, slots=True)
class FloorState:
    floor_version: int
    document_digest: str | None
    state: str
    revoked_roots: frozenset[str]


@dataclass
class _Request:
    tenant: str
    environment: str
    target: int
    category: str
    compromised: frozenset[str]
    reason: str
    requested_by: str
    requested_at: datetime
    approved_by: str | None = None


@dataclass
class InMemoryFloorStore:
    """TEST ONLY: the 0025 rules (workloads read; the updater raises within its scope; the
    two-person reset; irreversible root revocations; append-only history)."""

    floors: dict[tuple[str, str], FloorState] = field(default_factory=dict)
    raised_by: list[tuple[str, str, int, str]] = field(default_factory=list)
    history: list[tuple[str, ...]] = field(default_factory=list)
    requests: dict[str, _Request] = field(default_factory=dict)
    down: bool = False

    def _get(self, tenant: str, environment: str) -> FloorState:
        return self.floors.get((tenant, environment), FloorState(0, None, "normal", frozenset()))

    async def state(self, tenant_id: str, environment: str) -> FloorState:
        if self.down:
            raise ConnectionError("floor store unavailable")
        return self._get(tenant_id, environment)

    def updater(self, tenant_id: str, environment: str) -> "InMemoryUpdater":
        return InMemoryUpdater(self, tenant_id, environment)

    # security administration ---------------------------------------------------------

    def request_reset(
        self,
        actor: str,
        tenant: str,
        environment: str,
        target: int,
        category: str,
        compromised: frozenset[str],
        reason: str,
        now: datetime,
    ) -> str:
        if not 10 <= len(reason) <= 500:
            raise ValueError("a reason is required")
        if (category == "root_compromise") != bool(compromised):
            raise ValueError("a compromise names its roots; an operational reset revokes none")
        request = "tfr-" + secrets.token_hex(8)
        self.requests[request] = _Request(
            tenant, environment, target, category, compromised, reason, actor, now
        )
        self.history.append(("reset_requested", tenant, environment, actor, reason))
        return request

    def approve_reset(self, actor: str, request: str, now: datetime) -> None:
        q = self.requests.get(request)
        if q is None or q.approved_by is not None:
            raise PermissionError("no pending reset request")
        if q.requested_by == actor:
            raise PermissionError("independent approval required")
        if now > q.requested_at + timedelta(hours=24):
            raise PermissionError("reset request expired")
        current = self._get(q.tenant, q.environment)
        revoked = current.revoked_roots | q.compromised
        still_trusted = max(
            (
                v
                for t, e, v, k in self.raised_by
                if (t, e) == (q.tenant, q.environment) and k not in revoked
            ),
            default=0,
        )
        if q.target < still_trusted:
            raise PermissionError("would reactivate older trust")
        self.floors[(q.tenant, q.environment)] = FloorState(
            q.target, None, "awaiting_new_document", revoked
        )
        q.approved_by = actor
        self.history.append(("reset_approved", q.tenant, q.environment, actor, q.reason))


@dataclass
class InMemoryUpdater:
    store: InMemoryFloorStore
    tenant: str
    environment: str

    async def state(self, tenant_id: str, environment: str) -> FloorState:
        if (tenant_id, environment) != (self.tenant, self.environment):
            raise PermissionError("outside the trust-update principal's scope")
        return await self.store.state(tenant_id, environment)

    async def raise_to(
        self, tenant_id: str, environment: str, version: int, document_digest: str, root_key_id: str
    ) -> RaiseResult:
        if (tenant_id, environment) != (self.tenant, self.environment):
            raise PermissionError("outside the trust-update principal's scope")
        if self.store.down:
            raise ConnectionError("floor store unavailable")
        if not 1 <= version <= MAX_FLOOR_VERSION:
            raise OverflowError("version beyond the floor's range")
        current = self.store._get(tenant_id, environment)
        if root_key_id in current.revoked_roots:
            return "root_revoked"
        if current.state == "awaiting_new_document" and version <= current.floor_version:
            return "not_above_reset"
        if version < current.floor_version:
            return "below_floor"
        if version == current.floor_version:
            return "unchanged" if current.document_digest == document_digest else "conflict"
        self.store.floors[(tenant_id, environment)] = FloorState(
            version, document_digest, "normal", current.revoked_roots
        )
        self.store.raised_by.append((tenant_id, environment, version, root_key_id))
        self.store.history.append(("raised", tenant_id, environment, str(version), root_key_id))
        return "raised"


def _verified(
    raw: bytes, root: RootTrust, issuer: str, tenant: str, environment: str
) -> tuple[str, TrustDocumentV2]:
    """(root key id, document) of a verified envelope, or SignedTrustError/TrustDocumentError."""
    try:
        key_id = json.loads(raw.decode("utf-8")).get("key_id")
    except (UnicodeDecodeError, ValueError, AttributeError):
        raise SignedTrustError("envelope_unparsable") from None
    inner = verify_envelope(raw, root, tenant_id=tenant, environment=environment)
    return str(key_id), parse(inner, expected_issuer=issuer)


class TrustFloorUpdater:
    """The trust-update principal's worker: verify, then raise. Runs as its own login."""

    def __init__(
        self,
        store: ParameterStore,
        name: str,
        issuer: str,
        root: RootTrust,
        *,
        tenant_id: str,
        environment: str,
        updater: FloorUpdater,
    ) -> None:
        self._store, self._name, self._issuer, self._root = store, name, issuer, root
        self._tenant, self._environment = tenant_id, environment
        self._updater = updater

    async def run_once(self) -> str:
        """The outcome code; a refused document is a code, never an exception."""
        try:
            raw = self._store.get(self._name).encode("utf-8")
            key_id, document = _verified(
                raw, self._root, self._issuer, self._tenant, self._environment
            )
        except (SignedTrustError, TrustDocumentError) as refused:
            return str(refused)
        except Exception:
            return "store_unavailable"
        if document.version > MAX_FLOOR_VERSION:
            return "version_beyond_floor_range"
        try:
            state = await self._updater.state(self._tenant, self._environment)
            if key_id in state.revoked_roots:
                return "root_revoked"
            return await self._updater.raise_to(
                self._tenant, self._environment, document.version, document.digest, key_id
            )
        except Exception:
            return "version_floor_unverifiable"


class FlooredTrustFetcher:
    """A workload's READ-ONLY, signed, floored view of the trust parameter."""

    def __init__(
        self,
        store: ParameterStore,
        name: str,
        issuer: str,
        root: RootTrust,
        *,
        tenant_id: str,
        environment: str,
        floor_reader: FloorReader,
        pinned_floor: int = 0,
    ) -> None:
        self._store, self._name, self._issuer, self._root = store, name, issuer, root
        self._tenant, self._environment = tenant_id, environment
        self._reader = floor_reader
        self._pinned = pinned_floor
        self.floor = pinned_floor
        self.cache: SignedTrustCache | None = None
        self.alerts: list[str] = []

    async def _state(self) -> FloorStateView:
        try:
            return await self._reader.state(self._tenant, self._environment)
        except Exception:
            raise TrustUnavailableError("version_floor_unverifiable") from None

    async def start(self, now: datetime) -> None:
        state = await self._state()
        self.floor = max(self._pinned, state.floor_version)
        self.cache = SignedTrustCache(
            self._issuer,
            self._root,
            tenant_id=self._tenant,
            environment=self._environment,
            min_version=self.floor,
        )
        await self.refresh(now, state)
        self.cache.current(now)  # raises TrustUnavailableError when nothing usable

    async def refresh(self, now: datetime, state: FloorStateView | None = None) -> bool:
        cache = self.cache
        if cache is None:
            raise TrustUnavailableError("not_started")
        if state is None:
            try:
                state = await self._state()
            except TrustUnavailableError:
                self.alerts.append("version_floor_unverifiable")
                return False
        if state.state == "awaiting_new_document":
            self.alerts.append("trust_recovery_incomplete")
            return False
        self.floor = max(self.floor, state.floor_version)
        try:
            raw = self._store.get(self._name).encode("utf-8")
        except Exception:
            cache.refresh_failed()
            return False
        try:
            key_id, document = _verified(
                raw, self._root, self._issuer, self._tenant, self._environment
            )
        except (SignedTrustError, TrustDocumentError) as refused:
            self.alerts.append(str(refused))
            return False
        if key_id in state.revoked_roots:
            self.alerts.append("root_revoked")
            return False
        if document.version < self.floor:
            self.alerts.append("version_below_floor")
            return False
        if (
            document.version == state.floor_version
            and state.document_digest is not None
            and document.digest != state.document_digest
        ):
            self.alerts.append("version_conflict")
            return False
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
    "FloorReader",
    "FloorState",
    "FloorUpdater",
    "FlooredTrustFetcher",
    "InMemoryFloorStore",
    "InMemoryUpdater",
    "RaiseResult",
    "TrustFloorUpdater",
]
