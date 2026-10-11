"""Provider-neutral subject-key cache invalidation across replicas (RP-5).

A ``KeyInvalidation`` tells every replica that the key set changed (a rotation or a
revocation). It carries an event id, the kind, the affected version number and the
store ``generation`` after the change. It never carries key material: the model forbids
extra fields and has no field that could hold it.

Messages are an ACCELERATOR, never an authority:

- A message can only drop a replica's cache (``SecretStoreKeyRing.invalidate``); the next
  use reloads from the authoritative secret store. A forged message can cause a reload,
  never trust.
- Missed or delayed messages are harmless: every new run checks the store generation
  (``ensure_authoritative``) and every resume reloads outright.
- Duplicates are ignored (bounded event-id memory); a message whose generation is not newer
  than the replica's snapshot is ignored as already reflected.

Customer messaging adapters (event bus, queue, pub/sub) implement ``KeyInvalidationPublisher``
on the sending side and call ``KeyInvalidationListener.handle`` on the receiving side; none is
part of this phase.
"""

import contextlib
from collections import OrderedDict
from datetime import datetime
from enum import StrEnum
from typing import Final, Literal, Protocol, runtime_checkable

from panasa_runtime_core.contracts.common import CoreModel, Identifier
from pydantic import AwareDatetime, NonNegativeInt, PositiveInt, ValidationError

from agent_harness.key_ring import SecretStoreKeyRing, SubjectKeySecretStore

MAX_REMEMBERED_EVENTS: Final = 4096


class KeyInvalidation(CoreModel):
    """Invalidation message. Identifiers and counters only — no key material."""

    event_id: Identifier
    kind: Literal["rotated", "revoked"]
    key_version: PositiveInt
    generation: NonNegativeInt
    issued_at: AwareDatetime


@runtime_checkable
class KeyInvalidationPublisher(Protocol):
    """Customer messaging adapter (sending side). Best effort; correctness never depends
    on delivery."""

    async def publish(self, message: KeyInvalidation) -> None: ...


@runtime_checkable
class InvalidationAlerts(Protocol):
    async def raise_alert(self, code: str, attributes: dict[str, str | int]) -> None: ...


class InvalidationOutcome(StrEnum):
    APPLIED = "applied"
    DUPLICATE = "duplicate"
    ALREADY_REFLECTED = "already_reflected"
    INVALID = "invalid"


class KeyInvalidationListener:
    """Receiving side for one replica's key ring."""

    __slots__ = ("_ring", "_seen")

    def __init__(self, ring: SecretStoreKeyRing) -> None:
        if not isinstance(ring, SecretStoreKeyRing):
            raise TypeError("KeyInvalidationListener requires a SecretStoreKeyRing")
        self._ring = ring
        self._seen: OrderedDict[str, None] = OrderedDict()

    def handle(self, message: object) -> InvalidationOutcome:
        """Apply one delivered message (``KeyInvalidation`` or its JSON-decoded dict).
        Never raises for bad input: an unparsable message is ignored as ``INVALID``."""
        try:
            parsed = (
                message
                if isinstance(message, KeyInvalidation)
                else KeyInvalidation.model_validate(message)
            )
        except (ValidationError, TypeError, ValueError):
            return InvalidationOutcome.INVALID
        if parsed.event_id in self._seen:
            return InvalidationOutcome.DUPLICATE
        self._seen[parsed.event_id] = None
        while len(self._seen) > MAX_REMEMBERED_EVENTS:
            self._seen.popitem(last=False)
        current = self._ring.snapshot_generation
        if current is not None and parsed.generation <= current:
            return InvalidationOutcome.ALREADY_REFLECTED
        self._ring.invalidate()
        return InvalidationOutcome.APPLIED


async def announce_key_change(
    store: SubjectKeySecretStore,
    publisher: KeyInvalidationPublisher | None,
    *,
    kind: Literal["rotated", "revoked"],
    key_version: int,
    event_id: str,
    now: datetime,
    alerts: InvalidationAlerts | None = None,
) -> KeyInvalidation | None:
    """Publish an invalidation AFTER the store change is durable. A publish failure raises
    an operational alert and is otherwise ignored: replicas still converge through the
    authoritative generation check."""
    if publisher is None:
        return None
    try:
        message = KeyInvalidation(
            event_id=event_id,
            kind=kind,
            key_version=key_version,
            generation=await store.generation(),
            issued_at=now,
        )
        await publisher.publish(message)
    except Exception:
        if alerts is not None:
            with contextlib.suppress(Exception):
                await alerts.raise_alert(
                    "key_invalidation_publish_failed", {"kind": kind, "key_version": key_version}
                )
        return None
    return message
