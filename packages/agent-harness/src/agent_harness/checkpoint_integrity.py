"""Checkpoint-payload integrity in the Harness (P2-R1 SEC-F03, D-F03-1 and Gap 1).

``CheckpointIntegrityGuard`` sits between the Harness (and the execution engine it builds)
and the deployment's ``StateProvider`` / ``CheckpointPayloadStore``:

* **Save.** ``GuardedPayloadStore.put`` records the digest of the bytes it stored; the
  ``IntegrityStateProvider`` seals every checkpoint (``save`` and ``finalize``) with the
  digest of the payload it names, inside the provider's unchanged compare-and-set. A
  checkpoint whose payload digest is unknown to this process is NOT saved (fail closed).
* **Load.** ``IntegrityStateProvider.load`` records the checkpoint it returned;
  ``GuardedPayloadStore.get`` verifies the fetched bytes against that checkpoint BEFORE
  anyone parses them. A payload read with no checkpoint loaded (or saved) by this process
  for the same tenant, agent and reference is refused: there is no read path that skips
  verification and no path that accepts a missing MAC.

Bounded memory: the two maps keep the most recent entries only (oldest evicted); an evicted
entry makes a later read fail closed, never pass.
"""

from collections import OrderedDict
from collections.abc import Awaitable, Callable, Sequence
from typing import TYPE_CHECKING, Any, Final

from panasa_runtime_core.contracts.checkpoint_integrity import (
    CheckpointIntegrityError,
    CheckpointIntegrityReason,
    HmacCheckpointSealer,
    payload_digest,
)
from panasa_runtime_core.contracts.security import SecurityContext
from panasa_runtime_core.contracts.state import Checkpoint, RunFinalizer, StateProvider
from panasa_runtime_core.errors import CheckpointError

if TYPE_CHECKING:
    from panasa_runtime_core.contracts.audit import AuditEvent

MAX_TRACKED: Final = 20_000
_Key = tuple[str, str, str]


def _bounded_put(store: "OrderedDict[_Key, Any]", key: _Key, value: Any) -> None:
    store[key] = value
    store.move_to_end(key)
    while len(store) > MAX_TRACKED:
        store.popitem(last=False)


class CheckpointIntegrityGuard:
    __slots__ = ("_digests", "_expected", "_refresh", "_saved", "_sealer")

    def __init__(
        self,
        sealer: HmacCheckpointSealer,
        refresh: Callable[[], Awaitable[None]] | None = None,
    ) -> None:
        if not isinstance(sealer, HmacCheckpointSealer):
            raise TypeError("CheckpointIntegrityGuard requires an HmacCheckpointSealer")
        self._sealer = sealer
        self._refresh = refresh
        """Reloads a stale key-ring snapshot before sealing or verifying (fail closed)."""
        self._digests: OrderedDict[_Key, str] = OrderedDict()
        self._expected: OrderedDict[_Key, Checkpoint] = OrderedDict()
        self._saved: OrderedDict[_Key, Checkpoint] = OrderedDict()
        """The last checkpoint THIS process sealed and saved, per run (Gap 2 commitments)."""

    def __repr__(self) -> str:
        return "CheckpointIntegrityGuard(<redacted>)"

    async def ensure_fresh(self) -> bool:
        if self._refresh is None:
            return True
        try:
            await self._refresh()
        except Exception:
            return False  # key store unavailable: the caller fails closed
        return True

    # --- save side ---------------------------------------------------------------------

    def record_put(self, sc: SecurityContext, payload_ref: str, payload: bytes) -> None:
        _bounded_put(
            self._digests, (sc.tenant_id, sc.agent_id, payload_ref), payload_digest(payload)
        )

    def seal(self, checkpoint: Checkpoint, payload: bytes | None = None) -> Checkpoint:
        key = (checkpoint.tenant_id, checkpoint.agent_id, checkpoint.payload_ref)
        digest = payload_digest(payload) if payload is not None else self._digests.get(key)
        if digest is None:
            # the payload this checkpoint names was not written by this process: never
            # vouch for bytes the runtime did not produce itself
            raise CheckpointError()
        try:
            return self._sealer.seal(checkpoint, digest)
        except ValueError:
            raise CheckpointError() from None

    def record_checkpoint(self, checkpoint: Checkpoint) -> None:
        _bounded_put(
            self._expected,
            (checkpoint.tenant_id, checkpoint.agent_id, checkpoint.payload_ref),
            checkpoint,
        )

    def record_saved(self, checkpoint: Checkpoint) -> None:
        self.record_checkpoint(checkpoint)
        _bounded_put(
            self._saved, (checkpoint.tenant_id, checkpoint.agent_id, checkpoint.run_id), checkpoint
        )

    def saved(self, sc: SecurityContext, run_id: str) -> Checkpoint | None:
        """The checkpoint this process last saved for ``run_id`` (never a loaded one)."""
        return self._saved.get((sc.tenant_id, sc.agent_id, run_id))

    # --- load side ---------------------------------------------------------------------

    def verify(self, sc: SecurityContext, payload_ref: str, payload: bytes) -> None:
        expected = self._expected.get((sc.tenant_id, sc.agent_id, payload_ref))
        if expected is None:
            raise CheckpointIntegrityError(CheckpointIntegrityReason.FAILED)
        self._sealer.verify(expected, payload)

    def state(self, inner: StateProvider) -> StateProvider:
        """``inner`` wrapped (idempotent). Keeps ``RunFinalizer`` only if ``inner`` has it."""
        if isinstance(inner, IntegrityStateProvider):
            return inner
        if isinstance(inner, RunFinalizer):
            return IntegrityFinalizingStateProvider(inner, self)
        return IntegrityStateProvider(inner, self)


class IntegrityStateProvider:
    """Seals on save, records on load; every other attribute is the inner provider's."""

    __slots__ = ("_guard", "_inner")

    def __init__(self, inner: StateProvider, guard: CheckpointIntegrityGuard) -> None:
        self._inner = inner
        self._guard = guard

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)

    async def save(self, checkpoint: Checkpoint, expected_sequence: int | None) -> None:
        if not await self._guard.ensure_fresh():
            raise CheckpointError()
        sealed = self._guard.seal(checkpoint)
        await self._inner.save(sealed, expected_sequence)
        self._guard.record_saved(sealed)

    async def load(self, run_id: str, security_context: SecurityContext) -> Checkpoint:
        checkpoint = await self._inner.load(run_id, security_context)
        self._guard.record_checkpoint(checkpoint)
        return checkpoint


class IntegrityFinalizingStateProvider(IntegrityStateProvider):
    __slots__ = ()

    async def finalize(
        self,
        checkpoint: Checkpoint,
        expected_sequence: int,
        events: Sequence["AuditEvent"],
        payload: bytes | None = None,
    ) -> None:
        if not await self._guard.ensure_fresh():
            raise CheckpointError()
        sealed = self._guard.seal(checkpoint, payload)
        inner: Any = self._inner
        await inner.finalize(sealed, expected_sequence, events, payload=payload)
        self._guard.record_saved(sealed)
