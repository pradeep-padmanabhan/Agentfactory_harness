"""Explicit subject-key revocation with audit delivery that is never silent (G4; Task 1
items 2-3).

Order of operations:

1. The revocation is recorded DURABLY in the customer secret store. If that fails, nothing
   has changed and the error propagates (no audit event for a revocation that didn't happen).
2. Core ``revoke_subject_key`` makes it effective in this process and writes
   ``subject_key.revoked`` through ``GuaranteedAuditSink``.
3. If the primary audit sink cannot CONFIRM the event (its mandatory path,
   ``RequiredAuditSink.write_required``, raised; D16F F7.2), the event is handed to the
   customer-provided outbox and an alert is raised; if the outbox also refuses, an alert is
   raised and ``AuditDeliveryError`` propagates. In every case the revocation stays in force.
   D16F F7.2 (F72-D2): no durable outbox is provided by Panasa and none is claimed; delivery
   is never silent, but it is NOT guaranteed while the customer's stores are unavailable.
4. Other replicas are told through ``KeyInvalidationPublisher`` (optional, best effort).

Normal rotation and expiry are NOT revocations and emit no ``subject_key.revoked`` event.
"""

import contextlib
import uuid
from datetime import datetime
from typing import Protocol, runtime_checkable

from panasa_runtime_core.contracts import AuditEvent, AuditSink
from panasa_runtime_core.contracts.audit import AuditUnavailableError, RequiredAuditSink
from panasa_runtime_core.contracts.subject import revoke_subject_key

from agent_harness.invalidation import KeyInvalidationPublisher, announce_key_change
from agent_harness.key_ring import SecretStoreKeyRing, SubjectKeySecretStore


@runtime_checkable
class AuditOutbox(Protocol):
    """A CUSTOMER-PROVIDED store of audit events awaiting delivery (retried by the customer's
    operator job). Panasa ships no implementation; its durability is the customer's (F72-D2)."""

    async def enqueue(self, event: AuditEvent) -> None: ...


@runtime_checkable
class OperationalAlerts(Protocol):
    """Customer alerting channel. Receives codes and ids only, never content."""

    async def raise_alert(self, code: str, attributes: dict[str, str | int]) -> None: ...


class AuditDeliveryError(RuntimeError):
    """Neither the audit sink nor the outbox accepted the event; an alert was raised."""


class GuaranteedAuditSink:
    """``AuditSink`` that never loses a security event SILENTLY. The name is kept for
    compatibility; it guarantees no persistence (F72-D2): a primary that cannot confirm the
    event hands it to the outbox and alerts, and an outbox that refuses too raises."""

    def __init__(self, primary: AuditSink, outbox: AuditOutbox, alerts: OperationalAlerts) -> None:
        self._primary = primary
        self._outbox = outbox
        self._alerts = alerts

    async def write(self, event: AuditEvent) -> None:
        attributes: dict[str, str | int] = {
            "event_type": event.event_type.value,
            "event_id": event.event_id,
        }
        try:
            # F7.2: the confirmed path when the primary offers it; ``write`` never raises by
            # contract, so it could never trigger the outbox (the F7.1 defect)
            if isinstance(self._primary, RequiredAuditSink):
                await self._primary.write_required(event)
            else:
                await self._primary.write(event)
            return
        except Exception:  # noqa: S110 - falls through to the outbox below
            pass
        try:
            await self._outbox.enqueue(event)
        except Exception:
            queued = False
        else:
            queued = True
        try:
            await self._alerts.raise_alert(
                "audit_delivery_deferred" if queued else "audit_delivery_failed", attributes
            )
        except Exception:
            if queued:
                return  # durably queued; the retry job delivers it
        if not queued:
            raise AuditDeliveryError("audit event could not be delivered or queued")

    @property
    def confirms_commits(self) -> bool:
        """P2-R1 D-F02-1: this wrapper confirms a commit only when its primary does."""
        return isinstance(self._primary, RequiredAuditSink) and bool(
            getattr(self._primary, "confirms_commits", True)
        )

    async def write_required(self, event: AuditEvent) -> None:
        """P2-R1 D-F02-1 (A5): the ``RequiredAuditSink`` capability is preserved through the
        wrapper. Returns only when the primary confirmed the commit. Otherwise the event is
        still handed to the outbox and alerted (never lost silently), and
        ``AuditUnavailableError`` is raised: a queued event is not a confirmed commit."""
        primary = self._primary
        if self.confirms_commits and isinstance(primary, RequiredAuditSink):
            try:
                await primary.write_required(event)
                return
            except Exception:  # noqa: S110 - falls through to the outbox below
                pass
        attributes: dict[str, str | int] = {
            "event_type": event.event_type.value,
            "event_id": event.event_id,
        }
        try:
            await self._outbox.enqueue(event)
            queued = True
        except Exception:
            queued = False
        with contextlib.suppress(Exception):
            await self._alerts.raise_alert(
                "audit_delivery_deferred" if queued else "audit_delivery_failed", attributes
            )
        raise AuditUnavailableError("audit_unavailable")


async def revoke_subject_key_version(
    ring: SecretStoreKeyRing,
    store: SubjectKeySecretStore,
    version: int,
    *,
    audit: GuaranteedAuditSink,
    tenant_id: str,
    agent_id: str,
    revoked_by: str,
    reason_code: str,
    now: datetime,
    publisher: KeyInvalidationPublisher | None = None,
    alerts: OperationalAlerts | None = None,
) -> None:
    """Explicit customer revocation: durable first, then effective locally, then audited,
    then announced to other replicas (RP-5; best effort — replicas also converge through
    the authoritative generation check)."""
    await ring.ensure_authoritative()  # never decide "is it current?" from a stale cache
    if version == ring.current_version():
        raise ValueError("rotate before revoking the current subject-key version")
    await store.revoke(version, now)
    await revoke_subject_key(
        ring,
        version,
        audit=audit,
        tenant_id=tenant_id,
        agent_id=agent_id,
        revoked_by=revoked_by,
        reason_code=reason_code,
        now=now,
    )
    await announce_key_change(
        store,
        publisher,
        kind="revoked",
        key_version=version,
        event_id=f"key-revoked-{uuid.uuid4().hex}",
        now=now,
        alerts=alerts,
    )
