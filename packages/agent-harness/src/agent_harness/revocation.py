"""Explicit subject-key revocation with an audit delivery guarantee (G4; Task 1 items 2-3).

Order of operations:

1. The revocation is recorded DURABLY in the customer secret store. If that fails, nothing
   has changed and the error propagates (no audit event for a revocation that didn't happen).
2. Core ``revoke_subject_key`` makes it effective in this process and writes
   ``subject_key.revoked`` through ``GuaranteedAuditSink``.
3. If the primary audit sink fails, the event goes to a durable retry outbox. If the outbox
   also fails, an operational alert is raised. In every case the revocation stays in force.
4. Other replicas are told through ``KeyInvalidationPublisher`` (optional, best effort).

Normal rotation and expiry are NOT revocations and emit no ``subject_key.revoked`` event.
"""

import uuid
from datetime import datetime
from typing import Protocol, runtime_checkable

from panasa_runtime_core.contracts import AuditEvent, AuditSink
from panasa_runtime_core.contracts.subject import revoke_subject_key

from agent_harness.invalidation import KeyInvalidationPublisher, announce_key_change
from agent_harness.key_ring import SecretStoreKeyRing, SubjectKeySecretStore


@runtime_checkable
class AuditOutbox(Protocol):
    """Durable store of audit events awaiting delivery (retried by an operator job)."""

    async def enqueue(self, event: AuditEvent) -> None: ...


@runtime_checkable
class OperationalAlerts(Protocol):
    """Customer alerting channel. Receives codes and ids only, never content."""

    async def raise_alert(self, code: str, attributes: dict[str, str | int]) -> None: ...


class AuditDeliveryError(RuntimeError):
    """Neither the audit sink nor the outbox accepted the event; an alert was raised."""


class GuaranteedAuditSink:
    """``AuditSink`` that never loses a security event silently."""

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
            await self._primary.write(event)
            return
        except Exception:  # noqa: S110 - falls through to the guaranteed outbox below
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
