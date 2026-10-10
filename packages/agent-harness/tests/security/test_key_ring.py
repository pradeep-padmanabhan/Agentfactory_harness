"""DT-30: production subject-key ring over the customer secret store; audited revocation that
survives audit-delivery failure (Task 1 items 2-3)."""

import copy
import pickle
from datetime import timedelta

import pytest
from panasa_runtime_core.contracts import AuditEvent, AuditEventType
from panasa_runtime_core.contracts.subject import (
    HmacSubjectBinder,
    KeyRetentionPolicy,
    RevocableSubjectKeyRing,
    SubjectKeyRing,
)
from panasa_runtime_core.testing import key_ring_kit
from panasa_runtime_core.testing.builders import NOW, make_ctx

from agent_harness.errors import SubjectKeyStoreError
from agent_harness.key_ring import KeyVersionState, SecretStoreKeyRing, StoredSubjectKey
from agent_harness.revocation import (
    AuditDeliveryError,
    GuaranteedAuditSink,
    revoke_subject_key_version,
)
from tests.helpers import Clock, InMemorySecretStore, RecordingAudit, key_bytes

POLICY = KeyRetentionPolicy()
RETENTION = POLICY.minimum_retention


async def _ring(
    clock: Clock | None = None,
) -> tuple[SecretStoreKeyRing, InMemorySecretStore, Clock]:
    clock = clock or Clock()
    store = InMemorySecretStore(clock)
    ring = SecretStoreKeyRing(store, retention=RETENTION, clock=clock)
    await ring.refresh()
    return ring, store, clock


class Outbox:
    def __init__(self, *, fail: bool = False) -> None:
        self.events: list[AuditEvent] = []
        self.fail = fail

    async def enqueue(self, event: AuditEvent) -> None:
        if self.fail:
            raise OSError("outbox unavailable")
        self.events.append(event)


class Alerts:
    def __init__(self, *, fail: bool = False) -> None:
        self.alerts: list[tuple[str, dict[str, str | int]]] = []
        self.fail = fail

    async def raise_alert(self, code: str, attributes: dict[str, str | int]) -> None:
        if self.fail:
            raise OSError("alerting unavailable")
        self.alerts.append((code, attributes))


# --- contract kit and protocol --------------------------------------------------------------


async def test_production_ring_passes_core_key_ring_kit() -> None:
    ring, _, _ = await _ring()
    assert isinstance(ring, SubjectKeyRing) and isinstance(ring, RevocableSubjectKeyRing)
    key_ring_kit.run_key_ring_kit(ring, POLICY)


async def test_key_material_never_leaves_the_ring() -> None:
    ring, store, _ = await _ring()
    secret = key_bytes(1)
    stored = (await store.load())[0]
    for target in (ring, stored):
        for operation in (pickle.dumps, copy.copy, copy.deepcopy):
            with pytest.raises(TypeError):
                operation(target)
        assert secret.hex() not in repr(target) and "\\x" not in repr(target)
    with pytest.raises(AttributeError):
        ring._store = None  # type: ignore[misc]


# --- freshness and fail-closed loading ------------------------------------------------------


async def test_stale_snapshot_serves_no_keys_until_refreshed() -> None:
    ring, _, clock = await _ring()
    assert ring.key(1) is not None
    clock.now += timedelta(minutes=5, seconds=1)
    assert ring.key(1) is None and ring.current_version() == 0
    assert ring.version_state(1) is KeyVersionState.UNKNOWN
    await ring.ensure_fresh()
    assert ring.key(1) is not None


async def test_failed_refresh_fails_closed() -> None:
    ring, store, _ = await _ring()
    store.fail_load = True
    with pytest.raises(SubjectKeyStoreError, match="store_unavailable"):
        await ring.refresh()
    assert ring.key(1) is None


def test_cache_ttl_is_bounded() -> None:
    store = InMemorySecretStore(Clock())
    with pytest.raises(SubjectKeyStoreError):
        SecretStoreKeyRing(store, retention=RETENTION, cache_ttl=timedelta(minutes=6))


@pytest.mark.parametrize(
    ("entries", "reason"),
    [
        ([StoredSubjectKey(1, b"x" * 31)], "key_too_short"),
        (
            [StoredSubjectKey(1, key_bytes(1)), StoredSubjectKey(1, key_bytes(2))],
            "invalid_or_duplicate_version",
        ),
        ([StoredSubjectKey(0, key_bytes(1))], "invalid_or_duplicate_version"),
        ([], "no_usable_versions"),
        (
            [StoredSubjectKey(1, key_bytes(1)), StoredSubjectKey(2, key_bytes(2))],
            "exactly_one_current_version_required",
        ),
    ],
)
async def test_invalid_store_contents_refused(entries: list[StoredSubjectKey], reason: str) -> None:
    class Store(InMemorySecretStore):
        async def load(self) -> list[StoredSubjectKey]:  # type: ignore[override]
            return entries

    ring = SecretStoreKeyRing(Store(Clock()), retention=RETENTION, clock=Clock())
    with pytest.raises(SubjectKeyStoreError, match=reason):
        await ring.refresh()


async def test_binder_refuses_ring_with_short_retention() -> None:
    store = InMemorySecretStore(Clock())
    short = SecretStoreKeyRing(store, retention=RETENTION - timedelta(hours=1))
    with pytest.raises(ValueError, match="retention"):
        HmacSubjectBinder(short, retention=POLICY)


# --- lifecycle: rotation, expiry and revocation are distinct ------------------------------


async def test_rotation_retention_and_expiry() -> None:
    ring, store, clock = await _ring()
    binder = HmacSubjectBinder(ring, retention=POLICY)
    sc = make_ctx()
    old = binder.bind(sc, "run-1")
    store.rotate()
    await ring.refresh()
    assert ring.version_state(1) is KeyVersionState.RETAINED
    assert ring.version_state(2) is KeyVersionState.CURRENT
    assert binder.matches(sc, "run-1", old)
    clock.now += RETENTION - timedelta(seconds=1)
    await ring.refresh()
    assert binder.matches(sc, "run-1", old)
    clock.now += timedelta(seconds=1)
    await ring.refresh()
    assert ring.version_state(1) is KeyVersionState.EXPIRED
    assert not binder.matches(sc, "run-1", old)
    assert ring.version_state(99) is KeyVersionState.UNKNOWN


async def test_revocation_is_durable_first_effective_and_audited() -> None:
    ring, store, _ = await _ring()
    store.rotate()
    await ring.refresh()
    binder = HmacSubjectBinder(ring, retention=POLICY)
    stored = binder.bind(make_ctx(), "run-1")
    assert stored is not None
    audit = RecordingAudit()
    sink = GuaranteedAuditSink(audit, Outbox(), Alerts())
    await revoke_subject_key_version(
        ring,
        store,
        1,
        audit=sink,
        tenant_id="tenant-a",
        agent_id="agent-a",
        revoked_by="customer-admin",
        reason_code="key_compromised",
        now=NOW,
    )
    assert store.revocations == [1]
    assert ring.version_state(1) is KeyVersionState.REVOKED
    [event] = audit.events
    assert event.event_type is AuditEventType.SUBJECT_KEY_REVOKED
    await ring.refresh()  # durable: still revoked after reload from the store
    assert ring.version_state(1) is KeyVersionState.REVOKED and ring.key(1) is None


async def test_rotation_and_expiry_emit_no_revocation_event() -> None:
    ring, store, clock = await _ring()
    audit = RecordingAudit()
    store.rotate()
    clock.now += RETENTION
    await ring.refresh()
    assert ring.version_state(1) is KeyVersionState.EXPIRED
    assert audit.events == [] and store.revocations == []


async def test_failed_durable_revocation_changes_nothing() -> None:
    ring, store, _ = await _ring()
    store.rotate()
    await ring.refresh()
    store.fail_revoke = True
    audit = RecordingAudit()
    with pytest.raises(OSError):
        await revoke_subject_key_version(
            ring,
            store,
            1,
            audit=GuaranteedAuditSink(audit, Outbox(), Alerts()),
            tenant_id="tenant-a",
            agent_id="agent-a",
            revoked_by="admin",
            reason_code="key_compromised",
            now=NOW,
        )
    assert ring.version_state(1) is KeyVersionState.RETAINED and audit.events == []


async def test_current_version_cannot_be_revoked() -> None:
    ring, store, _ = await _ring()
    with pytest.raises(ValueError, match="rotate"):
        await revoke_subject_key_version(
            ring,
            store,
            1,
            audit=GuaranteedAuditSink(RecordingAudit(), Outbox(), Alerts()),
            tenant_id="tenant-a",
            agent_id="agent-a",
            revoked_by="admin",
            reason_code="key_compromised",
            now=NOW,
        )
    assert store.revocations == []


@pytest.mark.parametrize(
    ("outbox_fails", "alerts_fail", "raises", "queued", "alert_codes"),
    [
        (False, False, False, 1, ["audit_delivery_deferred"]),
        (False, True, False, 1, []),
        (True, False, True, 0, ["audit_delivery_failed"]),
        (True, True, True, 0, []),
    ],
)
async def test_revocation_survives_audit_delivery_failure(
    outbox_fails: bool, alerts_fail: bool, raises: bool, queued: int, alert_codes: list[str]
) -> None:
    ring, store, _ = await _ring()
    store.rotate()
    await ring.refresh()
    outbox, alerts = Outbox(fail=outbox_fails), Alerts(fail=alerts_fail)
    sink = GuaranteedAuditSink(RecordingAudit(fail=True), outbox, alerts)

    async def revoke() -> None:
        await revoke_subject_key_version(
            ring,
            store,
            1,
            audit=sink,
            tenant_id="tenant-a",
            agent_id="agent-a",
            revoked_by="customer-admin",
            reason_code="key_compromised",
            now=NOW,
        )

    if raises:
        with pytest.raises(AuditDeliveryError):
            await revoke()
    else:
        await revoke()
    assert ring.version_state(1) is KeyVersionState.REVOKED  # always in force
    assert store.revocations == [1]
    assert len(outbox.events) == queued
    assert [code for code, _ in alerts.alerts] == alert_codes
    for _, attributes in alerts.alerts:
        assert set(attributes) == {"event_type", "event_id"}
