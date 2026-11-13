"""K2-E2 closure (D16-C, 2026-11-13) on a DISPOSABLE database with gated 0025:

* F1 cancellation of a PENDING reset (reason, actor, person, time; never an approved one; scope);
  cancellation racing approval has exactly one outcome;
* F2 at most one active reset per tenant and environment (database-enforced; simultaneous
  requests; after cancellation, expiry and approval);
* F3 the durable chained outbox and the failure policy (no approval before the request's
  evidence is acknowledged; acknowledgement exact and idempotent; the outbox immutable);
* F4 individual administrators (shared bootstrap login refused, one login per person, one
  person per login, provisioning only, scope, deregistration, requester ≠ approver PERSON) and
  authentication evidence on every history row."""

import asyncio
import hashlib
from collections.abc import AsyncIterator
from typing import Any

import asyncpg
import pytest

from panasa_providers_postgres.connection import connect
from panasa_providers_postgres.migrations import migrate
from tests.conftest import (
    ProvisionedDatabase,
    create_database,
    drop_database,
    security_admin,
)
from tests.test_recovery_identity_and_floor import (
    APPROVE,
    ENV,
    GATES,
    REQUEST,
    Logins,
    acknowledge_all,
    admin,
    as_settings,
    digest,
    exporter,
    superuser,
    updater,
)

CANCEL = "SELECT panasa.cancel_trust_floor_reset($1, $2)"
World = tuple[ProvisionedDatabase, Logins]


@pytest.fixture(scope="module")
async def world() -> AsyncIterator[World]:
    db = await create_database()
    migrator = await db.connection("panasa_migrator")
    try:
        assert await migrate(migrator, activate=GATES) == [24, 25]
    finally:
        await migrator.close()
    logins = Logins(db)
    try:
        yield db, logins
    finally:
        await drop_database(db)
        await logins.drop()


async def history(db: ProvisionedDatabase, tenant: str) -> list[dict[str, Any]]:
    connection = await db.connection("postgres")
    try:
        rows = await connection.fetch(
            "SELECT * FROM panasa.trust_version_floor_history WHERE tenant_id = $1 ORDER BY id",
            tenant,
        )
    finally:
        await connection.close()
    return [dict(r) for r in rows]


async def request_row(db: ProvisionedDatabase, request: str) -> dict[str, Any]:
    connection = await db.connection("postgres")
    try:
        row = await connection.fetchrow(
            "SELECT * FROM panasa.trust_floor_reset_requests WHERE request_id = $1", request
        )
    finally:
        await connection.close()
    assert row is not None
    return dict(row)


async def operational(settings: Any, tenant: str, target: int = 0) -> str:
    return str(
        await as_settings(settings, REQUEST, tenant, target, "operational", [], "drill reset x1")
    )


# --- F1 cancellation ----------------------------------------------------------------------------


async def test_a_pending_reset_is_cancelled_with_actor_reason_and_time(world: World) -> None:
    db = world[0]
    tenant = "tenant-gov-c1"
    first, second = await admin(world, tenant), await admin(world, tenant)
    request = await operational(first, tenant)
    with pytest.raises(asyncpg.RaiseError, match="reason"):
        await as_settings(second, CANCEL, request, "short")
    await as_settings(second, CANCEL, request, "requested in error by the on-call admin")
    row = await request_row(db, request)
    assert row["status"] == "cancelled" and row["cancelled_at"] is not None
    assert row["cancelled_by_person"] and row["cancelled_by_person"] != row["requested_by_person"]
    assert row["cancel_reason"] == "requested in error by the on-call admin"
    [cancelled] = [h for h in await history(db, tenant) if h["action"] == "reset_cancelled"]
    assert cancelled["request_id"] == request and cancelled["actor_person"]
    with pytest.raises(asyncpg.RaiseError, match="no pending"):  # never approved afterwards
        await as_settings(second, APPROVE, request)


async def test_the_requester_may_cancel_their_own_request(world: World) -> None:
    tenant = "tenant-gov-c2"
    first = await admin(world, tenant)
    request = await operational(first, tenant)
    await as_settings(first, CANCEL, request, "withdrawn by the requester before review")
    assert (await request_row(world[0], request))["status"] == "cancelled"


async def test_an_executed_reset_is_never_cancelled_or_reversed(world: World) -> None:
    db = world[0]
    tenant = "tenant-gov-c3"
    first, second, export = (
        await admin(world, tenant),
        await admin(world, tenant),
        await exporter(world),
    )
    request = await operational(first, tenant)
    await acknowledge_all(export)
    await as_settings(second, APPROVE, request)
    with pytest.raises(asyncpg.RaiseError, match="never be cancelled or reversed"):
        await as_settings(first, CANCEL, request, "trying to undo an executed reset")
    assert (await request_row(db, request))["status"] == "approved"
    with pytest.raises(asyncpg.RaiseError, match=r"immutable|never change"):
        await superuser(
            db,
            "UPDATE panasa.trust_floor_reset_requests SET status = 'cancelled', "
            f"cancelled_at = now(), cancel_reason = 'rewrite history' WHERE request_id = "
            f"'{request}'",
        )


async def test_cancellation_respects_tenant_and_environment(world: World) -> None:
    tenant = "tenant-gov-c4"
    first = await admin(world, tenant)
    elsewhere = await admin(world, "tenant-gov-other")
    other_environment = await admin(world, tenant, "test")
    request = await operational(first, tenant)
    for outsider in (elsewhere, other_environment):
        with pytest.raises(asyncpg.RaiseError, match="outside"):
            await as_settings(outsider, CANCEL, request, "not my tenant or environment")
    assert (await request_row(world[0], request))["status"] == "pending"


async def test_cancellation_racing_approval_has_exactly_one_outcome(world: World) -> None:
    db = world[0]
    export = await exporter(world)
    for attempt in range(4):
        tenant = f"tenant-gov-race-{attempt}"
        first, second = await admin(world, tenant), await admin(world, tenant)
        request = await operational(first, tenant)
        await acknowledge_all(export)
        outcomes = await asyncio.gather(
            as_settings(first, CANCEL, request, "cancelled while it was being approved"),
            as_settings(second, APPROVE, request),
            return_exceptions=True,
        )
        failures = [o for o in outcomes if isinstance(o, BaseException)]
        assert len(failures) == 1, outcomes  # exactly one of cancel / approve
        row = await request_row(db, request)
        actions = [h["action"] for h in await history(db, tenant)]
        if row["status"] == "approved":
            assert "reset_cancelled" not in actions and "reset_approved" in actions
        else:
            assert row["status"] == "cancelled"
            assert "reset_approved" not in actions and "reset_cancelled" in actions


# --- F2 one active reset --------------------------------------------------------------------


async def test_only_one_active_reset_per_tenant_and_environment(world: World) -> None:
    db = world[0]
    tenant = "tenant-gov-a1"
    first, second, export = (
        await admin(world, tenant),
        await admin(world, tenant),
        await exporter(world),
    )
    request = await operational(first, tenant)
    with pytest.raises(asyncpg.RaiseError, match="active reset already exists"):
        await operational(second, tenant)
    other_env_admin = await admin(world, tenant, "test")
    assert await as_settings(  # another environment is independent
        other_env_admin,
        "SELECT panasa.request_trust_floor_reset($1, 'test', 0, 'operational', '{}', $2)",
        tenant,
        "independent environment drill",
    )
    await as_settings(first, CANCEL, request, "cancelled to allow a corrected request")
    corrected = await operational(second, tenant)  # after cancellation: allowed
    await acknowledge_all(export)
    await as_settings(first, APPROVE, corrected)
    assert await operational(first, tenant, target=0)  # after approval: allowed again
    assert (await request_row(db, corrected))["status"] == "approved"


async def test_an_expired_request_no_longer_blocks_a_new_one(world: World) -> None:
    db = world[0]
    tenant = "tenant-gov-a2"
    first = await admin(world, tenant)
    stale = await operational(first, tenant)
    await superuser(
        db,
        "ALTER TABLE panasa.trust_floor_reset_requests DISABLE TRIGGER reset_requests_guard; "
        "UPDATE panasa.trust_floor_reset_requests SET requested_at = clock_timestamp() - "
        f"interval '25 hours' WHERE request_id = '{stale}'; "
        "ALTER TABLE panasa.trust_floor_reset_requests ENABLE TRIGGER reset_requests_guard",
    )
    fresh = await operational(first, tenant)
    assert (await request_row(db, stale))["status"] == "expired"
    expired = [h for h in await history(db, tenant) if h["action"] == "reset_expired"]
    assert [h["request_id"] for h in expired] == [stale]
    assert (await request_row(db, fresh))["status"] == "pending"


async def test_simultaneous_requests_have_exactly_one_winner(world: World) -> None:
    db = world[0]
    for attempt in range(4):
        tenant = f"tenant-gov-sim-{attempt}"
        first, second = await admin(world, tenant), await admin(world, tenant)
        outcomes = await asyncio.gather(
            operational(first, tenant), operational(second, tenant), return_exceptions=True
        )
        winners = [o for o in outcomes if isinstance(o, str)]
        losers = [o for o in outcomes if isinstance(o, BaseException)]
        assert len(winners) == 1 and len(losers) == 1, outcomes
        assert "active reset already exists" in str(losers[0])
        connection = await db.connection("postgres")
        try:
            pending = await connection.fetchval(
                "SELECT count(*) FROM panasa.trust_floor_reset_requests WHERE tenant_id = $1 "
                "AND status = 'pending'",
                tenant,
            )
        finally:
            await connection.close()
        assert pending == 1


# --- F3 outbox and failure policy -------------------------------------------------------------


async def test_every_history_row_is_chained_into_the_outbox(world: World) -> None:
    db = world[0]
    tenant = "tenant-gov-o1"
    first = await admin(world, tenant)
    await operational(first, tenant)
    connection = await db.connection("postgres")
    try:
        rows = await connection.fetch(
            "SELECT o.*, h.id AS hid FROM panasa.trust_audit_outbox o JOIN "
            "panasa.trust_version_floor_history h ON h.id = o.history_id WHERE o.tenant_id = $1 "
            "AND o.environment = 'production' ORDER BY o.seq",
            tenant,
        )
    finally:
        await connection.close()
    assert [r["action"] for r in rows] == ["admin_registered", "reset_requested"]
    prev = None
    for row in rows:
        assert row["prev_digest"] == prev
        expected = hashlib.sha256(((prev or "") + row["body"]).encode()).hexdigest()
        assert row["digest"] == expected
        prev = row["digest"]


async def test_no_approval_before_the_request_evidence_is_acknowledged(world: World) -> None:
    tenant = "tenant-gov-o2"
    first, second, export = (
        await admin(world, tenant),
        await admin(world, tenant),
        await exporter(world),
    )
    request = await operational(first, tenant)
    with pytest.raises(asyncpg.RaiseError, match="evidence_not_exported"):
        await as_settings(second, APPROVE, request)
    assert await acknowledge_all(export) >= 1
    await as_settings(second, APPROVE, request)


async def test_acknowledgement_is_exact_idempotent_and_exporter_only(world: World) -> None:
    db = world[0]
    tenant = "tenant-gov-o3"
    first, export = await admin(world, tenant), await exporter(world)
    await operational(first, tenant)
    connection = await connect(export, application_name="t")
    try:
        [row, *_] = await connection.fetch("SELECT * FROM panasa.trust_audit_pending(1000)")
        with pytest.raises(asyncpg.RaiseError, match="digest mismatch"):
            await connection.fetchval(
                "SELECT panasa.acknowledge_trust_audit($1, $2, 'r')", row["seq"], "0" * 64
            )
        ack = "SELECT panasa.acknowledge_trust_audit($1, $2, 'receipt-1')"
        assert await connection.fetchval(ack, row["seq"], row["digest"]) is True
        assert await connection.fetchval(ack, row["seq"], row["digest"]) is False  # retry
        with pytest.raises(asyncpg.InsufficientPrivilegeError):  # no direct table access
            await connection.fetch("SELECT * FROM panasa.trust_audit_outbox")
    finally:
        await connection.close()
    for outsider in (first, db.settings("panasa_ops")):
        with pytest.raises((asyncpg.InsufficientPrivilegeError, asyncpg.RaiseError)):
            await as_settings(outsider, "SELECT count(*) FROM panasa.trust_audit_pending(10)")


# --- F4 individual administrators ---------------------------------------------------------------


async def test_the_shared_bootstrap_login_can_no_longer_reset(world: World) -> None:
    db = world[0]
    with pytest.raises(asyncpg.RaiseError, match="individually registered"):
        await security_admin(db, REQUEST, "tenant-gov-f1", 0, "operational", [], "shared login x")
    provisioner = await db.connection("panasa_provisioner")
    try:
        with pytest.raises(asyncpg.RaiseError, match="shared bootstrap login"):
            await provisioner.execute(
                "SELECT panasa.register_security_administrator('panasa_secadmin_login', "
                "'person-shared', 'https://idp', 'sub', 'webauthn', now(), 'tenant-gov-f1', "
                "'production')"
            )
    finally:
        await provisioner.close()


async def test_one_login_per_person_and_one_person_per_login(world: World) -> None:
    db, logins = world
    role, _ = await logins.create("secadm", "panasa_secadmin")
    other, _ = await logins.create("secadm", "panasa_secadmin")
    register = (
        "SELECT panasa.register_security_administrator($1, $2, 'https://idp.customer.test', "
        "$3, 'totp', clock_timestamp(), 'tenant-gov-f2', 'production')"
    )
    provisioner = await db.connection("panasa_provisioner")
    try:
        await provisioner.execute(register, role, "person-anna", "sub-anna")
        with pytest.raises(asyncpg.RaiseError, match="shared login refused"):
            await provisioner.execute(register, role, "person-ben", "sub-ben")
        with pytest.raises(asyncpg.RaiseError, match="already holds"):
            await provisioner.execute(register, other, "person-anna", "sub-anna-2")
    finally:
        await provisioner.close()


async def test_only_identity_provisioning_registers_administrators(world: World) -> None:
    db, logins = world
    role, _ = await logins.create("secadm", "panasa_secadmin")
    plain, _ = await logins.create("plain")
    tenant = "tenant-gov-f3"
    registered = await admin(world, tenant)
    for settings in (registered, db.settings("panasa_secadmin_login")):  # never self-service
        with pytest.raises((asyncpg.InsufficientPrivilegeError, asyncpg.RaiseError)):
            await as_settings(
                settings,
                "SELECT panasa.register_security_administrator($1, 'p-x1', 'https://idp', "
                "'s', 'webauthn', now(), $2, 'production')",
                role,
                tenant,
            )
    provisioner = await db.connection("panasa_provisioner")
    try:
        with pytest.raises(asyncpg.RaiseError, match="not a member of security"):
            await provisioner.execute(
                "SELECT panasa.register_security_administrator($1, 'p-plain', 'https://idp', "
                "'s', 'webauthn', now(), $2, 'production')",
                plain,
                tenant,
            )
        with pytest.raises(asyncpg.RaiseError, match="MFA"):
            await provisioner.execute(
                "SELECT panasa.register_security_administrator($1, 'p-nomfa', 'https://idp', "
                "'s', 'webauthn', now() + interval '1 hour', $2, 'production')",
                role,
                tenant,
            )
    finally:
        await provisioner.close()


async def test_a_workload_member_can_never_be_an_administrator(world: World) -> None:
    db, logins = world
    both, _ = await logins.create("secadm", "panasa_secadmin", "panasa_runtime")
    provisioner = await db.connection("panasa_provisioner")
    try:
        with pytest.raises(asyncpg.RaiseError, match="no workload or operations role"):
            await provisioner.execute(
                "SELECT panasa.register_security_administrator($1, 'p-both', 'https://idp', "
                "'s', 'webauthn', now(), 'tenant-gov-f4', 'production')",
                both,
            )
    finally:
        await provisioner.close()


async def test_a_new_login_never_lets_a_person_approve_their_own_request(world: World) -> None:
    """Deregistration then a new login for the SAME person: still the requester."""
    db, logins = world
    tenant = "tenant-gov-f5"
    export = await exporter(world)
    old, old_password = await logins.create("secadm", "panasa_secadmin")
    new, new_password = await logins.create("secadm", "panasa_secadmin")
    register = (
        "SELECT panasa.register_security_administrator($1, 'person-cara', "
        "'https://idp.customer.test', $2, 'webauthn', clock_timestamp(), $3, 'production')"
    )
    provisioner = await db.connection("panasa_provisioner")
    try:
        await provisioner.execute(register, old, "sub-cara-1", tenant)
    finally:
        await provisioner.close()
    request = await operational(logins.settings(old, old_password), tenant)
    await acknowledge_all(export)
    provisioner = await db.connection("panasa_provisioner")
    try:
        await provisioner.execute("SELECT panasa.deregister_security_administrator($1)", old)
        await provisioner.execute(register, new, "sub-cara-2", tenant)
    finally:
        await provisioner.close()
    with pytest.raises(asyncpg.RaiseError, match="independent approval"):
        await as_settings(logins.settings(new, new_password), APPROVE, request)
    with pytest.raises(asyncpg.RaiseError, match="individually registered"):  # deregistered
        await as_settings(logins.settings(old, old_password), CANCEL, request, "old login x123")


async def test_every_history_row_carries_authentication_evidence(world: World) -> None:
    db = world[0]
    tenant = "tenant-gov-f6"
    first = await admin(world, tenant)
    await operational(first, tenant)
    [requested] = [h for h in await history(db, tenant) if h["action"] == "reset_requested"]
    assert requested["actor_person"] and requested["actor_person"].startswith("person-")
    assert requested["backend_pid"] is not None
    assert requested["actor"] != "panasa_secadmin_login"


async def test_trust_updater_registration_needs_an_individual_in_scope(world: World) -> None:
    db, logins = world
    role, _ = await logins.create("trustupd")
    with pytest.raises(asyncpg.RaiseError, match="individually registered"):
        await security_admin(
            db, "SELECT panasa.register_trust_updater($1, 'tenant-gov-f7', 'production')", role
        )
    elsewhere = await admin(world, "tenant-gov-elsewhere")
    with pytest.raises(asyncpg.RaiseError, match="outside"):
        await as_settings(
            elsewhere,
            "SELECT panasa.register_trust_updater($1, 'tenant-gov-f7', 'production')",
            role,
        )
    _, upd = await updater(world, "tenant-gov-f7")  # an in-scope individual registers it
    assert await upd.raise_to("tenant-gov-f7", ENV, 1, digest(1), "root-1") == "raised"
