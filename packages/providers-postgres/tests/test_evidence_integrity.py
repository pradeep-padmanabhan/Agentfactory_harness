"""K2E2-N2 (D16-C, 2026-11-14): the privileged migration-role boundary and DETECTION of evidence
tampering, on DISPOSABLE databases with gated 0025 (a fresh database per destructive test).

The migration role owns the evidence objects, so it can disable triggers, TRUNCATE, alter
tables and replace functions: none of that is prevented, and ownership is unchanged. Proven
here: each such action is DETECTED by the read-only integrity monitor (operations login)
against a baseline captured after activation and the external immutable copy; and the
migration role holds no runtime, security-administration, provisioning or exporter capability."""

from collections.abc import AsyncIterator
from dataclasses import dataclass
from pathlib import Path

import asyncpg
import pytest

from panasa_providers_postgres.evidence_integrity import (
    EvidenceFingerprint,
    EvidenceIntegrityMonitor,
    IntegrityReport,
)
from panasa_providers_postgres.migrations import migrate
from panasa_providers_postgres.trust_audit_export import (
    LocalObjectLockStore,
    PgTrustAuditOutbox,
    TrustAuditExporter,
)
from tests.conftest import ProvisionedDatabase, create_database, drop_database
from tests.test_recovery_identity_and_floor import (
    APPROVE,
    ENV,
    GATES,
    REQUEST,
    Logins,
    admin,
    as_settings,
    digest,
    exporter,
    updater,
)

TENANT = "tenant-n2"


@dataclass
class World:
    db: ProvisionedDatabase
    logins: Logins
    exporter: TrustAuditExporter
    store: LocalObjectLockStore
    monitor: EvidenceIntegrityMonitor
    baseline: EvidenceFingerprint

    @property
    def env(self) -> tuple[ProvisionedDatabase, Logins]:
        return self.db, self.logins

    def external(self) -> list[tuple[str, str, int, str]]:
        """(tenant, environment, seq, digest) read from the immutable copy itself."""
        records = []
        for path in self.store.root.glob("*.json"):
            if path.name.endswith(".lock.json"):
                continue
            _, tenant, environment, tail = (
                path.name.removesuffix(".json").removesuffix(".json").split("__")
            )
            seq, digest_ = tail.split("-")
            records.append((tenant, environment, int(seq), digest_))
        return sorted(records, key=lambda r: r[2])

    async def check(self) -> IntegrityReport:
        return await self.monitor.check(self.baseline, self.external())

    async def as_migrator(self, sql: str) -> None:
        connection = await self.db.connection("panasa_migrator")
        try:
            await connection.execute(sql)
        finally:
            await connection.close()


def codes(report: IntegrityReport) -> set[str]:
    return {f.code for f in report.findings}


@pytest.fixture
async def world(tmp_path: Path) -> AsyncIterator[World]:
    """A real evidence trail: a raised floor, a two-person root-compromise reset (request,
    export, approval, revocation), all delivered to a local write-once store; then the
    post-activation baseline taken by the operations login."""
    db = await create_database()
    migrator = await db.connection("panasa_migrator")
    try:
        assert await migrate(migrator, activate=GATES) == [24, 25]
    finally:
        await migrator.close()
    logins = Logins(db)
    try:
        env = (db, logins)
        _, upd = await updater(env, TENANT)
        assert await upd.raise_to(TENANT, ENV, 3, digest(3), "root-1") == "raised"
        first, second = await admin(env, TENANT), await admin(env, TENANT)
        store = LocalObjectLockStore(tmp_path / "immutable")
        export = TrustAuditExporter(PgTrustAuditOutbox(await exporter(env)), store)
        request = await as_settings(
            first, REQUEST, TENANT, 0, "root_compromise", ["root-1"], "n2 drill: root-1 lost"
        )
        assert (await export.run_once()).alert is None
        await as_settings(second, APPROVE, request)
        assert (await export.run_once()).alert is None
        monitor = EvidenceIntegrityMonitor(db.settings("panasa_ops"))
        yield World(db, logins, export, store, monitor, await monitor.baseline())
    finally:
        await drop_database(db)
        await logins.drop()


async def test_an_untouched_trail_is_clean_and_registrations_do_not_alarm(world: World) -> None:
    report = await world.check()
    assert report.ok, report.findings
    assert report.fingerprint.digest == world.baseline.digest
    await admin(world.env, TENANT)  # a legitimate registration after the baseline
    assert (await world.check()).ok
    assert len(world.external()) >= 6


async def test_the_fingerprint_is_deterministic_across_databases(world: World) -> None:
    other = await create_database()
    try:
        migrator = await other.connection("panasa_migrator")
        try:
            await migrate(migrator, activate=GATES)
        finally:
            await migrator.close()
        fresh = await EvidenceIntegrityMonitor(other.settings("panasa_ops")).baseline()
    finally:
        await drop_database(other)
    # registrations only add CLASSES of grantees the populated database also has
    differing = {
        k for k in world.baseline.objects if world.baseline.objects[k] != fresh.objects.get(k)
    }
    assert set(world.baseline.objects) == set(fresh.objects)
    assert all(k.startswith("function:") for k in differing)  # registered-login classes only


async def test_a_disabled_trigger_is_detected(world: World) -> None:
    await world.as_migrator(
        "ALTER TABLE panasa.trust_version_floor_history DISABLE TRIGGER history_append_only"
    )
    report = await world.check()
    assert "trigger_disabled" in codes(report) and "structure_changed" in codes(report)


async def test_an_update_hidden_by_re_enabling_the_trigger_is_detected(world: World) -> None:
    await world.as_migrator(
        "ALTER TABLE panasa.trust_version_floor_history DISABLE TRIGGER history_append_only; "
        "UPDATE panasa.trust_version_floor_history SET reason = 'nothing happened' "
        "WHERE action = 'reset_requested'; "
        "ALTER TABLE panasa.trust_version_floor_history ENABLE TRIGGER history_append_only"
    )
    report = await world.check()
    assert codes(report) == {"history_diverges_from_outbox"}


async def test_outbox_truncation_is_detected_against_the_external_copy(world: World) -> None:
    await world.as_migrator("TRUNCATE panasa.trust_audit_outbox")
    report = await world.check()
    assert {"external_record_missing", "history_without_outbox"} <= codes(report)


async def test_an_identity_reset_is_detected(world: World) -> None:
    await world.as_migrator("TRUNCATE panasa.trust_audit_outbox RESTART IDENTITY")
    assert "identity_reset" in codes(await world.check())


async def test_history_truncation_is_detected(world: World) -> None:
    await world.as_migrator("TRUNCATE panasa.trust_version_floor_history")
    report = await world.check()
    assert {"outbox_without_history", "evidence_without_history"} <= codes(report)


async def test_complete_wipe_is_still_detected_by_the_external_copy(world: World) -> None:
    await world.as_migrator(
        "TRUNCATE panasa.trust_version_floor_history, panasa.trust_audit_outbox, "
        "panasa.trust_root_revocations, panasa.trust_floor_reset_requests, "
        "panasa.trust_version_floors RESTART IDENTITY"
    )
    report = await world.check()
    assert {"external_record_missing", "identity_reset"} <= codes(report)


@pytest.mark.parametrize(
    ("sql", "expected"),
    [
        (
            "ALTER FUNCTION panasa.approve_trust_floor_reset(text) SET search_path = public",
            {"structure_changed"},
        ),
        (
            "CREATE OR REPLACE FUNCTION panasa._outbox_guard() RETURNS trigger LANGUAGE plpgsql "
            "AS $$ BEGIN RETURN NEW; END $$",
            {"structure_changed"},
        ),
        (
            "DROP TRIGGER outbox_guard ON panasa.trust_audit_outbox",
            {"trigger_missing", "object_missing"},
        ),
        (
            "ALTER TABLE panasa.trust_version_floor_history ADD COLUMN note text",
            {"structure_changed", "history_diverges_from_outbox"},
        ),
        (
            "ALTER TABLE panasa.trust_audit_outbox NO FORCE ROW LEVEL SECURITY",
            {"structure_changed"},
        ),
        (
            "CREATE RULE hide AS ON DELETE TO panasa.trust_root_revocations DO INSTEAD NOTHING",
            {"structure_changed"},
        ),
        (
            "CREATE TRIGGER extra BEFORE INSERT ON panasa.trust_audit_outbox FOR EACH ROW "
            "EXECUTE FUNCTION panasa._append_only()",
            {"object_added"},
        ),
    ],
)
async def test_schema_and_function_changes_are_detected(
    world: World, sql: str, expected: set[str]
) -> None:
    await world.as_migrator(sql)
    assert expected <= codes(await world.check())


async def test_a_grant_to_an_unregistered_principal_is_detected(world: World) -> None:
    role, _ = await world.logins.create("plain")
    await world.as_migrator(
        "GRANT EXECUTE ON FUNCTION panasa.request_trust_floor_reset(text, text, bigint, text, "
        f"text[], text) TO {role}"
    )
    report = await world.check()
    assert any(f.code == "unexpected_grantee" and f.detail == role for f in report.findings)


# --- the migration-role boundary ----------------------------------------------------------------


async def test_the_migration_role_holds_no_runtime_admin_or_exporter_capability(
    world: World,
) -> None:
    connection = await world.db.connection("postgres")
    try:
        role = await connection.fetchrow(
            "SELECT rolsuper, rolcreaterole, rolbypassrls, rolconnlimit FROM pg_roles "
            "WHERE rolname = 'panasa_migrator'"
        )
        member_of = {
            r["g"]
            for r in await connection.fetch(
                "SELECT g.rolname AS g FROM pg_roles g WHERE pg_has_role('panasa_migrator', "
                "g.oid, 'MEMBER') AND g.rolname <> 'panasa_migrator'"
            )
        }
        holders = {
            r["m"]
            for r in await connection.fetch(
                "SELECT m.rolname AS m FROM pg_roles m WHERE pg_has_role(m.oid, "
                "'panasa_migrator', 'MEMBER') AND m.rolname NOT IN ('panasa_migrator') "
                "AND NOT m.rolsuper"
            )
        }
    finally:
        await connection.close()
    assert not role["rolsuper"] and not role["rolcreaterole"] and not role["rolbypassrls"]
    assert 0 < role["rolconnlimit"] <= 2
    assert member_of.isdisjoint(
        {
            "panasa_runtime",
            "panasa_factory",
            "panasa_decider",
            "panasa_secadmin",
            "panasa_provisioner",
            "panasa_ops",
            "panasa_record_relay",
        }
    )
    assert holders == set()  # no runtime, tenant or operations login can act as the migrator

    migrator = await world.db.connection("panasa_migrator")
    try:
        [row] = await migrator.fetch(
            "SELECT seq, digest FROM panasa.trust_audit_outbox ORDER BY seq DESC LIMIT 1"
        )
        with pytest.raises(asyncpg.RaiseError, match="exporter"):
            await migrator.fetchval(
                "SELECT panasa.acknowledge_trust_audit($1, $2, 'forged')",
                row["seq"],
                row["digest"],
            )
        for sql in (
            "SELECT panasa.register_trust_audit_exporter('panasa_migrator')",
            "SELECT panasa.register_security_administrator('panasa_migrator', 'p', "
            "'https://idp', 's', 'webauthn', now(), 't', 'production', 'jti-migrator', "
            "repeat('0', 64))",
        ):
            with pytest.raises(asyncpg.RaiseError, match="provisioning only"):
                await migrator.fetchval(sql)
        with pytest.raises(asyncpg.RaiseError, match="security administration"):
            await migrator.fetchval(
                "SELECT panasa.request_trust_floor_reset('t', 'production', 0, 'operational', "
                "'{}', 'migrator tries a reset')"
            )
    finally:
        await migrator.close()


async def test_the_monitor_runs_read_only(world: World) -> None:
    ops = await world.db.connection("panasa_ops")
    try:
        with pytest.raises(asyncpg.PostgresError):
            await ops.execute("INSERT INTO panasa.trust_updaters VALUES ('x', 't', 'test', 'x')")
    finally:
        await ops.close()


def test_a_baseline_round_trips_through_its_external_form() -> None:
    baseline = EvidenceFingerprint({"table:x": "a" * 64, "function:f()": "b" * 64})
    restored = EvidenceFingerprint.from_json(baseline.to_json())
    assert restored == baseline and restored.digest == baseline.digest
