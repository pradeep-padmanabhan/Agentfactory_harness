"""Apply migration 0023 to the designated isolated PERSISTENT development database
``panasa_devact_0019`` (D16-C A-1, approved 2026-11-11). LOCAL ONLY. Same controlled
procedure as 0022 (``devact_0022_apply.py``), with 0023's allowlist.

    cd packages/providers-postgres
    .venv/Scripts/python.exe ../../deploy/local/devact_0023_apply.py

Before (each must pass, otherwise nothing is applied):
 1. only the two development tenants' data is present;
 2. no unresolved review or reconciliation item (read-only preflight, decider login);
 3. schema exactly 0001-0022 with every checksum matching this release; 0023 the only pending
    migration and byte-identical to the release's;
 4. release compatibility: this release (2b7534b+) refuses the 0022 schema, the previous
    release (86fe1b1, 0001-0022) starts;
 5. a complete privilege inventory (effective, including inherited; direct ACLs; policies;
    DEFAULT privileges) and the relay group's rights on EVERY database of the cluster (none);
 6. a backup, verified by restoring it into a disposable database (ledger, records, complete
    inventory identical);
 7. a REHEARSAL: 0023 applied to that restored copy, and its privilege and data changes
    checked against an explicit allowlist. Anything outside it stops the procedure.

Apply: ``panasa-db migrate`` (exactly [23]). After: the privilege diff must EQUAL the
rehearsal's; history 1-23; records unchanged; runtime decision privileges still revoked;
tenant isolation; relay and Decision Authority privileges; start-up compatibility; and
fail-closed authorisation (no customer-signed checkpoint exists: the revocation state is
``no_checkpoint``, so every decision is refused; nor are there signed records). No relay login is provisioned and the relay group gets no CONNECT here (both
are a separate, later step). Writes nothing else. The M1 rollback and the emergency script
are NOT run.

Evidence: ``docs/architecture/evidence/d16c_db/devact_0023/apply.json``."""

import asyncio
import hashlib
import json
import os
import secrets
import subprocess
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

PACKAGE = Path.cwd()
REPO = PACKAGE.parents[1]
sys.path.insert(0, str(PACKAGE))
sys.path.insert(0, str(REPO / "deploy" / "local"))
sys.path.insert(0, str(REPO / "decision-authority" / "src"))

import asyncpg  # noqa: E402
from cryptography.hazmat.primitives import serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ed25519  # noqa: E402
from devact_0021_apply import (  # noqa: E402
    CONTAINER,
    DA_PYTHON,
    DB,
    STATE,
    TENANTS,
    cli,
    docker,
    ledger,
    login,
    preflight,
    superuser,
)
from panasa_decision_authority.activation_trust import ActivationTrust  # noqa: E402
from panasa_decision_authority.revocation_readiness import (  # noqa: E402
    ReadinessState,
    assess,
    authorised_when_ready,
)
from panasa_providers_postgres.connection import connect  # noqa: E402
from panasa_providers_postgres.decision_authority import DecisionAuthorityStore  # noqa: E402
from panasa_providers_postgres.migrations import bundled, migrate, verify_schema  # noqa: E402
from panasa_providers_postgres.pools import StaticTenantPools  # noqa: E402
from panasa_providers_postgres.shared_cluster_lock import claim_shared_cluster  # noqa: E402
from panasa_providers_postgres.tenancy import role_name  # noqa: E402
from panasa_runtime_core.registry.descriptors import RuntimeEnvironment  # noqa: E402

from tests.conftest import SECRETS, ProvisionedDatabase, drop_database, role_settings  # noqa: E402
from tests.privilege_inventory import diff, inventory  # noqa: E402
from tests.test_decision_authority_contract import (  # noqa: E402
    _fingerprint,
    _runtime_privileges,
    forbidden,
)

EVIDENCE = REPO / "docs" / "architecture" / "evidence" / "d16c_db" / "devact_0023"
RELAY = "panasa_record_relay"
NEW_OBJECTS = ("activation_revocation_checkpoints",)
RELAY_ALLOWED = ("table:activation_revocation_checkpoints:INSERT",)
RELAY_AFTER_0022 = [
    "function:append_audit_event(event text):EXECUTE DEFINER",
    "function:session_tenant():EXECUTE DEFINER",
    "schema:panasa:USAGE",
    "table:activation_records:INSERT",
    "table:activation_revocations:INSERT",
    "table:schema_migrations:SELECT",
]


def principals() -> dict[str, str]:
    found = {
        f"{t} {w} login": role_name(t, w)  # type: ignore[arg-type]
        for t in TENANTS
        for w in ("runtime", "factory", "decider")
    }
    found.update(
        {
            "relay group": RELAY,
            "migrator": "panasa_migrator",
            "security administration login": "panasa_secadmin_login",
            "operations": "panasa_ops",
            "provisioner": "panasa_provisioner",
        }
    )
    return found


async def default_privileges(database: str) -> list[str]:
    rows = await superuser(
        database,
        "SELECT pg_get_userbyid(d.defaclrole) || ':' || coalesce(n.nspname, '*') || ':' || "
        "d.defaclobjtype::text || ':' || array_to_string(d.defaclacl, ',') AS entry "
        "FROM pg_default_acl d LEFT JOIN pg_namespace n ON n.oid = d.defaclnamespace ORDER BY 1",
    )
    return [str(r["entry"]) for r in rows]


async def counts(database: str) -> dict[str, int]:
    rows = await superuser(
        database,
        "SELECT (SELECT count(*) FROM panasa.activation_records) AS activation_records, "
        "(SELECT count(*) FROM panasa.agent_versions) AS agent_versions, "
        "(SELECT count(*) FROM panasa.tenant_roles) AS tenant_roles, "
        "(SELECT count(*) FROM panasa.audit_events) AS audit_events",
    )
    return {k: int(v) for k, v in dict(rows[0]).items()}


async def state(database: ProvisionedDatabase) -> dict[str, Any]:
    conn = await connect(role_settings("postgres", database.name), application_name="devact-0023")
    try:
        privileges = await inventory(conn, principals())
    finally:
        await conn.close()
    return {
        "ledger": await ledger(database.name),
        "records": await _fingerprint(database),
        "counts": await counts(database.name),
        "inventory": privileges,
        "default_privileges": await default_privileges(database.name),
    }


async def rights_on_every_database(role: str = RELAY) -> dict[str, list[str]]:
    rows = await superuser(
        "postgres",
        "SELECT d.datname, array_remove(ARRAY["
        "CASE WHEN has_database_privilege($1, d.datname, 'CONNECT') THEN 'CONNECT' END, "
        "CASE WHEN has_database_privilege($1, d.datname, 'CREATE') THEN 'CREATE' END, "
        "CASE WHEN has_database_privilege($1, d.datname, 'TEMPORARY') THEN 'TEMPORARY' END"
        "], NULL) AS privileges FROM pg_database d WHERE NOT d.datistemplate ORDER BY 1",
        role,
    )
    return {str(r["datname"]): list(r["privileges"]) for r in rows}


MAINTENANCE = "postgres"


async def relay_isolation() -> dict[str, Any]:
    """The relay group's rights on every database of the cluster. Every Panasa database: none.
    The cluster maintenance database ``postgres`` keeps PostgreSQL's default PUBLIC CONNECT and
    TEMPORARY, which every role inherits (shown for the decider group as a comparison): the
    relay group holds nothing of its own there (no direct ACL entry)."""
    relay = await rights_on_every_database(RELAY)
    decider = await rights_on_every_database("panasa_decider")
    direct = await superuser(
        MAINTENANCE,
        "SELECT count(*) AS n FROM pg_database d, aclexplode(coalesce(d.datacl, "
        "acldefault('d', d.datdba))) a WHERE a.grantee = $1::regrole",
        RELAY,
    )
    applications = {d: p for d, p in relay.items() if d != MAINTENANCE}
    return {
        "panasa_databases": applications,
        "panasa_databases_without_relay_rights": all(p == [] for p in applications.values()),
        "maintenance_database": {
            "relay_group": relay.get(MAINTENANCE, []),
            "decider_group_for_comparison": decider.get(MAINTENANCE, []),
            "relay_direct_acl_entries_on_any_database": int(direct[0]["n"]),
            "origin": "PostgreSQL default PUBLIC CONNECT, TEMPORARY on the maintenance database; "
            "every role inherits it; not introduced or changed by 0023",
        },
    }


def unexpected(change: dict[str, Any]) -> list[str]:
    """Every privilege change outside the 0023 allowlist (empty: as designed): the relay may
    gain INSERT and the decider SELECT on the new checkpoint table; operations its implicit
    read; the migrator owns it; nothing else changes for anyone."""
    checkpoint_read = ["table:activation_revocation_checkpoints:SELECT"]
    problems: list[str] = []
    for label, entry in change["effective"].items():
        added, removed = entry["added"], entry["removed"]
        new_object = [e for e in added if any(f":{o}:" in e for o in NEW_OBJECTS)]
        if label.endswith(("factory login", "runtime login")):
            ok = added == [] and removed == []
        elif label.endswith("decider login") or label == "operations":
            ok = removed == [] and added in ([], checkpoint_read)
        elif label == "relay group":
            ok = removed == [] and added in ([], list(RELAY_ALLOWED))
        else:  # migrator (owns the new table), security administration, provisioner
            ok = removed == [] and added == new_object
        if not ok:
            problems.append(f"effective:{label}:{entry}")
    for entry in change["direct"]["removed"]:
        problems.append(f"direct removed:{entry}")
    for entry in change["direct"]["added"]:
        if "activation_revocation_checkpoints" not in entry:
            problems.append(f"direct added:{entry}")
    return problems


async def releases(database: str) -> dict[str, str]:
    result: dict[str, str] = {}
    migrator = await connect(role_settings("panasa_migrator", database), application_name="t")
    try:
        for name, release in (
            ("this release (2b7534b+, 0001-0023)", None),
            ("86fe1b1 (0001-0022)", [m for m in bundled() if m.version < 23]),
            ("8dec158 (0001-0021)", [m for m in bundled() if m.version < 22]),
        ):
            try:
                result[name] = f"starts (schema {await verify_schema(migrator, release)})"
            except Exception as refused:
                result[name] = f"refused: {type(refused).__name__}"
    finally:
        await migrator.close()
    return result


async def rehearse(dump_inside: str, source_state: dict[str, Any]) -> dict[str, Any]:
    restored = ProvisionedDatabase("panasa_devact_rehearse_" + secrets.token_hex(3))
    try:
        docker("psql", "-h", "127.0.0.1", "-U", "postgres", "-d", "postgres", "-c",
               f'CREATE DATABASE "{restored.name}"')
        provisioning = (REPO / "deploy" / "local" / "postgres" / "initdb"
                        / "20_provision_database.sql").read_text("utf-8")
        grants = provisioning[
            provisioning.index("DO $provision$") : provisioning.index("$provision$;") + 12
        ]
        docker("psql", "-h", "127.0.0.1", "-U", "postgres", "-d", restored.name,
               "-v", "ON_ERROR_STOP=1", "-c", grants)
        # F-1: pg_dump carries no database-level grants. The source has no CONNECT for the
        # relay group (provisioned before it existed); match it so the copy is identical.
        docker("psql", "-h", "127.0.0.1", "-U", "postgres", "-d", restored.name, "-c",
               f'REVOKE CONNECT ON DATABASE "{restored.name}" FROM {RELAY}')
        docker("pg_restore", "-h", "127.0.0.1", "-U", "postgres", "-d", restored.name,
               "--exit-on-error", dump_inside)
        copy = await state(restored)
        verified = {
            k: source_state[k] == copy[k]
            for k in ("ledger", "records", "counts", "inventory", "default_privileges")
        }
        migrator = await connect(role_settings("panasa_migrator", restored.name), application_name="t")
        try:
            applied = await migrate(migrator)
        finally:
            await migrator.close()
        rehearsed = await state(restored)
        runtime = sorted(forbidden(await _runtime_privileges(restored)))
    finally:
        await drop_database(restored)
    change = diff(copy["inventory"], rehearsed["inventory"])
    return {
        "backup_verified_by_restore": verified,
        "applied": applied,
        "diff": change,
        "unexpected_privilege_changes": unexpected(change),
        "records_unchanged": rehearsed["records"] == copy["records"]
        and rehearsed["counts"] == copy["counts"],
        "default_privileges_unchanged": rehearsed["default_privileges"] == copy["default_privileges"],
        "runtime_decision_privileges_held": runtime,
        "rehearsal_database_dropped": True,
    }


async def fail_closed() -> dict[str, Any]:
    """Exactly the running Decision Authority's decision path (B-1): the revocation state is
    read through the tenant's DECIDER login and assessed first. No customer-signed checkpoint
    exists, so the state is ``no_checkpoint`` and every version is refused, even with an
    EPHEMERAL trust anchor (a fresh key no customer holds, made here and discarded, never
    stored). Nothing is written; no checkpoint or approval is created."""
    key = ed25519.Ed25519PrivateKey.generate().public_key()
    pem = key.public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("ascii")
    result: dict[str, Any] = {}
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "ephemeral_trust.json"
        path.write_text(json.dumps({"anchors": [
            {"key_id": "ephemeral-check", "algorithm": "ED25519", "public_key_pem": pem}
        ]}), encoding="utf-8")
        trust = ActivationTrust.from_file(path)
        for tenant in TENANTS:
            versions = await superuser(
                DB,
                "SELECT agent_id, version, definition_hash FROM panasa.agent_versions "
                "WHERE tenant_id = $1 ORDER BY agent_id, version",
                tenant,
            )
            pools = StaticTenantPools({tenant: login(tenant, "decider")}, application_name="t")
            try:
                store = DecisionAuthorityStore(pools, tenant)
                checkpoints, revocations = await store.revocation_state("development")
                readiness = assess(
                    trust, checkpoints, revocations, tenant=tenant,
                    environment=RuntimeEnvironment.DEVELOPMENT, now=datetime.now(UTC),
                )
                checked = []
                for row in versions:
                    agent, version = str(row["agent_id"]), int(row["version"])
                    records = await store.activation_records(agent, version)
                    ok, reason = authorised_when_ready(
                        trust,
                        readiness,
                        records,
                        tenant=tenant,
                        agent=agent,
                        version=version,
                        definition_hash=str(row["definition_hash"]),
                        environment=RuntimeEnvironment.DEVELOPMENT,
                        ran_at=datetime.now(UTC),
                    )
                    checked.append({"agent_id": agent, "version": version,
                                    "signed_records": len(records), "authorised": ok,
                                    "refusal": reason})
            finally:
                await pools.close()
            assert readiness.state is ReadinessState.NO_CHECKPOINT, readiness
            assert not any(c["authorised"] for c in checked), checked
            result[tenant] = {
                "revocation_state": readiness.state.value,
                "stored_checkpoints": len(checkpoints),
                "stored_revocations": len(revocations),
                "versions": checked,
            }
    return result


async def main() -> None:
    claim_shared_cluster(role_settings("postgres", "panasa"))
    evidence: dict[str, Any] = {"database": DB, "started_at": datetime.now(UTC).isoformat()}
    source = ProvisionedDatabase(DB)

    # 1. only the designated development data
    tenants_seen = await superuser(
        DB,
        "SELECT DISTINCT tenant_id FROM (SELECT tenant_id FROM panasa.tenant_roles "
        "UNION SELECT tenant_id FROM panasa.reviews UNION SELECT tenant_id FROM "
        "panasa.reconciliation_items UNION SELECT tenant_id FROM panasa.agent_versions "
        "UNION SELECT tenant_id FROM panasa.audit_events UNION SELECT tenant_id FROM "
        "panasa.decision_enforcement UNION SELECT tenant_id FROM panasa.activation_records) t "
        "ORDER BY 1",
    )
    seen = [str(r["tenant_id"]) for r in tenants_seen]
    assert set(seen) <= set(TENANTS), seen
    evidence["precheck_only_development_tenants"] = seen

    # 2. no unresolved historical work
    pre = {t: preflight(t) for t in TENANTS}
    for tenant, report in pre.items():
        assert report["summary"]["unresolved_reviews"] == 0, (tenant, report["summary"])
        assert report["summary"]["unresolved_items"] == 0, (tenant, report["summary"])
    evidence["precheck_no_unresolved_work"] = {t: r["summary"] for t, r in pre.items()}

    # 3. schema 22, checksums, 0023 byte-identical
    applied = await ledger(DB)
    release = {m.version: m for m in bundled()}
    assert [v for v, _, _ in applied] == list(range(1, 23)), applied
    mismatched = [v for v, n, h in applied if (release[v].name, release[v].sha256) != (n, h)]
    assert mismatched == [], mismatched
    pending = sorted(set(release) - {v for v, _, _ in applied})
    assert pending == [23], pending
    file_sha = hashlib.sha256(
        (PACKAGE / "src" / "panasa_providers_postgres" / "migrations" / "0023_revocation_checkpoints.sql")
        .read_text(encoding="utf-8").replace("\r\n", "\n").encode("utf-8")
    ).hexdigest()
    assert file_sha == release[23].sha256
    assert release[19].sha256 == (
        "c251570c252ee4bfaa30bdcc5c486731f5df68aab2e2a48fe2322f1b6fc9077d"
    )
    evidence["precheck_schema_and_checksums"] = {
        "applied": [v for v, _, _ in applied],
        "applied_checksums_match_release": True,
        "pending": pending,
        "0023_sha256": release[23].sha256,
        "0023_file_sha256": file_sha,
        "0019_pinned_checksum_unchanged": True,
    }

    # 4. release compatibility before
    before_releases = await releases(DB)
    assert before_releases["this release (2b7534b+, 0001-0023)"].startswith("refused")
    assert before_releases["86fe1b1 (0001-0022)"] == "starts (schema 22)"
    evidence["precheck_release_compatibility"] = before_releases

    # 5. complete inventory and the relay group on every database
    before = await state(source)
    relay_before = await relay_isolation()
    maintenance = relay_before["maintenance_database"]
    assert relay_before["panasa_databases_without_relay_rights"], relay_before
    assert maintenance["relay_direct_acl_entries_on_any_database"] == 0, relay_before
    assert maintenance["relay_group"] == maintenance["decider_group_for_comparison"], relay_before
    # 0022 granted the relay group exactly these; nothing else may be present before 0023
    assert [e for e in before["inventory"]["effective"]["relay group"]
            if not e.startswith("member_of:")] == RELAY_AFTER_0022, before["inventory"]["effective"]["relay group"]
    dropped = Path(os.environ.get("PANASA_DROPPED_TEST_DBS", ""))
    evidence["precheck_cluster_cleanup"] = {
        "orphaned_disposable_test_databases_dropped_before_this_run": (
            [w for w in dropped.read_text(encoding="utf-8").split() if w != "dropped"]
            if dropped.is_file()
            else []
        ),
        "why": "left by the interrupted gate attempt 1; test-harness names, idle, test data only",
    }
    evidence["precheck_inventory"] = {
        "principals": principals(),
        "default_privileges": before["default_privileges"],
        "relay_group_rights_per_database": relay_before,
        "relay_group_effective_in_this_database": before["inventory"]["effective"]["relay group"],
        "runtime_decision_privileges_held": sorted(forbidden(await _runtime_privileges(source))),
    }

    # 6. + 7. backup, verified by restore; rehearsal on the restored copy
    STATE.mkdir(parents=True, exist_ok=True)
    (STATE / ".gitignore").write_text("*\n", encoding="utf-8")
    dump_inside = f"/tmp/{DB}_before_0023.dump"  # noqa: S108 - inside the local container
    docker("pg_dump", "-h", "127.0.0.1", "-U", "postgres", "-Fc", "-d", DB, "-f", dump_inside)
    target = STATE / "snapshots" / f"{DB}_before_0023.dump"
    target.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(["docker", "cp", f"{CONTAINER}:{dump_inside}", str(target)], check=True)
    rehearsal = await rehearse(dump_inside, before)
    evidence["backup"] = {
        "file": str(target.relative_to(REPO)),
        "bytes": target.stat().st_size,
        "sha256": hashlib.sha256(target.read_bytes()).hexdigest(),
        "verified_by_restore": rehearsal["backup_verified_by_restore"],
    }
    evidence["rehearsal_on_restored_copy"] = {k: v for k, v in rehearsal.items()
                                              if k != "backup_verified_by_restore"}
    stop = (
        not all(rehearsal["backup_verified_by_restore"].values())
        or rehearsal["applied"] != [23]
        or rehearsal["unexpected_privilege_changes"]
        or not rehearsal["records_unchanged"]
        or not rehearsal["default_privileges_unchanged"]
        or rehearsal["runtime_decision_privileges_held"]
    )
    if stop:
        evidence["STOPPED"] = "preflight or rehearsal outside the allowlist: 0023 NOT applied"
        EVIDENCE.mkdir(parents=True, exist_ok=True)
        (EVIDENCE / "apply_STOPPED.json").write_text(
            json.dumps(evidence, indent=2, sort_keys=True, default=str) + "\n", encoding="utf-8")
        raise SystemExit(evidence["STOPPED"])

    # apply
    runtime_before = await _runtime_privileges(source)
    done = cli("panasa_migrator", SECRETS / "pg_migrator", "migrate")
    assert done["exit"] == 0 and done["stdout"][0].startswith("applied=[23]"), done
    evidence["apply"] = done

    # after
    after = await state(source)
    change = diff(before["inventory"], after["inventory"])
    problems = unexpected(change)
    evidence["migration_history"] = [v for v, _, _ in after["ledger"]]
    evidence["privileges"] = {
        "diff": change,
        "identical_to_rehearsal": change == rehearsal["diff"],
        "unexpected_privilege_changes": problems,
        "default_privileges_unchanged": after["default_privileges"] == before["default_privileges"],
    }
    runtime_after = await _runtime_privileges(source)
    evidence["runtime"] = {
        "privileges_unchanged": runtime_after == runtime_before,
        "decision_privileges_held": sorted(forbidden(runtime_after)),
    }
    evidence["records"] = {
        "unchanged": after["records"] == before["records"] and after["counts"] == before["counts"],
        "counts": after["counts"],
    }
    ok = (
        [v for v, _, _ in after["ledger"]] == list(range(1, 24))
        and after["ledger"][22][2] == release[23].sha256
        and change == rehearsal["diff"]
        and not problems
        and after["default_privileges"] == before["default_privileges"]
        and runtime_after == runtime_before
        and not forbidden(runtime_after)
        and evidence["records"]["unchanged"]
    )
    if not ok:
        evidence["UNEXPECTED_AFTER_APPLY"] = (
            "0023 applied but the result differs from the rehearsal or the allowlist: STOP; "
            "restore from the verified backup only with approval"
        )
        EVIDENCE.mkdir(parents=True, exist_ok=True)
        (EVIDENCE / "apply_UNEXPECTED.json").write_text(
            json.dumps(evidence, indent=2, sort_keys=True, default=str) + "\n", encoding="utf-8")
        raise SystemExit(evidence["UNEXPECTED_AFTER_APPLY"])

    # tenant isolation and role behaviour
    isolation: dict[str, Any] = {}
    for tenant in TENANTS:
        other = next(t for t in TENANTS if t != tenant)
        result: dict[str, Any] = {}
        for workload in ("factory", "decider"):
            conn = await connect(login(tenant, workload), application_name="t")
            try:
                async with conn.transaction(readonly=True):
                    await conn.execute("SELECT set_config('app.tenant_id', $1, true)", tenant)
                    table = (
                        "activation_records"
                        if workload == "factory"
                        else "activation_revocation_checkpoints"
                    )
                    result[f"{workload}: other-tenant rows visible in {table}"] = int(
                        await conn.fetchval(
                            f"SELECT count(*) FROM panasa.{table} WHERE tenant_id <> $1", tenant
                        )
                    )
                for target_tenant in (tenant, other):
                    try:
                        async with conn.transaction():
                            await conn.execute("SELECT set_config('app.tenant_id', $1, true)", tenant)
                            await conn.execute(
                                "INSERT INTO panasa.activation_records (tenant_id, agent_id, "
                                "version, environment, record_digest, signed_record) VALUES ($1, "
                                "'agent-a', 1, 'development', $2, '{}')",
                                target_tenant,
                                "0" * 64,
                            )
                        verdict = "ACCEPTED (unexpected)"
                    except asyncpg.InsufficientPrivilegeError:
                        verdict = "refused"
                    who = "own" if target_tenant == tenant else "other"
                    result[f"{workload}: insert an activation record for its {who} tenant"] = verdict
            finally:
                await conn.close()
        assert all(v in (0, "refused") for v in result.values()), result
        isolation[tenant] = result
    evidence["tenant_isolation_and_writers"] = isolation
    relay_after = await relay_isolation()
    assert relay_after == relay_before, relay_after
    evidence["relay"] = {
        "group_effective_in_this_database": after["inventory"]["effective"]["relay group"],
        "group_rights_per_database": relay_after,
        "relay_logins_provisioned_here": [
            str(r["role_name"]) for r in await superuser(
                DB, "SELECT role_name FROM panasa.tenant_roles WHERE kind = 'relay'")
        ],
        "note": "no CONNECT and no relay login here: enabling ingestion is a separate step",
    }
    evidence["decision_authority_privileges"] = {
        t: after["inventory"]["effective"][f"{t} decider login"] for t in TENANTS
    }

    # start-up compatibility
    startup = await releases(DB)
    assert startup["this release (2b7534b+, 0001-0023)"] == "starts (schema 23)"
    assert startup["86fe1b1 (0001-0022)"].startswith("refused")
    for tenant in TENANTS:
        for workload in ("runtime", "factory"):
            conn = await connect(login(tenant, workload), application_name="t")
            try:
                startup[f"{tenant} {workload}: schema check"] = (
                    f"ok (schema {await verify_schema(conn)})"
                )
            finally:
                await conn.close()
    with tempfile.TemporaryDirectory() as folder:
        files = {}
        for name in ("trust", "cert", "key", "ca"):
            files[name] = Path(folder) / name
            files[name].write_text("x", encoding="utf-8")
        refused = subprocess.run(
            [str(DA_PYTHON), "-m", "panasa_decision_authority"],
            env={
                **{k: v for k, v in os.environ.items() if not k.startswith(("PANASA_DA_", "PANASA_DB_"))},
                "PANASA_DA_TENANT": TENANTS[0],
                "PANASA_DA_PORT": "1",
                "PANASA_DA_TRUST_FILE": str(files["trust"]),
                "PANASA_DA_TLS_CERT": str(files["cert"]),
                "PANASA_DA_TLS_KEY": str(files["key"]),
                "PANASA_DA_CLIENT_CA": str(files["ca"]),
            },
            capture_output=True,
            text=True,
            timeout=60,
        )
    assert refused.returncode == 3, refused.stderr
    startup["decision authority without customer trust"] = (
        f"refused to start (exit 3): {refused.stderr.strip()}"
    )
    evidence["service_startup"] = startup

    # fail-closed authorisation
    post = {t: preflight(t) for t in TENANTS}
    for tenant, report in post.items():
        assert report["ready"] is False and report["schema"]["migration_0023_applied"] is True
        assert report["revocation_readiness"]["state"] == "no_checkpoint", report
    evidence["fail_closed"] = {
        "preflight_after": {t: {"ready": r["ready"], "configuration_gaps": r["configuration_gaps"],
                                "summary": r["summary"], "schema": r["schema"],
                                "revocation_readiness": r["revocation_readiness"]}
                            for t, r in post.items()},
        "decision_path_with_an_ephemeral_trust_anchor": await fail_closed(),
    }
    evidence["not_run"] = ["M1 rollback (F-4)", "emergency privilege restore",
                           "relay login provisioning", "relay CONNECT grant",
                           "customer checkpoint publication (not activated)"]
    evidence["finished_at"] = datetime.now(UTC).isoformat()
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    (EVIDENCE / "apply.json").write_text(
        json.dumps(evidence, indent=2, sort_keys=True, default=str) + "\n", encoding="utf-8")
    print(json.dumps({k: v for k, v in evidence.items() if k not in ("privileges", "rehearsal_on_restored_copy")},
                     indent=1, default=str)[:5000])


if __name__ == "__main__":
    asyncio.run(main())
