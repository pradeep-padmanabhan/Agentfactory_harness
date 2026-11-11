"""HISTORICAL RECORD: run once on 2026-11-08 (commit 0d3a4c2). Since 2026-11-09 the Decision
Authority also requires customer activation trust (PANASA_DA_ACTIVATION_TRUST) and signed
activation records (migration 0021); this script supplies neither, so re-running it needs an
update first. Kept unchanged as the reviewed procedure that produced the evidence.

Isolated PERSISTENT development activation of migration 0019 (D16-C; approved 2026-11-08
for ONE isolated persistent development database only). LOCAL ONLY.

    decision-authority/.venv/Scripts/python.exe scripts/isolated_dev_activation.py prepare
    decision-authority/.venv/Scripts/python.exe scripts/isolated_dev_activation.py activate

* ``prepare`` creates the dedicated database ``panasa_devact_0019`` on the local cluster
  (refused if it exists: it is persistent and never dropped by this script), with history
  written BEFORE migration 0020 (resolved, unversioned items), the routine migrations
  (0001-0018, 0020; 0019 not activated), two tenants with runtime, Factory and decider
  logins, versioned open work, and the per-tenant cut-over to ``authority_enforced``.
* ``activate`` runs the pre-activation checks (0020 installed and 0019 not; a Decision
  Authority process per tenant serving mutual TLS and beating; readiness; no unresolved
  item without a version), preserves a ``pg_dump`` snapshot, rehearses activation AND the
  fail-closed rollback on a disposable restore of that snapshot, then activates the
  persistent database and verifies it (privilege diff, decisions and a resolution through the
  real Decision Authority, replay, runtime refusal, rollback checks).

Nothing here touches the shared ``panasa`` database, a customer or AWS. The snapshot is
evidence and disaster recovery only: restoring it would bring back the runtime's decision
privileges, so it is NOT a rollback path (that needs its own approval). Evidence (JSON) goes
to ``docs/architecture/evidence/d16c_db/devact_0019/``; keys, passwords, the trust document
and the snapshot go to ``deploy/local/devact_0019/`` (git-ignored)."""

import asyncio
import hashlib
import json
import os
import subprocess
import sys
import time
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Final

HERE = Path(__file__).resolve()
sys.path.insert(0, str(HERE.parents[1]))  # tests.world: PKI, signer, the authority process

import asyncpg  # noqa: E402
from panasa_providers_postgres.connection import connect  # noqa: E402
from panasa_providers_postgres.migrations import bundled, migrate, verify_schema  # noqa: E402
from panasa_providers_postgres.pools import tenant_tx  # noqa: E402
from panasa_providers_postgres.runtime_stores import PgHITLProvider  # noqa: E402
from panasa_providers_postgres.shared_cluster_lock import claim_shared_cluster  # noqa: E402
from panasa_providers_postgres.tenancy import provision, role_name  # noqa: E402
from panasa_providers_postgres.tool_journal import (  # noqa: E402
    PgReconciliation,
    PgToolJournal,
    _audit_document,
    _item_event,
)
from panasa_runtime_core.contracts import HITLRequest, ReviewKind  # noqa: E402
from panasa_runtime_core.contracts.operator_assertion import OperatorAction  # noqa: E402
from panasa_runtime_core.contracts.tool_idempotency import (  # noqa: E402
    ToolIdempotency,
    ToolOperation,
    tool_idempotency_key,
    tool_operation_id,
)
from panasa_runtime_core.testing.builders import make_artifact, make_call, make_ctx  # noqa: E402
from tests.world import (  # noqa: E402
    AGENT,
    ISSUER,
    LOCAL,
    PORT,
    REPO,
    SECRETS,
    VERSION,
    Authority,
    Database,
    Pki,
    Signer,
    admin,
    role_password,
)

DB: Final = "panasa_devact_0019"
REHEARSAL: Final = "panasa_devact_0019_rehearsal"
TENANTS: Final = ("devact-tenant-a", "devact-tenant-b")
REVIEWERS: Final = ("devact-reviewer-1", "devact-reviewer-2")
CONTRACT: Final = "decision_authority_contract"
STATE: Final = LOCAL / "devact_0019"
EVIDENCE: Final = REPO / "docs" / "architecture" / "evidence" / "d16c_db" / "devact_0019"
REASON: Final = "isolated persistent development activation of 0019 (approved 2026-11-08)"
HISTORY_AT: Final = datetime(2026, 10, 1, 12, 0, tzinfo=UTC)
CONTAINER: Final = "panasa-local-postgres-1"
# the 21 runtime privileges the contract revokes (activation report §5)
EXPECTED_REVOKED: Final = sorted(
    [
        ["operator_assertion_nonces", "", "DELETE"],
        ["operator_assertion_nonces", "", "INSERT"],
        *(
            ["operator_decision_evidence", column, "INSERT"]
            for column in (
                "action",
                "agent_id",
                "assertion",
                "decision",
                "issuer",
                "key_id",
                "nonce",
                "resource",
                "subject",
                "tenant_id",
            )
        ),
        ["reconciliation_items", "resolution", "UPDATE"],
        ["reconciliation_items", "resolved_at", "UPDATE"],
        ["reconciliation_items", "resolved_by", "UPDATE"],
        *(["review_grants", c, "SELECT"] for c in ("agent_id", "tenant_id", "user_id", "version")),
        ["reviews", "decided_by", "UPDATE"],
        ["reviews", "decision_token", "UPDATE"],
    ]
)
PRIVILEGES_SQL: Final = """
    SELECT c.relname::text AS obj, '' AS col, a.privilege_type AS priv
    FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace, aclexplode(c.relacl) a
    WHERE n.nspname = 'panasa' AND a.grantee = 'panasa_runtime'::regrole
    UNION
    SELECT c.relname::text, t.attname::text, a.privilege_type
    FROM pg_attribute t JOIN pg_class c ON c.oid = t.attrelid
         JOIN pg_namespace n ON n.oid = c.relnamespace, aclexplode(t.attacl) a
    WHERE n.nspname = 'panasa' AND a.grantee = 'panasa_runtime'::regrole
    UNION
    SELECT p.proname || '(' || pg_get_function_identity_arguments(p.oid) || ')', '',
           'EXECUTE DEFINER'
    FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace
    WHERE n.nspname = 'panasa' AND p.prosecdef
      AND has_function_privilege('panasa_runtime', p.oid, 'EXECUTE')
"""


def record(name: str, data: dict[str, Any]) -> None:
    EVIDENCE.mkdir(parents=True, exist_ok=True)
    (EVIDENCE / f"{name}.json").write_text(
        json.dumps(data, indent=2, sort_keys=True, default=str) + "\n", encoding="utf-8"
    )
    print(f"evidence: {name}.json")


def say(line: str) -> None:
    print(f"[{datetime.now(UTC).isoformat(timespec='seconds')}] {line}", flush=True)


class Persistent(Database):
    """The dedicated persistent database (never dropped here)."""

    def __init__(self, name: str = DB) -> None:
        super().__init__(TENANTS)
        self.name = name
        for tenant in TENANTS:
            for workload in ("runtime", "factory", "decider"):
                role = role_name(tenant, workload)  # type: ignore[arg-type]
                self.credentials[(tenant, workload)] = _Credential(role, role_password(role))

    async def provision_workloads(self, tenant: str, workloads: tuple[str, ...]) -> None:
        """Idempotent (an existing login only gets the same password again)."""
        connection = await connect(admin("panasa_provisioner", self.name), application_name="t")
        try:
            for workload in workloads:
                role = role_name(tenant, workload)  # type: ignore[arg-type]
                await provision(
                    connection,
                    tenant,
                    workload,
                    password=role_password(role),  # type: ignore[arg-type]
                )
        finally:
            await connection.close()


class _Credential:
    def __init__(self, role: str, password: str) -> None:
        self.role, self.password = role, password


def cli(database: str, user: str, password_file: Path, *args: str) -> dict[str, Any]:
    env = {
        **{k: v for k, v in os.environ.items() if not k.startswith("PANASA_DB_")},
        "PANASA_DB_HOST": "127.0.0.1",
        "PANASA_DB_PORT": str(PORT),
        "PANASA_DB_NAME": database,
        "PANASA_DB_USER": user,
        "PANASA_DB_PASSWORD_FILE": str(password_file),
        "PANASA_DB_SSLMODE": "disable",
    }
    done = subprocess.run(
        [sys.executable, "-m", "panasa_providers_postgres.cli", *args],
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    return {
        "command": " ".join(["panasa-db", *args]),
        "login": user,
        "exit": done.returncode,
        "stdout": done.stdout.strip().splitlines(),
        "stderr": done.stderr.strip().splitlines(),
    }


def migrator_cli(database: str, *args: str) -> dict[str, Any]:
    return cli(database, "panasa_migrator", SECRETS / "pg_migrator", *args)


def secadmin_cli(database: str, *args: str) -> dict[str, Any]:
    return cli(database, "panasa_secadmin_login", SECRETS / "pg_secadmin", *args)


def factory_cli(database: str, tenant: str, *args: str) -> dict[str, Any]:
    role = role_name(tenant, "factory")
    secret = STATE / "credentials" / f"{tenant}.factory"
    secret.parent.mkdir(parents=True, exist_ok=True)
    secret.write_text(role_password(role), encoding="utf-8")
    return cli(database, role, secret, *args)


async def superuser(database: str, sql: str, *args: Any) -> list[Any]:
    connection = await connect(admin("postgres", database), application_name="devact")
    try:
        return list(await connection.fetch(sql, *args))
    finally:
        await connection.close()


async def ledger(database: str) -> list[list[Any]]:
    rows = await superuser(
        database, "SELECT version, name, sha256 FROM panasa.schema_migrations ORDER BY version"
    )
    return [[int(r["version"]), str(r["name"]), str(r["sha256"])] for r in rows]


async def runtime_privileges(database: str) -> set[tuple[str, str, str]]:
    rows = await superuser(database, PRIVILEGES_SQL)
    return {(str(r["obj"]), str(r["col"]), str(r["priv"])) for r in rows}


# --- prepare -------------------------------------------------------------------------------


async def seed_history(db: Persistent) -> dict[str, Any]:
    """Written as the code BEFORE 0020 wrote it (no versions); resolved items predate the
    0014 'created unresolved' guard, so this history is seeded at 0013 by the superuser,
    with the runtime's own hash-chained audit events and the Factory's run/deployment/
    definition records. One item per evidence pattern the assessment distinguishes."""
    tenant = TENANTS[0]
    scenarios = {  # item -> (opened-by version, factory run version, deployed versions)
        "both_sources_agree": (1, 1, [1]),
        "runtime_audit_only": (1, None, [1, 2]),
        "no_evidence": (None, None, [1, 2]),
    }
    seeded: dict[str, Any] = {}
    connection = await connect(admin("postgres", db.name), application_name="devact")
    pools = db.pools(tenant, "runtime")
    try:
        for name, (opened, played, deployed) in scenarios.items():
            agent = f"agent-hist-{name.replace('_', '-')}"
            run_id, call_id = f"run-{uuid.uuid4().hex[:8]}", f"c-{uuid.uuid4().hex[:6]}"
            item_id = f"RCN-hist-{name}-{uuid.uuid4().hex[:6]}"
            await connection.execute(
                "INSERT INTO panasa.tool_attempts (tenant_id, agent_id, run_id, call_id, "
                "tool_name, call_digest, claim_token, state, started_at) VALUES ($1, $2, $3, "
                "$4, 'pay', 'd', 't', 'unknown', $5)",
                tenant,
                agent,
                run_id,
                call_id,
                HISTORY_AT,
            )
            await connection.execute(
                "INSERT INTO panasa.reconciliation_items (tenant_id, agent_id, item_id, kind, "
                "run_id, call_id, tool_name, detected_at, resolution, resolved_by, resolved_at) "
                "VALUES ($1, $2, $3, 'tool_outcome_unknown', $4, $5, 'pay', $6, 'not_executed', "
                "'resolver-historical', $6)",
                tenant,
                agent,
                item_id,
                run_id,
                call_id,
                HISTORY_AT,
            )
            if opened is not None:
                event = _item_event(
                    tenant=tenant,
                    agent=agent,
                    item_id=item_id,
                    kind="tool_outcome_unknown",
                    run_id=run_id,
                    operation_id=None,
                    at=HISTORY_AT,
                )
                async with tenant_tx(pools, tenant) as runtime:
                    await runtime.fetchval(
                        "SELECT panasa.append_audit_event($1)", _audit_document(event, opened)
                    )
            if played is not None:
                await connection.execute(
                    "INSERT INTO panasa.playground_runs VALUES ($1, $2, $3, $4, 'usr-dev')",
                    tenant,
                    agent,
                    played,
                    run_id,
                )
            for version in deployed:
                await connection.execute(
                    "INSERT INTO panasa.deployments VALUES ($1, $2, $3, $4, 'ACTIVE', '{}', $5)",
                    f"DEP-hist-{uuid.uuid4().hex[:8]}",
                    tenant,
                    agent,
                    version,
                    (HISTORY_AT - timedelta(days=1)).isoformat(),
                )
            artifact = make_artifact(tenant_id=tenant, agent_id=agent, version=1)
            await connection.execute(
                "INSERT INTO panasa.agent_versions (tenant_id, agent_id, version, identity, "
                "configuration, artifact, definition_hash, config_hash, change_description, "
                "changed_by, created_at, version_status) VALUES ($1, $2, 1, '{}', '{}', $3, $4, "
                "$5, 'historical', 'seed', $6, 'LIVE')",
                tenant,
                agent,
                artifact.model_dump_json(),
                artifact.definition_hash,
                "0" * 64,
                (HISTORY_AT - timedelta(days=2)).isoformat(),
            )
            seeded[name] = {"item_id": item_id, "agent_id": agent, "run_id": run_id}
    finally:
        await pools.close()
        await connection.close()
    return seeded


async def current_work(db: Persistent) -> dict[str, Any]:
    """Post-0020 work: grants, the agent's stored definition, a pending review and a
    VERSIONED unknown tool outcome per tenant (the runtime's own login)."""
    work: dict[str, Any] = {}
    for tenant in TENANTS:
        factory = db.pools(tenant, "factory")
        try:
            async with tenant_tx(factory, tenant) as conn:
                for user in REVIEWERS:
                    await conn.execute(
                        "INSERT INTO panasa.review_grants (tenant_id, user_id, agent_id, version, "
                        "granted_by, granted_at) VALUES ($1, $2, $3, 0, 'admin-grantor', 'now')",
                        tenant,
                        user,
                        AGENT,
                    )
                artifact = make_artifact(tenant_id=tenant, agent_id=AGENT, version=VERSION)
                await conn.execute(
                    "INSERT INTO panasa.agent_versions (tenant_id, agent_id, version, identity, "
                    "configuration, artifact, definition_hash, config_hash, change_description, "
                    "changed_by, created_at, version_status) VALUES ($1, $2, $3, '{}', '{}', $4, "
                    "$5, $6, 'devact', 'devact', $7, 'LIVE')",
                    tenant,
                    AGENT,
                    VERSION,
                    artifact.model_dump_json(),
                    artifact.definition_hash,
                    "0" * 64,
                    datetime.now(UTC).isoformat(),
                )
        finally:
            await factory.close()
        runtime = db.pools(tenant, "runtime")
        try:
            review_run = f"run-{uuid.uuid4().hex[:8]}"
            review = await PgHITLProvider(runtime, tenant, AGENT, version=VERSION).request_review(
                HITLRequest(
                    security_context=make_ctx(tenant_id=tenant),
                    run_id=review_run,
                    kind=ReviewKind.TOOL_APPROVAL,
                    trigger_code="tool_approval",
                    tool_call=make_call(f"c-{review_run}", "pay"),
                )
            )
            item_run = f"run-{uuid.uuid4().hex[:8]}"
            ctx, call = make_ctx(tenant_id=tenant), make_call(f"c-{item_run}", "pay")
            op_id = tool_operation_id(tenant, AGENT, item_run, call)
            operation = ToolOperation(
                operation_id=op_id,
                idempotency_key=tool_idempotency_key(op_id),
                idempotency=ToolIdempotency.KEYED,
                attempt=1,
                capability_id="cap-pay-invoke",
                capability_version=1,
            )
            journal = PgToolJournal(runtime, runtime_version=VERSION)
            lease = await journal.begin_operation(ctx, item_run, call, operation, 30)
            assert lease is not None
            assert await journal.mark_unknown(ctx, item_run, call.call_id, lease, "unknown")
            items = await PgReconciliation(runtime, tenant, AGENT).items()
        finally:
            await runtime.close()
        item_id = next(i.item_id for i in items if i.run_id == item_run)
        work[tenant] = {
            "pending_review": [review.review_id, review_run],
            "open_item": [item_id, item_run],
        }
    return work


async def prepare() -> None:
    claim_shared_cluster(admin("postgres", "panasa"))
    exists = await superuser("postgres", "SELECT 1 FROM pg_database WHERE datname = $1", DB)
    if exists:
        raise SystemExit(f"refused: {DB} exists (persistent; prepare runs once)")
    db = Persistent()
    say(f"creating the persistent development database {DB}")
    boot = await connect(admin("postgres", "panasa"), application_name="devact")
    try:
        await boot.execute(f'CREATE DATABASE "{DB}"')
    finally:
        await boot.close()
    boot = await connect(admin("postgres", DB), application_name="devact")
    try:
        await boot.execute(
            (LOCAL / "postgres" / "initdb" / "20_provision_database.sql").read_text("utf-8")
        )
    finally:
        await boot.close()
    migrator = await connect(admin("panasa_migrator", DB), application_name="devact")
    try:
        await migrate(migrator, bundled()[:13])  # history starts BEFORE 0014 and 0020
    finally:
        await migrator.close()
    for tenant in TENANTS:  # the decider workload exists only from 0015
        await db.provision_workloads(tenant, ("runtime", "factory"))
    history = await seed_history(db)
    migrator = await connect(admin("panasa_migrator", DB), application_name="devact")
    try:
        await migrate(migrator, bundled()[:18])
    finally:
        await migrator.close()
    for tenant in TENANTS:
        await db.provision_workloads(tenant, ("decider",))
    routine = migrator_cli(DB, "migrate")  # the routine run, as an operator: adds 0020
    assert routine["exit"] == 0, routine
    work = await current_work(db)
    for tenant in TENANTS:
        for state in ("authority_enabled", "authority_enforced"):
            await db.secadmin(
                "SELECT panasa.set_decision_enforcement($1, $2, $3)", tenant, state, REASON
            )
    record(
        "prepare",
        {
            "database": DB,
            "tenants": TENANTS,
            "historical_items_seeded_before_0020": history,
            "current_work": work,
            "routine_migration": routine,
            "ledger": await ledger(DB),
        },
    )
    say("prepared")


# --- activate --------------------------------------------------------------------------------


def snapshot(database: str) -> dict[str, Any]:
    target = STATE / "snapshots" / f"{database}_before_0019.dump"
    target.parent.mkdir(parents=True, exist_ok=True)
    password = (SECRETS / "pg_bootstrap").read_text(encoding="utf-8").strip()
    inside = f"/tmp/{database}_before_0019.dump"
    subprocess.run(
        [
            "docker",
            "exec",
            "-e",
            "PGPASSWORD",  # by name: the value comes from env=, never the command line
            CONTAINER,
            "pg_dump",
            "-h",
            "127.0.0.1",
            "-U",
            "postgres",
            "-Fc",
            "-d",
            database,
            "-f",
            inside,
        ],
        check=True,
        capture_output=True,
        env={**os.environ, "PGPASSWORD": password},
    )
    subprocess.run(["docker", "cp", f"{CONTAINER}:{inside}", str(target)], check=True)
    digest = hashlib.sha256(target.read_bytes()).hexdigest()
    return {
        "file": str(target.relative_to(REPO)),
        "bytes": target.stat().st_size,
        "sha256": digest,
        "inside_container": inside,
        "taken_at": datetime.now(UTC).isoformat(),
    }


def restore(snapshot_inside: str, database: str) -> None:
    password = (SECRETS / "pg_bootstrap").read_text(encoding="utf-8").strip()
    base = ["docker", "exec", "-e", "PGPASSWORD", CONTAINER]  # by name, never the value
    env = {**os.environ, "PGPASSWORD": password}
    subprocess.run(
        [
            *base,
            "psql",
            "-h",
            "127.0.0.1",
            "-U",
            "postgres",
            "-d",
            "postgres",
            "-c",
            f'DROP DATABASE IF EXISTS "{database}" WITH (FORCE)',
        ],
        check=True,
        capture_output=True,
        env=env,
    )
    subprocess.run(
        [
            *base,
            "psql",
            "-h",
            "127.0.0.1",
            "-U",
            "postgres",
            "-d",
            "postgres",
            "-c",
            f'CREATE DATABASE "{database}"',
        ],
        check=True,
        capture_output=True,
        env=env,
    )
    # A custom-format dump carries no DATABASE-level privileges (CONNECT for each role group,
    # CREATE for the migrator): re-provision exactly those, from the provisioning file,
    # before restoring (found 2026-11-08: without them the migrator cannot run).
    provisioning = (LOCAL / "postgres" / "initdb" / "20_provision_database.sql").read_text("utf-8")
    database_grants = provisioning[
        provisioning.index("DO $provision$") : provisioning.index("$provision$;") + 12
    ]
    subprocess.run(
        [
            *base,
            "psql",
            "-h",
            "127.0.0.1",
            "-U",
            "postgres",
            "-d",
            database,
            "-v",
            "ON_ERROR_STOP=1",
            "-c",
            database_grants,
        ],
        check=True,
        capture_output=True,
        env=env,
    )
    subprocess.run(
        [
            *base,
            "pg_restore",
            "-h",
            "127.0.0.1",
            "-U",
            "postgres",
            "-d",
            database,
            "--exit-on-error",
            snapshot_inside,
        ],
        check=True,
        capture_output=True,
        env=env,
    )


async def beat(db: Persistent, database: str, tenant: str) -> None:
    connection = await connect(
        db.settings(tenant, "decider").with_database(database), application_name="devact"
    )
    try:
        async with connection.transaction():
            await connection.execute("SELECT set_config('app.tenant_id', $1, true)", tenant)
            await connection.fetchval("SELECT panasa.decision_authority_heartbeat()")
    finally:
        await connection.close()


async def runtime_cannot_decide(db: Persistent, database: str, tenant: str, review_id: str) -> str:
    connection = await connect(
        db.settings(tenant, "runtime").with_database(database), application_name="devact"
    )
    try:
        async with connection.transaction():
            await connection.execute("SELECT set_config('app.tenant_id', $1, true)", tenant)
            await connection.execute(
                "UPDATE panasa.reviews SET decided_by = 'x', decision_token = 'x' WHERE "
                "review_id = $1",
                review_id,
            )
    except asyncpg.InsufficientPrivilegeError as refused:
        return type(refused).__name__
    finally:
        await connection.close()
    raise AssertionError("the runtime could write a decision column")


async def rollback_checks(database: str) -> dict[str, Any]:
    """The ordinary rollback: releases before b2accf0 refuse this schema (fail closed); a
    build of this release starts and applies nothing. Privileges are not touched."""
    result: dict[str, Any] = {}
    connection = await connect(admin("panasa_migrator", database), application_name="devact")
    try:
        for name, release in (
            ("b015097 (0001-0018)", [m for m in bundled() if m.version < 19]),
            ("f6512d6 (0001-0019, 0019 gated)", [m for m in bundled() if m.version < 20]),
        ):
            try:
                await verify_schema(connection, release)
                result[name] = "STARTED (unexpected)"
            except Exception as refused:  # SchemaVersionError: refuses to start
                result[name] = f"refused: {refused}"
        result["b2accf0+ (this release) migrate"] = await migrate(connection)
        result["b2accf0+ (this release) verify_schema"] = await verify_schema(connection)
    finally:
        await connection.close()
    return result


def wait_ready(database: str, seconds: float = 60) -> dict[str, Any]:
    deadline = time.monotonic() + seconds
    while True:
        report = secadmin_cli(database, "readiness")
        if report["exit"] == 0 or time.monotonic() > deadline:
            return report
        time.sleep(2)


async def activate() -> None:
    claim_shared_cluster(admin("postgres", "panasa"))
    db = Persistent()
    prepared = json.loads((EVIDENCE / "prepare.json").read_text(encoding="utf-8"))
    work = prepared["current_work"]
    evidence: dict[str, Any] = {"database": DB, "started_at": datetime.now(UTC).isoformat()}

    # pre-check 1: 0020 installed, 0019 not activated
    verified = migrator_cli(DB, "verify")
    versions = [v for v, _, _ in await ledger(DB)]
    assert verified["exit"] == 0 and 20 in versions and 19 not in versions, (verified, versions)
    evidence["precheck_schema"] = {"verify": verified, "ledger_versions": versions}

    # pre-check 2: the Decision Authority is operational for every tenant
    STATE.mkdir(parents=True, exist_ok=True)
    (STATE / ".gitignore").write_text("*\n", encoding="utf-8")
    pki = Pki(STATE / "pki")
    signer = Signer()
    registered = secadmin_cli(DB, "register-key", "--issuer", ISSUER, "--kid", signer.kid)
    assert registered["exit"] == 0, registered
    authorities = {}
    try:
        for tenant in TENANTS:
            authority = Authority(STATE / tenant, db, tenant, pki)
            authority.root.mkdir(parents=True, exist_ok=True)
            authority.trust.write_text(json.dumps(signer.trust_document()), "utf-8")
            authority.start()
            authorities[tenant] = authority
        health = {t: a.call("GET", "/v1/health") for t, a in authorities.items()}
        assert all(status == 200 for status, _ in health.values()), health
        evidence["precheck_decision_authority"] = {
            "health_over_mutual_tls": {t: list(v) for t, v in health.items()},
            "signing_key": {"issuer": ISSUER, "kid": signer.kid},
        }

        # pre-check 3: tenant readiness (heartbeats from each tenant's own decider login)
        ready = wait_ready(DB)
        assert ready["exit"] == 0, ready
        evidence["precheck_readiness"] = ready

        # pre-check 4: no unresolved item depends on a missing historical version
        assessments = {t: factory_cli(DB, t, "backfill-assess", "--tenant", t) for t in TENANTS}
        for tenant, report in assessments.items():
            assert report["exit"] == 0, (tenant, report)
        evidence["precheck_no_unresolved_unversioned_items"] = {
            t: json.loads("\n".join(r["stdout"])) for t, r in assessments.items()
        }

        # snapshot, then rehearse activation AND the fail-closed rollback on a restored copy
        snap = snapshot(DB)
        evidence["snapshot"] = snap
        say(f"snapshot {snap['file']} sha256 {snap['sha256']}")
        restore(snap["inside_container"], REHEARSAL)
        rehearsal: dict[str, Any] = {"restored_ledger": [v for v, _, _ in await ledger(REHEARSAL)]}
        for tenant in TENANTS:
            await beat(db, REHEARSAL, tenant)
        before = await runtime_privileges(REHEARSAL)
        rehearsal["activation"] = migrator_cli(REHEARSAL, "migrate", "--activate", CONTRACT)
        assert rehearsal["activation"]["exit"] == 0, rehearsal["activation"]
        after = await runtime_privileges(REHEARSAL)
        revoked = sorted([list(p) for p in before - after])
        assert revoked == EXPECTED_REVOKED and not (after - before), revoked
        rehearsal["revoked"] = len(revoked)
        rehearsal["runtime_decision_write"] = await runtime_cannot_decide(
            db, REHEARSAL, TENANTS[0], work[TENANTS[0]]["pending_review"][0]
        )
        rehearsal["rollback"] = await rollback_checks(REHEARSAL)
        assert await runtime_privileges(REHEARSAL) == after  # the rollback restored nothing
        rehearsal["privileges_unchanged_by_rollback"] = True
        await superuser("postgres", f'DROP DATABASE "{REHEARSAL}" WITH (FORCE)')
        rehearsal["rehearsal_database_dropped"] = True
        evidence["rehearsal_on_restored_snapshot"] = rehearsal

        # activation of the persistent development database
        for tenant in TENANTS:
            await beat(db, DB, tenant)  # (the authorities beat too)
        before = await runtime_privileges(DB)
        activation = migrator_cli(DB, "migrate", "--activate", CONTRACT)
        assert activation["exit"] == 0, activation
        after = await runtime_privileges(DB)
        revoked = sorted([list(p) for p in before - after])
        assert revoked == EXPECTED_REVOKED and not (after - before), revoked
        evidence["activation"] = activation
        evidence["privilege_diff"] = {
            "revoked": revoked,
            "granted": sorted([list(p) for p in after - before]),
            "count_revoked": len(revoked),
        }
        evidence["ledger_after"] = await ledger(DB)

        # post-activation: the real Decision Authority decides and resolves; nothing else can
        post: dict[str, Any] = {}
        for tenant in TENANTS:
            review_id, review_run = work[tenant]["pending_review"]
            token = signer.assertion(
                tenant,
                REVIEWERS[0],
                OperatorAction.HITL_DECIDE,
                review_id,
                "approved",
                run=review_run,
                tool="pay",
            )
            body = {
                "tenant_id": tenant,
                "agent_id": AGENT,
                "review_id": review_id,
                "decision": "approved",
                "request_id": uuid.uuid4().hex,
            }
            decided = authorities[tenant].call(
                "POST", "/v1/decisions/reviews", body, assertion=token
            )
            replay = authorities[tenant].call(
                "POST",
                "/v1/decisions/reviews",
                {**body, "request_id": uuid.uuid4().hex},
                assertion=token,
            )
            item_id, item_run = work[tenant]["open_item"]
            resolve_token = signer.assertion(
                tenant,
                REVIEWERS[1],
                OperatorAction.RECONCILIATION_RESOLVE,
                item_id,
                "not_executed",
                run=item_run,
                tool="pay",
                v=VERSION,
            )
            resolved = authorities[tenant].call(
                "POST",
                "/v1/decisions/reconciliations",
                {
                    "tenant_id": tenant,
                    "agent_id": AGENT,
                    "item_id": item_id,
                    "resolution": "not_executed",
                    "request_id": uuid.uuid4().hex,
                },
                assertion=resolve_token,
            )
            assert decided[0] == 200 and resolved[0] == 200 and replay[0] == 401, (
                decided,
                resolved,
                replay,
            )
            post[tenant] = {
                "decision": list(decided),
                "replay": list(replay),
                "resolution": list(resolved),
                "runtime_decision_write": await runtime_cannot_decide(db, DB, tenant, review_id),
            }
        evidence["post_activation"] = post
        evidence["rollback_checks"] = await rollback_checks(DB)
        assert await runtime_privileges(DB) == after
        evidence["privileges_unchanged_by_rollback_checks"] = True
        evidence["emergency_privilege_restore_executed"] = False
    finally:
        for authority in authorities.values():
            authority.stop()
    evidence["finished_at"] = datetime.now(UTC).isoformat()
    record("activate", evidence)
    say("activated and verified")


def main() -> None:
    command = sys.argv[1] if len(sys.argv) > 1 else ""
    if command == "prepare":
        asyncio.run(prepare())
    elif command == "activate":
        asyncio.run(activate())
    else:
        raise SystemExit("usage: isolated_dev_activation.py prepare|activate")


if __name__ == "__main__":
    main()
