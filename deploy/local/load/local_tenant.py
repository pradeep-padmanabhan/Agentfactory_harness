"""D16F F7 W7: LOCAL test fixture for the load driver (``run_load.py``). Development only.

Prepares and starts REAL local tenant runtimes (``python -m panasa_runtime_api`` with
``PANASA_RUNTIME_MODE=tenant-host``) whose agents use the deterministic LOCAL_MOCK model
(``PANASA_MODEL_MODE=mock``): no model provider, no AWS, no network (a loopback-only egress
guard records any other connection attempt). Run it with the runtime virtual environment:

    runtime/.venv/Scripts/python.exe deploy/local/load/local_tenant.py up --out DIR [options]
    runtime/.venv/Scripts/python.exe deploy/local/load/local_tenant.py restart --manifest M
    runtime/.venv/Scripts/python.exe deploy/local/load/local_tenant.py down --manifest M
    runtime/.venv/Scripts/python.exe deploy/local/load/local_tenant.py pg-create --out DIR \
        --tenants N
    runtime/.venv/Scripts/python.exe deploy/local/load/local_tenant.py pg-drop --pg DIR/pg.json

``up`` writes ``manifest.json`` (consumed by ``run_load.py``): base URLs, process ids, and
the PATHS of the control, agent and operator credential files (never their values). Each
agent's data directory also gets an ``operator_token`` file (the local deployer's operator
credential, ``hitl:decide`` + ``run:read`` for exactly that agent) so the driver can resolve
run ids through THAT tenant's operator run view (F7.1 identity checks).

F7.1 additions: every synthetic tenant gets a unique CANARY marker (``manifest`` ``canary``);
with ``--rag`` the marker is the title of an extra synthetic document in that tenant's
knowledge base, so citations reveal which tenant's data answered. ``--shared-kb`` puts every
tenant's knowledge base in ONE SQLite index file (tenant-scoped rows in a shared store).
``--replicas N`` (PostgreSQL stores only) starts N tenant-host processes for EACH tenant on the
same database and tenant root (manifest entries share ``tenant_id``, differ in ``replica``).
``cluster-check`` reports, read-only, whether another runner holds the shared test cluster.

``pg-create`` makes ONE disposable database (``panasa_f_<12 hex>``, marked disposable, routine
migrations only: gated migrations such as 0024-0027 are never activated) and one runtime login
per synthetic tenant. It connects only to the cluster's ``postgres`` maintenance database and
to the database it created; it refuses to touch ``panasa``, ``panasa_devact_*`` or any name
that is not a disposable test name. ``pg-drop`` drops exactly that database and those roles.

The agent definitions are the synthetic example agent (``example_definition``) with its rate
limit and monthly budget raised, so the definition's own quotas do not shape the load. An
optional RAG agent answers from a local SQLite knowledge index seeded with synthetic text.
"""

import argparse
import asyncio
import contextlib
import json
import os
import secrets
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Final

LOCAL: Final = Path(__file__).resolve().parents[1]
SECRETS: Final = LOCAL / "secrets"
PG_PORT: Final = int(os.environ.get("PANASA_PG_PORT", "55532"))
_DROP_ENV_PREFIXES: Final = ("AWS_", "PANASA_", "AGENT_", "LANGFUSE", "OTEL_")
_ADMIN_SECRET: Final = {
    "postgres": "pg_bootstrap",
    "panasa_migrator": "pg_migrator",
    "panasa_provisioner": "pg_provisioner",
}
LOCK_KEY: Final = 0x50414E4153415445 & 0x7FFF_FFFF_FFFF_FFFF  # shared_cluster_lock.LOCK_KEY
SYNTHETIC_DOCS: Final = {
    "refunds.md": "# Refund policy\n\nCustomers may request a refund within 30 days of "
    "purchase. Refunds over 100 pounds need a receipt.",
    "shipping.md": "# Shipping\n\nStandard delivery takes three to five working days. Express "
    "delivery arrives the next working day when ordered before 2pm.",
    "warranty.txt": "Every appliance carries a two year warranty covering manufacturing defects.",
}


# --- agent preparation (deployer's role, local only) ------------------------------------------


def _definition(tenant: str, agent: str, rag_kb: str | None) -> Any:
    from panasa_providers_local.runner import example_definition
    from panasa_runtime_core.config import AgentDefinition

    data: dict[str, Any] = example_definition(tenant, agent).model_dump(mode="json")
    data["limits"] = {"monthly_budget_usd": 100000.0, "rate_limit_rpm": 1000000}
    if rag_kb is not None:
        data["capabilities"]["rag"] = {
            "knowledge_base": {"kb_id": rag_kb, "provider_kb_ref": f"local:{rag_kb}"},
            "top_k": 3,
            "hybrid_mode": True,
        }
    return AgentDefinition.model_validate(data)


def _prepare_agent(root: Path, tenant: str, agent: str, rag_kb: str | None) -> dict[str, Any]:
    from panasa_providers_local.auth_context import local_token
    from panasa_providers_local.runner import example_catalog
    from panasa_runtime_core.config import DefinitionArtifact
    from panasa_runtime_core.contracts import utc_now

    artifact = DefinitionArtifact.build(_definition(tenant, agent, rag_kb), created_at=utc_now())
    data = root / agent / "v1"
    target = data / "definitions" / tenant / agent
    target.mkdir(parents=True, exist_ok=True)
    (target / "1.json").write_text(artifact.model_dump_json(), encoding="utf-8")
    (data / "catalog.json").write_text(json.dumps(example_catalog()), encoding="utf-8")
    local_token(data / "developer_token")  # created now so the driver can read the file
    local_token(data / "operator_token")  # deployer-written operator credential (run:read)
    return {
        "agent_id": agent,
        "version": 1,
        "definition_hash": artifact.definition_hash,
        "kind": "rag" if rag_kb else "standard",
        "path_prefix": f"/agents/{agent}/v1",
        "token_file": str(data / "developer_token"),
        "operator_token_file": str(data / "operator_token"),
        "data_dir": str(data),
        "kb_id": rag_kb,
    }


def canary_document(marker: str) -> tuple[str, str]:
    """The tenant's canary document: its TITLE is the marker (citations carry titles, never
    text); its text overlaps the RAG scenario's refund question so retrieval selects it."""
    return (
        f"{marker}.md",
        f"# Refund request window {marker}\n\nHow long do I have to request a refund? "
        f"Refund requests for this synthetic tenant are accepted within 30 days ({marker}).",
    )


async def _seed_kb(path: Path, tenant: str, marker: str) -> str:
    import hashlib

    from panasa_rag_engine.adapters import (
        HashingTestEmbedding,
        PhraseInjectionScreen,
        TrustedFixtureScanner,
    )
    from panasa_rag_engine.ingestion import IngestionPipeline, Upload
    from panasa_rag_engine.models import ALL_AGENTS, ChunkingConfig
    from panasa_rag_engine.sqlite_index import SqliteKnowledgeIndex

    index = SqliteKnowledgeIndex(path)
    embedder = HashingTestEmbedding(allow_test_use=True)
    kb = index.create_kb(
        tenant,
        "Synthetic policies",
        embedder.identity,
        ChunkingConfig(chunk_chars=300, overlap_chars=40),
        frozenset({ALL_AGENTS}),
    )
    docs = dict(SYNTHETIC_DOCS)
    name, text = canary_document(marker)
    docs[name] = text
    hashes = [hashlib.sha256(t.encode()).hexdigest() for t in docs.values()]
    pipeline = IngestionPipeline(
        index,
        embedder,
        TrustedFixtureScanner(hashes, allow_test_use=True),
        PhraseInjectionScreen(),
    )
    for name, text in docs.items():
        await pipeline.ingest(tenant, kb.kb_id, Upload(name, text.encode()))
    return str(kb.kb_id)


def _base_env() -> dict[str, str]:
    return {
        k: v
        for k, v in os.environ.items()
        if not k.upper().startswith(_DROP_ENV_PREFIXES) and k.upper() != "TENANT_ID"
    }


def _request(url: str, method: str = "GET", body: Any = None, token: str | None = None) -> Any:
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, method=method)  # noqa: S310 - loopback http URLs only (checked by the caller)
    req.add_header("content-type", "application/json")
    if token is not None:
        req.add_header("authorization", f"Bearer {token}")
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:  # noqa: S310 - loopback http URLs only
            return resp.status, json.loads(resp.read() or b"null")
    except urllib.error.HTTPError as error:
        return error.code, json.loads(error.read() or b"null")


def _spawn(tenant: dict[str, Any]) -> int:
    env = _base_env()
    env.update(tenant["env"])
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    flags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
    with Path(tenant["log"]).open("ab") as log:  # the child keeps its own handle
        popen = subprocess.Popen(
            [sys.executable, "-m", "panasa_runtime_api"],
            env=env,
            stdout=log,
            stderr=subprocess.STDOUT,
            creationflags=flags,
        )
    return popen.pid


def _wait_health(base: str, timeout: float = 90) -> float:
    start = time.perf_counter()
    while time.perf_counter() - start < timeout:
        with contextlib.suppress(OSError, urllib.error.URLError, ValueError):
            if _request(base + "/health")[0] == 200:
                return time.perf_counter() - start
        time.sleep(0.05)
    raise RuntimeError(f"tenant runtime at {base} never became healthy")


def _serving_pid(port: int, fallback: int) -> int:
    """The process that LISTENS on the port. On Windows a virtual environment's
    ``python.exe`` is a launcher that starts the real interpreter as a child, so the spawned
    pid is not the server; resource sampling and stops must target the listener."""
    if sys.platform != "win32":
        return fallback
    result = subprocess.run(  # noqa: S603 - fixed argv; the port is an int
        [  # noqa: S607 - Windows PowerShell from PATH (local tool)
            "powershell",
            "-NoProfile",
            "-Command",
            f"(Get-NetTCPConnection -LocalPort {int(port)} -State Listen "
            "-ErrorAction SilentlyContinue | Select-Object -First 1).OwningProcess",
        ],
        capture_output=True,
        text=True,
        check=False,
        timeout=60,
    )
    text = result.stdout.strip()
    return int(text) if text.isdigit() else fallback


def _activate_all(tenant: dict[str, Any]) -> None:
    control = Path(tenant["control_token_file"]).read_text(encoding="utf-8").strip()
    for agent in tenant["agents"]:
        status, reply = _request(
            f"{tenant['base_url']}/control/agents/{agent['agent_id']}/versions/{agent['version']}",
            "PUT",
            {"definition_hash": agent["definition_hash"]},
            control,
        )
        if status != 200:
            raise RuntimeError(f"activation of {agent['agent_id']} refused: {status} {reply}")


def up(args: argparse.Namespace) -> dict[str, Any]:
    out = Path(args.out).resolve()
    out.mkdir(parents=True, exist_ok=True)
    pg = json.loads(Path(args.pg).read_text(encoding="utf-8")) if args.pg else None
    if args.replicas < 1 or (args.replicas > 1 and pg is None):
        raise SystemExit("refused: --replicas > 1 needs PostgreSQL stores (--pg)")
    tenants = []
    port = args.port_base
    for i in range(args.tenants):
        tenant_id = pg["tenants"][i]["tenant_id"] if pg else f"load-t{i + 1}"
        root = out / "runtimes" / tenant_id
        root.mkdir(parents=True, exist_ok=True)
        control = out / f"{tenant_id}.control"
        control.write_text(secrets.token_urlsafe(36), encoding="utf-8")
        canary = "cnry" + secrets.token_hex(5)
        env = {
            "RUNTIME_ENVIRONMENT": "development",
            "PANASA_DEPLOYMENT_TARGET": "local",
            "PANASA_MODEL_MODE": "mock",
            "PANASA_RUNTIME_MODE": "tenant-host",
            "PANASA_TENANT_ACTIVATION": "pin-only",  # development fixture only (F7-D2)
            "PANASA_RUNTIME_PORT": str(port),
            "PANASA_RECOVERY_INTERVAL_SECONDS": "5",
            "TENANT_ID": tenant_id,
            "PANASA_TENANT_RUNTIME_ROOT": str(root),
            "PANASA_TENANT_CONTROL_TOKEN_FILE": str(control),
            "PANASA_TENANT_MAX_INFLIGHT": str(args.max_inflight),
            "PANASA_TENANT_MAX_AGENT_INFLIGHT": str(args.max_agent_inflight),
            "PANASA_EGRESS_GUARD_FILE": str(out / f"{tenant_id}.egress"),
        }
        if pg:
            entry = pg["tenants"][i]
            env.update(
                {
                    "PANASA_STORE_BACKEND": "postgres",
                    "PANASA_DB_HOST": "127.0.0.1",
                    "PANASA_DB_PORT": str(PG_PORT),
                    "PANASA_DB_NAME": pg["database"],
                    "PANASA_DB_USER": entry["runtime_role"],
                    "PANASA_DB_PASSWORD_FILE": entry["password_file"],
                    "PANASA_DB_SSLMODE": "disable",
                    "PANASA_TENANT_DB_MAX_CONNECTIONS": str(args.db_max_connections),
                    "PANASA_TENANT_DB_ACQUIRE_TIMEOUT_SECONDS": str(args.db_acquire_timeout),
                    **(
                        {"PANASA_TENANT_DB_RESERVED_CONNECTIONS": str(args.db_reserved)}
                        if args.db_reserved is not None
                        else {}
                    ),
                    **(
                        {
                            "PANASA_TENANT_DB_CRITICAL_ACQUIRE_TIMEOUT_SECONDS": str(
                                args.db_critical_timeout
                            )
                        }
                        if args.db_critical_timeout is not None
                        else {}
                    ),
                }
            )
        agents = [
            _prepare_agent(root, tenant_id, f"agent-{j + 1}", None) for j in range(args.agents)
        ]
        if args.rag:
            kb_file = out / "kb-shared.sqlite" if args.shared_kb else root / "kb.sqlite"
            kb_id = asyncio.run(_seed_kb(kb_file, tenant_id, canary))
            env["PANASA_KB_STORE_FILE"] = str(kb_file)
            agents.append(_prepare_agent(root, tenant_id, "rag-agent", kb_id))
        for replica in range(args.replicas):
            suffix = f"-r{replica}" if replica else ""
            renv = dict(env)
            renv["PANASA_RUNTIME_PORT"] = str(port)
            renv["PANASA_EGRESS_GUARD_FILE"] = str(out / f"{tenant_id}{suffix}.egress")
            tenants.append(
                {
                    "tenant_id": tenant_id,
                    "replica": replica,
                    "canary": canary,
                    "base_url": f"http://127.0.0.1:{port}",
                    "control_token_file": str(control),
                    "log": str(out / f"{tenant_id}{suffix}.log"),
                    "egress_file": renv["PANASA_EGRESS_GUARD_FILE"],
                    "store": "postgres" if pg else "sqlite",
                    "shared_kb": bool(args.rag and args.shared_kb),
                    "env": renv,  # paths and settings only; no credential values
                    "agents": agents,
                }
            )
            port += 1
    for tenant in tenants:
        tenant["pid"] = _spawn(tenant)
    for tenant in tenants:
        tenant["startup_seconds"] = round(_wait_health(tenant["base_url"]), 3)
        tenant["serving_pid"] = _serving_pid(
            int(tenant["env"]["PANASA_RUNTIME_PORT"]), tenant["pid"]
        )
        _activate_all(tenant)
    manifest = {
        "created_by": "deploy/local/load/local_tenant.py",
        "database": pg["database"] if pg else None,
        "tenants": tenants,
    }
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return {
        "manifest": str(out / "manifest.json"),
        "tenants": [
            {
                "tenant_id": t["tenant_id"],
                "replica": t["replica"],
                "pid": t["pid"],
                "base_url": t["base_url"],
                "agents": [a["agent_id"] for a in t["agents"]],
            }
            for t in tenants
        ],
    }


def _kill(pid: int) -> None:
    with contextlib.suppress(OSError):
        os.kill(pid, signal.SIGTERM)  # TerminateProcess on Windows: a hard stop


def down(args: argparse.Namespace) -> dict[str, Any]:
    manifest = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
    for tenant in manifest["tenants"]:
        _kill(tenant.get("serving_pid", tenant["pid"]))
        _kill(tenant["pid"])
    return {"stopped": [t["pid"] for t in manifest["tenants"]]}


def restart(args: argparse.Namespace) -> dict[str, Any]:
    """Hard-kill one tenant runtime, start it again, re-activate its agents (control
    delivery: the Factory re-publishes) and time each phase up to the first 200 chat."""
    path = Path(args.manifest)
    manifest = json.loads(path.read_text(encoding="utf-8"))
    tenant = next(
        t
        for t in manifest["tenants"]
        if t["tenant_id"] == (args.tenant or manifest["tenants"][0]["tenant_id"])
        and t.get("replica", 0) == args.replica
    )
    if args.delay:
        time.sleep(args.delay)
    t0 = time.perf_counter()
    _kill(tenant.get("serving_pid", tenant["pid"]))
    _kill(tenant["pid"])
    while True:  # the port is free once the old process is gone
        try:
            _request(tenant["base_url"] + "/health")
        except (OSError, urllib.error.URLError):
            break
        time.sleep(0.02)
    t_down = time.perf_counter()
    tenant["pid"] = _spawn(tenant)
    _wait_health(tenant["base_url"])
    t_health = time.perf_counter()
    tenant["serving_pid"] = _serving_pid(int(tenant["env"]["PANASA_RUNTIME_PORT"]), tenant["pid"])
    _activate_all(tenant)
    t_active = time.perf_counter()
    agent = tenant["agents"][0]
    token = Path(agent["token_file"]).read_text(encoding="utf-8").strip()
    body = {"message": "status after restart?", "session_id": "restart-probe"}
    url = tenant["base_url"] + agent["path_prefix"] + "/chat"
    status, _ = _request(url, "POST", body, token)
    for _ in range(300):  # busy under load or still initialising: retry later (bounded)
        if status not in (429, 503):
            break
        time.sleep(0.2)
        status, _ = _request(url, "POST", body, token)
    t_chat = time.perf_counter()
    path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return {
        "tenant_id": tenant["tenant_id"],
        "replica": tenant.get("replica", 0),
        "new_pid": tenant["serving_pid"],
        "kill_to_port_free_s": round(t_down - t0, 3),
        "kill_to_health_s": round(t_health - t0, 3),
        "kill_to_agents_active_s": round(t_active - t0, 3),
        "kill_to_first_chat_s": round(t_chat - t0, 3),
        "first_chat_status": status,
    }


# --- disposable PostgreSQL database (never a persistent one) --------------------------------


def _admin(user: str, database: str) -> Any:
    from panasa_providers_postgres.settings import DatabaseSettings

    if database in ("panasa",) or database.startswith("panasa_devact"):
        raise SystemExit("refused: persistent database")
    password = (SECRETS / _ADMIN_SECRET[user]).read_text(encoding="utf-8").strip()
    return DatabaseSettings(
        host="127.0.0.1",
        port=PG_PORT,
        database=database,
        user=user,
        password=password,
        sslmode="disable",
    )


def _check_disposable(name: str) -> None:
    from panasa_providers_postgres.disposable import DISPOSABLE_NAME, PROTECTED

    if not DISPOSABLE_NAME.fullmatch(name) or PROTECTED.fullmatch(name):
        raise SystemExit("refused: not a disposable test database name")


async def _pg_create(out: Path, tenants: int) -> dict[str, Any]:
    from panasa_providers_postgres.connection import connect
    from panasa_providers_postgres.disposable import mark_disposable
    from panasa_providers_postgres.migrations import migrate
    from panasa_providers_postgres.tenancy import provision

    name = "panasa_f_" + secrets.token_hex(6)
    _check_disposable(name)
    admin = await connect(_admin("postgres", "postgres"), application_name="f7-load-setup")
    try:
        await admin.execute(f'CREATE DATABASE "{name}"')
        await mark_disposable(admin, name, "f7-load")
    finally:
        await admin.close()
    boot = await connect(_admin("postgres", name), application_name="f7-load-setup")
    try:
        sql = (LOCAL / "postgres" / "initdb" / "20_provision_database.sql").read_text("utf-8")
        await boot.execute(sql)
    finally:
        await boot.close()
    migrator = await connect(_admin("panasa_migrator", name), application_name="f7-load-setup")
    try:
        await migrate(migrator)  # routine run: gated migrations are NOT activated
    finally:
        await migrator.close()
    suffix = secrets.token_hex(3)
    entries = []
    prov = await connect(_admin("panasa_provisioner", name), application_name="f7-load-setup")
    try:
        for i in range(tenants):
            tenant_id = f"ld{suffix}-t{i + 1}"
            credential = await provision(prov, tenant_id, "runtime")
            secret = out / f"{tenant_id}.dbpass"
            secret.write_text(credential.password, encoding="utf-8")
            entries.append(
                {
                    "tenant_id": tenant_id,
                    "runtime_role": credential.role,
                    "password_file": str(secret),
                }
            )
    finally:
        await prov.close()
    record = {"database": name, "tenants": entries}
    (out / "pg.json").write_text(json.dumps(record, indent=2), encoding="utf-8")
    return {
        "database": name,
        "tenants": [e["tenant_id"] for e in entries],
        "pg_file": str(out / "pg.json"),
    }


async def _pg_drop(record: dict[str, Any]) -> dict[str, Any]:
    from panasa_providers_postgres.connection import connect

    name = record["database"]
    _check_disposable(name)
    admin = await connect(_admin("postgres", "postgres"), application_name="f7-load-setup")
    try:
        await admin.execute(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')
        for entry in record["tenants"]:
            role = entry["runtime_role"]
            if not role.startswith("pt_") or not role.endswith("_runtime"):
                raise SystemExit("refused: unexpected role name")
            await admin.execute(f"DROP ROLE IF EXISTS {role}")
    finally:
        await admin.close()
    return {"dropped_database": name, "dropped_roles": len(record["tenants"])}


async def _cluster_check() -> dict[str, Any]:
    """READ-ONLY: is the shared test cluster in use by another runner? The runners' advisory
    lock lives in another database; ``pg_locks`` shows it from the maintenance database.
    Also lists other client sessions by database (names and counts only)."""
    from panasa_providers_postgres.connection import connect

    admin = await connect(_admin("postgres", "postgres"), application_name="f71-load-check")
    try:
        holder = await admin.fetchrow(
            "SELECT a.pid, a.application_name FROM pg_locks l JOIN pg_stat_activity a "
            "ON a.pid = l.pid WHERE l.locktype = 'advisory' AND l.granted AND l.objsubid = 1 "
            "AND l.classid::bigint * 4294967296 + l.objid::bigint = $1",
            LOCK_KEY,
        )
        rows = await admin.fetch(
            "SELECT coalesce(datname, '-') AS d, count(*) AS n FROM pg_stat_activity "
            "WHERE backend_type = 'client backend' AND pid <> pg_backend_pid() GROUP BY 1"
        )
    finally:
        await admin.close()
    return {
        "busy": holder is not None,
        "holder_application": None if holder is None else holder["application_name"],
        "sessions_by_database": {r["d"]: r["n"] for r in rows},
    }


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawTextHelpFormatter
    )
    sub = parser.add_subparsers(dest="command", required=True)
    u = sub.add_parser("up")
    u.add_argument("--out", required=True)
    u.add_argument("--tenants", type=int, default=1)
    u.add_argument("--agents", type=int, default=1)
    u.add_argument("--rag", action="store_true")
    u.add_argument("--port-base", type=int, default=18700)
    u.add_argument("--max-inflight", type=int, default=64)
    u.add_argument("--max-agent-inflight", type=int, default=16)
    u.add_argument("--pg", help="pg.json written by pg-create (PostgreSQL stores)")
    u.add_argument("--db-max-connections", type=int, default=10)
    u.add_argument("--db-acquire-timeout", type=float, default=2.0)  # F7.2 (F72-D6)
    u.add_argument("--db-reserved", type=int, help="F7.2 critical-write reserve (default: 2)")
    u.add_argument("--db-critical-timeout", type=float, help="F7.2 critical acquire (s)")
    u.add_argument("--replicas", type=int, default=1, help="processes per tenant (needs --pg)")
    u.add_argument("--shared-kb", action="store_true", help="one SQLite KB file, all tenants")
    d = sub.add_parser("down")
    d.add_argument("--manifest", required=True)
    r = sub.add_parser("restart")
    r.add_argument("--manifest", required=True)
    r.add_argument("--tenant")
    r.add_argument("--replica", type=int, default=0)
    r.add_argument("--delay", type=float, default=0.0)
    c = sub.add_parser("pg-create")
    c.add_argument("--out", required=True)
    c.add_argument("--tenants", type=int, default=1)
    p = sub.add_parser("pg-drop")
    p.add_argument("--pg", required=True)
    sub.add_parser("cluster-check")
    args = parser.parse_args()
    if args.command == "up":
        result = up(args)
    elif args.command == "down":
        result = down(args)
    elif args.command == "restart":
        result = restart(args)
    elif args.command == "cluster-check":
        result = asyncio.run(_cluster_check())
    elif args.command == "pg-create":
        Path(args.out).mkdir(parents=True, exist_ok=True)
        result = asyncio.run(_pg_create(Path(args.out), args.tenants))
    else:
        record = json.loads(Path(args.pg).read_text(encoding="utf-8"))
        result = asyncio.run(_pg_drop(record))
        for entry in record["tenants"]:
            with contextlib.suppress(OSError):
                Path(entry["password_file"]).unlink()
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
