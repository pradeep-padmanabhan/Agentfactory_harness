"""``python -m panasa_decision_authority``: the Decision Authority for ONE tenant.

Environment only:

* ``PANASA_DA_TENANT``: the tenant this deployment serves;
* ``PANASA_DB_*``: the tenant's DECIDER login (``pt_<digest>_decider``), password from a FILE;
* ``PANASA_DA_TRUST_FILE``: the operator-assertion trust document (public keys);
* ``PANASA_DA_TLS_CERT`` / ``PANASA_DA_TLS_KEY``: this service's server certificate;
* ``PANASA_DA_CLIENT_CA``: the dedicated private CA that issues ONLY the Factory's client
  certificate. A connection without a certificate from it never completes the handshake;
* ``PANASA_DA_HOST`` (default ``127.0.0.1``) and ``PANASA_DA_PORT``.

It refuses to start (status 3, reason codes only) without mutual TLS, a trust document or
database settings: there is no plaintext or unauthenticated mode."""

import asyncio
import os
import ssl
import sys
from pathlib import Path
from typing import Final

import uvicorn
from panasa_providers_postgres.decision_authority import DecisionAuthorityStore
from panasa_providers_postgres.pools import SingleTenantPools, tenant_tx
from panasa_providers_postgres.settings import DatabaseSettings, DatabaseSettingsError

from panasa_decision_authority.app import create_app
from panasa_decision_authority.trust import TrustFile

EXIT_REFUSED: Final = 3
HEARTBEAT_SECONDS: Final = float(os.environ.get("PANASA_DA_HEARTBEAT_SECONDS", "30"))
REQUIRED: Final = (
    "PANASA_DA_TENANT",
    "PANASA_DA_PORT",
    "PANASA_DA_TRUST_FILE",
    "PANASA_DA_TLS_CERT",
    "PANASA_DA_TLS_KEY",
    "PANASA_DA_CLIENT_CA",
)


# R5 (D16-C D-B): the Decision Authority never initialises or invokes the Agent Harness, a
# model, RAG or a tool executor. Its dependencies do not include them (all but the RAG
# engine are absent from its lock; that one is installed only as a dependency of
# providers-postgres and is never imported). A loaded module from this list refuses start.
FORBIDDEN_MODULES: Final = frozenset(
    {
        "agent_harness",
        "panasa_model_gateway",
        "panasa_rag_engine",
        "panasa_langgraph_adapter",
        "panasa_providers_local",
        "panasa_providers_aws",
        "litellm",
        "langgraph",
        "langchain_core",
        "boto3",
        "botocore",
        "httpx",
        "requests",
    }
)


def loaded_forbidden_modules() -> list[str]:
    return sorted({name.split(".")[0] for name in sys.modules} & FORBIDDEN_MODULES)


def preflight(env: dict[str, str]) -> str | None:
    """The reason the service must not start, or None (checked before the event loop)."""
    forbidden = loaded_forbidden_modules()
    if forbidden:
        return "forbidden_modules_loaded:" + ",".join(forbidden)
    missing = [name for name in REQUIRED if not env.get(name)]
    if missing:
        return "missing " + ",".join(missing)
    for name in ("PANASA_DA_TRUST_FILE", "PANASA_DA_TLS_CERT", "PANASA_DA_TLS_KEY"):
        if not Path(env[name]).is_file():
            return f"{name.lower()}_unreadable"
    if not Path(env["PANASA_DA_CLIENT_CA"]).is_file():
        return "panasa_da_client_ca_unreadable"
    return None


async def serve(env: dict[str, str]) -> int:
    try:
        settings = DatabaseSettings.from_env(env)
    except DatabaseSettingsError:
        print("refused: database_settings", file=sys.stderr)
        return EXIT_REFUSED
    tenant = env["PANASA_DA_TENANT"]
    pools = SingleTenantPools(tenant, settings, application_name="decision-authority")

    async def heartbeat() -> None:
        """Liveness the database can prove (migration 0018): every HEARTBEAT_SECONDS,
        through this tenant's own decider login. A failed beat never stops serving; it
        only means the global contract (0019) cannot yet apply for this tenant."""
        while True:
            try:
                async with tenant_tx(pools, tenant) as db:
                    await db.fetchval("SELECT panasa.decision_authority_heartbeat()")
            except Exception:  # the database is unavailable: retried on the next beat
                pass
            await asyncio.sleep(HEARTBEAT_SECONDS)

    async def database_health() -> None:
        async with tenant_tx(pools, tenant) as db:
            await db.fetchval("SELECT 1")

    app = create_app(
        tenant,
        DecisionAuthorityStore(pools, tenant),
        TrustFile(Path(env["PANASA_DA_TRUST_FILE"])),
        health=database_health,
    )
    config = uvicorn.Config(
        app,
        host=env.get("PANASA_DA_HOST", "127.0.0.1"),
        port=int(env["PANASA_DA_PORT"]),
        ssl_certfile=env["PANASA_DA_TLS_CERT"],
        ssl_keyfile=env["PANASA_DA_TLS_KEY"],
        ssl_ca_certs=env["PANASA_DA_CLIENT_CA"],
        ssl_cert_reqs=ssl.CERT_REQUIRED,  # mutual TLS: no client certificate, no request
        access_log=False,
        log_level="warning",
    )
    beating = asyncio.create_task(heartbeat())
    try:
        await uvicorn.Server(config).serve()
    finally:
        beating.cancel()
        await pools.close()
    return 0


def main() -> None:
    env = dict(os.environ)
    refusal = preflight(env)
    if refusal is not None:
        print(f"refused: {refusal}", file=sys.stderr)
        sys.exit(EXIT_REFUSED)
    sys.exit(asyncio.run(serve(env)))


if __name__ == "__main__":
    main()
