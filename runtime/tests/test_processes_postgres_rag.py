"""D16-B, BOTH ENGINES on the production database: REAL runtime processes (reference engine
and LangGraph) answer through Runtime HTTP → Harness → RAG engine → PostgreSQL + pgvector,
connected as the least-privilege RUNTIME role with row-level security.

The KB is ingested through the RAG engine's ingestion pipeline as the FACTORY role. No
SQLite knowledge store is configured, so every citation comes from PostgreSQL.

PARTIAL (D16-B): the run state, HITL, quota, delegation, run-tree budget, audit and recovery
stores of these processes are still the local SQLite/JSONL implementations, and the
embedding/reranker are deterministic test adapters. The D16-C security acceptance gate
stays open until those are production-equivalent."""

import asyncio
import hashlib
import os
import secrets
from collections.abc import Iterator
from pathlib import Path
from typing import Any, Final

import pytest
from panasa_providers_local.runner import example_definition
from panasa_providers_postgres.connection import connect
from panasa_providers_postgres.disposable import mark_disposable
from panasa_providers_postgres.knowledge_index import PgKnowledgeIndex
from panasa_providers_postgres.migrations import migrate
from panasa_providers_postgres.settings import DatabaseSettings
from panasa_providers_postgres.shared_cluster_lock import claim_shared_cluster
from panasa_providers_postgres.tenancy import TenantCredential, provision
from panasa_rag_engine.adapters import (
    HashingTestEmbedding,
    LocalFileDocumentStore,
    PhraseInjectionScreen,
    TrustedFixtureScanner,
)
from panasa_rag_engine.ingestion import IngestionPipeline, Upload
from panasa_rag_engine.models import ALL_AGENTS, ChunkingConfig, DocumentAccess
from panasa_runtime_core.config import AgentDefinition

from tests.cluster import TENANT, Cluster

LOCAL: Final = Path(__file__).resolve().parents[2] / "deploy" / "local"
SECRETS: Final = LOCAL / "secrets"
PORT: Final = int(os.environ.get("PANASA_PG_PORT", "55432"))  # as in providers-postgres
AGENT: Final = "kb-agent"
DOCS: Final = {
    "refunds.md": "# Refund policy\n\nCustomers may request a refund within 30 days of purchase. "
    "Refunds over 100 pounds need a receipt.",
    "warranty.txt": "Every appliance carries a two year warranty covering manufacturing defects.",
    "board.md": "# Board minutes\n\nThe merger code name is BLUEHERON and must stay confidential.",
}
SECRET_OF: Final = {
    "postgres": "pg_bootstrap",
    "panasa_migrator": "pg_migrator",
    "panasa_provisioner": "pg_provisioner",
}


def settings(user: str, database: str) -> DatabaseSettings:
    password = (SECRETS / SECRET_OF[user]).read_text(encoding="utf-8").strip()
    return DatabaseSettings(
        host="127.0.0.1",
        port=PORT,
        database=database,
        user=user,
        password=password,
        sslmode="disable",
    )


_CREDENTIALS: dict[str, TenantCredential] = {}


async def tenant_settings(name: str, workload: str) -> DatabaseSettings:
    """The tenant's OWN login role (D16-C decision 1), bound in this database."""
    provisioner = await connect(settings("panasa_provisioner", name), application_name="test")
    try:
        known = _CREDENTIALS.get(workload)
        credential = await provision(
            provisioner,
            TENANT,
            workload,  # type: ignore[arg-type]
            password=None if known is None else known.password,
        )
    finally:
        await provisioner.close()
    _CREDENTIALS[workload] = credential
    return settings("postgres", name).with_user(credential.role, credential.password)


async def _provision(name: str, objects: Path) -> tuple[str, dict[str, str]]:
    # one runner at a time on the shared cluster (shared_cluster_lock)
    claim_shared_cluster(settings("postgres", "panasa"))
    admin = await connect(settings("postgres", "panasa"), application_name="test-admin")
    try:
        await admin.execute(f'CREATE DATABASE "{name}"')
        await mark_disposable(admin, name, "runtime")
    finally:
        await admin.close()
    bootstrap = await connect(settings("postgres", name), application_name="test-admin")
    try:
        sql = (LOCAL / "postgres" / "initdb" / "20_provision_database.sql").read_text("utf-8")
        await bootstrap.execute(sql)
    finally:
        await bootstrap.close()
    migrator = await connect(settings("panasa_migrator", name), application_name="test-migrate")
    try:
        await migrate(migrator)
    finally:
        await migrator.close()
    factory = PgKnowledgeIndex(
        await tenant_settings(name, "factory"), documents=LocalFileDocumentStore(objects)
    )
    try:
        embedder = HashingTestEmbedding(allow_test_use=True)
        kb = await factory.create_kb(
            TENANT,
            "Policies",
            embedder.identity,
            ChunkingConfig(chunk_chars=300, overlap_chars=40),
            frozenset({ALL_AGENTS}),
        )
        scanner = TrustedFixtureScanner(
            [hashlib.sha256(t.encode()).hexdigest() for t in DOCS.values()], allow_test_use=True
        )
        pipeline = IngestionPipeline(factory, embedder, scanner, PhraseInjectionScreen())
        ids = {}
        for filename, text in DOCS.items():
            access = (
                DocumentAccess(principals=frozenset({"usr-alice"}))
                if filename == "board.md"
                else DocumentAccess()
            )
            document = await pipeline.ingest(
                TENANT, kb.kb_id, Upload(filename, text.encode(), access=access)
            )
            ids[filename] = document.document_id
        return kb.kb_id, ids
    finally:
        await factory.close()


async def _set_access(name: str, objects: Path, document_id: str, access: DocumentAccess) -> None:
    factory = PgKnowledgeIndex(
        await tenant_settings(name, "factory"), documents=LocalFileDocumentStore(objects)
    )
    try:
        assert await factory.set_document_access(TENANT, document_id, access)
    finally:
        await factory.close()


async def _drop(name: str) -> None:
    admin = await connect(settings("postgres", "panasa"), application_name="test-admin")
    try:
        await admin.execute(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')
    finally:
        await admin.close()
    provisioner = await connect(settings("panasa_provisioner", "panasa"), application_name="test")
    try:
        for credential in _CREDENTIALS.values():
            await provisioner.execute(f"DROP ROLE IF EXISTS {credential.role}")
    finally:
        await provisioner.close()
    _CREDENTIALS.clear()


def kb_definition(kb_id: str) -> AgentDefinition:
    data: dict[str, Any] = example_definition(TENANT, AGENT).model_dump(mode="json")
    data["capabilities"]["rag"] = {
        "knowledge_base": {"kb_id": kb_id, "provider_kb_ref": f"pg:{kb_id}"},
        "top_k": 3,
        "hybrid_mode": True,
    }
    return AgentDefinition.model_validate(data)


@pytest.fixture(params=["local", "langgraph"])
def world(request: pytest.FixtureRequest, tmp_path: Path) -> Iterator[dict[str, Any]]:
    name = "panasa_rt_" + secrets.token_hex(6)
    objects = tmp_path / "objects"
    kb_id, ids = asyncio.run(_provision(name, objects))
    runtime = asyncio.run(tenant_settings(name, "runtime"))
    secret = tmp_path / "runtime_db_password"  # only THIS tenant's runtime credential
    secret.write_text(runtime.password, encoding="utf-8")
    cluster = Cluster(tmp_path / "cluster", engine=request.param)
    cluster.deploy_standard(kb_definition(kb_id))
    cluster.extra_env[AGENT] = {
        "PANASA_KB_BACKEND": "postgres",
        "PANASA_DB_HOST": "127.0.0.1",
        "PANASA_DB_PORT": str(PORT),
        "PANASA_DB_NAME": name,
        "PANASA_DB_USER": runtime.user,
        "PANASA_DB_PASSWORD_FILE": str(secret),
        "PANASA_DB_SSLMODE": "disable",
    }
    try:
        yield {"cluster": cluster, "kb_id": kb_id, "ids": ids, "db": name, "objects": objects}
    finally:
        cluster.stop_all()
        asyncio.run(_drop(name))
    assert not cluster.egress_attempts(), cluster.egress_attempts()


def _cited(reply: dict[str, Any]) -> set[str]:
    return {c["document_id"] for c in reply["citations"]}


def test_both_engines_answer_from_postgres_with_document_acls(world: dict[str, Any]) -> None:
    cluster: Cluster = world["cluster"]
    ids: dict[str, str] = world["ids"]
    cluster.start(AGENT)

    status, reply = cluster.user_chat(AGENT, "How many days to request a refund?", "usr-bob")
    assert status == 200, (reply, cluster.log(AGENT))
    assert reply["evidence_status"] == "evidence", reply
    assert ids["refunds.md"] in _cited(reply)
    assert all(c["chunk_ref"].startswith(world["kb_id"] + ":") for c in reply["citations"])
    assert "retrieval" in reply["stage_ms"]

    # Document ACL enforced by PostgreSQL for the runtime role.
    question = "What is the merger code name?"
    _, bob = cluster.user_chat(AGENT, question, "usr-bob")
    assert ids["board.md"] not in _cited(bob)
    _, alice = cluster.user_chat(AGENT, question, "usr-alice")
    assert ids["board.md"] in _cited(alice), alice

    # Revocation in the database takes effect on the next request, no restart.
    revoked = DocumentAccess(principals=frozenset({"usr-carol"}))
    asyncio.run(_set_access(world["db"], world["objects"], ids["board.md"], revoked))
    _, again = cluster.user_chat(AGENT, question, "usr-alice")
    assert ids["board.md"] not in _cited(again)


def test_a_runtime_refuses_a_database_with_the_wrong_schema(world: dict[str, Any]) -> None:
    cluster: Cluster = world["cluster"]

    async def tamper() -> None:
        owner = await connect(settings("postgres", world["db"]), application_name="test")
        try:
            await owner.execute("DELETE FROM panasa.schema_migrations WHERE version = 2")
        finally:
            await owner.close()

    asyncio.run(tamper())
    cluster.start(AGENT)
    status, reply = cluster.user_chat(AGENT, "How many days to request a refund?", "usr-bob")
    # The schema check on first connect refuses: the run fails closed, no evidence used.
    assert status == 200 and reply["status"] == "failed", reply
    assert reply["error_code"] == "rag_error" and reply["citations"] == [], reply
