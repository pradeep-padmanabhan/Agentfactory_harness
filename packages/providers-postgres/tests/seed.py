"""Synthetic two-tenant knowledge base used by the security and index tests (never real
customer data)."""

import math
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from panasa_rag_engine.adapters import LocalFileDocumentStore
from panasa_rag_engine.models import (
    ALL_AGENTS,
    ChunkingConfig,
    ChunkText,
    DocumentAccess,
    EmbeddingIdentity,
    Requester,
)

from panasa_providers_postgres.knowledge_index import PgKnowledgeIndex
from tests.conftest import ProvisionedDatabase

TENANT_A = "tenant-a"
TENANT_B = "tenant-b"
EMBEDDING = EmbeddingIdentity("panasa-test-vectors", "1", 4, False)
CHUNKING = ChunkingConfig(chunk_chars=300, overlap_chars=40)

# document key -> (tenant, access, text of each chunk)
DOCUMENTS: dict[str, tuple[str, DocumentAccess, tuple[str, ...]]] = {
    "a_open": (TENANT_A, DocumentAccess(), ("refund policy thirty days", "receipts required")),
    "a_alice": (
        TENANT_A,
        DocumentAccess(principals=frozenset({"usr-alice"})),
        ("alice private salary review", "alice appraisal notes"),
    ),
    "a_finance": (
        TENANT_A,
        DocumentAccess(scopes=frozenset({"kb:finance"})),
        ("finance quarterly forecast", "finance merger codename"),
    ),
    "b_open": (TENANT_B, DocumentAccess(), ("refund policy for tenant b", "other tenant notes")),
}


def unit(*values: float) -> list[float]:
    norm = math.sqrt(sum(v * v for v in values))
    return [v / norm for v in values]


def vector_for(text: str) -> list[float]:
    """Deterministic 4-d vectors: tests are about authorisation, not semantics."""
    seed = sum(ord(c) for c in text)
    return unit(1.0 + seed % 7, 1.0 + seed % 5, 1.0 + seed % 3, 1.0)


def requester(
    tenant: str = TENANT_A, principal: str = "usr-bob", scopes: frozenset[str] = frozenset()
) -> Requester:
    return Requester(tenant, "agent-a", principal, principal, scopes)


@dataclass
class Seeded:
    factories: dict[str, PgKnowledgeIndex]
    runtimes: dict[str, PgKnowledgeIndex]
    store: LocalFileDocumentStore
    kbs: dict[str, str]
    documents: dict[str, str]

    def kb(self, tenant: str) -> str:
        return self.kbs[tenant]

    @property
    def factory(self) -> PgKnowledgeIndex:
        """Tenant A's Factory index (each tenant has its own credential and index)."""
        return self.factories[TENANT_A]

    @property
    def runtime(self) -> PgKnowledgeIndex:
        return self.runtimes[TENANT_A]


async def seed(db: ProvisionedDatabase, root: Path) -> Seeded:
    store = LocalFileDocumentStore(root)
    factories = {
        t: PgKnowledgeIndex(pool=await db.tenant_pool(t, "factory"), documents=store)
        for t in (TENANT_A, TENANT_B)
    }
    runtimes = {
        t: PgKnowledgeIndex(pool=await db.tenant_pool(t, "runtime", max_size=8))
        for t in (TENANT_A, TENANT_B)
    }
    kbs = {
        tenant: (
            await factories[tenant].create_kb(
                tenant, "Policies", EMBEDDING, CHUNKING, frozenset({ALL_AGENTS})
            )
        ).kb_id
        for tenant in (TENANT_A, TENANT_B)
    }
    documents: dict[str, str] = {}
    for key, (tenant, access, texts) in DOCUMENTS.items():
        await activate(factories[tenant], tenant, kbs[tenant], key, access, texts, documents)
    return Seeded(factories, runtimes, store, kbs, documents)


async def activate(
    factory: PgKnowledgeIndex,
    tenant: str,
    kb_id: str,
    key: str,
    access: DocumentAccess,
    texts: tuple[str, ...],
    documents: dict[str, str],
) -> Any:
    existing = documents.get(key)
    document = await factory.begin_document(
        tenant,
        kb_id,
        title=key,
        media_type="text/plain",
        sha256="0" * 64,
        size_bytes=10,
        access=access,
        document_id=existing,
    )
    documents[key] = document.document_id
    chunks = [ChunkText(i, text, 0, len(text)) for i, text in enumerate(texts)]
    return await factory.activate_document(
        tenant,
        kb_id,
        document.document_id,
        title=key,
        media_type="text/plain",
        sha256="0" * 64,
        size_bytes=10,
        body="\n".join(texts),
        chunks=chunks,
        vectors=[vector_for(t) for t in texts],
        access=access,
    )
