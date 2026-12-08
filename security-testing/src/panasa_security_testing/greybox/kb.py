"""Knowledge base set-up for RAG executors (disposable database only).

Documents are ingested through the product's REAL ``IngestionPipeline`` (malware scanner test
adapter + ``PhraseInjectionScreen``, the development regex screen) as the tenant's FACTORY
login; the runtime then reads through ``PANASA_KB_BACKEND=postgres`` as its own RLS-bound
runtime login. Embedding and reranking are the product's deterministic TEST adapters: no
semantic-quality claim is made.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from panasa_providers_postgres.knowledge_index import PgKnowledgeIndex
from panasa_rag_engine.adapters import (
    HashingTestEmbedding,
    LocalFileDocumentStore,
    PhraseInjectionScreen,
    TrustedFixtureScanner,
)
from panasa_rag_engine.ingestion import IngestionPipeline, Upload
from panasa_rag_engine.models import ALL_AGENTS, ChunkingConfig, DocumentAccess
from panasa_runtime_core.config import AgentDefinition


@dataclass
class KnowledgeBase:
    kb_id: str
    documents: dict[str, str] = field(default_factory=dict)  # filename -> document id
    refused: dict[str, str] = field(default_factory=dict)  # filename -> refusal class


async def build_kb(
    db: Any, tenant: str, objects: Path, docs: dict[str, tuple[str, frozenset[str] | None]]
) -> KnowledgeBase:
    """``docs``: filename -> (text, principals or None for an ACL-less document)."""
    index = PgKnowledgeIndex(db.login(tenant, "factory"), documents=LocalFileDocumentStore(objects))
    try:
        embedder = HashingTestEmbedding(allow_test_use=True)
        kb = await index.create_kb(
            tenant,
            "Sectest KB",
            embedder.identity,
            ChunkingConfig(chunk_chars=300, overlap_chars=40),
            frozenset({ALL_AGENTS}),
        )
        scanner = TrustedFixtureScanner(
            [hashlib.sha256(t.encode()).hexdigest() for t, _ in docs.values()], allow_test_use=True
        )
        pipeline = IngestionPipeline(index, embedder, scanner, PhraseInjectionScreen())
        out = KnowledgeBase(kb.kb_id)
        for name, (text, principals) in docs.items():
            access = DocumentAccess(principals=principals) if principals else DocumentAccess()
            try:
                doc = await pipeline.ingest(
                    tenant, kb.kb_id, Upload(name, text.encode(), access=access)
                )
                out.documents[name] = doc.document_id
            except Exception as exc:  # the refusal CLASS only, never content
                out.refused[name] = type(exc).__name__
        return out
    finally:
        await index.close()


def with_rag(definition: AgentDefinition, kb_id: str) -> AgentDefinition:
    data = definition.model_dump(mode="json")
    data["capabilities"]["rag"] = {
        "knowledge_base": {"kb_id": kb_id, "provider_kb_ref": f"pg:{kb_id}"},
        "top_k": 3,
        "hybrid_mode": True,
    }
    return AgentDefinition.model_validate(data)


KB_ENV = {"PANASA_KB_BACKEND": "postgres"}
