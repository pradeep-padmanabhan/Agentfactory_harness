"""Local RAG composition (Step 6): the RAG engine's ``RetrievalService`` over the tenant's
shared SQLite knowledge index (``PANASA_KB_STORE_FILE``, written by the local Factory).

Development and test only (the local providers are refused in production). The embedding
and reranker are the RAG engine's DETERMINISTIC TEST adapters: retrieval results are
labelled ``semantic=False`` and never used to claim semantic quality. An approved local
semantic model replaces them through the same interfaces (Step 6 §7)."""

from pathlib import Path
from typing import Final

from panasa_rag_engine.adapters import HashingTestEmbedding, LexicalTestReranker
from panasa_rag_engine.retrieval import RetrievalService
from panasa_rag_engine.sqlite_index import SqliteKnowledgeIndex

ENV_KB_STORE: Final = "PANASA_KB_STORE_FILE"


def local_retrieval_service(store: Path) -> RetrievalService:
    return RetrievalService(
        SqliteKnowledgeIndex(store),
        HashingTestEmbedding(allow_test_use=True),
        LexicalTestReranker(allow_test_use=True),
    )


__all__ = ["ENV_KB_STORE", "local_retrieval_service"]
