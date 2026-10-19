"""The asynchronous knowledge-index interface (D16-6).

``RetrievalService`` and ``IngestionPipeline`` depend only on this protocol. Two
implementations exist:

* ``AsyncSqliteIndex``: the SQLite index (unit tests, historical benchmark evidence), with
  every call moved off the event loop (``asyncio.to_thread``);
* ``panasa_providers_postgres.PgKnowledgeIndex``: PostgreSQL + pgvector (D16-1).

Every implementation MUST apply tenant, KB, document status and document access INSIDE
the candidate queries (``lexical``, ``vector``, ``load``, ``authorised``): nothing a caller
may not see is ever returned, ranked or loaded.
"""

import asyncio
from collections.abc import Sequence
from typing import Protocol, runtime_checkable

from panasa_rag_engine.models import (
    ChunkingConfig,
    ChunkText,
    Document,
    DocumentAccess,
    EmbeddingIdentity,
    KnowledgeBase,
    Requester,
)
from panasa_rag_engine.sqlite_index import SqliteKnowledgeIndex

LoadedChunk = tuple[str, str, str, int, str | None, str]
"""(kb_id, document_id, document title, ordinal, section, content)."""


@runtime_checkable
class KnowledgeIndex(Protocol):
    # --- knowledge bases (tenant administration) ---------------------------------------------
    async def create_kb(
        self,
        tenant_id: str,
        name: str,
        embedding: EmbeddingIdentity,
        chunking: ChunkingConfig,
        allowed_agents: frozenset[str],
    ) -> KnowledgeBase: ...

    async def get_kb(self, tenant_id: str, kb_id: str) -> KnowledgeBase | None: ...

    async def list_kbs(self, tenant_id: str) -> list[KnowledgeBase]: ...

    async def set_allowed_agents(
        self, tenant_id: str, kb_id: str, agents: frozenset[str]
    ) -> bool: ...

    async def reconfigure(
        self, tenant_id: str, kb_id: str, embedding: EmbeddingIdentity, chunking: ChunkingConfig
    ) -> KnowledgeBase | None: ...

    async def mark_ready(self, tenant_id: str, kb_id: str) -> None: ...

    async def delete_kb(self, tenant_id: str, kb_id: str) -> bool: ...

    # --- documents ----------------------------------------------------------------------------
    async def get_document(self, tenant_id: str, document_id: str) -> Document | None: ...

    async def documents(self, tenant_id: str, kb_id: str) -> list[Document]: ...

    async def document_body(self, tenant_id: str, document_id: str) -> str | None: ...

    async def begin_document(
        self,
        tenant_id: str,
        kb_id: str,
        *,
        title: str,
        media_type: str,
        sha256: str,
        size_bytes: int,
        access: DocumentAccess,
        document_id: str | None = None,
    ) -> Document: ...

    async def reject_document(self, tenant_id: str, document_id: str, code: str) -> None: ...

    async def activate_document(
        self,
        tenant_id: str,
        kb_id: str,
        document_id: str,
        *,
        title: str,
        media_type: str,
        sha256: str,
        size_bytes: int,
        body: str,
        chunks: Sequence[ChunkText],
        vectors: Sequence[Sequence[float]],
        access: DocumentAccess,
    ) -> Document: ...

    async def delete_document(self, tenant_id: str, document_id: str) -> bool: ...

    async def set_document_access(
        self, tenant_id: str, document_id: str, access: DocumentAccess
    ) -> bool: ...

    # --- retrieval (authorisation inside every query) ---------------------------------------
    async def lexical(
        self, requester: Requester, kb_id: str, terms: Sequence[str], limit: int
    ) -> list[str]: ...

    async def vector(
        self, requester: Requester, kb_id: str, query: Sequence[float], limit: int
    ) -> list[tuple[str, float]]: ...

    async def load(
        self, requester: Requester, kb_id: str, refs: Sequence[str]
    ) -> dict[str, LoadedChunk]: ...

    async def authorised(
        self, requester: Requester, kb_id: str, refs: Sequence[str]
    ) -> set[str]: ...

    async def stats(self, tenant_id: str, kb_id: str) -> dict[str, int]: ...


class AsyncSqliteIndex:
    """``KnowledgeIndex`` over ``SqliteKnowledgeIndex``. Unit tests and historical
    evidence only (D16-1): never production-equivalent validation."""

    def __init__(self, index: SqliteKnowledgeIndex) -> None:
        self._index = index

    @property
    def sync(self) -> SqliteKnowledgeIndex:
        return self._index

    async def create_kb(
        self,
        tenant_id: str,
        name: str,
        embedding: EmbeddingIdentity,
        chunking: ChunkingConfig,
        allowed_agents: frozenset[str],
    ) -> KnowledgeBase:
        return await asyncio.to_thread(
            self._index.create_kb, tenant_id, name, embedding, chunking, allowed_agents
        )

    async def get_kb(self, tenant_id: str, kb_id: str) -> KnowledgeBase | None:
        return await asyncio.to_thread(self._index.get_kb, tenant_id, kb_id)

    async def list_kbs(self, tenant_id: str) -> list[KnowledgeBase]:
        return await asyncio.to_thread(self._index.list_kbs, tenant_id)

    async def set_allowed_agents(self, tenant_id: str, kb_id: str, agents: frozenset[str]) -> bool:
        return await asyncio.to_thread(self._index.set_allowed_agents, tenant_id, kb_id, agents)

    async def reconfigure(
        self, tenant_id: str, kb_id: str, embedding: EmbeddingIdentity, chunking: ChunkingConfig
    ) -> KnowledgeBase | None:
        return await asyncio.to_thread(
            self._index.reconfigure, tenant_id, kb_id, embedding, chunking
        )

    async def mark_ready(self, tenant_id: str, kb_id: str) -> None:
        await asyncio.to_thread(self._index.mark_ready, tenant_id, kb_id)

    async def delete_kb(self, tenant_id: str, kb_id: str) -> bool:
        return await asyncio.to_thread(self._index.delete_kb, tenant_id, kb_id)

    async def get_document(self, tenant_id: str, document_id: str) -> Document | None:
        return await asyncio.to_thread(self._index.get_document, tenant_id, document_id)

    async def documents(self, tenant_id: str, kb_id: str) -> list[Document]:
        return await asyncio.to_thread(self._index.documents, tenant_id, kb_id)

    async def document_body(self, tenant_id: str, document_id: str) -> str | None:
        return await asyncio.to_thread(self._index.document_body, tenant_id, document_id)

    async def begin_document(
        self,
        tenant_id: str,
        kb_id: str,
        *,
        title: str,
        media_type: str,
        sha256: str,
        size_bytes: int,
        access: DocumentAccess,
        document_id: str | None = None,
    ) -> Document:
        return await asyncio.to_thread(
            lambda: self._index.begin_document(
                tenant_id,
                kb_id,
                title=title,
                media_type=media_type,
                sha256=sha256,
                size_bytes=size_bytes,
                access=access,
                document_id=document_id,
            )
        )

    async def reject_document(self, tenant_id: str, document_id: str, code: str) -> None:
        await asyncio.to_thread(self._index.reject_document, tenant_id, document_id, code)

    async def activate_document(
        self,
        tenant_id: str,
        kb_id: str,
        document_id: str,
        *,
        title: str,
        media_type: str,
        sha256: str,
        size_bytes: int,
        body: str,
        chunks: Sequence[ChunkText],
        vectors: Sequence[Sequence[float]],
        access: DocumentAccess,
    ) -> Document:
        return await asyncio.to_thread(
            lambda: self._index.activate_document(
                tenant_id,
                kb_id,
                document_id,
                title=title,
                media_type=media_type,
                sha256=sha256,
                size_bytes=size_bytes,
                body=body,
                chunks=chunks,
                vectors=vectors,
                access=access,
            )
        )

    async def delete_document(self, tenant_id: str, document_id: str) -> bool:
        return await asyncio.to_thread(self._index.delete_document, tenant_id, document_id)

    async def set_document_access(
        self, tenant_id: str, document_id: str, access: DocumentAccess
    ) -> bool:
        return await asyncio.to_thread(
            self._index.set_document_access, tenant_id, document_id, access
        )

    async def lexical(
        self, requester: Requester, kb_id: str, terms: Sequence[str], limit: int
    ) -> list[str]:
        return await asyncio.to_thread(self._index.lexical, requester, kb_id, terms, limit)

    async def vector(
        self, requester: Requester, kb_id: str, query: Sequence[float], limit: int
    ) -> list[tuple[str, float]]:
        return await asyncio.to_thread(self._index.vector, requester, kb_id, query, limit)

    async def load(
        self, requester: Requester, kb_id: str, refs: Sequence[str]
    ) -> dict[str, LoadedChunk]:
        return await asyncio.to_thread(self._index.load, requester, kb_id, refs)

    async def authorised(self, requester: Requester, kb_id: str, refs: Sequence[str]) -> set[str]:
        return await asyncio.to_thread(self._index.authorised, requester, kb_id, refs)

    async def stats(self, tenant_id: str, kb_id: str) -> dict[str, int]:
        return await asyncio.to_thread(self._index.stats, tenant_id, kb_id)


def as_async_index(index: "KnowledgeIndex | SqliteKnowledgeIndex") -> KnowledgeIndex:
    """Accept the historical synchronous SQLite index everywhere it was accepted before."""
    if isinstance(index, SqliteKnowledgeIndex):
        return AsyncSqliteIndex(index)
    return index


__all__ = ["AsyncSqliteIndex", "KnowledgeIndex", "LoadedChunk", "as_async_index"]
