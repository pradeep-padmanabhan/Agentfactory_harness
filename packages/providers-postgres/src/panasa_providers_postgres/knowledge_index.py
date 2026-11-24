"""``PgKnowledgeIndex``: the RAG engine's ``KnowledgeIndex`` on PostgreSQL + pgvector.

One instance per database ROLE: the Factory instance (``panasa_factory``) administers KBs
and ingests; the runtime instance (``panasa_runtime``) can only read the KB record and the
chunk index, so an administrative call from a runtime fails in the database itself.

Authorisation is enforced twice for retrieval (D16 decision record §2.2):

* by the database: tenant RLS on every table and, for the runtime role, a RESTRICTIVE
  document-access policy over row-local ACL columns;
* by the application: the same predicates in every candidate query.

Vector search in this release is EXACT (inner product over the authorised rows of the KB).
The HNSW index, iterative scans and the exact-search fallback for under-filled ANN results
belong to Gate D16-C and are not enabled here.

Original document bytes live in a private ``DocumentStore`` (D16-3). The index keeps only
an opaque key; object deletions are recorded as tombstones in the same transaction and
retried until the store confirms them.
"""

import asyncio
import secrets
from collections.abc import AsyncIterator, Callable, Sequence
from contextlib import asynccontextmanager
from typing import Any, Final

from panasa_rag_engine.index import LoadedChunk
from panasa_rag_engine.interfaces import DocumentStore
from panasa_rag_engine.models import (
    DOCUMENT_ID_PREFIX,
    KB_ID_PREFIX,
    ChunkingConfig,
    ChunkText,
    Document,
    DocumentAccess,
    DocumentStatus,
    EmbeddingIdentity,
    KnowledgeBase,
    KnowledgeBaseStatus,
    Requester,
    chunk_ref,
)

from panasa_providers_postgres.connection import TenantScope, create_pool, scoped
from panasa_providers_postgres.migrations import verify_schema
from panasa_providers_postgres.settings import DatabaseSettings

MAX_FTS_TERMS: Final = 32
_KB_COLUMNS: Final = (
    "tenant_id, kb_id, name, status, embedding_model, embedding_version, embedding_dimension, "
    "embedding_semantic, chunk_chars, overlap_chars, allowed_agents, config_version"
)
_DOC_COLUMNS: Final = (
    "tenant_id, kb_id, document_id, version, title, media_type, status, sha256, size_bytes, "
    "chunk_count, acl_principals, acl_scopes, error_code"
)
# Application-side visibility predicate (the database repeats it for the runtime role).
_VISIBLE: Final = (
    "c.tenant_id = $1 AND c.kb_id = $2 AND c.active AND "
    "(c.acl_open OR c.acl_principals && $3::text[] OR c.acl_scopes && $4::text[])"
)


class DocumentStoreMissingError(RuntimeError):
    pass


def vector_literal(values: Sequence[float]) -> str:
    return "[" + ",".join(repr(float(v)) for v in values) + "]"


def _fts_query(terms: Sequence[str]) -> str:
    """Only alphanumeric terms joined by OR: no tsquery syntax from user input."""
    safe = sorted({t.lower() for t in terms if t.isalnum()})[:MAX_FTS_TERMS]
    return " | ".join(safe)


def _kb(row: Any) -> KnowledgeBase:
    return KnowledgeBase(
        tenant_id=row["tenant_id"],
        kb_id=row["kb_id"],
        name=row["name"],
        status=KnowledgeBaseStatus(row["status"]),
        embedding=EmbeddingIdentity(
            row["embedding_model"],
            row["embedding_version"],
            int(row["embedding_dimension"]),
            bool(row["embedding_semantic"]),
        ),
        chunking=ChunkingConfig(int(row["chunk_chars"]), int(row["overlap_chars"])),
        allowed_agents=frozenset(row["allowed_agents"]),
        config_version=int(row["config_version"]),
    )


def _document(row: Any) -> Document:
    return Document(
        tenant_id=row["tenant_id"],
        kb_id=row["kb_id"],
        document_id=row["document_id"],
        version=int(row["version"]),
        title=row["title"],
        media_type=row["media_type"],
        status=DocumentStatus(row["status"]),
        sha256=row["sha256"],
        size_bytes=int(row["size_bytes"]),
        chunk_count=int(row["chunk_count"]),
        access=DocumentAccess(frozenset(row["acl_principals"]), frozenset(row["acl_scopes"])),
        error_code=row["error_code"],
    )


def _acl(access: DocumentAccess) -> tuple[list[str], list[str]]:
    return sorted(access.principals), sorted(access.scopes)


class PgKnowledgeIndex:
    def __init__(
        self,
        settings: DatabaseSettings | None = None,
        *,
        pool: Any = None,
        documents: DocumentStore | None = None,
        application_name: str = "panasa-knowledge-index",
        min_size: int = 1,
        max_size: int = 10,
        pool_factory: Callable[..., Any] = create_pool,
        check_schema: bool = False,
    ) -> None:
        if (settings is None) == (pool is None):
            raise ValueError("give exactly one of settings or pool")
        self._settings = settings
        self._pool = pool
        self._documents = documents
        self._pool_args = {
            "application_name": application_name,
            "min_size": min_size,
            "max_size": max_size,
        }
        self._pool_factory = pool_factory
        self._check_schema = check_schema
        self._lock = asyncio.Lock()

    async def _get_pool(self) -> Any:
        if self._pool is None:
            async with self._lock:
                if self._pool is None:
                    pool = await self._pool_factory(self._settings, **self._pool_args)
                    if self._check_schema:
                        # A service never runs against a schema it was not built for.
                        try:
                            async with pool.acquire() as connection:
                                await verify_schema(connection)
                        except BaseException:
                            await pool.close()
                            raise
                    self._pool = pool
        return self._pool

    async def close(self) -> None:
        if self._pool is not None and self._settings is not None:
            await self._pool.close()
            self._pool = None

    @asynccontextmanager
    async def _tx(self, scope: TenantScope) -> AsyncIterator[Any]:
        async with scoped(await self._get_pool(), scope) as connection:
            yield connection

    def _admin(self, tenant_id: str) -> TenantScope:
        return TenantScope(tenant_id)

    @staticmethod
    def _requester(requester: Requester) -> TenantScope:
        return TenantScope(
            requester.tenant_id,
            tuple(sorted(set(requester.identities()))),
            tuple(sorted(requester.scopes)),
        )

    def _store(self) -> DocumentStore:
        if self._documents is None:
            raise DocumentStoreMissingError("no document store configured for this index")
        return self._documents

    # --- knowledge bases ---------------------------------------------------------------------

    async def create_kb(
        self,
        tenant_id: str,
        name: str,
        embedding: EmbeddingIdentity,
        chunking: ChunkingConfig,
        allowed_agents: frozenset[str],
    ) -> KnowledgeBase:
        kb_id = KB_ID_PREFIX + secrets.token_hex(8)
        async with self._tx(self._admin(tenant_id)) as db:
            row = await db.fetchrow(
                "INSERT INTO panasa.knowledge_bases (tenant_id, kb_id, name, status, "  # noqa: S608 - interpolates module constants only; values bound
                "embedding_model, embedding_version, embedding_dimension, embedding_semantic, "
                "chunk_chars, overlap_chars, allowed_agents) VALUES ($1, $2, $3, 'READY', $4, "
                f"$5, $6, $7, $8, $9, $10) RETURNING {_KB_COLUMNS}",
                tenant_id,
                kb_id,
                name,
                embedding.model_id,
                embedding.version,
                embedding.dimension,
                embedding.semantic,
                chunking.chunk_chars,
                chunking.overlap_chars,
                sorted(allowed_agents),
            )
        return _kb(row)

    async def get_kb(self, tenant_id: str, kb_id: str) -> KnowledgeBase | None:
        async with self._tx(self._admin(tenant_id)) as db:
            row = await db.fetchrow(
                f"SELECT {_KB_COLUMNS} FROM panasa.knowledge_bases WHERE tenant_id = $1 AND "  # noqa: S608 - interpolates module constants only; values bound
                "kb_id = $2 AND status <> 'DELETED'",
                tenant_id,
                kb_id,
            )
        return None if row is None else _kb(row)

    async def list_kbs(self, tenant_id: str) -> list[KnowledgeBase]:
        async with self._tx(self._admin(tenant_id)) as db:
            rows = await db.fetch(
                f"SELECT {_KB_COLUMNS} FROM panasa.knowledge_bases WHERE tenant_id = $1 AND "  # noqa: S608 - interpolates module constants only; values bound
                "status <> 'DELETED' ORDER BY name, kb_id",
                tenant_id,
            )
        return [_kb(r) for r in rows]

    async def set_allowed_agents(self, tenant_id: str, kb_id: str, agents: frozenset[str]) -> bool:
        async with self._tx(self._admin(tenant_id)) as db:
            row = await db.fetchrow(
                "UPDATE panasa.knowledge_bases SET allowed_agents = $3, updated_at = now() "
                "WHERE tenant_id = $1 AND kb_id = $2 AND status <> 'DELETED' RETURNING kb_id",
                tenant_id,
                kb_id,
                sorted(agents),
            )
        return row is not None

    async def reconfigure(
        self, tenant_id: str, kb_id: str, embedding: EmbeddingIdentity, chunking: ChunkingConfig
    ) -> KnowledgeBase | None:
        async with self._tx(self._admin(tenant_id)) as db:
            row = await db.fetchrow(
                f"SELECT {_KB_COLUMNS} FROM panasa.knowledge_bases WHERE tenant_id = $1 AND "  # noqa: S608 - interpolates module constants only; values bound
                "kb_id = $2 AND status <> 'DELETED' FOR UPDATE",
                tenant_id,
                kb_id,
            )
            if row is None:
                return None
            current = _kb(row)
            if current.embedding.compatible(embedding) and current.chunking == chunking:
                return current
            row = await db.fetchrow(
                "UPDATE panasa.knowledge_bases SET status = 'REINDEX_REQUIRED', "  # noqa: S608 - interpolates module constants only; values bound
                "embedding_model = $3, embedding_version = $4, embedding_dimension = $5, "
                "embedding_semantic = $6, chunk_chars = $7, overlap_chars = $8, "
                "config_version = config_version + 1, updated_at = now() WHERE tenant_id = $1 "
                f"AND kb_id = $2 RETURNING {_KB_COLUMNS}",
                tenant_id,
                kb_id,
                embedding.model_id,
                embedding.version,
                embedding.dimension,
                embedding.semantic,
                chunking.chunk_chars,
                chunking.overlap_chars,
            )
        return _kb(row)

    async def mark_ready(self, tenant_id: str, kb_id: str) -> None:
        async with self._tx(self._admin(tenant_id)) as db:
            await db.execute(
                "UPDATE panasa.knowledge_bases SET status = 'READY', updated_at = now() WHERE "
                "tenant_id = $1 AND kb_id = $2 AND status = 'REINDEX_REQUIRED'",
                tenant_id,
                kb_id,
            )

    async def delete_kb(self, tenant_id: str, kb_id: str) -> bool:
        async with self._tx(self._admin(tenant_id)) as db:
            await db.execute(
                "DELETE FROM panasa.kb_chunks WHERE tenant_id = $1 AND kb_id = $2", tenant_id, kb_id
            )
            await db.execute(
                "INSERT INTO panasa.kb_object_tombstones (tenant_id, object_key) SELECT "
                "tenant_id, object_key FROM panasa.kb_documents WHERE tenant_id = $1 AND "
                "kb_id = $2 AND object_key IS NOT NULL ON CONFLICT DO NOTHING",
                tenant_id,
                kb_id,
            )
            await db.execute(
                "UPDATE panasa.kb_documents SET status = 'DELETED', object_key = NULL, "
                "chunk_count = 0, updated_at = now() WHERE tenant_id = $1 AND kb_id = $2",
                tenant_id,
                kb_id,
            )
            row = await db.fetchrow(
                "UPDATE panasa.knowledge_bases SET status = 'DELETED', updated_at = now() WHERE "
                "tenant_id = $1 AND kb_id = $2 AND status <> 'DELETED' RETURNING kb_id",
                tenant_id,
                kb_id,
            )
        await self.purge_deleted_objects(tenant_id)
        return row is not None

    # --- documents ---------------------------------------------------------------------------

    async def get_document(self, tenant_id: str, document_id: str) -> Document | None:
        async with self._tx(self._admin(tenant_id)) as db:
            row = await db.fetchrow(
                f"SELECT {_DOC_COLUMNS} FROM panasa.kb_documents WHERE tenant_id = $1 AND "  # noqa: S608 - interpolates module constants only; values bound
                "document_id = $2 AND status <> 'DELETED'",
                tenant_id,
                document_id,
            )
        return None if row is None else _document(row)

    async def documents(self, tenant_id: str, kb_id: str) -> list[Document]:
        async with self._tx(self._admin(tenant_id)) as db:
            rows = await db.fetch(
                f"SELECT {_DOC_COLUMNS} FROM panasa.kb_documents WHERE tenant_id = $1 AND "  # noqa: S608 - interpolates module constants only; values bound
                "kb_id = $2 AND status <> 'DELETED' ORDER BY title, document_id",
                tenant_id,
                kb_id,
            )
        return [_document(r) for r in rows]

    async def document_body(self, tenant_id: str, document_id: str) -> str | None:
        async with self._tx(self._admin(tenant_id)) as db:
            key = await db.fetchval(
                "SELECT object_key FROM panasa.kb_documents WHERE tenant_id = $1 AND "
                "document_id = $2 AND status = 'ACTIVE'",
                tenant_id,
                document_id,
            )
        if key is None:
            return None
        data = await self._store().get(tenant_id, str(key))
        return None if data is None else data.decode("utf-8")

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
        principals, scopes = _acl(access)
        async with self._tx(self._admin(tenant_id)) as db:
            if document_id is None:
                document_id = DOCUMENT_ID_PREFIX + secrets.token_hex(8)
                row = await db.fetchrow(
                    "INSERT INTO panasa.kb_documents (tenant_id, document_id, kb_id, title, "  # noqa: S608 - interpolates module constants only; values bound
                    "media_type, status, sha256, size_bytes, acl_principals, acl_scopes) VALUES "
                    f"($1, $2, $3, $4, $5, 'SCANNING', $6, $7, $8, $9) RETURNING {_DOC_COLUMNS}",
                    tenant_id,
                    document_id,
                    kb_id,
                    title,
                    media_type,
                    sha256,
                    size_bytes,
                    principals,
                    scopes,
                )
            else:
                row = await db.fetchrow(
                    f"SELECT {_DOC_COLUMNS} FROM panasa.kb_documents WHERE tenant_id = $1 AND "  # noqa: S608 - interpolates module constants only; values bound
                    "document_id = $2 AND status <> 'DELETED'",
                    tenant_id,
                    document_id,
                )
                if row is None or row["kb_id"] != kb_id:
                    raise LookupError("unknown document")
        return _document(row)

    async def reject_document(self, tenant_id: str, document_id: str, code: str) -> None:
        async with self._tx(self._admin(tenant_id)) as db:
            await db.execute(
                "UPDATE panasa.kb_documents SET status = CASE WHEN version = 0 THEN 'REJECTED' "
                "ELSE status END, error_code = $3, updated_at = now() WHERE tenant_id = $1 AND "
                "document_id = $2",
                tenant_id,
                document_id,
                code,
            )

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
        """Atomically replace the document's chunks with a new version and make it ACTIVE.
        The original is stored first; if the database transaction fails it is removed."""
        if len(chunks) != len(vectors):
            raise ValueError("one vector per chunk")
        store = self._store()
        current = await self.get_document(tenant_id, document_id)
        if current is None or current.kb_id != kb_id:
            raise LookupError("unknown document")
        version = current.version + 1
        key = await store.put(tenant_id, document_id, version, body.encode("utf-8"))
        principals, scopes = _acl(access)
        try:
            async with self._tx(self._admin(tenant_id)) as db:
                locked = await db.fetchrow(
                    "SELECT version, object_key FROM panasa.kb_documents WHERE tenant_id = $1 "
                    "AND document_id = $2 AND kb_id = $3 AND status <> 'DELETED' FOR UPDATE",
                    tenant_id,
                    document_id,
                    kb_id,
                )
                if locked is None:
                    raise LookupError("unknown document")
                if int(locked["version"]) != current.version:
                    raise LookupError("document changed concurrently")
                await db.execute(
                    "DELETE FROM panasa.kb_chunks WHERE tenant_id = $1 AND document_id = $2",
                    tenant_id,
                    document_id,
                )
                await db.executemany(
                    "INSERT INTO panasa.kb_chunks (tenant_id, chunk_ref, kb_id, document_id, "
                    "doc_version, ordinal, title, section, content, embedding, "
                    "embedding_dimension, acl_principals, acl_scopes, acl_open) VALUES ($1, $2, "
                    "$3, $4, $5, $6, $7, $8, $9, $10::extensions.vector, $11, $12, $13, $14)",
                    [
                        (
                            tenant_id,
                            chunk_ref(kb_id, document_id, version, chunk.ordinal),
                            kb_id,
                            document_id,
                            version,
                            chunk.ordinal,
                            title,
                            chunk.section,
                            chunk.text,
                            vector_literal(vector),
                            len(vector),
                            principals,
                            scopes,
                            access.open,
                        )
                        for chunk, vector in zip(chunks, vectors, strict=True)
                    ],
                )
                if locked["object_key"] is not None and locked["object_key"] != key:
                    await db.execute(
                        "INSERT INTO panasa.kb_object_tombstones (tenant_id, object_key) VALUES "
                        "($1, $2) ON CONFLICT DO NOTHING",
                        tenant_id,
                        locked["object_key"],
                    )
                row = await db.fetchrow(
                    "UPDATE panasa.kb_documents SET version = $3, title = $4, media_type = $5, "  # noqa: S608 - interpolates module constants only; values bound
                    "status = 'ACTIVE', sha256 = $6, size_bytes = $7, chunk_count = $8, "
                    "acl_principals = $9, acl_scopes = $10, error_code = NULL, object_key = $11, "
                    "updated_at = now() WHERE tenant_id = $1 AND document_id = $2 "
                    f"RETURNING {_DOC_COLUMNS}",
                    tenant_id,
                    document_id,
                    version,
                    title,
                    media_type,
                    sha256,
                    size_bytes,
                    len(chunks),
                    principals,
                    scopes,
                    key,
                )
        except BaseException:
            await store.delete(tenant_id, key)
            raise
        await self.purge_deleted_objects(tenant_id)
        return _document(row)

    async def delete_document(self, tenant_id: str, document_id: str) -> bool:
        """Chunks leave the vector and full-text indexes in the same transaction; the original
        is deleted from the object store (tombstoned until confirmed)."""
        async with self._tx(self._admin(tenant_id)) as db:
            await db.execute(
                "DELETE FROM panasa.kb_chunks WHERE tenant_id = $1 AND document_id = $2",
                tenant_id,
                document_id,
            )
            await db.execute(
                "INSERT INTO panasa.kb_object_tombstones (tenant_id, object_key) SELECT "
                "tenant_id, object_key FROM panasa.kb_documents WHERE tenant_id = $1 AND "
                "document_id = $2 AND object_key IS NOT NULL ON CONFLICT DO NOTHING",
                tenant_id,
                document_id,
            )
            row = await db.fetchrow(
                "UPDATE panasa.kb_documents SET status = 'DELETED', object_key = NULL, "
                "chunk_count = 0, updated_at = now() WHERE tenant_id = $1 AND document_id = $2 "
                "AND status <> 'DELETED' RETURNING document_id",
                tenant_id,
                document_id,
            )
        await self.purge_deleted_objects(tenant_id)
        return row is not None

    async def set_document_access(
        self, tenant_id: str, document_id: str, access: DocumentAccess
    ) -> bool:
        """The document and ALL its chunks change in one transaction: effective for every
        later retrieval and citation re-check."""
        principals, scopes = _acl(access)
        async with self._tx(self._admin(tenant_id)) as db:
            row = await db.fetchrow(
                "UPDATE panasa.kb_documents SET acl_principals = $3, acl_scopes = $4, "
                "updated_at = now() WHERE tenant_id = $1 AND document_id = $2 AND "
                "status <> 'DELETED' RETURNING document_id",
                tenant_id,
                document_id,
                principals,
                scopes,
            )
            if row is None:
                return False
            await db.execute(
                "UPDATE panasa.kb_chunks SET acl_principals = $3, acl_scopes = $4, acl_open = $5 "
                "WHERE tenant_id = $1 AND document_id = $2",
                tenant_id,
                document_id,
                principals,
                scopes,
                access.open,
            )
        return True

    async def purge_deleted_objects(self, tenant_id: str) -> int:
        """Delete tombstoned originals from the object store; failures stay tombstoned and are
        retried on the next call. Returns the number confirmed."""
        if self._documents is None:
            return 0
        async with self._tx(self._admin(tenant_id)) as db:
            keys = [
                str(r["object_key"])
                for r in await db.fetch(
                    "SELECT object_key FROM panasa.kb_object_tombstones WHERE tenant_id = $1 "
                    "ORDER BY created_at LIMIT 500",
                    tenant_id,
                )
            ]
        confirmed = 0
        for key in keys:
            try:
                await self._documents.delete(tenant_id, key)
            except Exception:
                async with self._tx(self._admin(tenant_id)) as db:
                    await db.execute(
                        "UPDATE panasa.kb_object_tombstones SET attempts = attempts + 1 WHERE "
                        "tenant_id = $1 AND object_key = $2",
                        tenant_id,
                        key,
                    )
                continue
            async with self._tx(self._admin(tenant_id)) as db:
                await db.execute(
                    "DELETE FROM panasa.kb_object_tombstones WHERE tenant_id = $1 AND "
                    "object_key = $2",
                    tenant_id,
                    key,
                )
            confirmed += 1
        return confirmed

    # --- retrieval (authorisation inside every query) ----------------------------------------

    @staticmethod
    def _visibility(requester: Requester, kb_id: str) -> list[Any]:
        return [
            requester.tenant_id,
            kb_id,
            sorted(set(requester.identities())),
            sorted(requester.scopes),
        ]

    async def lexical(
        self, requester: Requester, kb_id: str, terms: Sequence[str], limit: int
    ) -> list[str]:
        query = _fts_query(terms)
        if not query:
            return []
        async with self._tx(self._requester(requester)) as db:
            rows = await db.fetch(
                "SELECT c.chunk_ref FROM panasa.kb_chunks c, "  # noqa: S608 - interpolates module constants only; values bound
                "to_tsquery('english'::regconfig, $5) q "
                f"WHERE {_VISIBLE} AND c.content_tsv @@ q "
                "ORDER BY ts_rank(c.content_tsv, q) DESC, c.chunk_ref LIMIT $6",
                *self._visibility(requester, kb_id),
                query,
                limit,
            )
        return [str(r["chunk_ref"]) for r in rows]

    async def vector(
        self, requester: Requester, kb_id: str, query: Sequence[float], limit: int
    ) -> list[tuple[str, float]]:
        """EXACT inner-product search over the authorised rows (vectors are L2-normalised,
        so this is cosine similarity). Rows of another dimension are never compared."""
        async with self._tx(self._requester(requester)) as db:
            rows = await db.fetch(
                "SELECT c.chunk_ref, -(c.embedding <#> $5::extensions.vector) AS score "  # noqa: S608 - interpolates module constants only; values bound
                f"FROM panasa.kb_chunks c WHERE {_VISIBLE} AND c.embedding_dimension = $6 "
                "ORDER BY c.embedding <#> $5::extensions.vector, c.chunk_ref LIMIT $7",
                *self._visibility(requester, kb_id),
                vector_literal(query),
                len(query),
                limit,
            )
        return [(str(r["chunk_ref"]), float(r["score"])) for r in rows]

    async def load(
        self, requester: Requester, kb_id: str, refs: Sequence[str]
    ) -> dict[str, LoadedChunk]:
        if not refs:
            return {}
        async with self._tx(self._requester(requester)) as db:
            rows = await db.fetch(
                "SELECT c.chunk_ref, c.kb_id, c.document_id, c.title, c.ordinal, c.section, "  # noqa: S608 - interpolates module constants only; values bound
                f"c.content FROM panasa.kb_chunks c WHERE {_VISIBLE} AND "
                "c.chunk_ref = ANY($5::text[])",
                *self._visibility(requester, kb_id),
                list(refs),
            )
        return {
            str(r["chunk_ref"]): (
                str(r["kb_id"]),
                str(r["document_id"]),
                str(r["title"]),
                int(r["ordinal"]),
                r["section"],
                str(r["content"]),
            )
            for r in rows
        }

    async def authorised(self, requester: Requester, kb_id: str, refs: Sequence[str]) -> set[str]:
        if not refs:
            return set()
        async with self._tx(self._requester(requester)) as db:
            rows = await db.fetch(
                f"SELECT c.chunk_ref FROM panasa.kb_chunks c WHERE {_VISIBLE} AND "  # noqa: S608 - interpolates module constants only; values bound
                "c.chunk_ref = ANY($5::text[])",
                *self._visibility(requester, kb_id),
                list(refs),
            )
        return {str(r["chunk_ref"]) for r in rows}

    async def stats(self, tenant_id: str, kb_id: str) -> dict[str, int]:
        async with self._tx(self._admin(tenant_id)) as db:
            documents = await db.fetchrow(
                "SELECT COUNT(*) AS n, COALESCE(SUM(size_bytes), 0) AS bytes FROM "
                "panasa.kb_documents WHERE tenant_id = $1 AND kb_id = $2 AND status = 'ACTIVE'",
                tenant_id,
                kb_id,
            )
            chunks = await db.fetchval(
                "SELECT COUNT(*) FROM panasa.kb_chunks WHERE tenant_id = $1 AND kb_id = $2",
                tenant_id,
                kb_id,
            )
        return {
            "documents": int(documents["n"]),
            "document_bytes": int(documents["bytes"]),
            "chunks": int(chunks),
        }


__all__ = ["DocumentStoreMissingError", "PgKnowledgeIndex", "vector_literal"]
