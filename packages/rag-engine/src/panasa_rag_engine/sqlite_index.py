"""Local knowledge index (SQLite, standard library): KB definitions, versioned documents,
chunks, an FTS5 lexical index (BM25) and stored vectors.

AUTHORISATION INSIDE THE QUERY: every candidate query joins the document row and applies
tenant, KB, document status (ACTIVE) and the document access list in SQL, so an
unauthorised chunk never leaves the store (it cannot reach fusion, reranking or a model).

Vector search is exact (cosine over normalised vectors with ``math.sumprod``) over the
AUTHORISED rows only. That is honest but O(n) per query; an approved vector index (e.g.
sqlite-vec, FAISS) is the scaling path and is NOT installed (Step 6 §7, §9).

Local development and test only: one file shared by the Factory (writes) and the tenant's
runtimes (reads), WAL mode, ``BEGIN IMMEDIATE`` for every write.
"""

import contextlib
import json
import math
import secrets
import sqlite3
import time
from array import array
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import Any, Final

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

_SCHEMA: Final = """
CREATE TABLE IF NOT EXISTS knowledge_bases (
    tenant_id TEXT NOT NULL, kb_id TEXT NOT NULL, name TEXT NOT NULL, status TEXT NOT NULL,
    embedding_model TEXT NOT NULL, embedding_version TEXT NOT NULL,
    embedding_dimension INTEGER NOT NULL, embedding_semantic INTEGER NOT NULL,
    chunk_chars INTEGER NOT NULL, overlap_chars INTEGER NOT NULL,
    allowed_agents TEXT NOT NULL, config_version INTEGER NOT NULL,
    created_at REAL NOT NULL, updated_at REAL NOT NULL,
    PRIMARY KEY (tenant_id, kb_id)
);
CREATE TABLE IF NOT EXISTS documents (
    tenant_id TEXT NOT NULL, document_id TEXT NOT NULL, kb_id TEXT NOT NULL,
    version INTEGER NOT NULL, title TEXT NOT NULL, media_type TEXT NOT NULL,
    status TEXT NOT NULL, sha256 TEXT NOT NULL, size_bytes INTEGER NOT NULL,
    chunk_count INTEGER NOT NULL, acl_open INTEGER NOT NULL, error_code TEXT,
    body TEXT, created_at REAL NOT NULL, updated_at REAL NOT NULL,
    PRIMARY KEY (tenant_id, document_id)
);
CREATE INDEX IF NOT EXISTS documents_kb ON documents(tenant_id, kb_id, status);
CREATE TABLE IF NOT EXISTS document_acl (
    tenant_id TEXT NOT NULL, document_id TEXT NOT NULL, kind TEXT NOT NULL, value TEXT NOT NULL,
    PRIMARY KEY (tenant_id, document_id, kind, value)
);
CREATE TABLE IF NOT EXISTS chunks (
    id INTEGER PRIMARY KEY, tenant_id TEXT NOT NULL, kb_id TEXT NOT NULL,
    document_id TEXT NOT NULL, doc_version INTEGER NOT NULL, ordinal INTEGER NOT NULL,
    chunk_ref TEXT NOT NULL, section TEXT, content TEXT NOT NULL, vector BLOB NOT NULL,
    UNIQUE (tenant_id, chunk_ref)
);
CREATE INDEX IF NOT EXISTS chunks_doc ON chunks(tenant_id, kb_id, document_id);
CREATE VIRTUAL TABLE IF NOT EXISTS chunk_fts USING fts5(content, tokenize='porter unicode61');
"""

_DOC_FILTER: Final = (
    "d.tenant_id = c.tenant_id AND d.document_id = c.document_id AND d.version = c.doc_version "
    "AND c.tenant_id = ? AND {kb} = ? AND d.status = 'ACTIVE' AND (d.acl_open = 1 OR EXISTS ("
    "SELECT 1 FROM document_acl a WHERE a.tenant_id = d.tenant_id AND a.document_id = "
    "d.document_id AND ((a.kind = 'principal' AND a.value IN ({ids})) OR (a.kind = 'scope' "
    "AND a.value IN ({scopes})))))"
)


def _filter(requester: Requester, kb_id: str, *, by_ref: bool = False) -> tuple[str, list[Any]]:
    """``by_ref``: the query selects chunks by reference, so the planner must use the
    unique (tenant, chunk_ref) index rather than scan the KB (``+`` only disables the kb_id
    index for that comparison; the filter itself is identical)."""
    ids = list(requester.identities()) or ["\x00"]
    scopes = sorted(requester.scopes) or ["\x00"]
    clause = _DOC_FILTER.format(
        kb="+c.kb_id" if by_ref else "c.kb_id",
        ids=",".join("?" * len(ids)),
        scopes=",".join("?" * len(scopes)),
    )
    return clause, [requester.tenant_id, kb_id, *ids, *scopes]


def _fts_query(terms: Sequence[str]) -> str:
    """Only quoted alphanumeric terms joined by OR: no FTS syntax from user input."""
    safe = sorted({t for t in terms if t.isalnum()})[:32]
    return " OR ".join(f'"{t}"' for t in safe)


def _pack(vector: Sequence[float]) -> bytes:
    return array("f", vector).tobytes()


def _unpack(blob: bytes) -> array[float]:
    values: array[float] = array("f")
    values.frombytes(blob)
    return values


class SqliteKnowledgeIndex:
    def __init__(self, path: str | Path) -> None:
        self._path = str(path)
        with self._db() as db:
            db.executescript(_SCHEMA)

    @property
    def path(self) -> str:
        return self._path

    @contextlib.contextmanager
    def _db(self) -> Iterator[sqlite3.Connection]:
        db = sqlite3.connect(self._path, timeout=30.0, isolation_level=None)
        try:
            db.execute("PRAGMA journal_mode=WAL")
            db.execute("PRAGMA foreign_keys=ON")
            yield db
        finally:
            db.close()

    @contextlib.contextmanager
    def _write(self) -> Iterator[sqlite3.Connection]:
        with self._db() as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                yield db
                db.execute("COMMIT")
            except BaseException:
                db.execute("ROLLBACK")
                raise

    # --- knowledge bases ------------------------------------------------------------------

    @staticmethod
    def _kb(row: Sequence[Any]) -> KnowledgeBase:
        return KnowledgeBase(
            tenant_id=row[0],
            kb_id=row[1],
            name=row[2],
            status=KnowledgeBaseStatus(row[3]),
            embedding=EmbeddingIdentity(row[4], row[5], int(row[6]), bool(row[7])),
            chunking=ChunkingConfig(int(row[8]), int(row[9])),
            allowed_agents=frozenset(json.loads(row[10])),
            config_version=int(row[11]),
        )

    _KB_COLUMNS: Final = (
        "tenant_id, kb_id, name, status, embedding_model, embedding_version, "
        "embedding_dimension, embedding_semantic, chunk_chars, overlap_chars, allowed_agents, "
        "config_version"
    )

    def create_kb(
        self,
        tenant_id: str,
        name: str,
        embedding: EmbeddingIdentity,
        chunking: ChunkingConfig,
        allowed_agents: frozenset[str],
    ) -> KnowledgeBase:
        kb_id = KB_ID_PREFIX + secrets.token_hex(8)
        now = time.time()
        with self._write() as db:
            db.execute(
                "INSERT INTO knowledge_bases VALUES "
                "(?, ?, ?, 'READY', ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)",
                (
                    tenant_id,
                    kb_id,
                    name,
                    embedding.model_id,
                    embedding.version,
                    embedding.dimension,
                    int(embedding.semantic),
                    chunking.chunk_chars,
                    chunking.overlap_chars,
                    json.dumps(sorted(allowed_agents)),
                    now,
                    now,
                ),
            )
        kb = self.get_kb(tenant_id, kb_id)
        if kb is None:  # explicit: survives python -O
            raise AssertionError("knowledge base just written is not readable")
        return kb

    def get_kb(self, tenant_id: str, kb_id: str) -> KnowledgeBase | None:
        with self._db() as db:
            row = db.execute(
                f"SELECT {self._KB_COLUMNS} FROM knowledge_bases WHERE tenant_id = ? AND "  # noqa: S608 - _KB_COLUMNS is a class constant
                "kb_id = ? AND status != 'DELETED'",
                (tenant_id, kb_id),
            ).fetchone()
        return None if row is None else self._kb(row)

    def list_kbs(self, tenant_id: str) -> list[KnowledgeBase]:
        with self._db() as db:
            rows = db.execute(
                f"SELECT {self._KB_COLUMNS} FROM knowledge_bases WHERE tenant_id = ? AND "  # noqa: S608 - _KB_COLUMNS is a class constant
                "status != 'DELETED' ORDER BY name, kb_id",
                (tenant_id,),
            ).fetchall()
        return [self._kb(r) for r in rows]

    def set_allowed_agents(self, tenant_id: str, kb_id: str, agents: frozenset[str]) -> bool:
        with self._write() as db:
            cursor = db.execute(
                "UPDATE knowledge_bases SET allowed_agents = ?, updated_at = ? WHERE "
                "tenant_id = ? AND kb_id = ? AND status != 'DELETED'",
                (json.dumps(sorted(agents)), time.time(), tenant_id, kb_id),
            )
            return cursor.rowcount == 1

    def reconfigure(
        self,
        tenant_id: str,
        kb_id: str,
        embedding: EmbeddingIdentity,
        chunking: ChunkingConfig,
    ) -> KnowledgeBase | None:
        """A different embedding model/version/dimension or chunking configuration makes
        the KB ``REINDEX_REQUIRED``: retrieval is refused until it is reindexed."""
        current = self.get_kb(tenant_id, kb_id)
        if current is None:
            return None
        if current.embedding.compatible(embedding) and current.chunking == chunking:
            return current
        with self._write() as db:
            db.execute(
                "UPDATE knowledge_bases SET status = 'REINDEX_REQUIRED', embedding_model = ?, "
                "embedding_version = ?, embedding_dimension = ?, embedding_semantic = ?, "
                "chunk_chars = ?, overlap_chars = ?, config_version = config_version + 1, "
                "updated_at = ? WHERE tenant_id = ? AND kb_id = ?",
                (
                    embedding.model_id,
                    embedding.version,
                    embedding.dimension,
                    int(embedding.semantic),
                    chunking.chunk_chars,
                    chunking.overlap_chars,
                    time.time(),
                    tenant_id,
                    kb_id,
                ),
            )
        return self.get_kb(tenant_id, kb_id)

    def mark_ready(self, tenant_id: str, kb_id: str) -> None:
        with self._write() as db:
            db.execute(
                "UPDATE knowledge_bases SET status = 'READY', updated_at = ? WHERE tenant_id = ? "
                "AND kb_id = ? AND status = 'REINDEX_REQUIRED'",
                (time.time(), tenant_id, kb_id),
            )

    def delete_kb(self, tenant_id: str, kb_id: str) -> bool:
        with self._write() as db:
            ids = [
                r[0]
                for r in db.execute(
                    "SELECT id FROM chunks WHERE tenant_id = ? AND kb_id = ?", (tenant_id, kb_id)
                ).fetchall()
            ]
            db.executemany("DELETE FROM chunk_fts WHERE rowid = ?", [(i,) for i in ids])
            db.execute("DELETE FROM chunks WHERE tenant_id = ? AND kb_id = ?", (tenant_id, kb_id))
            db.execute(
                "UPDATE documents SET status = 'DELETED', body = NULL, updated_at = ? WHERE "
                "tenant_id = ? AND kb_id = ?",
                (time.time(), tenant_id, kb_id),
            )
            cursor = db.execute(
                "UPDATE knowledge_bases SET status = 'DELETED', updated_at = ? WHERE "
                "tenant_id = ? AND kb_id = ? AND status != 'DELETED'",
                (time.time(), tenant_id, kb_id),
            )
            return cursor.rowcount == 1

    # --- documents --------------------------------------------------------------------------

    _DOC_COLUMNS: Final = (
        "tenant_id, kb_id, document_id, version, title, media_type, status, sha256, "
        "size_bytes, chunk_count, error_code"
    )

    def _document(self, db: sqlite3.Connection, row: Sequence[Any]) -> Document:
        acl = db.execute(
            "SELECT kind, value FROM document_acl WHERE tenant_id = ? AND document_id = ?",
            (row[0], row[2]),
        ).fetchall()
        return Document(
            tenant_id=row[0],
            kb_id=row[1],
            document_id=row[2],
            version=int(row[3]),
            title=row[4],
            media_type=row[5],
            status=DocumentStatus(row[6]),
            sha256=row[7],
            size_bytes=int(row[8]),
            chunk_count=int(row[9]),
            access=DocumentAccess(
                frozenset(v for k, v in acl if k == "principal"),
                frozenset(v for k, v in acl if k == "scope"),
            ),
            error_code=row[10],
        )

    def get_document(self, tenant_id: str, document_id: str) -> Document | None:
        with self._db() as db:
            row = db.execute(
                f"SELECT {self._DOC_COLUMNS} FROM documents WHERE tenant_id = ? AND "  # noqa: S608 - _DOC_COLUMNS is a class constant
                "document_id = ? AND status != 'DELETED'",
                (tenant_id, document_id),
            ).fetchone()
            return None if row is None else self._document(db, row)

    def documents(self, tenant_id: str, kb_id: str) -> list[Document]:
        with self._db() as db:
            rows = db.execute(
                f"SELECT {self._DOC_COLUMNS} FROM documents WHERE tenant_id = ? AND kb_id = ? "  # noqa: S608 - _DOC_COLUMNS is a class constant
                "AND status != 'DELETED' ORDER BY title, document_id",
                (tenant_id, kb_id),
            ).fetchall()
            return [self._document(db, r) for r in rows]

    def document_body(self, tenant_id: str, document_id: str) -> str | None:
        with self._db() as db:
            row = db.execute(
                "SELECT body FROM documents WHERE tenant_id = ? AND document_id = ? AND "
                "status = 'ACTIVE'",
                (tenant_id, document_id),
            ).fetchone()
        return None if row is None or row[0] is None else str(row[0])

    @staticmethod
    def _set_acl(
        db: sqlite3.Connection, tenant_id: str, document_id: str, access: DocumentAccess
    ) -> None:
        db.execute(
            "DELETE FROM document_acl WHERE tenant_id = ? AND document_id = ?",
            (tenant_id, document_id),
        )
        db.executemany(
            "INSERT INTO document_acl VALUES (?, ?, ?, ?)",
            [(tenant_id, document_id, "principal", p) for p in sorted(access.principals)]
            + [(tenant_id, document_id, "scope", s) for s in sorted(access.scopes)],
        )

    def begin_document(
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
        """A new document (or a new VERSION of ``document_id``) in state SCANNING. The
        previous version stays retrievable until the new one is activated."""
        now = time.time()
        with self._write() as db:
            if document_id is None:
                document_id = DOCUMENT_ID_PREFIX + secrets.token_hex(8)
                db.execute(
                    "INSERT INTO documents VALUES (?, ?, ?, 0, ?, ?, 'SCANNING', ?, ?, 0, ?, NULL, "
                    "NULL, ?, ?)",
                    (
                        tenant_id,
                        document_id,
                        kb_id,
                        title,
                        media_type,
                        sha256,
                        size_bytes,
                        int(access.open),
                        now,
                        now,
                    ),
                )
                self._set_acl(db, tenant_id, document_id, access)
            else:
                row = db.execute(
                    "SELECT kb_id FROM documents WHERE tenant_id = ? AND document_id = ? AND "
                    "status != 'DELETED'",
                    (tenant_id, document_id),
                ).fetchone()
                if row is None or row[0] != kb_id:
                    raise LookupError("unknown document")
        document = self.get_document(tenant_id, document_id)
        if document is None:  # explicit: survives python -O
            raise AssertionError("document just written is not readable")
        return document

    def reject_document(self, tenant_id: str, document_id: str, code: str) -> None:
        with self._write() as db:
            db.execute(
                "UPDATE documents SET status = CASE WHEN version = 0 THEN 'REJECTED' ELSE status "
                "END, error_code = ?, updated_at = ? WHERE tenant_id = ? AND document_id = ?",
                (code, time.time(), tenant_id, document_id),
            )

    def activate_document(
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
        """Atomically replace the document's chunks with a new version and make it ACTIVE."""
        if len(chunks) != len(vectors):
            raise ValueError("one vector per chunk")
        with self._write() as db:
            row = db.execute(
                "SELECT version FROM documents WHERE tenant_id = ? AND document_id = ? AND "
                "kb_id = ? AND status != 'DELETED'",
                (tenant_id, document_id, kb_id),
            ).fetchone()
            if row is None:
                raise LookupError("unknown document")
            version = int(row[0]) + 1
            self._drop_chunks(db, tenant_id, document_id)
            for chunk, vector in zip(chunks, vectors, strict=True):
                ref = chunk_ref(kb_id, document_id, version, chunk.ordinal)
                cursor = db.execute(
                    "INSERT INTO chunks (tenant_id, kb_id, document_id, doc_version, ordinal, "
                    "chunk_ref, section, content, vector) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        tenant_id,
                        kb_id,
                        document_id,
                        version,
                        chunk.ordinal,
                        ref,
                        chunk.section,
                        chunk.text,
                        _pack(vector),
                    ),
                )
                db.execute(
                    "INSERT INTO chunk_fts (rowid, content) VALUES (?, ?)",
                    (cursor.lastrowid, f"{title}\n{chunk.section or ''}\n{chunk.text}"),
                )
            db.execute(
                "UPDATE documents SET version = ?, title = ?, media_type = ?, status = 'ACTIVE', "
                "sha256 = ?, size_bytes = ?, chunk_count = ?, acl_open = ?, error_code = NULL, "
                "body = ?, updated_at = ? WHERE tenant_id = ? AND document_id = ?",
                (
                    version,
                    title,
                    media_type,
                    sha256,
                    size_bytes,
                    len(chunks),
                    int(access.open),
                    body,
                    time.time(),
                    tenant_id,
                    document_id,
                ),
            )
            self._set_acl(db, tenant_id, document_id, access)
        document = self.get_document(tenant_id, document_id)
        if document is None:  # explicit: survives python -O
            raise AssertionError("document just written is not readable")
        return document

    @staticmethod
    def _drop_chunks(db: sqlite3.Connection, tenant_id: str, document_id: str) -> None:
        ids = [
            r[0]
            for r in db.execute(
                "SELECT id FROM chunks WHERE tenant_id = ? AND document_id = ?",
                (tenant_id, document_id),
            ).fetchall()
        ]
        db.executemany("DELETE FROM chunk_fts WHERE rowid = ?", [(i,) for i in ids])
        db.execute(
            "DELETE FROM chunks WHERE tenant_id = ? AND document_id = ?", (tenant_id, document_id)
        )

    def delete_document(self, tenant_id: str, document_id: str) -> bool:
        """Chunks leave BOTH indexes in the same transaction; the body is erased."""
        with self._write() as db:
            self._drop_chunks(db, tenant_id, document_id)
            cursor = db.execute(
                "UPDATE documents SET status = 'DELETED', body = NULL, chunk_count = 0, "
                "updated_at = ? WHERE tenant_id = ? AND document_id = ? AND status != 'DELETED'",
                (time.time(), tenant_id, document_id),
            )
            return cursor.rowcount == 1

    def set_document_access(self, tenant_id: str, document_id: str, access: DocumentAccess) -> bool:
        """Effective immediately for every later retrieval (and citation re-check)."""
        with self._write() as db:
            cursor = db.execute(
                "UPDATE documents SET acl_open = ?, updated_at = ? WHERE tenant_id = ? AND "
                "document_id = ? AND status != 'DELETED'",
                (int(access.open), time.time(), tenant_id, document_id),
            )
            if cursor.rowcount != 1:
                return False
            self._set_acl(db, tenant_id, document_id, access)
            return True

    # --- retrieval (authorisation INSIDE every query) ---------------------------------------

    def lexical(
        self, requester: Requester, kb_id: str, terms: Sequence[str], limit: int
    ) -> list[str]:
        query = _fts_query(terms)
        if not query:
            return []
        clause, params = _filter(requester, kb_id)
        with self._db() as db:
            rows = db.execute(
                "SELECT c.chunk_ref FROM chunk_fts f JOIN chunks c ON c.id = f.rowid JOIN "  # noqa: S608 - clause from _filter: fixed SQL, "?" placeholders
                f"documents d ON {clause} WHERE chunk_fts MATCH ? ORDER BY bm25(chunk_fts), "
                "c.chunk_ref LIMIT ?",
                (*params, query, limit),
            ).fetchall()
        return [r[0] for r in rows]

    def vector(
        self, requester: Requester, kb_id: str, query: Sequence[float], limit: int
    ) -> list[tuple[str, float]]:
        clause, params = _filter(requester, kb_id)
        probe = array("f", query)
        scored: list[tuple[float, str]] = []
        with self._db() as db:
            for ref, blob in db.execute(
                f"SELECT c.chunk_ref, c.vector FROM chunks c JOIN documents d ON {clause}",  # noqa: S608 - clause from _filter: fixed SQL, "?" placeholders
                params,
            ):
                vector = _unpack(blob)
                if len(vector) != len(probe):
                    continue  # never compare vectors of a different dimension
                scored.append((math.sumprod(probe, vector), ref))
        scored.sort(key=lambda item: (-item[0], item[1]))
        return [(ref, score) for score, ref in scored[:limit]]

    def load(
        self, requester: Requester, kb_id: str, refs: Sequence[str]
    ) -> dict[str, tuple[str, str, str, int, str | None, str]]:
        """Content of AUTHORISED chunks only (re-filtered): ref → (kb, document, title,
        ordinal, section, content)."""
        if not refs:
            return {}
        clause, params = _filter(requester, kb_id, by_ref=True)
        marks = ",".join("?" * len(refs))
        with self._db() as db:
            rows = db.execute(
                "SELECT c.chunk_ref, c.kb_id, c.document_id, d.title, c.ordinal, c.section, "  # noqa: S608 - _filter clause and "?" marks only; values bound
                f"c.content FROM chunks c JOIN documents d ON {clause} WHERE c.chunk_ref IN "
                f"({marks})",
                (*params, *refs),
            ).fetchall()
        return {r[0]: (r[1], r[2], r[3], int(r[4]), r[5], r[6]) for r in rows}

    def authorised(self, requester: Requester, kb_id: str, refs: Sequence[str]) -> set[str]:
        return set(self.load(requester, kb_id, refs))

    def stats(self, tenant_id: str, kb_id: str) -> dict[str, int]:
        with self._db() as db:
            documents = db.execute(
                "SELECT COUNT(*), COALESCE(SUM(size_bytes), 0) FROM documents WHERE tenant_id = ? "
                "AND kb_id = ? AND status = 'ACTIVE'",
                (tenant_id, kb_id),
            ).fetchone()
            chunks = db.execute(
                "SELECT COUNT(*) FROM chunks WHERE tenant_id = ? AND kb_id = ?", (tenant_id, kb_id)
            ).fetchone()
        return {
            "documents": int(documents[0]),
            "document_bytes": int(documents[1]),
            "chunks": int(chunks[0]),
        }


__all__ = ["SqliteKnowledgeIndex"]
