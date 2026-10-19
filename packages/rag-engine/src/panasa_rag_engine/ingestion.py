"""Ingestion pipeline (R69). Every check runs BEFORE anything is indexed, in this order:

1. type allowlist and size limit;
2. structural validation (UTF-8, parseable JSON, no NUL bytes, non-empty);
3. malware scan through the ``MalwareScanner`` adapter, FAIL CLOSED (anything but CLEAN
   refuses; the default scanner refuses everything);
4. ingestion-time content screen for instruction-like text (``ContentScreen``);
5. chunking with overlap, embedding with the KB's recorded model, atomic activation.

Refusals are typed codes only; the document is recorded REJECTED (new documents) and
never reaches the index. Re-uploading an existing document id creates a new version; the
previous version stays retrievable until the new one is active.
"""

import hashlib
import json
from dataclasses import dataclass, field
from typing import Final

from panasa_rag_engine.chunking import chunk_text
from panasa_rag_engine.index import KnowledgeIndex, as_async_index
from panasa_rag_engine.interfaces import (
    ContentScreen,
    EmbeddingProvider,
    MalwareScanner,
    ScanVerdict,
)
from panasa_rag_engine.models import Document, DocumentAccess, KnowledgeBaseStatus
from panasa_rag_engine.sqlite_index import SqliteKnowledgeIndex

MEDIA_TYPES: Final = {".txt": "text/plain", ".md": "text/markdown", ".json": "application/json"}
MAX_DOCUMENT_BYTES: Final = 2_000_000
MAX_CHUNKS_PER_DOCUMENT: Final = 5_000
MAX_TITLE_CHARS: Final = 200


class IngestionRefusedError(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True, slots=True)
class Upload:
    filename: str
    data: bytes
    title: str | None = None
    access: DocumentAccess = field(default_factory=DocumentAccess)


def validate(upload: Upload) -> tuple[str, str]:
    """(media type, text) or ``IngestionRefusedError``."""
    name = upload.filename.lower()
    suffix = name[name.rfind(".") :] if "." in name else ""
    media_type = MEDIA_TYPES.get(suffix)
    if media_type is None:
        raise IngestionRefusedError("unsupported_media_type")
    if not upload.data:
        raise IngestionRefusedError("empty_document")
    if len(upload.data) > MAX_DOCUMENT_BYTES:
        raise IngestionRefusedError("document_too_large")
    if b"\x00" in upload.data:
        raise IngestionRefusedError("invalid_document_structure")
    try:
        text = upload.data.decode("utf-8")
    except UnicodeDecodeError:
        raise IngestionRefusedError("invalid_document_structure") from None
    if media_type == "application/json":
        try:
            json.loads(text)
        except ValueError:
            raise IngestionRefusedError("invalid_document_structure") from None
    if not text.strip():
        raise IngestionRefusedError("empty_document")
    return media_type, text


class IngestionPipeline:
    def __init__(
        self,
        index: KnowledgeIndex | SqliteKnowledgeIndex,
        embedder: EmbeddingProvider,
        scanner: MalwareScanner,
        screen: ContentScreen,
    ) -> None:
        self._index = as_async_index(index)
        self._embedder = embedder
        self._scanner = scanner
        self._screen = screen

    async def ingest(
        self, tenant_id: str, kb_id: str, upload: Upload, *, document_id: str | None = None
    ) -> Document:
        kb = await self._index.get_kb(tenant_id, kb_id)
        if kb is None:
            raise LookupError("unknown knowledge base")  # callers answer non-disclosingly
        if not kb.embedding.compatible(self._embedder.identity):
            raise IngestionRefusedError("embedding_model_mismatch")
        title = (upload.title or upload.filename).strip()[:MAX_TITLE_CHARS] or "untitled"
        sha256 = hashlib.sha256(upload.data).hexdigest()
        try:
            media_type, text = validate(upload)
        except IngestionRefusedError as refused:
            if document_id is None:
                rejected = await self._index.begin_document(
                    tenant_id,
                    kb_id,
                    title=title,
                    media_type="application/octet-stream",
                    sha256=sha256,
                    size_bytes=len(upload.data),
                    access=upload.access,
                )
                await self._index.reject_document(tenant_id, rejected.document_id, refused.code)
            raise
        document = await self._index.begin_document(
            tenant_id,
            kb_id,
            title=title,
            media_type=media_type,
            sha256=sha256,
            size_bytes=len(upload.data),
            access=upload.access,
            document_id=document_id,
        )
        try:
            scan = await self._scanner.scan(upload.data)
        except Exception:
            scan = None
        if scan is None or scan.verdict is not ScanVerdict.CLEAN:
            code = "malware_scan_failed" if scan is None else (scan.reason_code or "scan_refused")
            if scan is not None and scan.verdict is ScanVerdict.INFECTED:
                code = "malware_detected"
            await self._index.reject_document(tenant_id, document.document_id, code)
            raise IngestionRefusedError(code)
        blocked = await self._screen.blocked(text)
        if blocked is not None:
            await self._index.reject_document(tenant_id, document.document_id, blocked)
            raise IngestionRefusedError(blocked)
        chunks = chunk_text(text, kb.chunking)
        if not chunks or len(chunks) > MAX_CHUNKS_PER_DOCUMENT:
            code = "empty_document" if not chunks else "document_too_large"
            await self._index.reject_document(tenant_id, document.document_id, code)
            raise IngestionRefusedError(code)
        vectors = await self._embedder.embed([c.text for c in chunks], "document")
        return await self._index.activate_document(
            tenant_id,
            kb_id,
            document.document_id,
            title=title,
            media_type=media_type,
            sha256=sha256,
            size_bytes=len(upload.data),
            body=text,
            chunks=chunks,
            vectors=vectors,
            access=upload.access,
        )

    async def reindex(self, tenant_id: str, kb_id: str) -> int:
        """Re-chunk and re-embed every ACTIVE document from its stored text with the KB's
        CURRENT configuration (after an embedding or chunking change), then mark it READY.
        Documents are not re-scanned: they were accepted by the checks above."""
        kb = await self._index.get_kb(tenant_id, kb_id)
        if kb is None:
            raise LookupError("unknown knowledge base")
        if not kb.embedding.compatible(self._embedder.identity):
            raise IngestionRefusedError("embedding_model_mismatch")
        count = 0
        for document in await self._index.documents(tenant_id, kb_id):
            body = await self._index.document_body(tenant_id, document.document_id)
            if body is None:
                continue
            chunks = chunk_text(body, kb.chunking)
            vectors = await self._embedder.embed([c.text for c in chunks], "document")
            await self._index.activate_document(
                tenant_id,
                kb_id,
                document.document_id,
                title=document.title,
                media_type=document.media_type,
                sha256=document.sha256,
                size_bytes=document.size_bytes,
                body=body,
                chunks=chunks,
                vectors=vectors,
                access=document.access,
            )
            count += 1
        if kb.status is KnowledgeBaseStatus.REINDEX_REQUIRED:
            await self._index.mark_ready(tenant_id, kb_id)
        return count
