"""Knowledge-base administration (Step 6.1). The Factory owns KB definitions, the document
lifecycle API, KB and document access lists and the audit of KB administration; the RAG
engine (``panasa_rag_engine``) owns ingestion checks, chunking, indexing and retrieval.

- The PostgreSQL + pgvector index (D16-C), reached through the tenant's OWN Factory role on
  the Factory database bridge; the tenant's runtimes read the same index through THEIR
  runtime role (read-only, restrictive document-access policy). A KB or document of another
  tenant gives the same 404 as an unknown id (and is unreachable in the database).
- Original uploads go to a ``DocumentStore`` (local file store in development; a private,
  encrypted object store in VPCs, D16-C C2).
- Uploads FAIL CLOSED: without an approved malware scanner every user upload is refused
  (``malware_scanner_unavailable``). Development/test only: ``PANASA_KB_TRUSTED_FIXTURES``
  names a file of SHA-256 digests of trusted synthetic fixtures (refused in production
  together with every local component).
- Local embeddings are the RAG engine's DETERMINISTIC TEST adapter (``semantic=false`` in
  every KB record): never a claim of semantic retrieval quality.
- KB access: ``allowed_agents`` (``["*"]`` = every agent of the tenant). Changing it and
  document access lists is a tenant-admin action.
"""

import base64
import binascii
from collections.abc import Callable, Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Final

from panasa_providers_postgres.knowledge_index import PgKnowledgeIndex
from panasa_rag_engine.adapters import (
    FailClosedScanner,
    HashingTestEmbedding,
    LocalFileDocumentStore,
    PhraseInjectionScreen,
    TrustedFixtureScanner,
)
from panasa_rag_engine.clamd import ClamdScanner
from panasa_rag_engine.ingestion import (
    MAX_DOCUMENT_BYTES,
    IngestionPipeline,
    IngestionRefusedError,
    Upload,
)
from panasa_rag_engine.interfaces import MalwareScanner
from panasa_rag_engine.models import (
    ALL_AGENTS,
    ChunkingConfig,
    Document,
    DocumentAccess,
    KnowledgeBase,
    KnowledgeBaseStatus,
)

from panasa_factory_api.accounts import Principal
from panasa_factory_api.audit import FactoryAudit
from panasa_factory_api.errors import ApiError, FieldError, ValidationFailedError, not_found
from panasa_factory_api.offload import off
from panasa_factory_api.pgdb import Connection, PgBridge

ENV_TRUSTED_FIXTURES: Final = "PANASA_KB_TRUSTED_FIXTURES"
ENV_SCANNER: Final = "PANASA_KB_SCANNER"  # "clamd" | unset (fail closed: every upload refused)
ENV_CLAMD_HOST: Final = "PANASA_CLAMD_HOST"
ENV_CLAMD_PORT: Final = "PANASA_CLAMD_PORT"
ENV_CLAMD_MAX_AGE_HOURS: Final = "PANASA_CLAMD_MAX_SIGNATURE_AGE_HOURS"
LOOPBACK_SCANNER_HOSTS: Final = frozenset({"127.0.0.1", "::1", "localhost"})


def malware_scanner(env: Mapping[str, str]) -> MalwareScanner:
    """D16-C decision 4: the reviewed ClamAV daemon in the isolated local environment, or
    the fail-closed default. Misconfiguration never falls back to "no scanning": it falls
    back to refusing every upload. Only a loopback clamd is accepted (the local gateway
    publishes on 127.0.0.1 only); ClamAV is NOT production-approved."""
    fixtures = env.get(ENV_TRUSTED_FIXTURES)
    if fixtures:
        digests = Path(fixtures).read_text(encoding="utf-8").split()
        return TrustedFixtureScanner(digests, allow_test_use=True)
    if env.get(ENV_SCANNER) != "clamd":
        return FailClosedScanner()
    host = env.get(ENV_CLAMD_HOST, "127.0.0.1")
    port, hours = env.get(ENV_CLAMD_PORT, "3310"), env.get(ENV_CLAMD_MAX_AGE_HOURS, "24")
    if host not in LOOPBACK_SCANNER_HOSTS or not port.isdigit() or not hours.isdigit():
        return FailClosedScanner()
    if not 1 <= int(hours) <= 24 * 14:
        return FailClosedScanner()
    return ClamdScanner(
        host,
        int(port),
        max_signature_age=timedelta(hours=int(hours)),
        max_stream_bytes=MAX_DOCUMENT_BYTES,
        timeout_seconds=30.0,
    )


MAX_UPLOAD_BASE64: Final = 3_000_000


class _SyncIndex:
    """The async ``PgKnowledgeIndex`` called synchronously through the bridge loop."""

    def __init__(self, bridge: PgBridge, index: PgKnowledgeIndex) -> None:
        self._bridge = bridge
        self._index = index

    def __getattr__(self, name: str) -> Callable[..., Any]:
        method = getattr(self._index, name)

        def call(*args: Any, **kwargs: Any) -> Any:
            return self._bridge.run(method(*args, **kwargs))

        return call


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _list_of_strings(value: Any, field: str, errors: list[FieldError]) -> frozenset[str]:
    if value is None:
        return frozenset()
    if (
        not isinstance(value, list)
        or len(value) > 64
        or not all(isinstance(v, str) and 0 < len(v) <= 128 for v in value)
    ):
        errors.append(FieldError(field, "a list of at most 64 identifiers", "invalid_value"))
        return frozenset()
    return frozenset(value)


class KnowledgeService:
    def __init__(
        self,
        tenants_dir: Path,
        db: PgBridge,
        audit: FactoryAudit,
        env: Mapping[str, str],
    ) -> None:
        self._tenants_dir = tenants_dir
        self._db = db
        self._documents = LocalFileDocumentStore(tenants_dir / "documents")
        self._audit = audit
        self._embedder = HashingTestEmbedding(allow_test_use=True)
        self._scanner: MalwareScanner = malware_scanner(env)

    def _async_index(self, tenant_id: str) -> PgKnowledgeIndex:
        """Bridge loop only. The tenant's own Factory pool (row-level security)."""
        return PgKnowledgeIndex(pool=self._db.pools.resolved(tenant_id), documents=self._documents)

    def _index(self, tenant_id: str) -> Any:
        self._db.run(self._db.pools.pool(tenant_id))  # resolve the tenant's credential once
        return _SyncIndex(self._db, self._async_index(tenant_id))

    def _pipeline(self, tenant_id: str) -> IngestionPipeline:
        return IngestionPipeline(
            self._async_index(tenant_id), self._embedder, self._scanner, PhraseInjectionScreen()
        )

    # --- lookups used by agent validation and deployment ----------------------------------

    def get(self, tenant_id: str, kb_id: str) -> KnowledgeBase | None:
        kb: KnowledgeBase | None = self._index(tenant_id).get_kb(tenant_id, kb_id)
        return kb

    def usable_by(self, tenant_id: str, kb_id: str, agent_id: str) -> str | None:
        """``None`` if the agent may retrieve from the KB, else a refusal code. Unknown and
        other-tenant KBs share one code (non-disclosing)."""
        kb = self.get(tenant_id, kb_id)
        if kb is None:
            return "unknown_knowledge_base"
        if not kb.allows_agent(agent_id):
            return "knowledge_base_not_granted"
        if kb.status is not KnowledgeBaseStatus.READY:
            return "knowledge_base_reindex_required"
        return None

    # --- KB records (legacy ``KnowledgeBaseRecord`` shape plus Step 6 fields) -------------

    def _meta(self, conn: Connection, tenant_id: str, kb_id: str) -> tuple[Any, ...]:
        row = conn.execute(
            "SELECT description, created_by, created_at, updated_at FROM knowledge_base_meta "
            "WHERE tenant_id = ? AND kb_id = ?",
            (tenant_id, kb_id),
        ).fetchone()
        return tuple(row) if row else ("", "", "", "")

    def _record(self, kb: KnowledgeBase) -> dict[str, Any]:
        index = self._index(kb.tenant_id)
        stats = index.stats(kb.tenant_id, kb.kb_id)
        with self._db.connect(kb.tenant_id) as conn:
            description, created_by, created_at, updated_at = self._meta(
                conn, kb.tenant_id, kb.kb_id
            )
        return {
            "kb_id": kb.kb_id,
            "tenant_id": kb.tenant_id,
            "name": kb.name,
            "description": description,
            "source_type": "upload",
            "source_config": {},
            "embedding_model": kb.embedding.model_id,
            "chunk_size_tokens": kb.chunking.chunk_chars // 4,
            "chunk_overlap_pct": round(100 * kb.chunking.overlap_chars / kb.chunking.chunk_chars),
            "status": kb.status.value,
            "document_count": stats["documents"],
            "s3_bucket": None,
            "s3_prefix": None,
            "created_by": created_by,
            "created_at": created_at,
            "updated_at": updated_at,
            # Step 6 additions (optional for existing consumers)
            "embedding": {
                "model_id": kb.embedding.model_id,
                "version": kb.embedding.version,
                "dimension": kb.embedding.dimension,
                "semantic": kb.embedding.semantic,
            },
            "chunk_chars": kb.chunking.chunk_chars,
            "chunk_overlap_chars": kb.chunking.overlap_chars,
            "chunk_count": stats["chunks"],
            "allowed_agents": sorted(kb.allowed_agents),
            "config_version": kb.config_version,
        }

    def list_records(self, tenant_id: str) -> list[dict[str, Any]]:
        return [self._record(kb) for kb in self._index(tenant_id).list_kbs(tenant_id)]

    def record(self, tenant_id: str, kb_id: str) -> dict[str, Any]:
        kb = self.get(tenant_id, kb_id)
        if kb is None:
            raise not_found()
        return self._record(kb)

    @staticmethod
    def _chunking(body: Mapping[str, Any], errors: list[FieldError]) -> ChunkingConfig:
        tokens = body.get("chunk_size_tokens", 200)
        overlap = body.get("chunk_overlap_pct", 15)
        if not isinstance(tokens, int) or isinstance(tokens, bool) or not 25 <= tokens <= 2000:
            errors.append(FieldError("chunk_size_tokens", "must be 25..2000", "invalid_value"))
            tokens = 200
        if not isinstance(overlap, int) or isinstance(overlap, bool) or not 0 <= overlap <= 40:
            errors.append(FieldError("chunk_overlap_pct", "must be 0..40", "invalid_value"))
            overlap = 15
        chars = tokens * 4
        return ChunkingConfig(chunk_chars=chars, overlap_chars=chars * overlap // 100)

    def create(self, principal: Principal, body: Mapping[str, Any]) -> dict[str, Any]:
        errors: list[FieldError] = []
        name = body.get("name")
        if not isinstance(name, str) or not name.strip() or len(name) > 120:
            errors.append(FieldError("name", "1..120 characters", "invalid_value"))
        description = body.get("description", "")
        if not isinstance(description, str) or len(description) > 2000:
            errors.append(FieldError("description", "at most 2000 characters", "invalid_value"))
        source = body.get("source_type", "upload")
        if source not in ("upload", "manual"):
            errors.append(
                FieldError(
                    "source_type",
                    "only document upload is available locally (no S3 or URL sources)",
                    "unsupported_configuration",
                )
            )
        model = body.get("embedding_model")
        if model is not None and model != self._embedder.identity.model_id:
            errors.append(
                FieldError(
                    "embedding_model",
                    "this embedding model is not available in this environment",
                    "embedding_model_not_available",
                )
            )
        chunking = self._chunking(body, errors)
        agents = (
            _list_of_strings(body.get("allowed_agents"), "allowed_agents", errors)
            if "allowed_agents" in body
            else frozenset({ALL_AGENTS})
        )
        if errors:
            raise ValidationFailedError(errors)
        kb = self._index(principal.tenant_id).create_kb(
            principal.tenant_id, str(name).strip(), self._embedder.identity, chunking, agents
        )
        now = _now()
        with self._db.transaction(principal.tenant_id) as conn:
            conn.execute(
                "INSERT INTO knowledge_base_meta VALUES (?, ?, ?, ?, ?, ?)",
                (principal.tenant_id, kb.kb_id, description, principal.email, now, now),
            )
        self._audit.write(
            "kb.created",
            tenant_id=principal.tenant_id,
            actor=principal.user_id,
            result="success",
            kb_id=kb.kb_id,
        )
        return self._record(kb)

    def configure(
        self, principal: Principal, kb_id: str, body: Mapping[str, Any]
    ) -> dict[str, Any]:
        """A chunking change (or a different embedding model) needs a reindex."""
        kb = self.get(principal.tenant_id, kb_id)
        if kb is None:
            raise not_found()
        errors: list[FieldError] = []
        chunking = self._chunking(
            {
                "chunk_size_tokens": body.get("chunk_size_tokens", kb.chunking.chunk_chars // 4),
                "chunk_overlap_pct": body.get(
                    "chunk_overlap_pct",
                    round(100 * kb.chunking.overlap_chars / kb.chunking.chunk_chars),
                ),
            },
            errors,
        )
        if errors:
            raise ValidationFailedError(errors)
        updated = self._index(principal.tenant_id).reconfigure(
            principal.tenant_id, kb_id, self._embedder.identity, chunking
        )
        if updated is None:
            raise not_found()
        self._audit.write(
            "kb.configured",
            tenant_id=principal.tenant_id,
            actor=principal.user_id,
            result="success",
            kb_id=kb_id,
            status=updated.status.value,
        )
        return self._record(updated)

    async def reindex(self, principal: Principal, kb_id: str) -> dict[str, Any]:
        if await off(self.get, principal.tenant_id, kb_id) is None:
            raise not_found()
        try:
            await off(self._index, principal.tenant_id)
            count = await self._db.run_async(
                self._pipeline(principal.tenant_id).reindex(principal.tenant_id, kb_id)
            )
        except IngestionRefusedError as refused:
            raise ApiError(409, refused.code) from None
        await off(
            self._audit.write,
            "kb.reindexed",
            tenant_id=principal.tenant_id,
            actor=principal.user_id,
            result="success",
            kb_id=kb_id,
            documents=count,
        )
        return await off(self.record, principal.tenant_id, kb_id)

    def set_access(
        self, principal: Principal, kb_id: str, body: Mapping[str, Any]
    ) -> dict[str, Any]:
        errors: list[FieldError] = []
        agents = _list_of_strings(body.get("allowed_agents"), "allowed_agents", errors)
        if errors:
            raise ValidationFailedError(errors)
        if not self._index(principal.tenant_id).set_allowed_agents(
            principal.tenant_id, kb_id, agents
        ):
            raise not_found()
        self._audit.write(
            "kb.access_changed",
            tenant_id=principal.tenant_id,
            actor=principal.user_id,
            result="success",
            kb_id=kb_id,
            allowed_agents=",".join(sorted(agents))[:128] or "none",
        )
        return self.record(principal.tenant_id, kb_id)

    def delete(self, principal: Principal, kb_id: str, referencing: list[str]) -> None:
        if self.get(principal.tenant_id, kb_id) is None:
            raise not_found()
        if referencing:
            raise ApiError(
                409, {"code": "knowledge_base_in_use", "agents": sorted(referencing)[:50]}
            )
        self._index(principal.tenant_id).delete_kb(principal.tenant_id, kb_id)
        self._audit.write(
            "kb.deleted",
            tenant_id=principal.tenant_id,
            actor=principal.user_id,
            result="success",
            kb_id=kb_id,
        )

    # --- documents ------------------------------------------------------------------------

    @staticmethod
    def _document(document: Document) -> dict[str, Any]:
        return {
            "document_id": document.document_id,
            "kb_id": document.kb_id,
            "title": document.title,
            "version": document.version,
            "media_type": document.media_type,
            "status": document.status.value,
            "size_bytes": document.size_bytes,
            "chunk_count": document.chunk_count,
            "sha256": document.sha256,
            "error_code": document.error_code,
            "allowed_principals": sorted(document.access.principals),
            "allowed_scopes": sorted(document.access.scopes),
        }

    def documents(self, tenant_id: str, kb_id: str) -> list[dict[str, Any]]:
        if self.get(tenant_id, kb_id) is None:
            raise not_found()
        return [self._document(d) for d in self._index(tenant_id).documents(tenant_id, kb_id)]

    @staticmethod
    def _upload(body: Mapping[str, Any]) -> Upload:
        errors: list[FieldError] = []
        filename, content = body.get("filename"), body.get("content_base64")
        if not isinstance(filename, str) or not 0 < len(filename) <= 200:
            errors.append(FieldError("filename", "1..200 characters", "invalid_value"))
        if not isinstance(content, str) or len(content) > MAX_UPLOAD_BASE64:
            errors.append(
                FieldError("content_base64", "base64 content of at most 2 MB", "invalid_value")
            )
        title = body.get("title")
        if title is not None and (not isinstance(title, str) or len(title) > 200):
            errors.append(FieldError("title", "at most 200 characters", "invalid_value"))
        principals = _list_of_strings(body.get("allowed_principals"), "allowed_principals", errors)
        scopes = _list_of_strings(body.get("allowed_scopes"), "allowed_scopes", errors)
        data = b""
        if isinstance(content, str) and not errors:
            try:
                data = base64.b64decode(content, validate=True)
            except (binascii.Error, ValueError):
                errors.append(FieldError("content_base64", "not valid base64", "invalid_value"))
        if errors:
            raise ValidationFailedError(errors)
        return Upload(
            filename=str(filename),
            data=data,
            title=title if isinstance(title, str) else None,
            access=DocumentAccess(principals, scopes),
        )

    async def upload(
        self,
        principal: Principal,
        kb_id: str,
        body: Mapping[str, Any],
        document_id: str | None = None,
    ) -> dict[str, Any]:
        kb = await off(self.get, principal.tenant_id, kb_id)
        if kb is None:
            raise not_found()
        upload = self._upload(body)
        if (upload.access.principals or upload.access.scopes) and principal.role.value != "admin":
            raise ApiError(
                403,
                [
                    {
                        "field": "allowed_principals",
                        "message": "only a tenant admin can set document access lists",
                        "code": "document_access_requires_admin",
                    }
                ],
            )
        if document_id is not None:
            existing = await off(
                lambda: self._index(principal.tenant_id).get_document(
                    principal.tenant_id, document_id
                )
            )
            if existing is None or existing.kb_id != kb_id:
                raise not_found()
        try:
            document = await self._db.run_async(
                self._pipeline(principal.tenant_id).ingest(
                    principal.tenant_id, kb_id, upload, document_id=document_id
                )
            )
        except IngestionRefusedError as refused:
            await off(
                self._audit.write,
                "kb.document.rejected",
                tenant_id=principal.tenant_id,
                actor=principal.user_id,
                result="denied",
                kb_id=kb_id,
                reason_code=refused.code,
            )
            raise ApiError(
                422,
                [{"field": "content_base64", "message": "document refused", "code": refused.code}],
            ) from None
        await off(
            self._audit.write,
            "kb.document.ingested",
            tenant_id=principal.tenant_id,
            actor=principal.user_id,
            result="success",
            kb_id=kb_id,
            document_id=document.document_id,
            version=document.version,
            chunks=document.chunk_count,
        )
        return self._document(document)

    def delete_document(self, principal: Principal, kb_id: str, document_id: str) -> None:
        index = self._index(principal.tenant_id)
        document = index.get_document(principal.tenant_id, document_id)
        if document is None or document.kb_id != kb_id:
            raise not_found()
        index.delete_document(principal.tenant_id, document_id)
        self._audit.write(
            "kb.document.deleted",
            tenant_id=principal.tenant_id,
            actor=principal.user_id,
            result="success",
            kb_id=kb_id,
            document_id=document_id,
        )

    def set_document_access(
        self, principal: Principal, kb_id: str, document_id: str, body: Mapping[str, Any]
    ) -> dict[str, Any]:
        errors: list[FieldError] = []
        access = DocumentAccess(
            _list_of_strings(body.get("allowed_principals"), "allowed_principals", errors),
            _list_of_strings(body.get("allowed_scopes"), "allowed_scopes", errors),
        )
        if errors:
            raise ValidationFailedError(errors)
        index = self._index(principal.tenant_id)
        document = index.get_document(principal.tenant_id, document_id)
        if document is None or document.kb_id != kb_id:
            raise not_found()
        index.set_document_access(principal.tenant_id, document_id, access)
        self._audit.write(
            "kb.document.access_changed",
            tenant_id=principal.tenant_id,
            actor=principal.user_id,
            result="success",
            kb_id=kb_id,
            document_id=document_id,
            restricted=not access.open,
        )
        updated = index.get_document(principal.tenant_id, document_id)
        if updated is None:
            raise not_found()
        return self._document(updated)
