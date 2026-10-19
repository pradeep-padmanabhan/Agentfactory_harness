"""RAG retrieval contract with bounded results (00 §11, §14).

draft.8 (C8-4): the query names the knowledge base from the VERIFIED definition; the
provider must search only that KB, scoped to the caller's tenant and agent. Results are
bounded in count and in total size.

draft.15 (Step 6): chunks carry optional, tenant-scoped PROVENANCE (knowledge base,
document, title, stable chunk reference, location) so the Harness can cite exactly the
evidence it supplied to the model. Never storage paths, URIs or credentials. All new
fields are optional, so existing providers and consumers keep working."""

from typing import Annotated, Final, Literal, Protocol, Self, runtime_checkable

from pydantic import Field, StringConstraints, model_validator

from panasa_runtime_core.contracts.common import CoreModel, Frozen
from panasa_runtime_core.contracts.references import KnowledgeBaseRef
from panasa_runtime_core.contracts.security import SecurityContext

MAX_TOP_K = 50
MAX_RETRIEVAL_CHARS: Final = 200_000
"""draft.8: total characters of all chunks in one result."""


class RetrievalOptions(CoreModel):
    """draft.15: the VERIFIED definition's retrieval settings, passed by the Harness (never
    by the caller). Optional on ``RAGQuery``; providers apply their defaults when absent."""

    candidate_limit: int = Field(default=30, ge=1, le=200)
    hybrid: bool = False
    fusion_weight: float = Field(default=0.5, ge=0.0, le=1.0)
    rerank: bool = True
    min_score: float | None = Field(default=None, ge=0.0, le=1.0)
    max_evidence_chars: int = Field(default=12_000, ge=500, le=MAX_RETRIEVAL_CHARS)


class RAGQuery(CoreModel):
    knowledge_base: KnowledgeBaseRef
    query: Annotated[str, StringConstraints(min_length=1, max_length=10_000)]
    top_k: int = Field(default=5, ge=1, le=MAX_TOP_K)
    filters: Annotated[
        dict[
            Annotated[str, StringConstraints(pattern=r"^[A-Za-z][A-Za-z0-9_.-]{0,63}$")],
            Annotated[str, StringConstraints(max_length=256)],
        ],
        Frozen,
    ] = Field(default_factory=dict, max_length=32)
    options: RetrievalOptions | None = None


ProvenanceText = Annotated[str, StringConstraints(min_length=1, max_length=256)]
LocationValue = Annotated[str, StringConstraints(max_length=256)] | int


class RetrievedChunk(CoreModel):
    content: Annotated[str, StringConstraints(max_length=100_000)]
    source_ref: Annotated[str, StringConstraints(min_length=1, max_length=1024)]
    score: float | None = None
    # draft.15 provenance (optional; tenant-scoped opaque ids only)
    kb_id: ProvenanceText | None = None
    document_id: ProvenanceText | None = None
    document_title: ProvenanceText | None = None
    chunk_ref: ProvenanceText | None = None
    location: Annotated[dict[str, LocationValue], Frozen] | None = Field(default=None, max_length=8)


EvidenceStatus = Literal["evidence", "insufficient_evidence", "no_knowledge_base"]


class RetrievalResult(CoreModel):
    chunks: tuple[RetrievedChunk, ...] = Field(default=(), max_length=MAX_TOP_K)
    evidence_status: EvidenceStatus = "evidence"
    """draft.15: ``insufficient_evidence`` when no authorised chunk met the evidence
    threshold; ``no_knowledge_base`` when the KB is unknown to this caller (the same answer
    for a KB of another tenant: non-disclosing)."""
    semantic: bool | None = None
    """draft.15: whether the retrieval used a SEMANTIC embedding model (``False`` for the
    deterministic test embedding; ``None`` if the provider does not say)."""

    @model_validator(mode="after")
    def _bounded_total(self) -> Self:
        if sum(len(c.content) for c in self.chunks) > MAX_RETRIEVAL_CHARS:
            raise ValueError("retrieval result exceeds the total size bound")
        return self


@runtime_checkable
class RAGProvider(Protocol):
    async def retrieve(
        self, query: RAGQuery, security_context: SecurityContext
    ) -> RetrievalResult: ...


@runtime_checkable
class CitationVerifier(Protocol):
    """draft.15 (optional, implemented by RAG providers): which of these chunk references
    the caller may STILL see (tenant, KB access, document status and access) at response
    time. The Harness cites nothing a provider cannot verify (fail closed)."""

    async def authorised_refs(
        self,
        knowledge_base: KnowledgeBaseRef,
        refs: tuple[str, ...],
        security_context: SecurityContext,
    ) -> frozenset[str]: ...
