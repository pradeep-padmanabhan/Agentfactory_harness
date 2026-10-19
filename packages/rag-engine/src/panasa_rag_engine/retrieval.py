"""``RetrievalService``: the RAG engine's ``RAGProvider``.

1. resolve the KB for the caller's TENANT (from the verified ``SecurityContext``); an
   unknown KB, a KB of another tenant and a KB this agent may not read all give the same
   ``no_knowledge_base`` answer (non-disclosing);
2. refuse a KB that needs reindexing or whose embedding model differs from the query
   embedder (``RAGError``: never compare incompatible vectors);
3. candidates from vector (cosine) and, in hybrid mode, lexical (BM25) retrieval, each
   FILTERED INSIDE THE STORE QUERY by tenant, KB, document status and document access;
4. fusion (reciprocal-rank, weighted by ``fusion_weight``) with deterministic ties;
5. reranking of the bounded candidate set;
6. evidence selection: score threshold, ``top_k`` and the character budget;
7. nothing selected → ``insufficient_evidence``.

Per-stage timings are recorded for observability (ids and numbers only).
"""

import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Final

from panasa_runtime_core.contracts import SecurityContext
from panasa_runtime_core.contracts.rag import (
    RAGQuery,
    RetrievalOptions,
    RetrievalResult,
    RetrievedChunk,
)
from panasa_runtime_core.contracts.references import KnowledgeBaseRef
from panasa_runtime_core.errors import RAGError

from panasa_rag_engine.adapters import tokens
from panasa_rag_engine.index import KnowledgeIndex, as_async_index
from panasa_rag_engine.interfaces import EmbeddingProvider, Reranker
from panasa_rag_engine.models import Candidate, KnowledgeBaseStatus, Requester
from panasa_rag_engine.sqlite_index import SqliteKnowledgeIndex

RRF_K: Final = 60
MAX_CHUNK_CHARS: Final = 4_000
DEFAULT_OPTIONS: Final = RetrievalOptions()


def requester_of(security_context: SecurityContext) -> Requester:
    return Requester(
        tenant_id=security_context.tenant_id,
        agent_id=security_context.agent_id,
        principal_id=security_context.principal_id,
        subject_id=security_context.subject.subject_id,
        scopes=frozenset(security_context.scopes),
    )


@dataclass
class RetrievalTrace:
    """Observability for one retrieval: ids, counts and milliseconds only."""

    kb_id: str
    evidence_status: str = "evidence"
    timings_ms: dict[str, float] = field(default_factory=dict)
    lexical_candidates: int = 0
    vector_candidates: int = 0
    reranked: int = 0
    selected: int = 0
    chunk_refs: tuple[str, ...] = ()


def fuse(
    vector: list[tuple[str, float]], lexical: list[str], weight: float
) -> list[tuple[str, float]]:
    """Weighted reciprocal-rank fusion. ``weight`` is the vector share (1.0 = vector only).
    Ties are broken by chunk reference, so the order is deterministic."""
    scores: dict[str, float] = {}
    for rank, (ref, _) in enumerate(vector, start=1):
        scores[ref] = scores.get(ref, 0.0) + weight / (RRF_K + rank)
    for rank, ref in enumerate(lexical, start=1):
        scores[ref] = scores.get(ref, 0.0) + (1.0 - weight) / (RRF_K + rank)
    return sorted(scores.items(), key=lambda item: (-item[1], item[0]))


class RetrievalService:
    def __init__(
        self,
        index: KnowledgeIndex | SqliteKnowledgeIndex,
        embedder: EmbeddingProvider,
        reranker: Reranker | None,
        *,
        on_trace: Callable[[RetrievalTrace], None] | None = None,
    ) -> None:
        if reranker is not None and reranker.identity.metered:
            # A metered reranker must be invoked through the Model Gateway (tree budget).
            raise ValueError("metered rerankers must go through the model gateway")
        self._index = as_async_index(index)
        self._embedder = embedder
        self._reranker = reranker
        self._on_trace = on_trace

    @property
    def semantic(self) -> bool:
        return self._embedder.identity.semantic

    async def retrieve(self, query: RAGQuery, security_context: SecurityContext) -> RetrievalResult:
        started = time.perf_counter()
        options = query.options or DEFAULT_OPTIONS
        requester = requester_of(security_context)
        kb_id = query.knowledge_base.kb_id
        trace = RetrievalTrace(kb_id=kb_id)

        def lap(stage: str, since: float) -> float:
            now = time.perf_counter()
            trace.timings_ms[stage] = round((now - since) * 1000, 3)
            return now

        kb = await self._index.get_kb(requester.tenant_id, kb_id)
        if kb is None or not kb.allows_agent(requester.agent_id):
            return self._done(trace, "no_knowledge_base", (), started)
        if kb.status is not KnowledgeBaseStatus.READY or not kb.embedding.compatible(
            self._embedder.identity
        ):
            raise RAGError()  # reindex required / embedding model mismatch
        mark = time.perf_counter()
        [vector] = await self._embedder.embed([query.query], "query")
        mark = lap("query_embedding", mark)
        hits = await self._index.vector(requester, kb_id, vector, options.candidate_limit)
        trace.vector_candidates = len(hits)
        mark = lap("vector_retrieval", mark)
        lexical: list[str] = []
        if options.hybrid:
            lexical = await self._index.lexical(
                requester, kb_id, tokens(query.query), options.candidate_limit
            )
            trace.lexical_candidates = len(lexical)
            mark = lap("lexical_retrieval", mark)
        fused = fuse(hits, lexical, options.fusion_weight if options.hybrid else 1.0)
        fused = fused[: options.candidate_limit]
        rows = await self._index.load(requester, kb_id, [ref for ref, _ in fused])
        candidates = []
        vector_scores = dict(hits)
        for ref, score in fused:
            if ref not in rows:
                continue  # revoked or deleted between the two queries: never used
            kb_ref, document_id, title, ordinal, section, content = rows[ref]
            candidates.append(
                Candidate(
                    chunk_ref=ref,
                    kb_id=kb_ref,
                    document_id=document_id,
                    document_title=title,
                    ordinal=ordinal,
                    section=section,
                    content=content[:MAX_CHUNK_CHARS],
                    vector_score=vector_scores.get(ref),
                    fused_score=score,
                )
            )
        mark = lap("candidate_load", mark)
        if options.rerank and self._reranker is not None and candidates:
            scores = await self._reranker.rerank(query.query, candidates)
            for candidate, value in zip(candidates, scores, strict=True):
                candidate.rerank_score = max(0.0, min(1.0, float(value)))
            trace.reranked = len(candidates)
            candidates.sort(key=lambda c: (-(c.rerank_score or 0.0), -c.fused_score, c.chunk_ref))
            mark = lap("rerank", mark)
        selected: list[RetrievedChunk] = []
        budget = options.max_evidence_chars
        for candidate in candidates:
            score = (
                candidate.rerank_score
                if candidate.rerank_score is not None
                else max(0.0, candidate.vector_score or 0.0)
            )
            if options.min_score is not None and score < options.min_score:
                continue
            if len(candidate.content) > budget:
                continue
            budget -= len(candidate.content)
            selected.append(
                RetrievedChunk(
                    content=candidate.content,
                    source_ref=candidate.chunk_ref,
                    score=round(score, 6),
                    kb_id=candidate.kb_id,
                    document_id=candidate.document_id,
                    document_title=candidate.document_title[:256],
                    chunk_ref=candidate.chunk_ref,
                    location={
                        "chunk": candidate.ordinal,
                        **({"section": candidate.section[:256]} if candidate.section else {}),
                    },
                )
            )
            if len(selected) >= query.top_k:
                break
        lap("evidence_selection", mark)
        status = "evidence" if selected else "insufficient_evidence"
        return self._done(trace, status, tuple(selected), started)

    def _done(
        self,
        trace: RetrievalTrace,
        status: str,
        chunks: tuple[RetrievedChunk, ...],
        started: float,
    ) -> RetrievalResult:
        trace.evidence_status = status
        trace.selected = len(chunks)
        trace.chunk_refs = tuple(c.source_ref for c in chunks)
        trace.timings_ms["retrieval_total"] = round((time.perf_counter() - started) * 1000, 3)
        if self._on_trace is not None:
            self._on_trace(trace)
        return RetrievalResult(
            chunks=chunks,
            evidence_status=status,
            semantic=self.semantic,
        )

    async def authorised_refs(
        self,
        knowledge_base: KnowledgeBaseRef,
        refs: tuple[str, ...],
        security_context: SecurityContext,
    ) -> frozenset[str]:
        """``CitationVerifier``: the subset of ``refs`` the caller may STILL see (tenant,
        agent KB access, document status and access), checked at response time."""
        requester = requester_of(security_context)
        kb = await self._index.get_kb(requester.tenant_id, knowledge_base.kb_id)
        if kb is None or not kb.allows_agent(requester.agent_id):
            return frozenset()
        return frozenset(await self._index.authorised(requester, knowledge_base.kb_id, list(refs)))
