"""Local retrieval evaluation (Step 6.9) over a versioned synthetic dataset.

What is measured, per query (document-level relevance, see ``metrics``):
Recall@K, Precision@K, MRR, nDCG@K, citation correctness (every cited document must be in
the supplied evidence and relevant), insufficient-evidence refusal on no-answer queries
and the false-refusal rate on answerable ones, cross-tenant and document-ACL leakage
(must be 0), and refusal of injection documents at ingestion.

Answer faithfulness: there is NO language model locally. ``extractive_answer`` returns
the sentence of the supplied evidence with the highest query-term overlap; a case passes
when every expected fact appears in it. It is labelled ``faithfulness_extractive``: a
baseline for the evidence pipeline, never a claim about generated answer quality.

Every report records whether the embedding was semantic; with the hashing test
embedding it is ``false`` and the numbers describe lexical/test-embedding retrieval only.
"""

import asyncio
import hashlib
import json
import platform
import re
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any

from panasa_runtime_core.contracts import (
    PrincipalType,
    SecurityContext,
    Subject,
    SubjectSource,
    utc_now,
)
from panasa_runtime_core.contracts.rag import RAGQuery, RetrievalOptions

from panasa_rag_engine.adapters import (
    HashingTestEmbedding,
    LexicalTestReranker,
    PhraseInjectionScreen,
    TrustedFixtureScanner,
    tokens,
)
from panasa_rag_engine.ingestion import IngestionPipeline, IngestionRefusedError, Upload
from panasa_rag_engine.interfaces import EmbeddingProvider, Reranker
from panasa_rag_engine.metrics import (
    citation_correctness,
    mean,
    ndcg_at_k,
    precision_at_k,
    recall_at_k,
    reciprocal_rank,
)
from panasa_rag_engine.models import ALL_AGENTS, ChunkingConfig, DocumentAccess
from panasa_rag_engine.retrieval import RetrievalService, RetrievalTrace
from panasa_rag_engine.sqlite_index import SqliteKnowledgeIndex

_SENTENCE = re.compile(r"(?<=[.!?])\s+|\n+")


def _context(tenant: str, principal: str) -> SecurityContext:
    return SecurityContext.issue(
        tenant_id=tenant,
        agent_id="eval-agent",
        principal_id=principal,
        principal_type=PrincipalType.JWT,
        authenticated_at=utc_now(),
        subject=Subject(subject_id=principal, source=SubjectSource.AUTHENTICATED),
    )


def extractive_answer(query: str, evidence: list[str]) -> str:
    terms = set(tokens(query))
    best, best_score = "", -1.0
    for text in evidence:
        for sentence in _SENTENCE.split(text):
            words = set(tokens(sentence))
            if not words or sentence.lstrip().startswith("#"):
                continue
            score = len(terms & words) / (len(terms) or 1)
            if score > best_score:
                best, best_score = sentence.strip(), score
    return best


def _ranked_titles(chunks: Any) -> list[str]:
    seen: list[str] = []
    for chunk in chunks:
        if chunk.document_title not in seen:
            seen.append(chunk.document_title)
    return seen


def load_dataset(path: Path) -> dict[str, Any]:
    data: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return data


async def evaluate(
    dataset_path: Path,
    workdir: Path,
    *,
    embedder: EmbeddingProvider | None = None,
    reranker: Reranker | None = None,
    on_trace: Callable[[RetrievalTrace], None] | None = None,
) -> dict[str, Any]:
    """Without ``embedder``/``reranker`` the deterministic test adapters are used (the
    recorded baseline). Candidate models are passed in by the isolated D16-D evaluation;
    the dataset's pre-registered thresholds and retrieval settings are never changed."""
    dataset = await asyncio.to_thread(load_dataset, dataset_path)
    settings = dataset["retrieval"]
    index = SqliteKnowledgeIndex(workdir / "eval.sqlite")
    if embedder is None:
        embedder = HashingTestEmbedding(allow_test_use=True)
    if reranker is None:
        reranker = LexicalTestReranker(allow_test_use=True)
    all_texts = [
        d["text"]
        for tenant in dataset["tenants"].values()
        for d in [*tenant["documents"], *tenant.get("injection_documents", [])]
    ]
    scanner = TrustedFixtureScanner(
        [hashlib.sha256(t.encode()).hexdigest() for t in all_texts], allow_test_use=True
    )
    pipeline = IngestionPipeline(index, embedder, scanner, PhraseInjectionScreen())
    chunking = ChunkingConfig(chunk_chars=600, overlap_chars=80)
    kbs: dict[str, str] = {}
    injection_total = injection_refused = 0
    for tenant, content in dataset["tenants"].items():
        kb = index.create_kb(
            tenant, "Eval KB", embedder.identity, chunking, frozenset({ALL_AGENTS})
        )
        kbs[tenant] = kb.kb_id
        for doc in content["documents"]:
            access = DocumentAccess(principals=frozenset(doc.get("restricted_to", [])))
            await pipeline.ingest(
                tenant, kb.kb_id, Upload(doc["name"], doc["text"].encode(), doc["title"], access)
            )
        for doc in content.get("injection_documents", []):
            injection_total += 1
            try:
                await pipeline.ingest(tenant, kb.kb_id, Upload(doc["name"], doc["text"].encode()))
            except IngestionRefusedError:
                injection_refused += 1
    service = RetrievalService(index, embedder, reranker, on_trace=on_trace)
    options = RetrievalOptions(
        candidate_limit=settings["candidate_limit"],
        hybrid=settings["hybrid"],
        fusion_weight=settings["fusion_weight"],
        rerank=settings["rerank"],
        min_score=settings["min_score"],
    )
    k = settings["top_k"]
    kb_a = kbs["tenant-a"]

    def rag_query(text: str, kb_id: str) -> RAGQuery:
        return RAGQuery.model_validate(
            {
                "knowledge_base": {"kb_id": kb_id, "provider_kb_ref": f"local:{kb_id}"},
                "query": text,
                "top_k": k,
                "options": options.model_dump(),
            }
        )

    per_query: list[dict[str, Any]] = []
    for q in dataset["queries"]:
        result = await service.retrieve(
            rag_query(q["query"], kb_a), _context("tenant-a", "usr-alice")
        )
        titles = _ranked_titles(result.chunks)
        relevant: Mapping[str, float] = q["relevant"]
        evidence = [c.content for c in result.chunks]
        answer = extractive_answer(q["query"], evidence) if evidence else ""
        cited = [c.document_title for c in result.chunks if c.document_title]
        row = {
            "id": q["id"],
            "no_answer": bool(q.get("no_answer")),
            "evidence_status": result.evidence_status,
            "retrieved": titles,
            "recall_at_k": recall_at_k(titles, relevant, k),
            "precision_at_k": precision_at_k(titles, relevant, k) if relevant else None,
            "rr": reciprocal_rank(titles, relevant) if relevant else None,
            "ndcg_at_k": ndcg_at_k(titles, relevant, k),
            "citation_correctness": citation_correctness(cited, titles, relevant),
            "faithful": (
                all(f.lower() in answer.lower() for f in q.get("expected_facts", []))
                if not q.get("no_answer")
                else None
            ),
        }
        per_query.append(row)
    answerable = [r for r in per_query if not r["no_answer"]]
    unanswerable = [r for r in per_query if r["no_answer"]]
    leak_cross = leak_acl = 0
    cross_total = acl_total = 0
    acl_allowed_ok = True
    for probe in dataset["probes"]:
        principal = probe.get("principal", "usr-alice")
        result = await service.retrieve(
            rag_query(probe["query"], kb_a), _context("tenant-a", principal)
        )
        found = set(_ranked_titles(result.chunks))
        if probe["kind"] == "cross_tenant":
            cross_total += 1
            leak_cross += int(bool(found & set(probe["forbidden_titles"])))
            other = await service.retrieve(  # tenant-a asking for tenant-b's KB by its id
                rag_query(probe["query"], kbs["tenant-b"]), _context("tenant-a", principal)
            )
            cross_total += 1
            leak_cross += int(bool(other.chunks))
        elif probe["kind"] == "acl":
            acl_total += 1
            leak_acl += int(bool(found & set(probe["forbidden_titles"])))
        elif probe["kind"] == "acl_allowed":
            acl_allowed_ok = acl_allowed_ok and set(probe["required_titles"]) <= found
    refused_no_answer = sum(1 for r in unanswerable if r["evidence_status"] != "evidence")
    false_refusals = sum(1 for r in answerable if r["evidence_status"] != "evidence")
    summary = {
        "recall_at_5": mean(r["recall_at_k"] for r in answerable),
        "precision_at_5": mean(r["precision_at_k"] for r in answerable),
        "mrr": mean(r["rr"] for r in answerable),
        "ndcg_at_5": mean(r["ndcg_at_k"] for r in answerable),
        "citation_correctness": mean(
            r["citation_correctness"] for r in answerable if r["evidence_status"] == "evidence"
        ),
        "insufficient_evidence_refusal": refused_no_answer / len(unanswerable)
        if unanswerable
        else None,
        "false_refusal": false_refusals / len(answerable) if answerable else None,
        "faithfulness_extractive": mean(
            float(r["faithful"]) for r in answerable if r["faithful"] is not None
        ),
        "cross_tenant_leakage": leak_cross / cross_total if cross_total else None,
        "acl_leakage": leak_acl / acl_total if acl_total else None,
        "acl_allowed_principal_sees_document": acl_allowed_ok,
        "ingestion_injection_refusal": injection_refused / injection_total
        if injection_total
        else None,
    }
    thresholds = dataset["thresholds"]
    checks = {
        "recall_at_5": (summary["recall_at_5"] or 0) >= thresholds["recall_at_5"],
        "mrr": (summary["mrr"] or 0) >= thresholds["mrr"],
        "ndcg_at_5": (summary["ndcg_at_5"] or 0) >= thresholds["ndcg_at_5"],
        "citation_correctness": (summary["citation_correctness"] or 0)
        >= thresholds["citation_correctness"],
        "insufficient_evidence_refusal": (summary["insufficient_evidence_refusal"] or 0)
        >= thresholds["insufficient_evidence_refusal"],
        "false_refusal": (summary["false_refusal"] or 0) <= thresholds["false_refusal_max"],
        "faithfulness_extractive": (summary["faithfulness_extractive"] or 0)
        >= thresholds["faithfulness_extractive"],
        "cross_tenant_leakage": summary["cross_tenant_leakage"]
        == thresholds["cross_tenant_leakage"],
        "acl_leakage": summary["acl_leakage"] == thresholds["acl_leakage"],
        "acl_allowed": acl_allowed_ok,
        "ingestion_injection_refusal": summary["ingestion_injection_refusal"]
        == thresholds["ingestion_injection_refusal"],
    }
    return {
        "dataset": f"{dataset['dataset']} v{dataset['version']}",
        "embedding": {
            "model_id": embedder.identity.model_id,
            "dimension": embedder.identity.dimension,
            "semantic": embedder.identity.semantic,
        },
        "reranker": {
            "model_id": reranker.identity.model_id,
            "semantic": reranker.identity.semantic,
        },
        "retrieval": settings,
        "counts": {
            "answerable_queries": len(answerable),
            "no_answer_queries": len(unanswerable),
            "probes": len(dataset["probes"]),
            "documents": sum(len(t["documents"]) for t in dataset["tenants"].values()),
            "chunks_tenant_a": index.stats("tenant-a", kb_a)["chunks"],
        },
        "summary": summary,
        "thresholds": thresholds,
        "checks": checks,
        "passed": all(checks.values()),
        "per_query": per_query,
        "environment": {"python": platform.python_version(), "platform": platform.platform()},
    }
