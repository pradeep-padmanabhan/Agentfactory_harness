"""Retrieval latency benchmark (Step 6.10). Standard library only.

Builds a synthetic KB of N documents (deterministic vocabulary, about 1-3 chunks each),
then runs Q queries (optionally concurrent) through ``RetrievalService`` and reports
per-stage p50/p95/p99 from the engine's own traces (query embedding, vector retrieval,
lexical retrieval, candidate load, rerank, evidence selection, retrieval total), the
actual document and chunk counts, index size on disk, hardware and conditions.

The embedding is the deterministic HASHING TEST embedding: these numbers describe the
retrieval pipeline's mechanics and the exact (brute-force) vector scan, NOT a semantic
model and NOT end-to-end user latency with a real LLM.

Usage: python benchmark.py <documents> <queries> <concurrency> <workdir>
"""

import asyncio
import hashlib
import json
import os
import platform
import random
import sys
import time
from pathlib import Path

from panasa_runtime_core.contracts import (
    PrincipalType,
    SecurityContext,
    Subject,
    SubjectSource,
    utc_now,
)
from panasa_runtime_core.contracts.rag import RAGQuery, RetrievalOptions

from panasa_rag_engine.adapters import HashingTestEmbedding, LexicalTestReranker
from panasa_rag_engine.chunking import chunk_text
from panasa_rag_engine.metrics import percentile
from panasa_rag_engine.models import ALL_AGENTS, ChunkingConfig, DocumentAccess
from panasa_rag_engine.retrieval import RetrievalService, RetrievalTrace
from panasa_rag_engine.sqlite_index import SqliteKnowledgeIndex

TOPICS = [
    "refund", "delivery", "warranty", "complaint", "privacy", "payment", "loyalty",
    "installation", "recycling", "careers", "invoice", "account", "password", "returns",
    "stock", "pricing", "discount", "membership", "repair", "battery",
]
WORDS = (
    "customer order item policy days working support service request store online team "
    "charge account card receipt contact process time standard express product appliance "
    "replacement approval record email phone office region country label package"
).split()


def _document(rng: random.Random, i: int) -> tuple[str, str]:
    topic = TOPICS[i % len(TOPICS)]
    sentences = []
    for _ in range(rng.randint(4, 14)):
        words = rng.sample(WORDS, 9)
        sentences.append(f"The {topic} {' '.join(words)} {rng.randint(1, 90)}.")
    return f"{topic.title()} note {i}", f"# {topic.title()}\n\n" + " ".join(sentences)


async def build(index: SqliteKnowledgeIndex, documents: int, embedder: HashingTestEmbedding) -> str:
    kb = index.create_kb(
        "tenant-bench", "Bench", embedder.identity, ChunkingConfig(800, 120), frozenset({ALL_AGENTS})
    )
    rng = random.Random(7)
    started = time.perf_counter()
    for i in range(documents):
        title, text = _document(rng, i)
        document = index.begin_document(
            "tenant-bench",
            kb.kb_id,
            title=title,
            media_type="text/markdown",
            sha256=hashlib.sha256(text.encode()).hexdigest(),
            size_bytes=len(text),
            access=DocumentAccess(),
        )
        chunks = chunk_text(text, kb.chunking)
        vectors = await embedder.embed([c.text for c in chunks], "document")
        index.activate_document(
            "tenant-bench",
            kb.kb_id,
            document.document_id,
            title=title,
            media_type="text/markdown",
            sha256=document.sha256,
            size_bytes=len(text),
            body=text,
            chunks=chunks,
            vectors=vectors,
            access=DocumentAccess(),
        )
        if (i + 1) % 10_000 == 0:
            print(f"  indexed {i + 1} documents ({time.perf_counter() - started:.0f} s)", flush=True)
    return kb.kb_id


async def main() -> None:
    documents, queries, concurrency, workdir = (
        int(sys.argv[1]), int(sys.argv[2]), int(sys.argv[3]), Path(sys.argv[4]),
    )
    workdir.mkdir(parents=True, exist_ok=True)
    path = workdir / f"bench_{documents}.sqlite"
    if path.exists():
        path.unlink()
    index = SqliteKnowledgeIndex(path)
    embedder = HashingTestEmbedding(allow_test_use=True)
    t0 = time.perf_counter()
    kb_id = await build(index, documents, embedder)
    build_seconds = time.perf_counter() - t0
    traces: list[RetrievalTrace] = []
    service = RetrievalService(
        index, embedder, LexicalTestReranker(allow_test_use=True), on_trace=traces.append
    )
    ctx = SecurityContext.issue(
        tenant_id="tenant-bench",
        agent_id="bench-agent",
        principal_id="usr-bench",
        principal_type=PrincipalType.JWT,
        authenticated_at=utc_now(),
        subject=Subject(subject_id="usr-bench", source=SubjectSource.AUTHENTICATED),
    )
    options = RetrievalOptions(candidate_limit=30, hybrid=True, rerank=True)
    rng = random.Random(11)
    texts = [f"What is the {rng.choice(TOPICS)} {rng.choice(WORDS)} policy?" for _ in range(queries)]
    semaphore = asyncio.Semaphore(concurrency)
    wall: list[float] = []

    async def one(text: str) -> None:
        async with semaphore:
            start = time.perf_counter()
            await service.retrieve(
                RAGQuery.model_validate(
                    {
                        "knowledge_base": {"kb_id": kb_id, "provider_kb_ref": f"local:{kb_id}"},
                        "query": text,
                        "top_k": 6,
                        "options": options.model_dump(),
                    }
                ),
                ctx,
            )
            wall.append((time.perf_counter() - start) * 1000)

    q0 = time.perf_counter()
    await asyncio.gather(*(one(t) for t in texts))
    query_seconds = time.perf_counter() - q0
    stages: dict[str, list[float]] = {}
    for trace in traces:
        for stage, ms in trace.timings_ms.items():
            stages.setdefault(stage, []).append(ms)
    stats = index.stats("tenant-bench", kb_id)
    report = {
        "documents": stats["documents"],
        "chunks": stats["chunks"],
        "index_bytes": path.stat().st_size + sum(
            p.stat().st_size for p in workdir.glob(f"{path.name}-*") if p.is_file()
        ),
        "build_seconds": round(build_seconds, 1),
        "queries": queries,
        "concurrency": concurrency,
        "throughput_qps": round(queries / query_seconds, 2),
        "latency_ms": {
            name: {
                "p50": round(percentile(values, 50), 2),
                "p95": round(percentile(values, 95), 2),
                "p99": round(percentile(values, 99), 2),
            }
            for name, values in sorted({**stages, "wall_per_query": wall}.items())
        },
        "embedding": {"model": embedder.identity.model_id, "dimension": 256, "semantic": False},
        "reranker": "panasa-test-lexical (not semantic)",
        "vector_search": "exact cosine scan over authorised rows (math.sumprod), no ANN index",
        "hardware": {
            "platform": platform.platform(),
            "processor": platform.processor(),
            "cpus": os.cpu_count(),
            "python": platform.python_version(),
        },
    }
    print(json.dumps(report, indent=1))


if __name__ == "__main__":
    asyncio.run(main())
