# panasa-rag-engine

The Panasa RAG engine: retrieval, ranking, reranking and evidence selection behind Core's `RAGProvider` contract. Specification: `06_RAG_KNOWLEDGE_ENGINE.md`; architecture: `docs/architecture/P0_PHASE6_STEP6_RAG_ARCHITECTURE.md`.

**Standard library and Runtime Core only.** Semantic embedding and reranking models and the malware scanner are adapters behind interfaces. They are installed only after review.

## Components

| Module | Purpose |
|---|---|
| `interfaces` | `EmbeddingProvider`, `Reranker`, `MalwareScanner`, `ContentScreen`, `DocumentStore` (original uploads, D16-3) |
| `index` | The asynchronous `KnowledgeIndex` protocol (D16-6) and `AsyncSqliteIndex`. The production implementation is `panasa_providers_postgres.PgKnowledgeIndex` |
| `chunking` | Deterministic, paragraph-aware chunks with overlap and Markdown sections |
| `ingestion` | Type/size/structure checks, then the malware scan (**fails closed**), then the injection screen, then chunk, embed and activate |
| `sqlite_index` | SQLite index (unit tests and historical benchmarks only, D16-1): tenant-scoped KBs, versioned documents and chunks, FTS5 + vectors; **authorisation inside every candidate query** |
| `retrieval` | `RetrievalService` (`RAGProvider` + `CitationVerifier`): vector + BM25, weighted RRF, reranking, threshold, `top_k`, character budget, explicit insufficient evidence, per-stage traces |
| `metrics` | Recall@K, Precision@K, MRR, nDCG@K, citation correctness, percentiles |
| `evaluation` | Local evaluation over `evaluation/dataset_v1.json` |
| `adapters` | Test-only, non-semantic adapters (see below) |

## Test adapters (never production, never a quality claim)

| Adapter | Behaviour |
|---|---|
| `HashingTestEmbedding` | Deterministic feature hashing, `semantic=False` |
| `LexicalTestReranker` | Term coverage and proximity, `semantic=False` |
| `TrustedFixtureScanner` | Accepts only the digests of trusted synthetic fixtures |
| `LocalFileDocumentStore` | Local directory `DocumentStore`, tenant-scoped keys, `production_ready=False` |

Each one refuses to be built unless `allow_test_use=True` is passed. The default scanner, `FailClosedScanner`, refuses every upload.

## Evaluation and benchmark

```text
python -c "import asyncio,json; from pathlib import Path; from panasa_rag_engine.evaluation import evaluate; print(json.dumps(asyncio.run(evaluate(Path('evaluation/dataset_v1.json'), Path('.'))), indent=1))"
python evaluation/benchmark.py <documents> <queries> <concurrency> <workdir>
```
