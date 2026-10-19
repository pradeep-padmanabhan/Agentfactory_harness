# Phase 6 Step 6: RAG engine and knowledge-base chatbot — architecture and data flow

**Status:** design and implementation plan (Step 6, deliverable 1).

**Brief:** "Step 6: RAG Engine and Knowledge Base Chatbot". The brief's deliverables list ends at "2. KB…"; the remaining deliverables are unknown.

**Constraints:**
- No new dependency is installed without approval.
- No AWS.
- H-6 stays enabled and O1 stays open.
- The UI and the legacy project are not touched.

## 1. Responsibilities (no duplication)

| Component | Owns | Does NOT own |
|---|---|---|
| **Factory** (`control-plane`) | KB definitions (tenant-scoped), document lifecycle API, KB access-control lists, agent→KB selection and its validation at save and activation, audit of KB administration | Retrieval, ranking, model calls |
| **RAG engine** (`packages/rag-engine`, new package `rag_engine`) | Chunking, the ingestion pipeline and its security checks (type, size, structure, malware-scanner adapter, injection scan hook), embedding and reranker interfaces, the index interface and its local SQLite adapter, permission filtering **inside** the candidate query, lexical + vector retrieval, score fusion, reranking, evidence selection under count/character budgets, no-evidence signalling, retrieval metrics | Authorisation of the run, context trust, budgets, model calls, conversation memory |
| **Harness** | Run authorisation, the input guardrail, calling `RAGProvider.retrieve` with the VERIFIED security context, the context guardrail on retrieved chunks (`UNTRUSTED_RETRIEVED`), trust-separated context assembly and drop reporting, tool permissions (never widened by text), output guardrail, citations of the evidence actually supplied, insufficient-evidence response, audit | Ranking, indexing |
| **Model Gateway** | Model invocation and usage accounting, including the shared tree cap (G-O1) | Retrieval |
| **Core** (contract draft.15) | `RetrievedChunk` provenance fields, `Citation`, optional `citations` on `AgentResponse`, `RAGSettings` additions (all backward compatible) | Behaviour |

## 2. Data flow

```text
User → Factory playground / Runtime HTTP /chat
  → Harness: authenticate (verified principal), input guardrail
  → RAGProvider.retrieve(RAGQuery(kb from the VERIFIED definition), SecurityContext)
       RAG engine:
       1. resolve KB: tenant = SecurityContext.tenant_id; KB must be in the agent's
          allow-list (Factory-provisioned binding), else "no evidence" (non-disclosing)
       2. embed query (EmbeddingProvider; model id/version/dimension must equal the
          index's, else refuse: embedding_model_mismatch)
       3. candidates: lexical (SQLite FTS5 BM25) + vector (cosine), each query
          FILTERED IN SQL by tenant, KB, document status ACTIVE and the document ACL
          for the principal — unauthorised rows never leave the store
       4. fuse (RRF or weighted), deterministic tie-break (score desc, chunk_ref asc)
       5. rerank the bounded candidate set (default 30) with the Reranker
       6. select final evidence (default 6) under per-chunk and total character budgets
       7. no evidence above the threshold → empty result with reason "insufficient_evidence"
  → Harness: context guardrail on every chunk (prompt injection → chunk dropped and
    audited), assemble context (chunks are untrusted data in user/tool turns, never
    system), token/char budget with drop reporting
  → Model Gateway → model (shared tree cap)
  → Harness: output guardrail; citations = provenance of the chunks that were actually
    in the model context, re-checked against the caller's permissions at response time
  → Response: legacy `response` + optional `citations[]`; insufficient evidence →
    an explicit refusal text and no citations
  → Audit: kb.retrieval (ids, counts, codes only) and metrics
```

## 3. Identity, tenancy and authorisation

- **Ids are tenant-scoped and opaque.**
  - `kb_id` = `kb-<random>`; `document_id` = `doc-<random>`.
  - `chunk_ref` = `<kb_id>:<document_id>:v<document_version>:<ordinal>`.
  - Every store row carries `tenant_id`, and every query is keyed by it.
- **A cross-tenant reference** gets the same answer as an unknown id: 404 in the API, an empty result in retrieval.
- **KB access.**
  - A KB has an ACL: the Factory roles that may administer it, and the agents allowed to read it.
  - An agent may select a KB only if the KB lists the agent (or is tenant-wide), checked at save, at activation and at retrieval.
- **Document access.**
  - Optional per-document `allowed_principals` / `allowed_scopes` (empty means every principal of the tenant).
  - Retrieval filters by the run's VERIFIED principal and scopes inside the candidate SQL.
  - A delegated specialist retrieves with its own principal and the forwarded subject, never with the parent's.
- **Delegation.**
  - A parent does not gain a specialist's KB: KB bindings are per agent definition, and a specialist's evidence reaches the parent only as the specialist's answer (`UNTRUSTED_AGENT`).
  - Citations are not forwarded to the parent by default (D15-4).

## 4. Ingestion lifecycle

```text
UPLOADED → SCANNING → (REJECTED | VALIDATED) → CHUNKED → EMBEDDED → ACTIVE
ACTIVE → DELETED   (chunks removed from both indexes in the same transaction)
ACTIVE → REINDEXING → ACTIVE   (chunking or embedding configuration changed)
```

**Checks before indexing (R69).** All of these run before anything is indexed:
1. Type allowlist: `.txt`, `.md`, `.json` locally; PDF and Office are deferred because they need parsers.
2. Size limits.
3. Structural validation (UTF-8, parseable JSON).
4. **Malware scan:** the `MalwareScanner` adapter **fails closed**.
5. Prompt-injection scan with the same guardrail rules provider the runtime uses for context.

**Malware scanning by environment:**
- Without an approved scanner, user uploads are **refused** (`malware_scanner_unavailable`).
- Only trusted synthetic fixtures, loaded through a test-only path that is refused outside development/test, bypass the scan.
- Production ingestion is **not complete** until a scanner is operational (§7).

**Versioning and reindexing:**
- Re-uploading a document creates a new document version; the old chunks are removed atomically.
- The KB records the embedding model id, version, dimension and chunking configuration.
- Changing any of them puts the KB in `REINDEX_REQUIRED`; retrieval refuses until it is reindexed.

## 5. Embeddings and reranking (interfaces)

```python
class EmbeddingProvider(Protocol):
    identity: EmbeddingIdentity      # model_id, version, dimension, normalised, semantic: bool
    async def embed(self, texts: Sequence[str], purpose: Literal["document", "query"]) -> list[list[float]]

class Reranker(Protocol):
    identity: RerankerIdentity       # model_id, version, semantic: bool, metered: bool
    async def rerank(self, query: str, candidates: Sequence[Candidate]) -> list[float]
```

**Local adapters in this milestone (standard library only):**
- `HashingTestEmbedding`
  - Deterministic feature hashing; `semantic=False`.
  - **Test only.** The retrieval service records `semantic=False` in every result. Evaluation reports label it, so it is never used to claim semantic quality.
- `LexicalTestReranker`
  - Deterministic term overlap and proximity; `semantic=False`.
- `FailClosedScanner` / `TrustedFixtureScanner` (test only).

**Metered rerankers:** a reranker with `metered=True` (an external model) is refused unless it is wired through the Model Gateway, so its usage is charged to the run tree (G-O1). No metered reranker exists in this milestone.

## 6. Citations (Core draft.15, backward compatible)

```python
class Citation(CoreModel):
    citation_id: str            # "c1", "c2"… in model-context order
    kb_id: str
    document_id: str
    document_title: str | None
    chunk_ref: str
    location: dict[str, str|int] | None   # e.g. {"section": "...", "chunk": 3}
    score: float | None
```

- `AgentResponse.citations: tuple[Citation, ...] = ()`, omitted from the canonical form when empty.
- `RetrievedChunk` gains optional `kb_id`, `document_id`, `document_title`, `chunk_ref`, `location`, all with defaults.
- **Only chunks that passed the context guardrail and were actually placed in the model context are cited.**
- Citations are re-checked at response time against the caller's permissions; a document deleted or revoked during the run is dropped from citations.
- No storage paths, URIs or credentials ever appear in them.
- **Insufficient evidence:**
  - When `RAGSettings.require_evidence` is set (default False, hash-neutral) and no evidence survives, the Harness returns a fixed insufficient-evidence answer **without a model call** and with no citations.
  - Otherwise the model answers without KB evidence and `citations` is empty.

## 7. Dependency reviews (decisions needed; nothing installed)

### 7.1 Malware scanner

| Candidate | License | Offline | Resources | Isolation | Notes |
|---|---|---|---|---|---|
| **ClamAV daemon (`clamd`) via its TCP/Unix socket protocol** (adapter written with the standard library; no Python dependency) | GPL-2.0 (separate process; the adapter speaks the documented INSTREAM protocol, so no GPL code is linked into Panasa) | Yes, with a local signature mirror (`freshclam` from a customer mirror) | About 1–1.5 GB RAM for the signature database; one container | Separate container or sidecar; the runtime reaches it only over a private socket | **Recommended** for customer VPC/on-premises deployments; signature freshness must be monitored |
| Amazon GuardDuty Malware Protection for S3 | AWS service | No (AWS) | Managed | Customer AWS account | AWS-only; event-driven (asynchronous); fits the AWS provider later |
| Microsoft Defender for Storage | Azure service | No | Managed | Customer Azure | Azure-only |
| `pyclamd` / `clamd` Python packages | LGPL / unmaintained | – | – | – | **Not recommended**: the protocol is small enough to implement directly |

**Proposal:** a `ClamdScanner` adapter (INSTREAM over a socket, size-limited, with timeout, verdict mapping, fail closed on any error), written once the ClamAV container image is approved. It would be tested against the EICAR test string in an isolated container.

### 7.2 Local semantic embedding model

The packages exist in the local uv cache (from earlier work): `onnxruntime` 1.20.1, `tokenizers` 0.23.1 and `numpy` 2.4.6. **No model weights are on disk**, so a download would need approval.

| Candidate | License | Dimension | Size | Notes |
|---|---|---|---|---|
| `sentence-transformers/all-MiniLM-L6-v2` (ONNX export) | Apache-2.0 | 384 | about 90 MB | Fast on CPU; English; good baseline |
| `BAAI/bge-small-en-v1.5` (ONNX) | MIT | 384 | about 130 MB | Stronger retrieval quality; query prefix convention |
| `intfloat/multilingual-e5-small` | MIT | 384 | about 470 MB | If multilingual KBs are needed |

**Runtime stack:** `onnxruntime` (MIT), `tokenizers` (Apache-2.0) and `numpy` (BSD). No PyTorch.

**Checks before approval:**
- OSV check of the exact versions;
- an SBOM;
- a weight checksum pinned in configuration;
- offline loading only (`HF_HUB_OFFLINE=1`, local path).

### 7.3 Local semantic reranker

| Candidate | License | Size | Notes |
|---|---|---|---|
| `cross-encoder/ms-marco-MiniLM-L-6-v2` (ONNX) | Apache-2.0 | about 90 MB | Standard CPU cross-encoder; about 5–15 ms per pair on CPU |
| `BAAI/bge-reranker-base` (ONNX) | MIT | about 280 MB | Higher quality, slower |

The same runtime stack as §7.2.

## 8. Defaults (subject to evaluation)

| Setting | Default |
|---|---|
| Chunk size | 800 characters |
| Overlap | 120 characters |
| Candidates per retriever | 30 |
| Fusion | RRF, k = 60 |
| Final chunks | 6 |
| Per-chunk cap | 2,000 characters |
| Total evidence cap | 12,000 characters |
| Retrieval latency budget | 1,500 ms (exceeded → partial evidence with a `retrieval_timeout` flag, never unauthorised content) |

## 9. Evaluation and benchmarks

- **Dataset:** a synthetic, versioned dataset in the repository, with documents, queries, relevant chunk ids, expected answer facts, no-answer queries, injection documents and a second tenant.
- **Metrics:** Recall@K, Precision@K, MRR and nDCG@K (graded relevance); citation correctness (cited ⊆ supplied and ⊆ relevant); answer faithfulness on reviewed test cases (expected facts present, no forbidden facts); insufficient-evidence refusal rate; cross-tenant leakage rate (must be 0); injection refusal rate.
- **Thresholds:** documented before a pass is reported.
- **Honest labelling:** with the hashing test embedding, results are labelled **lexical/test-embedding only**. Semantic quality is not claimed until an approved model is evaluated.
- **Latency benchmark:**
  - per stage, with p50, p95 and p99;
  - recorded alongside document and chunk counts, index size on disk, hardware, concurrency and model;
  - includes a 100,000-document scenario where feasible.
- **Production p95 is not claimed** until it is measured with real models.
