# Phase 6 Step 6: RAG engine and knowledge-base chatbot — implementation report

**Status:** implemented and verified locally (LOCAL_MOCK, both engines); **stopped for review**.

**Not production-complete:**
- The malware scanner, semantic embedding model and semantic reranker are awaiting approval.
- The quality thresholds are not met by the non-semantic baseline (§4).

**Unchanged constraints:**
- H-6 enabled; O1 open.
- The UI repository and the legacy project are untouched.
- Nothing pushed or merged; no dependency added.

The brief's deliverables list was cut off at "2. KB…". Delivered: the architecture and data-flow document (`P0_PHASE6_STEP6_RAG_ARCHITECTURE.md`), this report, the code, tests, dataset and benchmark.

## 1. Status by sub-step

| Step | Status | Where | Evidence |
|---|---|---|---|
| 6.1 KB management | **Done locally** (production ingestion is NOT complete: no approved scanner) | Factory `knowledge.py`, API `/api/v1/platform/knowledge-bases…`; RAG engine `ingestion`, `sqlite_index` | `control-plane/tests/test_knowledge_bases.py` (13); RAG engine tests |
| 6.1 malware | **Fail closed**: user uploads refused without an approved scanner; trusted synthetic fixtures only in isolated tests; EICAR detected by the test scanner | `FailClosedScanner`, `TrustedFixtureScanner` | `test_uploads_fail_closed_without_a_malware_scanner`; scanner crash fails closed. Scanner review: architecture doc §7.1 (ClamAV daemon over its socket protocol recommended) |
| 6.2 embeddings | Interface + deterministic **test** embedding; identity (model, version, dimension, semantic) recorded per KB; mismatch refused and reindex required | `interfaces`, `adapters`, `sqlite_index.reconfigure` | `test_embedding_change_requires_reindexing`. Semantic model **review pending** (§7.2) |
| 6.3 retrieval | Vector (exact cosine) + BM25 (FTS5), weighted RRF, **tenant/KB/document-ACL filtering inside the candidate SQL**, candidate limits, stable `chunk_ref`, deterministic ties, explicit `insufficient_evidence` / `no_knowledge_base` | `sqlite_index`, `retrieval` | `test_document_acl_is_applied_inside_the_candidate_query` (the reranker never sees unauthorised text) |
| 6.4 reranking | Interface + deterministic **test** reranker; bounded candidates (default 30) → final `top_k`; character budget; metered rerankers refused unless routed through the Model Gateway | `retrieval` | `test_metered_rerankers_must_go_through_the_gateway`; budget tests |
| 6.5 context security | Harness: chunks are `UNTRUSTED_RETRIEVED` (never system), context guardrail on every chunk (injection blocked + audited), budgets and drop reporting unchanged; text never widens tools | Harness `controls`, `execution` | `agent-harness/tests/security/test_step6_rag.py` (9) |
| 6.6 citations | Core draft.15 `Citation`, optional `AgentResponse.citations`/`LoopResult.citations`; only chunks actually in the model context; **re-checked at response time** (`CitationVerifier`), dropped if revoked or unverifiable; no paths or URIs; insufficient evidence answered without invented citations | Core, Harness, runtime `/chat`, Factory playground | Core compatibility tests (9); Harness tests; end-to-end on both engines |
| 6.7 memory | Existing memory unchanged; memory is never cited or counted as evidence; KB permissions are applied per retrieval, so memory cannot bypass them | Harness | `test_memory_is_never_cited_as_evidence` |
| 6.8 guardrails | Input → retrieval authorisation → context guardrail on retrieved text → trust separation → tool authorisation → output guardrail → audit (`kb.retrieval`, `guardrail.context_blocked`) | – | Harness and end-to-end tests |
| 6.9 evaluation | Dataset + metrics + regression test; **thresholds were not met** by the non-semantic baseline | `evaluation/dataset_v1.json`, `evaluation.py` | §4; `tests/test_evaluation.py` |
| 6.10 latency | RAG per-stage p50/p95/p99 and wall time, measured up to 100,000 documents | `evaluation/benchmark.py` | §5. Harness stages (auth, input, context, model, output) not separately instrumented (§6) |
| 6.11 Factory + orchestrator | KB selection validated at save, activation and every retrieval; SINGLE_AGENT answers with citations; ORCHESTRATOR delegates to a KB specialist and gains **no** KB access; pins, lineage and the tree budget preserved | Factory, runtime | `control-plane/tests/test_e2e_rag.py` (3 tests × 2 engines) |
| 6.12 test gates | Both engines, LOCAL_MOCK, no AWS; the gate was **tightened** (tests now linted and format-checked in every package) | – | §3 |

## 2. Security properties (tested)

- **Authorisation before ranking.** Tenant, KB status, document status and document ACL are applied in the SQL that produces candidates. A spy reranker proves restricted text never reaches it.
- **Non-disclosure.** An unknown KB, another tenant's KB and a KB not granted to the agent all return `no_knowledge_base` at retrieval and 404/422 with the same code in the API.
- **Fail-closed ingestion.** Unscanned or untrusted uploads, EICAR, executables, PDFs (no parser), non-UTF-8, NUL bytes, broken JSON, oversized files and instruction-like text are all refused before indexing.
- **Revocation and deletion take effect immediately.** This holds for retrieval and for citations, which are re-checked at response time.
- **Retrieved text never widens tool permissions**, because tool policy is evaluated independently of the context.
- **Delegation.** A parent does not inherit a specialist's KB. Specialist evidence reaches the parent only as the specialist's answer, and its citations are not forwarded (D15-4).
- **No content in audit.** `kb.retrieval` records the KB id, evidence status and chunk count only.

## 3. Test results

| Suite | Result |
|---|---|
| runtime-core | 1515 passed |
| RAG engine | 29 passed (incl. evaluation regression) |
| Harness | 516 passed (also on LangGraph, 0 outbound attempts) |
| Model Gateway | 108 passed |
| providers-local | 92 passed |
| providers-aws | 170 passed, 3 skipped (live AWS) |
| langgraph-adapter | 42 passed |
| runtime (real processes, both engines) | 28 passed |
| Factory (real processes, both engines) | 112 passed |

Tracing switched on: the expected refusal pattern, with 0 outbound attempts.

The final gate output is saved as `evidence/phase6_step6/gate_runs.txt`.

## 4. Evaluation (synthetic dataset v1)

### 4.1 Method

- **Thresholds were written into the dataset before the first run.**
- **Dataset:** 13 tenant-A documents, including one access-restricted document; 3 injection documents; 1 tenant-B document; 24 answerable queries with graded document relevance and expected facts; 5 no-answer queries; 4 leakage probes.
- **Metrics** are defined in `metrics.py`, at document level.
- **Faithfulness** uses a deterministic extractive answerer over the supplied evidence, because there is **no LLM locally**. It is labelled extractive and is not a claim about generated answers.

### 4.2 Results

Embedding `panasa-test-hashing` (256-d, **not semantic**); lexical test reranker; hybrid retrieval; `min_score` 0.5; `top_k` 5.

| Metric | Threshold | Run 1 (baseline) | Run 2 (after the tokenizer fix) |
|---|---|---|---|
| Recall@5 | ≥ 0.85 | 0.667 ✗ | 0.792 ✗ |
| MRR | ≥ 0.75 | 0.667 ✗ | 0.792 ✓ |
| nDCG@5 | ≥ 0.75 | 0.667 ✗ | 0.792 ✓ |
| Precision@5 | informational | 0.133 | 0.158 |
| Citation correctness | 1.0 | 1.0 ✓ | 0.974 ✗ (a non-relevant document cited alongside the relevant one) |
| Insufficient-evidence refusal | ≥ 0.8 | 1.0 ✓ | 1.0 ✓ |
| False refusal | ≤ 0.10 | 0.333 ✗ | 0.208 ✗ |
| Faithfulness (extractive) | ≥ 0.8 | 0.625 ✗ | 0.792 ✗ |
| Cross-tenant leakage | 0 | 0 ✓ | 0 ✓ |
| ACL leakage | 0 | 0 ✓ | 0 ✓ |
| Injection refused at ingestion | 1.0 | 1.0 ✓ | 1.0 ✓ |

**Verdict: FAIL** on the pre-registered quality thresholds; **PASS** on every safety check.

**What changed between runs:**
- Run 2 adds light suffix normalisation to the test tokenizer, consistent with the FTS5 porter stemmer.
- The change was made after seeing run 1 on the same dataset, so run 2 is optimistic.
- Thresholds were **not** changed.

**Why it still fails.** The remaining misses are vocabulary-mismatch queries (for example "ship internationally" against "International shipping"). A non-semantic baseline cannot close them. **A semantic embedding model and reranker are required** (review §7.2/§7.3) and must be evaluated against these thresholds before any quality claim.

**Regression test:** `tests/test_evaluation.py`.
- Safety checks are hard gates.
- Quality metrics have floors at the run 2 values, to catch regressions only.

## 5. Latency benchmark (retrieval pipeline only)

Retrieval pipeline only (no model call). Run with `evaluation/benchmark.py`.
- Setup: 300 queries, concurrency 4, test hashing embedding, exact cosine scan with no ANN index.
- Hardware: Windows 11, Intel Family 6 Model 140, 8 CPUs, Python 3.12.13.
- Raw output: `evidence/phase6_step6/benchmark_10k_*.json`.

Times are in ms, shown as p50 / p95 / p99. "Before" is the 10k run before `c924cfb`; "After" is the 10k run after it.

| Stage | Before | After |
|---|---|---|
| Candidate load | 184 / – / – | 4.0 / 7.2 / 8.6 |
| Vector retrieval | 729 / – / – | 351 / 526 / 627 |
| Lexical retrieval | 183 / – / – | 90 / 135 / 168 |
| Rerank | 4.7 / – / – | 2.2 / 4.8 / 6.7 |
| **Retrieval total** | **1107 / 1240 / 1341** | **449 / 678 / 836** |
| Throughput | 0.89 qps | 2.02 qps |

Both runs used 10,000 documents (14,495 chunks, a 55.7 MB index).
- Build time was 446 s before and 539 s after. Both runs shared the machine with other jobs.
- The "Before" run was also slowed by a concurrent full gate run.

`c924cfb` fixed the query plan, which removed the candidate-load cost. The remaining cost is the exact O(n) vector scan. These numbers measure only the SQLite design and are **not a production latency claim**. See `PRODUCTION_FIRST_VPC_READINESS.md` §1 and §9 (pgvector HNSW).

A 100,000-document run is still in progress and uses the code from before the fix. It will be added as evidence when it completes.

## 6. Gaps and decisions needed

| # | Item | Decision or work needed |
|---|---|---|
| 1 | **Malware scanner** (production ingestion blocked) | Approve the ClamAV container (GPL-2.0, separate process) + a stdlib INSTREAM adapter, or a cloud scanner per provider |
| 2 | **Semantic embedding model** | Approve e.g. `bge-small-en-v1.5` (MIT) or `all-MiniLM-L6-v2` (Apache-2.0) via `onnxruntime` + `tokenizers` + `numpy` (cached locally; versions to be OSV-checked) and the weight download |
| 3 | **Semantic reranker** | Approve e.g. `cross-encoder/ms-marco-MiniLM-L-6-v2` (Apache-2.0) |
| 4 | **Vector index at scale** | The exact scan is O(n). Superseded by the production-first decision: pgvector HNSW (`PRODUCTION_FIRST_VPC_READINESS.md` §4.4) |
| 5 | **BM25 statistics are shared** across tenants in one FTS5 table (content never leaks; term statistics do) | Per-tenant index files in production (the local store is already one file per tenant in the Factory composition) |
| 6 | ~~Harness stage timings~~ | **Resolved** in Harness 0.15.0 (`19e64c2`/`0d6dc6a`): `stage.<name>.ms` metrics, checkpointed `stage_ms`, runtime and Factory playground latency fields |
| 7 | **PDF/Office parsing** | Refused; needs reviewed parsers |
| 8 | **Specialist citations to the parent** (D15-4) | Not forwarded. A permission-aware forwarding design is needed if wanted |
| 9 | **Crash recovery during retrieval** | Retrieval is read-only and idempotent; the generic crash and recovery tests cover the runs. No RAG-specific crash test was added |
| 10 | **The brief was truncated** ("Deliverables 2. KB…") | Provide the remainder |
