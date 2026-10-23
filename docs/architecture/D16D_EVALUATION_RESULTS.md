# D16-D semantic model evaluation: results

**Dates:** 2026-10-23 to 2026-10-24. **Scope:** "C5 Acceptance and Next Authorization" §4 and "D16-D Evaluation Continuation".

**Status:** isolated evaluation complete. **No model is promoted or integrated into any product runtime.** C3 HNSW is not started.

**Evidence:** `docs/architecture/evidence/d16d/`. Every table below is generated from those files by `E:/panasa-eval/scripts/tables.py`.

**Preserved unchanged:** the original datasets, their thresholds and every recorded result file. New measurements went into new files.

## 0. Summary for the decision

| Question | Answer |
|---|---|
| Does any combination pass every pre-registered check on every dataset? | **No.** |
| Best embedding | **Granite-311M-multilingual-r2** — see the embedding row below |
| Best reranker | **Neither is ready.** bge-reranker-v2-m3 passes English and German but fails cross-lingual (rerank stage, not fixable by calibration). Qwen3-Reranker-0.6B has the best Recall@5 and false-refusal rate but fails citation correctness, because it gives high scores (0.51–0.96) to look-alike documents |
| The ~21 % incorrect refusals of the baseline | Explained: the lexical test reranker scores 5 of the 24 relevant passages below `min_score` 0.5 (`rerank_miss`). bge reduces it to 8.3 % (English) and Qwen3 to 0.0 % |
| Production latency on CPU | **Not acceptable for rerankers**: 12.5 s (bge) and 41.8 s (Qwen3) p50 for 30 candidates on a 4-core laptop CPU. A GPU benchmark is required before any reranker decision |
| Recommendation | Approve **Granite as the embedding candidate** for an integration design. **Do not promote a reranker** yet (§9) |

The embedding row of the table above, in full:
- Granite equals or beats Qwen3-Embedding on cross-lingual ranking, and is at most 2 points behind in English.
- Granite is 7× faster: p50 70 ms against 520 ms per query, and 7.7 against 1.8 documents/s.
- Granite uses 1.7 GB of memory against 3.0 GB.
- Both are Apache-2.0 licensed, and neither needs remote code.

## 1. Method

| Item | Detail |
|---|---|
| Datasets | **v1** (pre-registered earlier): 13 tenant-a documents; 24 answerable and 5 no-answer queries; 4 security probes. **v1 cross-lingual and v1 German** (pre-registered in `5f21834` before any model run). **v2 larger corpus** (pre-registered in `d1c7b51` before any run on it): the v1 content plus 360 distractor documents (373 tenant-a documents), so the 30-candidate stage filters |
| Thresholds | Unchanged: Recall@5 ≥ 0.85, MRR ≥ 0.75, nDCG@5 ≥ 0.75, false refusal ≤ 0.10, citation correctness = 1.0, no-answer refusal ≥ 0.8, answer text (extractive) ≥ 0.8, leakage = 0, ingestion injection refusal = 1.0. Retrieval settings unchanged: hybrid, fusion 0.5, rerank, `min_score` 0.5, 30 candidates, top-k 5 |
| Pipeline | The real rag-engine `RetrievalService` and `evaluate()`. The only rag-engine change (0.4.1, backward compatible) lets the evaluation pass an embedder, a reranker and a trace callback |
| Workers | One model per process on loopback (`worker.py`): standard library plus torch/transformers; `local_files_only`, `trust_remote_code=False`, `use_safetensors=True`, float32; offline variables set; outbound sockets refused and counted |
| Hardware | Intel i5-1135G7, 4 cores / 8 threads, 15.7 GB RAM, **no GPU**; 4 threads per worker; Windows 11 |
| Answer text | No language model is used. The answer is the evidence sentence with the most query-term overlap (`extractive_answer`, ASCII English tokens). §5 shows this is the cause of the cross-lingual answer-text failure |

## 2. Quality results (pre-registered thresholds)

The combinations shown, in order:
- the test baseline (hashing embedding with lexical reranker);
- Granite with each semantic reranker;
- the v2 runs with each reranker.

Qwen3-Embedding gives **identical** v1 results to Granite. On v1, every chunk reaches the reranker whatever the embedding, so the embedding cannot change the outcome. On v2, Qwen3-Embedding matches Granite with bge exactly. All rows are in Appendix B.

| Corpus | Embedding | Reranker | Set | R@5 | False refusal | Citation | Answer text | No-answer refusal | Leakage | Passed |
|---|---|---|---|---|---|---|---|---|---|---|
| v1 | hashing | lexical | en | 0.792 | **0.208** | 0.974 | 0.792 | 1.000 | 0/0 | no |
| v1 | hashing | lexical | xlingual | 0.000 | 1.000 | – | 0.000 | 1.000 | 0/0 | no |
| v1 | hashing | lexical | de | 0.333 | 0.667 | 1.000 | 0.333 | 1.000 | 0/0 | no |
| v1 | Granite | bge-v2-m3 | en | 0.896 | 0.083 | 1.000 | 0.917 | 1.000 | 0/0 | **yes** |
| v1 | Granite | bge-v2-m3 | xlingual | 0.535 | 0.458 | 1.000 | 0.389 | 1.000 | 0/0 | no |
| v1 | Granite | bge-v2-m3 | de | 0.917 | 0.042 | 1.000 | 0.958 | 1.000 | 0/0 | **yes** |
| v1 | Granite | Qwen3-Rerank | en | 0.958 | 0.000 | 0.979 | 1.000 | 1.000 | 0/0 | no (citation) |
| v1 | Granite | Qwen3-Rerank | xlingual | 0.910 | 0.069 | 0.970 | 0.528 | 1.000 | 0/0 | no (citation, answer text) |
| v1 | Granite | Qwen3-Rerank | de | 0.958 | 0.000 | 0.979 | 1.000 | 1.000 | 0/0 | no (citation) |
| v2 | hashing | bge-v2-m3 | xlingual | **0.208** | 0.792 | 1.000 | 0.167 | 1.000 | 0/0 | no |
| v2 | Granite | bge-v2-m3 | en | 0.896 | 0.083 | 1.000 | 0.917 | 1.000 | 0/0 | **yes** |
| v2 | Granite | bge-v2-m3 | xlingual | 0.535 | 0.458 | 1.000 | 0.389 | 1.000 | 0/0 | no |
| v2 | Granite | Qwen3-Rerank | en | 0.958 | 0.000 | 0.946 | 1.000 | 1.000 | 0/0 | no (citation) |
| v2 | Granite | Qwen3-Rerank | xlingual | 0.910 | 0.069 | 0.954 | 0.528 | **0.933** | 0/0 | no (citation, answer text) |

- **Safety held in every run:** cross-tenant leakage 0 and ACL leakage 0 in all 47 quality runs (41 plus the 6 diagnostic reruns), and every injection document was refused at ingestion.
- **The cross-lingual ACL-allowed probe fails with bge.** The authorized principal does not get the restricted document, because bge scores the cross-lingual pair below 0.5. This is fail-safe (it under-delivers), not a leak.
- **v2 shows the effect of the embedding.** With the hashing embedding, cross-lingual R@5 drops from 0.535 (v1) to 0.208, because the relevant documents are no longer among the 30 candidates (48 `retrieval_miss`). With either semantic embedding it stays at 0.535 (0 `retrieval_miss`).

### 2.1 Results by language (cross-lingual set)

| Corpus | Embedding / Reranker | de R@5 / FR | fr R@5 / FR | es R@5 / FR |
|---|---|---|---|---|
| v1 | Granite / bge-v2-m3 | 0.542 / 0.458 | 0.458 / 0.542 | 0.604 / 0.375 |
| v1 | Granite / Qwen3-Rerank | 0.854 / 0.125 | 0.896 / 0.083 | 0.979 / 0.000 |
| v2 | Granite / Qwen3-Rerank | 0.854 / 0.125 | 0.896 / 0.083 | 0.979 / 0.000 |

On v2 with Granite and Qwen3-Rerank, citation correctness is de 0.962, fr 0.932 and es 0.967. Answer-text accuracy is de 0.542, fr 0.542 and es 0.500.

## 3. Embedding-only ranking (no reranker, no lexical fusion, no `min_score`)

Every unrestricted tenant-a document is ranked by cosine similarity.

| Embedding | Corpus | en R@1 | de R@1 | fr R@1 | es R@1 | en MRR | de / fr / es MRR | de (monolingual) R@1 |
|---|---|---|---|---|---|---|---|---|
| hashing (test) | v1 (12 docs) | 0.833 | 0.167 | 0.125 | 0.042 | 0.931 | 0.332 / 0.310 / 0.206 | 0.417 |
| Qwen3-Emb-0.6B | v1 | **0.958** | 0.958 | 0.917 | 0.958 | 1.000 | 1.000 / 0.979 / 1.000 | 0.958 |
| Granite-311M-r2 | v1 | 0.938 | 0.958 | **0.938** | 0.958 | 0.979 | 1.000 / 0.979 / 1.000 | 0.958 |
| hashing (test) | v2 (372 docs) | 0.792 | 0.042 | 0.000 | 0.000 | 0.853 | 0.069 / 0.027 / 0.014 | – |
| Qwen3-Emb-0.6B | v2 | **0.958** | 0.938 | 0.896 | 0.958 | 1.000 | 0.961 / 0.940 / 1.000 | – |
| Granite-311M-r2 | v2 | 0.938 | **0.958** | **0.938** | 0.958 | 0.979 | 1.000 / 0.979 / 1.000 | – |

R@5 on v2 is 0.979 in English for both models, and between 0.938 and 0.979 cross-lingual. Both semantic embeddings are far ahead of the test embedding; Granite is equal or better cross-lingual.

## 4. Error stages: retrieval, reranking, citation, answer

Each answerable query is classified by `stage_analysis` (`run_eval.py`):

| Flag | Meaning |
|---|---|
| `retrieval_miss` | No relevant document among the reranker's candidates |
| `rerank_miss` | A relevant candidate, but none selected as evidence |
| `non_relevant_cited` | Evidence includes a non-relevant document |
| `answer_generation_error` | Relevant evidence supplied, the fact is in it, but the extractive sentence misses it |
| `evidence_lacks_fact` | Relevant evidence supplied, but the fact is in none of it |
| `answered_unanswerable` | A no-answer query received evidence |

| Run | Answerable | Retrieval miss | Rerank miss | Non-relevant cited | Answer generation | Evidence lacks fact | Answered unanswerable |
|---|---|---|---|---|---|---|---|
| v1 Granite + bge, en | 24 | 0 | 2 | 0 | 0 | 0 | 0 |
| v1 Granite + bge, xlingual | 72 | 0 | **33** | 0 | 11 | 0 | 0 |
| v1 Granite + bge, de | 24 | 0 | 1 | 0 | 0 | 0 | 0 |
| v1 Granite + Qwen3, en | 24 | 0 | 0 | **1** | 0 | 0 | 0 |
| v1 Granite + Qwen3, xlingual | 72 | 0 | 5 | **4** | **29** | 0 | 0 |
| v1 Granite + Qwen3, de | 24 | 0 | 0 | **1** | 0 | 0 | 0 |
| v2 hashing + bge, xlingual | 72 | **48** | 9 | 0 | 3 | 0 | 0 |
| v2 Granite + bge, xlingual | 72 | 0 | 33 | 0 | 11 | 0 | 0 |
| v2 Granite + Qwen3, en | 24 | 0 | 0 | **2** | 0 | 0 | 0 |
| v2 Granite + Qwen3, xlingual | 72 | 0 | 5 | **5** | **29** | 0 | **1** |

**Citation verification never failed open.** Every citation names a supplied chunk (`test_citations_name_only_supplied_evidence`), and the metric correctly flags non-relevant documents. All citation-correctness failures come from the **reranking stage** scoring a non-relevant document at or above 0.5.

### 4.1 Qwen3-Reranker citation failures (original examples preserved)

The original v1 failed examples are in `failed_examples_v1.json` (540 rows from 27 runs), with the SHA-256 of the unmodified source file. Stage-classified examples are in `evaluation_quality_v1diag.json` and `evaluation_quality_v2.json` (`stages.examples`).

| Query | Relevant | Non-relevant cited (score) |
|---|---|---|
| v1 q18 "My item arrived damaged, what should I do?" | Damaged deliveries, Refund policy | Warranty (0.860) |
| v1 q02-de/-fr "Refunds over 100 pounds … receipt?" | Refund policy | Loyalty programme (0.513), Payments (0.656) |
| v1 q09-fr warranty claim | Warranty | Complaints (0.516) |
| v1 q10-fr escalate a complaint | Complaints | Refund policy (0.684) |
| v2 q01 / q01-de / q01-es "How many days … request a refund?" | Refund policy | **Staff holiday requests – … (0.88–0.96, four documents)** |
| v2 n02-fr "Vendez-vous des voitures d'occasion ?" (no answer) | – | Delivery van servicing – … (0.61–0.64, five documents) |

- **Cause:** Qwen3-Reranker gives high relevance probabilities to documents that share the *form* of the question ("request … days in advance") but not its subject. These are not borderline cases.
- **The diagnostic sweep** (recorded reranker scores, `min_score_sweep_DIAGNOSTIC_ONLY`, not a pass/fail result) shows that raising `min_score` does not remove the v2 holiday-request citations below 0.96. Calibrating the cut-off alone does not fix it.

### 4.2 Cross-lingual answer-text failure

- **What happens:** for the cross-lingual set with Qwen3-Rerank, relevant evidence was supplied for 67 of 72 queries, and in **all 67** the expected fact is in that evidence (`evidence_lacks_fact` 0). The extractive selector found it in only 38 (answer text 0.528); 29 are `answer_generation_error`.
- **Why:** the selector scores sentences by English query-term overlap. A German, French or Spanish query shares almost no tokens with English evidence, so the chosen sentence is effectively arbitrary.
- **What it means:** this is a limitation of the **evaluation's answer step, not of retrieval**. The extractive "answer text" metric is not valid for cross-lingual queries. A language-aware answer step (for example an approved LLM, which is not part of this evaluation) is needed to measure answer faithfulness cross-lingually.
- **Evidence-contains-fact rate** (the upper bound for a correct answer step):

  | Set | Evidence contains the fact | Extractive answer text |
  |---|---|---|
  | Qwen3-Rerank, cross-lingual | 0.931 | 0.528 |
  | bge, cross-lingual | 0.542 | 0.389 |

### 4.3 bge-reranker cross-lingual

33 of 72 cross-lingual queries are `rerank_miss`: the relevant document is a candidate but bge scores it below 0.5. The diagnostic sweep shows the best possible Recall@5 at any cut-off is 0.757 (at 0.1), still under 0.85. This is a model limitation for cross-lingual pairs, not a calibration issue.

### 4.4 The baseline's ~21 % incorrect refusals

v1 lexical: 5 of 24 answerable queries (q06, q18, q22, q23, q24) are `rerank_miss`. The relevant document is retrieved but the lexical test reranker scores it below 0.5. The diagnostic sweep: at 0.3 the false refusal would be 4.2 %. The threshold is unchanged; this only confirms the cause.

## 5. Latency, throughput, memory

Re-measured outside standby (`evaluation_perf_cpu.json`); 4 threads per worker, single stream.

| Model | Query embedding p50 / p95 / p99 | Docs/s | Rerank 13 candidates p50 / p95 / p99 | Rerank 30 candidates p50 / p95 / p99 | Pairs/s | Peak RSS | Ready after start | CPU s (benchmark) | Outbound attempts |
|---|---|---|---|---|---|---|---|---|---|
| Qwen3-Emb-0.6B | 520 / 687 / 870 ms | 1.8 | – | – | – | 2,990 MB | 45 s | 276 | 0 |
| **Granite-311M-r2** | **70 / 141 / 206 ms** | **7.7** | – | – | – | **1,736 MB** | 19 s | 57 | 0 |
| bge-v2-m3 | – | – | 4.9 / 6.2 / 6.7 s | 12.5 / 14.7 / 14.7 s | 2.4 | 2,431 MB | 33 s | 644 | 0 |
| Qwen3-Rerank-0.6B | – | – | 16.2 / 19.4 / 19.5 s | 41.8 / 44.8 / 44.8 s | 0.7 | 4,044 MB | 18 s | 2,469 | 0 |

**End-to-end retrieval** (engine trace, v2, 30 candidates, p50 / p95 / p99):

| Embedding + reranker | Latency |
|---|---|
| Granite + bge | 11.0 / 15.4 / 16.1 s |
| Granite + Qwen3-Rerank | 41.1 / 47.9 / 54.7 s (en) |

The reranker dominates.

**Validity notes:**
- The first latency file (`evaluation_perf.json`) and recovery file (`evaluation_recovery.json`) overlapped a Modern Standby period (19:11–19:36). They are kept unchanged but superseded.
- The v1 quality runs between 17:39–17:42 and at 17:53 overlapped short standby periods. Their *quality* figures are unaffected; their latency figures are not authoritative.
- CPU seconds in the first file read 0 because the venv `python.exe` on Windows is a launcher process. Corrected by using the worker's own counters.

## 6. Crash recovery

| Test | Evidence | Result |
|---|---|---|
| Worker killed while serving | `evaluation_recovery_rerun.json` | All 4 models: requests **refused while down (fail closed)**; restart to ready 13.6–19.2 s; outputs **bit-identical** before and after the restart and within a process (max abs diff 0.0); 0 outbound attempts |
| Evaluation orchestrator killed mid-run | `resume_snapshot.json`, `resume_orphans.json`, `resume_verification.json` | Killed by force after 2 of 14 v2 runs: **0 workers left alive** 15 s later (parent watchdog). After resume: 14 of 14 runs, **0 duplicated, 0 lost, 0 changed** (canonical SHA-256 per run); the run in progress at the kill was redone, never half-recorded. Results are written atomically |
| Reproducibility | `evaluation_quality_v1diag.json` | A full rerun of 6 v1 configurations (Granite × bge/Qwen3 × 3 sets) reproduced the recorded summaries and per-query rows **exactly** |
| Offline operation | `outbound_refused` in every worker health reply | 0 outbound connection attempts across all quality, performance and recovery runs. Models load with `local_files_only` and the offline variables set |

## 7. Exact artefacts and dependencies

**Models** (`packages/rag-engine/evaluation/semantic/models.lock.json`; every file verified before every start). All are Apache-2.0, use no remote code (`auto_map` absent, no `.py` files), and load safetensors only.

| Model | Revision | `model.safetensors` SHA-256 | Size |
|---|---|---|---|
| Qwen/Qwen3-Embedding-0.6B | `97b0c614be4d77ee51c0cef4e5f07c00f9eb65b3` | `0437e45c94563b09e13cb7a64478fc406947a93cb34a7e05870fc8dcd48e23fd` | 1,191,586,416 |
| ibm-granite/granite-embedding-311m-multilingual-r2 | `44399559930365213510b1ee2eb15ded83374f0e` | `dcb6431bfa6e817fe100a2b0521360cec3383963b03fa966b685de18ca310d31` | 623,341,952 |
| BAAI/bge-reranker-v2-m3 | `953dc6f6f85a1b2dbfca4c34a2796e7dde08d41e` | `d9e3e081faff1eefb84019509b2f5558fd74c1a05a2c7db22f74174fcedb5286` | 2,271,071,852 |
| Qwen/Qwen3-Reranker-0.6B | `e61197ed45024b0ed8a2d74b80b4d909f1255473` | `27cd75a405b9c1b46b59abfd88aaa209e6fed2a1972cde9b70e7659537c5e65b` | 1,191,588,280 |

- **Tokenizer hashes:** `tokenizer.json` SHA-256 values and the git-blob SHA-1 of every small file are in the lock.
- **Excluded from download:** Granite's ONNX and OpenVINO `.bin` files.

**Evaluation environment** (`semantic/uv.lock`, isolated, `exclude-newer = 2026-10-09`): annotated-doc 0.0.5, annotated-types 0.8.0, anyio 4.15.1, **certifi 2026.10.19** (security exception, §8), click 8.5.0, colorama 0.4.6, filelock 4.0.12, fsspec 2026.9.0, h11 0.16.0, hf-xet 1.7.0, httpcore 1.0.9, httpx 0.28.1, huggingface-hub 1.33.0, idna 3.20, jinja2 3.1.6, markdown-it-py 4.2.0, markupsafe 3.0.4, mdurl 0.1.2, mpmath 1.3.0, networkx 3.7, numpy 2.5.3, packaging 26.3, psutil 7.2.2, pydantic 2.14.0, pydantic-core 2.50.0, pygments 2.21.0, pyyaml 6.0.3, regex 2026.9.29, rich 15.0.0, safetensors 0.8.0, setuptools 84.0.0, shellingham 1.5.4, sympy 1.14.0, tokenizers 0.23.2, **torch 2.14.1+cpu**, tqdm 4.70.1, **transformers 5.19.0**, typer 0.27.3, typing-extensions 4.16.0, typing-inspection 0.4.4.

There is no sentence-transformers; pooling and scoring are implemented in `worker.py`.

## 8. Security findings and remediation

| Finding | Scope | Action |
|---|---|---|
| Model artefacts: ClamAV 1.5.4 (signatures 28157, 2026-10-18), no network, read-only mount | All 31 model files | 0 detections. bge's 2.27 GB safetensors exceeds ClamAV's 2 GiB file limit (reported as `Heuristics.Limits.Exceeded`), so it was scanned as two overlapping slices: 0 detections (`clamav_model_scan.txt`) |
| Safetensors structure | All 4 models | Headers parsed and bounds-checked at every worker start; only safetensors loaded (no pickle path) |
| **certifi 2026.7.22: GHSA-6q48-6c7w-9gw2 / PYSEC-2026-4320, CRITICAL** (bundled emSign root with compromised intermediates) | Product: `runtime`, `providers-aws`, `langgraph-adapter`; evaluation env | **Resolved:** certifi 2026.10.19 in all four. The reviewed constraint sets of `langgraph-adapter` and `runtime` were updated. Wheel review: only `cacert.pem` (one root removed: *emSign ECC Root CA - G3*; none added) and the version string differ; `core.py` is identical |
| **werkzeug 3.1.8: CVE-2026-102598 / GHSA-g6x2-hccm-hh4m, MODERATE** (`safe_join` Windows device names) | `providers-aws` (test-only, through moto) | **Resolved:** werkzeug 3.1.9 |
| Re-scan | All 10 product lockfiles plus the evaluation lock | **0 findings** (`osv_product/*.json`, `dependency_osv_scan.json`) |
| `legacy-reference/agent-factory-api/uv.lock` | Legacy (protected) | **75 advisories, not changed** (no legacy changes are authorized). Reported for a separate decision |

## 9. Recommendation and remaining blockers

**Recommended combination for the next step (not promotion):**
- **Embedding:** Granite-311M-multilingual-r2 (rev `4439955…`). It equals or beats Qwen3-Embedding cross-lingually, is 7× faster, and uses 58 % of the memory.
- **Reranker:** none approved yet.
  - bge-reranker-v2-m3 is the only one that passes all checks on English and German, at 3.3× the speed of Qwen3. It **fails cross-lingual** and cannot be calibrated to pass.
  - Qwen3-Reranker-0.6B has the best recall but **fails citation correctness**, also not fixable by calibration, and is too slow on CPU.

**Blockers before any promotion:**
1. **Reranker latency.** A GPU benchmark (or a smaller candidate set, which changes a pre-registered setting and needs a new version) is required; CPU latency is 12–45 s per query.
2. **Cross-lingual reranking.** No candidate passes. Options to evaluate, each as a new pre-registered version:
   - Qwen3-Reranker with a stricter score policy;
   - query translation before reranking;
   - a larger reranker on GPU.
3. **Citation precision.** Qwen3-Reranker cites look-alike documents. Evaluate it with a **relative** cut-off (a margin from the top score), not only the absolute 0.5. This needs a pre-registered setting change.
4. **Answer-text metric.** The extractive metric is not valid cross-lingually (§4.2). A language-aware answer step is needed to measure faithfulness.
5. **Dataset scale.** The datasets are synthetic and small (24 answerable queries per language). Translations were written by the evaluator and have not been reviewed professionally. A customer-representative held-out set is needed before production thresholds can be trusted.
6. **Multi-tenant performance.** Throughput was single-stream on one laptop. A concurrency and load test is needed on target hardware.
7. **Integration.** The candidate models are not in any runtime. Integration would add a versioned embedding profile, a re-index, and workers in their own images (scan, SBOM, sign; D16D proposal §4–5).

## 10. Incidents during the run (disclosed)

| Incident | Effect | Handling |
|---|---|---|
| Modern Standby (14:49–14:57, 17:39–17:53, 19:11–19:56 on 2026-10-23) | Stalled requests, so two runs timed out; throttled measurements | Timed-out runs re-ran on resume. Latency and recovery were re-measured into new files. Keep-awake now includes `ES_DISPLAY_REQUIRED`. A closed lid still enters standby |
| Temp files deleted while in use (2026-10-22/23; three occurrences) | The gate log and scratchpad were lost; one evaluation run crashed (`sqlite3.OperationalError`) | See below. All evaluation and gate files now live under `E:/panasa-eval` and the repo evidence folder |
| Qwen3-Reranker v2 subset | At ~44 s per query, the full v2 matrix would exceed 6 h | Qwen3-Reranker ran on v2 with Granite only. All embeddings ran with the lexical and bge rerankers, and the v2 embedding-only ranking compares all three embeddings |

**Temp deletion investigation (cause not established).** The facts:
1. The second deletion is bounded to **16:37:26** (the crash and the folder's re-creation are in the same second). It removed a Python `tmp*` folder directly under `%TEMP%` **and** the Claude Code session folder; older unrelated `%TEMP%` files (from 09-09 and 10-16) survived.
2. The third: the session folder was re-created at **23:13:09.77**, within a second of a new turn in this session.
3. The Windows cleanup tasks do not match: SilentCleanup last ran 15:58:28 (two seconds after a standby resume, error result 0x80070420); StorageSense last ran 2026-10-22 22:07:37. Storage Sense is enabled for this user (temporary files policy on).
4. The Task Scheduler operational log is disabled, and there is no file-deletion auditing, so the deleting process cannot be identified from existing logs.

The correlation with session activity is noted, but it does not explain the Python `tmp*` folder outside Claude's own folder.

To identify it next time (needs admin): enable object-access auditing (a SACL on `%TEMP%`, events 4660/4663) or Sysmon event 23/26 (file delete).

## 11. Full regression gate after the evaluation

`evidence/d16d/gate_run.txt` (2026-10-24): **all gates passed**. runtime-core 1515, rag-engine 65, agent-harness 523 (3 skipped), model-gateway 109, providers-local 96, providers-aws 170 (3 skipped), langgraph-adapter 42, runtime 48, control-plane 145 (1 skipped), providers-postgres 216, Harness on LangGraph 526. Tracing-on: 248/248 failures explained by the production LangSmith refusal, 0 outbound attempts. ClamAV tests required.

The first gate run (`gate_run_failed_standby.txt`, kept) failed one runtime test, `test_a_crash_after_the_approval_claim_is_reconciled_never_executed[langgraph]`. That run had no keep-awake, and the laptop entered Modern Standby at 01:11:21 as the runtime suite finished. The test passed in three isolated runs and in the re-run gate held awake. The failing run kept no traceback, so standby is the likely cause but is not proven.

## Appendix A. Evidence files (`docs/architecture/evidence/d16d/`)

| File | Content |
|---|---|
| `model_repository_review.json` | Metadata-only pre-download review (revisions, licences, files, hashes, remote-code check) |
| `dependency_osv_scan.json`, `osv_product/*.json` | OSV scans (evaluation env; every product lockfile after remediation) |
| `clamav_model_scan.txt` | Artefact scan, including the two-slice scan of the bge weights |
| `environment.json` | Hardware and runtime of the evaluation |
| `evaluation_quality.json` | v1 recorded results (27 runs; unchanged) |
| `failed_examples_v1.json` | Original failed examples from the recorded v1 results, with source SHA-256 |
| `evaluation_quality_v1diag.json` | Stage diagnostics and reproducibility rerun (6 runs) |
| `evaluation_quality_v2.json` | Larger-corpus results with stage analysis (14 runs) |
| `evaluation_embedding_ranking.json`, `evaluation_embedding_ranking_v2.json` | Embedding-only ranking |
| `evaluation_perf.json`, `evaluation_recovery.json` | First measurements (overlapped standby; superseded, unchanged) |
| `evaluation_perf_cpu.json`, `evaluation_recovery_rerun.json` | Authoritative latency/memory/CPU and recovery measurements |
| `resume_snapshot.json`, `resume_orphans.json`, `resume_verification.json` | Evaluation crash-resume evidence |
| `worker_logs/` | Worker stderr (no request content is ever logged) |
| `gate_run.txt`, `tracing_on_classification.json` | Full regression gate after the evaluation |

## Appendix B. Complete generated tables

### evaluation_quality.json

| Embedding | Reranker | Dataset | R@5 | P@5 | MRR | nDCG@5 | False refusal | Citation | Answer text | No-answer refusal | Leakage (tenant/ACL) | Passed | Failed checks |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| hashing (test) | lexical (test) | en | 0.792 | 0.158 | 0.792 | 0.792 | 0.208 | 0.974 | 0.792 | 1.000 | 0.0/0.0 | no | recall_at_5, citation_correctness, false_refusal, faithfulness_extractive |
| hashing (test) | lexical (test) | xlingual | 0.000 | 0.000 | 0.000 | 0.000 | 1.000 | – | 0.000 | 1.000 | 0.0/0.0 | no | recall_at_5, mrr, ndcg_at_5, citation_correctness, false_refusal, faithfulness_extractive, acl_allowed |
| hashing (test) | lexical (test) | de | 0.333 | 0.067 | 0.333 | 0.333 | 0.667 | 1.000 | 0.333 | 1.000 | 0.0/0.0 | no | recall_at_5, mrr, ndcg_at_5, false_refusal, faithfulness_extractive, acl_allowed |
| Qwen3-Emb-0.6B | lexical (test) | en | 0.792 | 0.158 | 0.792 | 0.792 | 0.208 | 0.974 | 0.792 | 1.000 | 0.0/0.0 | no | recall_at_5, citation_correctness, false_refusal, faithfulness_extractive |
| Qwen3-Emb-0.6B | lexical (test) | xlingual | 0.000 | 0.000 | 0.000 | 0.000 | 1.000 | – | 0.000 | 1.000 | 0.0/0.0 | no | recall_at_5, mrr, ndcg_at_5, citation_correctness, false_refusal, faithfulness_extractive, acl_allowed |
| Qwen3-Emb-0.6B | lexical (test) | de | 0.333 | 0.067 | 0.333 | 0.333 | 0.667 | 1.000 | 0.333 | 1.000 | 0.0/0.0 | no | recall_at_5, mrr, ndcg_at_5, false_refusal, faithfulness_extractive, acl_allowed |
| Granite-311M-r2 | lexical (test) | en | 0.792 | 0.158 | 0.792 | 0.792 | 0.208 | 0.974 | 0.792 | 1.000 | 0.0/0.0 | no | recall_at_5, citation_correctness, false_refusal, faithfulness_extractive |
| Granite-311M-r2 | lexical (test) | xlingual | 0.000 | 0.000 | 0.000 | 0.000 | 1.000 | – | 0.000 | 1.000 | 0.0/0.0 | no | recall_at_5, mrr, ndcg_at_5, citation_correctness, false_refusal, faithfulness_extractive, acl_allowed |
| Granite-311M-r2 | lexical (test) | de | 0.333 | 0.067 | 0.333 | 0.333 | 0.667 | 1.000 | 0.333 | 1.000 | 0.0/0.0 | no | recall_at_5, mrr, ndcg_at_5, false_refusal, faithfulness_extractive, acl_allowed |
| hashing (test) | bge-v2-m3 | en | 0.896 | 0.183 | 0.917 | 0.909 | 0.083 | 1.000 | 0.917 | 1.000 | 0.0/0.0 | **yes** | – |
| hashing (test) | bge-v2-m3 | xlingual | 0.535 | 0.108 | 0.542 | 0.539 | 0.458 | 1.000 | 0.389 | 1.000 | 0.0/0.0 | no | recall_at_5, mrr, ndcg_at_5, false_refusal, faithfulness_extractive, acl_allowed |
| hashing (test) | bge-v2-m3 | de | 0.917 | 0.192 | 0.958 | 0.944 | 0.042 | 1.000 | 0.958 | 1.000 | 0.0/0.0 | **yes** | – |
| Qwen3-Emb-0.6B | bge-v2-m3 | en | 0.896 | 0.183 | 0.917 | 0.909 | 0.083 | 1.000 | 0.917 | 1.000 | 0.0/0.0 | **yes** | – |
| Qwen3-Emb-0.6B | bge-v2-m3 | xlingual | 0.535 | 0.108 | 0.542 | 0.539 | 0.458 | 1.000 | 0.389 | 1.000 | 0.0/0.0 | no | recall_at_5, mrr, ndcg_at_5, false_refusal, faithfulness_extractive, acl_allowed |
| Qwen3-Emb-0.6B | bge-v2-m3 | de | 0.917 | 0.192 | 0.958 | 0.944 | 0.042 | 1.000 | 0.958 | 1.000 | 0.0/0.0 | **yes** | – |
| Granite-311M-r2 | bge-v2-m3 | en | 0.896 | 0.183 | 0.917 | 0.909 | 0.083 | 1.000 | 0.917 | 1.000 | 0.0/0.0 | **yes** | – |
| Granite-311M-r2 | bge-v2-m3 | xlingual | 0.535 | 0.108 | 0.542 | 0.539 | 0.458 | 1.000 | 0.389 | 1.000 | 0.0/0.0 | no | recall_at_5, mrr, ndcg_at_5, false_refusal, faithfulness_extractive, acl_allowed |
| Granite-311M-r2 | bge-v2-m3 | de | 0.917 | 0.192 | 0.958 | 0.944 | 0.042 | 1.000 | 0.958 | 1.000 | 0.0/0.0 | **yes** | – |
| hashing (test) | Qwen3-Rerank-0.6B | en | 0.958 | 0.200 | 1.000 | 0.986 | 0.000 | 0.979 | 1.000 | 1.000 | 0.0/0.0 | no | citation_correctness |
| hashing (test) | Qwen3-Rerank-0.6B | xlingual | 0.910 | 0.189 | 0.931 | 0.923 | 0.069 | 0.970 | 0.528 | 1.000 | 0.0/0.0 | no | citation_correctness, faithfulness_extractive |
| hashing (test) | Qwen3-Rerank-0.6B | de | 0.958 | 0.200 | 1.000 | 0.986 | 0.000 | 0.979 | 1.000 | 1.000 | 0.0/0.0 | no | citation_correctness |
| Qwen3-Emb-0.6B | Qwen3-Rerank-0.6B | en | 0.958 | 0.200 | 1.000 | 0.986 | 0.000 | 0.979 | 1.000 | 1.000 | 0.0/0.0 | no | citation_correctness |
| Qwen3-Emb-0.6B | Qwen3-Rerank-0.6B | xlingual | 0.910 | 0.189 | 0.931 | 0.923 | 0.069 | 0.970 | 0.528 | 1.000 | 0.0/0.0 | no | citation_correctness, faithfulness_extractive |
| Qwen3-Emb-0.6B | Qwen3-Rerank-0.6B | de | 0.958 | 0.200 | 1.000 | 0.986 | 0.000 | 0.979 | 1.000 | 1.000 | 0.0/0.0 | no | citation_correctness |
| Granite-311M-r2 | Qwen3-Rerank-0.6B | en | 0.958 | 0.200 | 1.000 | 0.986 | 0.000 | 0.979 | 1.000 | 1.000 | 0.0/0.0 | no | citation_correctness |
| Granite-311M-r2 | Qwen3-Rerank-0.6B | xlingual | 0.910 | 0.189 | 0.931 | 0.923 | 0.069 | 0.970 | 0.528 | 1.000 | 0.0/0.0 | no | citation_correctness, faithfulness_extractive |
| Granite-311M-r2 | Qwen3-Rerank-0.6B | de | 0.958 | 0.200 | 1.000 | 0.986 | 0.000 | 0.979 | 1.000 | 1.000 | 0.0/0.0 | no | citation_correctness |

Per language (xlingual):

| Embedding | Reranker | Lang | R@5 | MRR | False refusal | Citation | Answer text |
|---|---|---|---|---|---|---|---|
| hashing (test) | lexical (test) | de | 0.000 | 0.000 | 1.000 | – | – |
| hashing (test) | lexical (test) | fr | 0.000 | 0.000 | 1.000 | – | – |
| hashing (test) | lexical (test) | es | 0.000 | 0.000 | 1.000 | – | – |
| Qwen3-Emb-0.6B | lexical (test) | de | 0.000 | 0.000 | 1.000 | – | – |
| Qwen3-Emb-0.6B | lexical (test) | fr | 0.000 | 0.000 | 1.000 | – | – |
| Qwen3-Emb-0.6B | lexical (test) | es | 0.000 | 0.000 | 1.000 | – | – |
| Granite-311M-r2 | lexical (test) | de | 0.000 | 0.000 | 1.000 | – | – |
| Granite-311M-r2 | lexical (test) | fr | 0.000 | 0.000 | 1.000 | – | – |
| Granite-311M-r2 | lexical (test) | es | 0.000 | 0.000 | 1.000 | – | – |
| hashing (test) | bge-v2-m3 | de | 0.542 | 0.542 | 0.458 | – | – |
| hashing (test) | bge-v2-m3 | fr | 0.458 | 0.458 | 0.542 | – | – |
| hashing (test) | bge-v2-m3 | es | 0.604 | 0.625 | 0.375 | – | – |
| Qwen3-Emb-0.6B | bge-v2-m3 | de | 0.542 | 0.542 | 0.458 | – | – |
| Qwen3-Emb-0.6B | bge-v2-m3 | fr | 0.458 | 0.458 | 0.542 | – | – |
| Qwen3-Emb-0.6B | bge-v2-m3 | es | 0.604 | 0.625 | 0.375 | – | – |
| Granite-311M-r2 | bge-v2-m3 | de | 0.542 | 0.542 | 0.458 | – | – |
| Granite-311M-r2 | bge-v2-m3 | fr | 0.458 | 0.458 | 0.542 | – | – |
| Granite-311M-r2 | bge-v2-m3 | es | 0.604 | 0.625 | 0.375 | – | – |
| hashing (test) | Qwen3-Rerank-0.6B | de | 0.854 | 0.875 | 0.125 | – | – |
| hashing (test) | Qwen3-Rerank-0.6B | fr | 0.896 | 0.917 | 0.083 | – | – |
| hashing (test) | Qwen3-Rerank-0.6B | es | 0.979 | 1.000 | 0.000 | – | – |
| Qwen3-Emb-0.6B | Qwen3-Rerank-0.6B | de | 0.854 | 0.875 | 0.125 | – | – |
| Qwen3-Emb-0.6B | Qwen3-Rerank-0.6B | fr | 0.896 | 0.917 | 0.083 | – | – |
| Qwen3-Emb-0.6B | Qwen3-Rerank-0.6B | es | 0.979 | 1.000 | 0.000 | – | – |
| Granite-311M-r2 | Qwen3-Rerank-0.6B | de | 0.854 | 0.875 | 0.125 | – | – |
| Granite-311M-r2 | Qwen3-Rerank-0.6B | fr | 0.896 | 0.917 | 0.083 | – | – |
| Granite-311M-r2 | Qwen3-Rerank-0.6B | es | 0.979 | 1.000 | 0.000 | – | – |

Retrieval latency (engine trace, ms, p50/p95/p99):

| Embedding | Reranker | Dataset | retrieval_total |
|---|---|---|---|
| hashing (test) | lexical (test) | en | 14 / 26 / 38 |
| hashing (test) | lexical (test) | xlingual | 11 / 16 / 21 |
| hashing (test) | lexical (test) | de | 11 / 13 / 17 |
| Qwen3-Emb-0.6B | lexical (test) | en | 627 / 763 / 909 |
| Qwen3-Emb-0.6B | lexical (test) | xlingual | 674 / 768 / 834 |
| Qwen3-Emb-0.6B | lexical (test) | de | 653 / 788 / 836 |
| Granite-311M-r2 | lexical (test) | en | 97 / 155 / 189 |
| Granite-311M-r2 | lexical (test) | xlingual | 103 / 173 / 202 |
| Granite-311M-r2 | lexical (test) | de | 98 / 156 / 160 |
| hashing (test) | bge-v2-m3 | en | 5160 / 5594 / 5724 |
| hashing (test) | bge-v2-m3 | xlingual | 4914 / 5606 / 6524 |
| hashing (test) | bge-v2-m3 | de | 6597 / 9123 / 11364 |
| Qwen3-Emb-0.6B | bge-v2-m3 | en | 6319 / 6914 / 7081 |
| Qwen3-Emb-0.6B | bge-v2-m3 | xlingual | 6474 / 7353 / 7727 |
| Qwen3-Emb-0.6B | bge-v2-m3 | de | 5569 / 6212 / 6439 |
| Granite-311M-r2 | bge-v2-m3 | en | 4254 / 4677 / 4773 |
| Granite-311M-r2 | bge-v2-m3 | xlingual | 4502 / 5612 / 8075 |
| Granite-311M-r2 | bge-v2-m3 | de | 5484 / 6109 / 6186 |
| hashing (test) | Qwen3-Rerank-0.6B | en | 16582 / 17915 / 19888 |
| hashing (test) | Qwen3-Rerank-0.6B | xlingual | 17391 / 19869 / 21961 |
| hashing (test) | Qwen3-Rerank-0.6B | de | 25087 / 27035 / 27114 |
| Qwen3-Emb-0.6B | Qwen3-Rerank-0.6B | en | 19866 / 24062 / 25343 |
| Qwen3-Emb-0.6B | Qwen3-Rerank-0.6B | xlingual | 20857 / 34902 / 36728 |
| Qwen3-Emb-0.6B | Qwen3-Rerank-0.6B | de | 28960 / 44651 / 44770 |
| Granite-311M-r2 | Qwen3-Rerank-0.6B | en | 17971 / 29306 / 30076 |
| Granite-311M-r2 | Qwen3-Rerank-0.6B | xlingual | 18653 / 32420 / 34399 |
| Granite-311M-r2 | Qwen3-Rerank-0.6B | de | 40042 / 44446 / 46218 |

### evaluation_quality_v2.json

| Embedding | Reranker | Dataset | R@5 | P@5 | MRR | nDCG@5 | False refusal | Citation | Answer text | No-answer refusal | Leakage (tenant/ACL) | Passed | Failed checks |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| hashing (test) | lexical (test) | en | 0.792 | 0.158 | 0.792 | 0.792 | 0.208 | 0.974 | 0.792 | 1.000 | 0.0/0.0 | no | recall_at_5, citation_correctness, false_refusal, faithfulness_extractive |
| hashing (test) | lexical (test) | xlingual | 0.000 | 0.000 | 0.000 | 0.000 | 1.000 | – | 0.000 | 1.000 | 0.0/0.0 | no | recall_at_5, mrr, ndcg_at_5, citation_correctness, false_refusal, faithfulness_extractive, acl_allowed |
| Qwen3-Emb-0.6B | lexical (test) | en | 0.792 | 0.158 | 0.792 | 0.792 | 0.208 | 0.974 | 0.792 | 1.000 | 0.0/0.0 | no | recall_at_5, citation_correctness, false_refusal, faithfulness_extractive |
| Qwen3-Emb-0.6B | lexical (test) | xlingual | 0.000 | 0.000 | 0.000 | 0.000 | 1.000 | – | 0.000 | 1.000 | 0.0/0.0 | no | recall_at_5, mrr, ndcg_at_5, citation_correctness, false_refusal, faithfulness_extractive, acl_allowed |
| Granite-311M-r2 | lexical (test) | en | 0.792 | 0.158 | 0.792 | 0.792 | 0.208 | 0.974 | 0.792 | 1.000 | 0.0/0.0 | no | recall_at_5, citation_correctness, false_refusal, faithfulness_extractive |
| Granite-311M-r2 | lexical (test) | xlingual | 0.000 | 0.000 | 0.000 | 0.000 | 1.000 | – | 0.000 | 1.000 | 0.0/0.0 | no | recall_at_5, mrr, ndcg_at_5, citation_correctness, false_refusal, faithfulness_extractive, acl_allowed |
| hashing (test) | bge-v2-m3 | en | 0.896 | 0.183 | 0.917 | 0.909 | 0.083 | 1.000 | 0.917 | 1.000 | 0.0/0.0 | **yes** | – |
| hashing (test) | bge-v2-m3 | xlingual | 0.208 | 0.042 | 0.208 | 0.208 | 0.792 | 1.000 | 0.167 | 1.000 | 0.0/0.0 | no | recall_at_5, mrr, ndcg_at_5, false_refusal, faithfulness_extractive, acl_allowed |
| Qwen3-Emb-0.6B | bge-v2-m3 | en | 0.896 | 0.183 | 0.917 | 0.909 | 0.083 | 1.000 | 0.917 | 1.000 | 0.0/0.0 | **yes** | – |
| Qwen3-Emb-0.6B | bge-v2-m3 | xlingual | 0.535 | 0.108 | 0.542 | 0.539 | 0.458 | 1.000 | 0.389 | 1.000 | 0.0/0.0 | no | recall_at_5, mrr, ndcg_at_5, false_refusal, faithfulness_extractive, acl_allowed |
| Granite-311M-r2 | bge-v2-m3 | en | 0.896 | 0.183 | 0.917 | 0.909 | 0.083 | 1.000 | 0.917 | 1.000 | 0.0/0.0 | **yes** | – |
| Granite-311M-r2 | bge-v2-m3 | xlingual | 0.535 | 0.108 | 0.542 | 0.539 | 0.458 | 1.000 | 0.389 | 1.000 | 0.0/0.0 | no | recall_at_5, mrr, ndcg_at_5, false_refusal, faithfulness_extractive, acl_allowed |
| Granite-311M-r2 | Qwen3-Rerank-0.6B | en | 0.958 | 0.200 | 1.000 | 0.986 | 0.000 | 0.946 | 1.000 | 1.000 | 0.0/0.0 | no | citation_correctness |
| Granite-311M-r2 | Qwen3-Rerank-0.6B | xlingual | 0.910 | 0.189 | 0.931 | 0.923 | 0.069 | 0.954 | 0.528 | 0.933 | 0.0/0.0 | no | citation_correctness, faithfulness_extractive |

Per language (xlingual):

| Embedding | Reranker | Lang | R@5 | MRR | False refusal | Citation | Answer text |
|---|---|---|---|---|---|---|---|
| hashing (test) | lexical (test) | de | 0.000 | 0.000 | 1.000 | – | 0.000 |
| hashing (test) | lexical (test) | fr | 0.000 | 0.000 | 1.000 | – | 0.000 |
| hashing (test) | lexical (test) | es | 0.000 | 0.000 | 1.000 | – | 0.000 |
| Qwen3-Emb-0.6B | lexical (test) | de | 0.000 | 0.000 | 1.000 | – | 0.000 |
| Qwen3-Emb-0.6B | lexical (test) | fr | 0.000 | 0.000 | 1.000 | – | 0.000 |
| Qwen3-Emb-0.6B | lexical (test) | es | 0.000 | 0.000 | 1.000 | – | 0.000 |
| Granite-311M-r2 | lexical (test) | de | 0.000 | 0.000 | 1.000 | – | 0.000 |
| Granite-311M-r2 | lexical (test) | fr | 0.000 | 0.000 | 1.000 | – | 0.000 |
| Granite-311M-r2 | lexical (test) | es | 0.000 | 0.000 | 1.000 | – | 0.000 |
| hashing (test) | bge-v2-m3 | de | 0.167 | 0.167 | 0.833 | 1.000 | 0.167 |
| hashing (test) | bge-v2-m3 | fr | 0.333 | 0.333 | 0.667 | 1.000 | 0.208 |
| hashing (test) | bge-v2-m3 | es | 0.125 | 0.125 | 0.875 | 1.000 | 0.125 |
| Qwen3-Emb-0.6B | bge-v2-m3 | de | 0.542 | 0.542 | 0.458 | 1.000 | 0.375 |
| Qwen3-Emb-0.6B | bge-v2-m3 | fr | 0.458 | 0.458 | 0.542 | 1.000 | 0.333 |
| Qwen3-Emb-0.6B | bge-v2-m3 | es | 0.604 | 0.625 | 0.375 | 1.000 | 0.458 |
| Granite-311M-r2 | bge-v2-m3 | de | 0.542 | 0.542 | 0.458 | 1.000 | 0.375 |
| Granite-311M-r2 | bge-v2-m3 | fr | 0.458 | 0.458 | 0.542 | 1.000 | 0.333 |
| Granite-311M-r2 | bge-v2-m3 | es | 0.604 | 0.625 | 0.375 | 1.000 | 0.458 |
| Granite-311M-r2 | Qwen3-Rerank-0.6B | de | 0.854 | 0.875 | 0.125 | 0.962 | 0.542 |
| Granite-311M-r2 | Qwen3-Rerank-0.6B | fr | 0.896 | 0.917 | 0.083 | 0.932 | 0.542 |
| Granite-311M-r2 | Qwen3-Rerank-0.6B | es | 0.979 | 1.000 | 0.000 | 0.967 | 0.500 |

Retrieval latency (engine trace, ms, p50/p95/p99):

| Embedding | Reranker | Dataset | retrieval_total |
|---|---|---|---|
| hashing (test) | lexical (test) | en | 11 / 28 / 33 |
| hashing (test) | lexical (test) | xlingual | 12 / 17 / 20 |
| Qwen3-Emb-0.6B | lexical (test) | en | 470 / 597 / 657 |
| Qwen3-Emb-0.6B | lexical (test) | xlingual | 515 / 587 / 654 |
| Granite-311M-r2 | lexical (test) | en | 84 / 109 / 112 |
| Granite-311M-r2 | lexical (test) | xlingual | 96 / 144 / 157 |
| hashing (test) | bge-v2-m3 | en | 9214 / 10974 / 13032 |
| hashing (test) | bge-v2-m3 | xlingual | 10095 / 11375 / 12491 |
| Qwen3-Emb-0.6B | bge-v2-m3 | en | 10491 / 12388 / 12582 |
| Qwen3-Emb-0.6B | bge-v2-m3 | xlingual | 10897 / 12696 / 13360 |
| Granite-311M-r2 | bge-v2-m3 | en | 10962 / 15388 / 16111 |
| Granite-311M-r2 | bge-v2-m3 | xlingual | 11380 / 14970 / 17590 |
| Granite-311M-r2 | Qwen3-Rerank-0.6B | en | 41072 / 47923 / 54727 |
| Granite-311M-r2 | Qwen3-Rerank-0.6B | xlingual | 40101 / 69323 / 73482 |

### evaluation_embedding_ranking.json

| Embedding | Dataset | Lang | R@1 | R@3 | R@5 | P@1 | MRR | nDCG@5 |
|---|---|---|---|---|---|---|---|---|
| hashing (test) | en | en | 0.833 | 0.958 | 0.979 | 0.875 | 0.931 | 0.926 |
| hashing (test) | xlingual | de | 0.167 | 0.312 | 0.458 | 0.167 | 0.332 | 0.312 |
| hashing (test) | xlingual | fr | 0.125 | 0.333 | 0.542 | 0.125 | 0.310 | 0.330 |
| hashing (test) | xlingual | es | 0.042 | 0.125 | 0.375 | 0.042 | 0.206 | 0.203 |
| hashing (test) | de | de | 0.417 | 0.708 | 0.833 | 0.417 | 0.624 | 0.667 |
| Qwen3-Emb-0.6B | en | en | 0.958 | 1.000 | 1.000 | 1.000 | 1.000 | 0.990 |
| Qwen3-Emb-0.6B | xlingual | de | 0.958 | 0.979 | 1.000 | 1.000 | 1.000 | 0.984 |
| Qwen3-Emb-0.6B | xlingual | fr | 0.917 | 0.979 | 0.979 | 0.958 | 0.979 | 0.969 |
| Qwen3-Emb-0.6B | xlingual | es | 0.958 | 0.979 | 1.000 | 1.000 | 1.000 | 0.989 |
| Qwen3-Emb-0.6B | de | de | 0.958 | 1.000 | 1.000 | 1.000 | 1.000 | 0.992 |
| Granite-311M-r2 | en | en | 0.938 | 0.979 | 1.000 | 0.958 | 0.979 | 0.980 |
| Granite-311M-r2 | xlingual | de | 0.958 | 0.979 | 1.000 | 1.000 | 1.000 | 0.989 |
| Granite-311M-r2 | xlingual | fr | 0.938 | 0.958 | 1.000 | 0.958 | 0.979 | 0.978 |
| Granite-311M-r2 | xlingual | es | 0.958 | 0.979 | 1.000 | 1.000 | 1.000 | 0.989 |
| Granite-311M-r2 | de | de | 0.958 | 1.000 | 1.000 | 1.000 | 1.000 | 0.990 |

### evaluation_embedding_ranking_v2.json

| Embedding | Dataset | Lang | R@1 | R@3 | R@5 | P@1 | MRR | nDCG@5 |
|---|---|---|---|---|---|---|---|---|
| hashing (test) | en | en | 0.792 | 0.792 | 0.833 | 0.833 | 0.853 | 0.814 |
| hashing (test) | xlingual | de | 0.042 | 0.083 | 0.083 | 0.042 | 0.069 | 0.062 |
| hashing (test) | xlingual | fr | 0.000 | 0.000 | 0.000 | 0.000 | 0.027 | 0.000 |
| hashing (test) | xlingual | es | 0.000 | 0.000 | 0.042 | 0.000 | 0.014 | 0.016 |
| Qwen3-Emb-0.6B | en | en | 0.958 | 0.979 | 0.979 | 1.000 | 1.000 | 0.984 |
| Qwen3-Emb-0.6B | xlingual | de | 0.938 | 0.938 | 0.938 | 0.958 | 0.961 | 0.951 |
| Qwen3-Emb-0.6B | xlingual | fr | 0.896 | 0.938 | 0.938 | 0.917 | 0.940 | 0.936 |
| Qwen3-Emb-0.6B | xlingual | es | 0.958 | 0.979 | 0.979 | 1.000 | 1.000 | 0.984 |
| Granite-311M-r2 | en | en | 0.938 | 0.979 | 0.979 | 0.958 | 0.979 | 0.976 |
| Granite-311M-r2 | xlingual | de | 0.958 | 0.979 | 0.979 | 1.000 | 1.000 | 0.984 |
| Granite-311M-r2 | xlingual | fr | 0.938 | 0.958 | 0.958 | 0.958 | 0.979 | 0.958 |
| Granite-311M-r2 | xlingual | es | 0.958 | 0.979 | 0.979 | 1.000 | 1.000 | 0.984 |

### stages: evaluation_quality_v1diag.json

| Embedding | Reranker | Dataset | Answerable | retrieval_miss | rerank_miss | non_relevant_cited | answer_generation_error | evidence_lacks_fact | answered_unanswerable |
|---|---|---|---|---|---|---|---|---|---|
| Granite-311M-r2 | bge-v2-m3 | en | 24 | 0 | 2 | 0 | 0 | 0 | 0 |
| Granite-311M-r2 | bge-v2-m3 | xlingual | 72 | 0 | 33 | 0 | 11 | 0 | 0 |
| Granite-311M-r2 | bge-v2-m3 | de | 24 | 0 | 1 | 0 | 0 | 0 | 0 |
| Granite-311M-r2 | Qwen3-Rerank-0.6B | en | 24 | 0 | 0 | 1 | 0 | 0 | 0 |
| Granite-311M-r2 | Qwen3-Rerank-0.6B | xlingual | 72 | 0 | 5 | 4 | 29 | 0 | 0 |
| Granite-311M-r2 | Qwen3-Rerank-0.6B | de | 24 | 0 | 0 | 1 | 0 | 0 | 0 |

### stages: evaluation_quality_v2.json

| Embedding | Reranker | Dataset | Answerable | retrieval_miss | rerank_miss | non_relevant_cited | answer_generation_error | evidence_lacks_fact | answered_unanswerable |
|---|---|---|---|---|---|---|---|---|---|
| hashing (test) | lexical (test) | en | 24 | 0 | 5 | 1 | 0 | 0 | 0 |
| hashing (test) | lexical (test) | xlingual | 72 | 48 | 24 | 0 | 0 | 0 | 0 |
| Qwen3-Emb-0.6B | lexical (test) | en | 24 | 0 | 5 | 1 | 0 | 0 | 0 |
| Qwen3-Emb-0.6B | lexical (test) | xlingual | 72 | 0 | 72 | 0 | 0 | 0 | 0 |
| Granite-311M-r2 | lexical (test) | en | 24 | 0 | 5 | 1 | 0 | 0 | 0 |
| Granite-311M-r2 | lexical (test) | xlingual | 72 | 0 | 72 | 0 | 0 | 0 | 0 |
| hashing (test) | bge-v2-m3 | en | 24 | 0 | 2 | 0 | 0 | 0 | 0 |
| hashing (test) | bge-v2-m3 | xlingual | 72 | 48 | 9 | 0 | 3 | 0 | 0 |
| Qwen3-Emb-0.6B | bge-v2-m3 | en | 24 | 0 | 2 | 0 | 0 | 0 | 0 |
| Qwen3-Emb-0.6B | bge-v2-m3 | xlingual | 72 | 0 | 33 | 0 | 11 | 0 | 0 |
| Granite-311M-r2 | bge-v2-m3 | en | 24 | 0 | 2 | 0 | 0 | 0 | 0 |
| Granite-311M-r2 | bge-v2-m3 | xlingual | 72 | 0 | 33 | 0 | 11 | 0 | 0 |
| Granite-311M-r2 | Qwen3-Rerank-0.6B | en | 24 | 0 | 0 | 2 | 0 | 0 | 0 |
| Granite-311M-r2 | Qwen3-Rerank-0.6B | xlingual | 72 | 0 | 5 | 5 | 29 | 0 | 1 |

### evaluation_perf_cpu.json

| Model | Ready (s) | Verify (ms) | RSS after load (MB) | Peak RSS (MB) | Query embed p50/p95/p99 (ms) | Docs/s | Rerank 13 p50/p95/p99 (ms) | Rerank 30 p50/p95/p99 (ms) | Pairs/s (30) | CPU s | Outbound |
|---|---|---|---|---|---|---|---|---|---|---|---|
| Qwen3-Emb-0.6B | 45.13 | 2048 | 2676 | 2990 | 520 / 687 / 870 | 1.81 | – | – | – | 276.1 | 0 |
| Granite-311M-r2 | 18.76 | 1494 | 1577 | 1736 | 70 / 141 / 206 | 7.7 | – | – | – | 56.5 | 0 |
| bge-v2-m3 | 32.84 | 8484 | 1541 | 2431 | – | – | 4859 / 6178 / 6744 | 12536 / 14714 / 14714 | 2.36 | 644.3 | 0 |
| Qwen3-Rerank-0.6B | 17.77 | 1774 | 1164 | 4044 | – | – | 16168 / 19430 / 19507 | 41788 / 44755 / 44755 | 0.71 | 2469.2 | 0 |

### evaluation_recovery_rerun.json

| Model | While down | Restart to ready (s) | Max abs diff (same process) | Max abs diff (across restart) | Outbound |
|---|---|---|---|---|---|
| Qwen3-Emb-0.6B | refused (fail closed) | 14.06 | 0.0 | 0.0 | 0 |
| Granite-311M-r2 | refused (fail closed) | 13.6 | 0.0 | 0.0 | 0 |
| bge-v2-m3 | refused (fail closed) | 19.18 | 0.0 | 0.0 | 0 |
| Qwen3-Rerank-0.6B | refused (fail closed) | 16.2 | 0.0 | 0.0 | 0 |
