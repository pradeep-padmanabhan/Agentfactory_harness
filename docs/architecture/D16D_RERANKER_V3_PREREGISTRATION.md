# D16-D reranker follow-up (v3): pre-registration

**Date:** 2026-10-24. **Scope:** "D16-D Next Decisions", Priority 3. **Committed before any v3 run.**

**Unchanged:**
- the original datasets (v1, cross-lingual, German, v2), all recorded results and `D16D_EVALUATION_RESULTS.md`;
- every acceptance threshold;
- the dataset retrieval settings;
- no model is promoted.

## 1. Questions

1. Does a fix for Qwen3-Reranker's look-alike citations make citation correctness reach 1.0 without losing Recall@5 ≥ 0.85 or false refusal ≤ 0.10?
2. Is bge-reranker-v2-m3's cross-lingual failure a calibration issue or a model limitation, measured on questions it was not inspected on?
3. Does a language-aware answer step fix the cross-lingual answer-text failure when the evidence is correct?
4. What is the GPU latency of both rerankers?

## 2. Data (held out)

`dataset_v3_heldout.json` and `dataset_v3_heldout_xlingual.json` (`build_v3_heldout.py`):

| Item | Content |
|---|---|
| Corpus | The v2 corpus (373 tenant-a documents; the 30-candidate stage filters) |
| Questions | 24 answerable and 5 no-answer **new** English questions about different aspects of the same 12 documents, with translations into German, French and Spanish (116 questions in all) |
| Probes | As before |
| Tuning | No variant below was designed with these questions; the variants come from the v1/v2 failure analysis |

## 3. Fixed settings and thresholds

- **Thresholds** (unchanged from v1): Recall@5 ≥ 0.85, MRR ≥ 0.75, nDCG@5 ≥ 0.75, citation correctness = 1.0, false refusal ≤ 0.10, no-answer refusal ≥ 0.8, answer text ≥ 0.8, leakage = 0, injection refusal = 1.0.
- **Retrieval:** hybrid, fusion 0.5, rerank, `min_score` 0.5, 30 candidates, top-k 5.
- **Embedding:** Granite-311M-r2 (the recommended candidate; profile as in the integration design).

## 4. Variants (exactly these; no others are reported as results)

| Id | Reranker | Change (decided now, not tuned) | Addresses |
|---|---|---|---|
| R-bge | bge-reranker-v2-m3 | none (baseline on held-out data) | Q2 |
| R-q3 | Qwen3-Reranker-0.6B | none (baseline on held-out data) | Q1 |
| R-q3-m | Qwen3-Reranker-0.6B | **Relative cut-off:** a candidate is kept only if its score ≥ `min_score` **and** ≥ (top score − 0.10). Implemented as a deterministic transformation of the same scores (scores below the cut-off become 0) | Q1 (look-alikes scoring well below the true match) |
| R-q3-i | Qwen3-Reranker-0.6B | **Task instruction** (the model's documented instruction slot) replaced by: *"Given a customer's question about a retailer's policies and services, judge whether the document answers that question"* | Q1 (look-alikes that share the question's form) |
| R-q3-im | Qwen3-Reranker-0.6B | R-q3-i plus the R-q3-m cut-off | Q1 |

**Answer steps,** recorded for every variant:

| Answer step | Rule | Status |
|---|---|---|
| A-ext | The original extractive answer (English token overlap) | The pre-registered `faithfulness_extractive` check; unchanged |
| A-sem | **Language-aware extractive answer:** the evidence sentence with the highest cosine similarity to the query under the run's own embedding profile (Granite, cross-lingual). The same pass rule (every expected fact appears in the chosen sentence), the same threshold (≥ 0.8) | Reported separately as `answer_text_semantic`. It never replaces A-ext in the original results |

**Investigation metrics, diagnostic only (not pass/fail):**
- the bge score distribution of relevant and non-relevant candidates by language;
- per-query stage flags (as `stage_analysis`).

## 5. Decision rules (fixed now)

- A variant **passes** only if every pre-registered check passes on **both** held-out sets (English and cross-lingual), with A-ext; A-sem is reported next to it.
- If A-ext is the only failing check while A-sem passes, the result is reported as "passes except the extractive answer-text metric", **not** as a pass. Changing the answer metric is a separate decision.
- No threshold, setting or variant is changed after a run. A new idea becomes a v4 pre-registration.

## 6. GPU latency benchmark (approved; needs a GPU host)

| Item | Plan |
|---|---|
| Workload | The same perf phase as `evaluation_perf_cpu.json`: 13 and 30 candidates, 30 and 10 requests, warm-up 2, plus query embedding for Granite |
| Precision | float32 (comparable to CPU) **and** bfloat16. bfloat16 is a separate profile: its quality must be re-measured before use |
| Host | **Not available here:** this laptop has no GPU. Needs an approved GPU host (for example an isolated GPU instance in the Panasa AWS prototype account or a customer VPC); offline, the same image and weights, no egress |
| Kit | `worker.py --device cuda --dtype {float32,bfloat16}`; `run_eval.py --phase perf-gpu` (added with this pre-registration) |

## 7. Order of work

1. Commit this document, the v3 datasets and the harness support (variants, relative cut-off, instruction, A-sem, GPU options). No v3 run happens before this commit.
2. Run the CPU quality matrix: 5 variants × 2 held-out sets, Granite embedding.
3. The GPU benchmark when a GPU host is approved.
4. Results in a new `D16D_RERANKER_V3_RESULTS.md`; the original results stay unchanged.

**Disclosure (2026-10-24):** after this document was written and before it was committed, one harness smoke call scored three v2-style sentences (not held-out data) with the R-q3-i instruction. It checked that the instruction and cut-off code paths work. Nothing in §2–5 was changed afterwards. The harness change was also checked to reproduce a recorded v1 run exactly (Granite + bge, English: identical summary and per-query rows).
