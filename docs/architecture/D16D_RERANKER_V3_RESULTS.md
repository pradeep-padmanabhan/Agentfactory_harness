# D16-D reranker follow-up (v3): results

**Date:** 2026-10-25. **Pre-registration:** `D16D_RERANKER_V3_PREREGISTRATION.md` (commit `cc1655c`, made before any v3 run).

**Evidence:** `evidence/d16d/evaluation_quality_v3.json` (10 runs) and the worker logs.

**Unchanged:** every threshold, every retrieval setting, the original datasets and all earlier results. No model is promoted.

**Run conditions:** Granite-311M-r2 embedding; held-out questions over the 373-document corpus; CPU (4 threads); keep-awake on. One momentary standby event (21:14:16, entered and left in the same second) caused no timeout or rerun.

## 1. Answer

| Question (pre-registration §1) | Answer |
|---|---|
| Q1. Does a fix make Qwen3's citation correctness 1.0 without breaking recall or refusals? | **Partly.** The relative cut-off gives 1.0 in **English** but 0.976 cross-lingual. The task instruction gives **1.0 on both sets** but raises cross-lingual false refusal to **13.9 %** (limit 10 %). No variant does both |
| Q2. Is bge's cross-lingual failure calibration or the model? | **The model.** On held-out questions bge gives relevant documents median scores of 0.05–0.19 when it refuses, and even a 0.1 cut-off would not reach the thresholds (diagnostic). bge also **fails English** here (Recall@5 0.792, false refusal 20.8 %) |
| Q3. Does a language-aware answer step fix answer grounding? | **Yes, as a measurement.** A-sem gives 0.833–0.917 for every Qwen3 variant on both sets (threshold 0.8), against 0.333–0.750 for the original extractive metric. The extractive metric also fails in **English** (0.708–0.750), so it is not a valid gate for this pipeline |
| Q4. GPU latency | **Not run:** no GPU host is available or approved (the kit is ready) |

**Result under the pre-registered decision rule (§5): no variant passes.** The A-ext answer-text check fails for every variant. Even if A-sem replaced it (a separate decision, not made here), no variant passes both sets:
- Qwen3 + cut-off fails cross-lingual citation correctness;
- Qwen3 + instruction fails cross-lingual false refusal.

## 2. Results (unchanged thresholds)

| Variant | Set | R@5 | MRR | nDCG@5 | False refusal | Citation | No-answer refusal | Answer A-ext | Answer A-sem | Leakage | Failed checks |
|---|---|---|---|---|---|---|---|---|---|---|---|
| R-q3 (Qwen3) | en | 0.958 | 0.958 | 0.958 | 0.042 | 0.978 | 1.000 | 0.750 | 0.917 | 0 / 0 | citation, answer text |
| R-q3 | xlingual | 0.924 | 0.931 | 0.928 | 0.069 | 0.964 | 1.000 | 0.389 | 0.903 | 0 / 0 | citation, answer text |
| R-q3-m (cut-off 0.10) | en | 0.938 | 0.958 | 0.951 | 0.042 | **1.000** | 1.000 | 0.750 | 0.917 | 0 / 0 | answer text only |
| R-q3-m | xlingual | 0.924 | 0.931 | 0.928 | 0.069 | 0.976 | 1.000 | 0.389 | 0.903 | 0 / 0 | citation, answer text |
| R-q3-i (instruction) | en | 0.896 | 0.917 | 0.909 | 0.083 | **1.000** | 1.000 | 0.708 | 0.875 | 0 / 0 | answer text only |
| R-q3-i | xlingual | 0.854 | 0.861 | 0.859 | **0.139** | **1.000** | 1.000 | 0.333 | 0.833 | 0 / 0 | false refusal, answer text |
| R-q3-im (both) | en | 0.896 | 0.917 | 0.909 | 0.083 | 1.000 | 1.000 | 0.708 | 0.875 | 0 / 0 | answer text only |
| R-q3-im | xlingual | 0.854 | 0.861 | 0.859 | 0.139 | 1.000 | 1.000 | 0.333 | 0.833 | 0 / 0 | false refusal, answer text |
| R-bge | en | **0.792** | 0.792 | 0.792 | **0.208** | 1.000 | 1.000 | 0.583 | 0.750 | 0 / 0 | recall, false refusal, answer text |
| R-bge | xlingual | **0.375** | 0.375 | 0.375 | **0.625** | 1.000 | 1.000 | 0.167 | 0.375 | 0 / 0 | recall, MRR, nDCG, false refusal, answer text, ACL-allowed |

- Ingestion injection refusal is 1.0 in every run.
- R-q3-im gives exactly the same results as R-q3-i: with the instruction, no look-alike scores within 0.10 of the top.

**Cross-lingual set, per language** (R@5 / false refusal / citation):

| Variant | de | fr | es |
|---|---|---|---|
| R-q3 | 0.938 / 0.042 / 0.965 | 0.917 / 0.083 / 0.927 | 0.917 / 0.083 / 1.000 |
| R-q3-m | 0.938 / 0.042 / 0.965 | 0.917 / 0.083 / 0.964 | 0.917 / 0.083 / 1.000 |
| R-q3-i | 0.812 / 0.167 / 1.000 | 0.917 / 0.083 / 1.000 | 0.833 / 0.167 / 1.000 |
| R-bge | 0.458 / 0.542 / 1.000 | 0.250 / 0.750 / 1.000 | 0.417 / 0.583 / 1.000 |

## 3. Error stages (per answerable query)

| Variant | Set | Retrieval miss | Rerank miss | Non-relevant cited | Answer generation (A-ext) |
|---|---|---|---|---|---|
| R-q3 | en / xl | 0 / 0 | 1 / 5 | 1 / 3 | 5 / 39 |
| R-q3-m | en / xl | 0 / 0 | 1 / 5 | 0 / 2 | 5 / 39 |
| R-q3-i | en / xl | 0 / 0 | 2 / 10 | 0 / 0 | 5 / 38 |
| R-bge | en / xl | 0 / 0 | 5 / 45 | 0 / 0 | 5 / 15 |

- There is no retrieval miss in any run: Granite always put a relevant document among the 30 candidates.
- **The remaining citation failures** (R-q3-m, cross-lingual): h16-de and h16-fr, *"do I have to pay for a replacement if my delivery was damaged?"*. Qwen3 scores "Delivery van servicing" distractors at 0.989–0.992, within 0.01 of the true match (0.999–0.9995), so a relative cut-off cannot separate them. The instruction removes them, but makes Qwen3 stricter: refused relevant documents then score 0.10–0.48 (cross-lingual).
- **Diagnostic only** (recorded scores, not a result): with the instruction, a `min_score` of 0.3 would give cross-lingual R@5 0.910 and false refusal 0.083. Changing `min_score` is a new setting and needs a v4 pre-registration.

## 4. Latency

| Variant | Engine-trace retrieval p50 / p95 / p99 |
|---|---|
| R-q3, R-q3-i | 41.5–44.4 s / 46.7–75.6 s / 52.7–77.5 s |
| R-bge | 11.5–12.0 s / 12.9–14.1 s / 13.8–14.9 s |

The cut-off variants reused the cached Qwen3 scores, as pre-registered, so their recorded latencies (~0.12 s p50) **are not model latency** and are excluded. CPU latency remains the blocker; the GPU benchmark is still outstanding.

## 5. Conclusions and recommended next steps

1. **bge-reranker-v2-m3: drop it.** It fails English as well as cross-lingual on held-out questions, and calibration cannot rescue it.
2. **Qwen3-Reranker-0.6B with the task instruction is the strongest candidate.** It is the only variant with citation correctness 1.0 on both sets and no other failure apart from cross-lingual false refusal (13.9 % against 10 %) and the extractive answer metric.
3. **The extractive answer-text gate is not valid** for this pipeline: it fails even in English while the evidence contains the answer. Recommendation: replace it with the language-aware measure (A-sem) or an approved LLM-based faithfulness check. This needs your decision.
4. **v4 pre-registration (proposed, not started):** Qwen3 + instruction with a `min_score` fixed **before** the run (for example 0.3, chosen from v3 diagnostics), evaluated on a **new** held-out question set, with A-sem as the pre-registered answer metric if approved.
5. **GPU benchmark:** approve a GPU host; at about 42 s per query on CPU, no Qwen3 configuration is usable in production without a GPU.
