# D16-D: semantic embedding and reranking model selection proposal

**Date:** 2026-10-22. **Status:** PROPOSAL for review ("C4 Acceptance and Next Gates" §4).

No model weights have been downloaded, installed or run. Every figure below comes from model cards, licences or published benchmarks, not from our own measurement. Points marked **[unverified]** need confirmation before approval. C3 (HNSW) remains blocked; this proposal does not depend on it.

## 1. Requirements

| Requirement | Source |
|---|---|
| Runs offline inside the customer VPC; no inference call leaves it | F0, R15, R30 |
| Separately deployable inference workers: the embedding and the reranker each run as their own service, never inside the Factory or Agent Runtime process | §4 of the gate; F8 separation |
| Licence permits commercial use and redistribution inside customer-mirrored images | F11, commercial |
| Reproducible: pinned revision, hash-locked weights, versioned embedding profile | R31 |
| No remote code execution at load time (`trust_remote_code` refused) | Security |
| Weights in `safetensors` only (no pickle) | Security |
| Multilingual: at least EN plus major EU languages | Customer base |
| CPU-viable baseline; a GPU is optional | Cost and footprint |

## 2. Candidates

### 2.1 Embedding

| Model | Params | Dims | Licence | Multilingual | Remote code | Notes |
|---|---|---|---|---|---|---|
| **Qwen3-Embedding-0.6B** (shortlist) | 0.6 B | up to 1024 (MRL) | Apache-2.0 | Yes (100+) | No (standard transformers) **[verify for the pinned revision]** | Strong MTEB-multilingual for its size; instruction-aware; 32 k context |
| **granite-embedding-311m-multilingual-r2** (shortlist) | 311 M | 768 | Apache-2.0 | Yes | No | IBM enterprise provenance (data-governance statements); CPU-friendly |
| arctic-embed-l-v2.0 (reserve) | 568 M | 1024 | Apache-2.0 | Yes | No | Good retrieval; MRL |
| multilingual-e5-large-instruct (reserve) | 560 M | 1024 | MIT | Yes | No | Widely used baseline |
| Amazon Titan Text Embeddings V2 (Bedrock) | managed | 256/512/1024 | AWS service terms | Yes | n/a | The only in-Region Bedrock embedding in eu-west-2 **[verify current Region list]**; stays in AWS but is not an in-VPC worker |
| jina-embeddings-v3 | | | **CC-BY-NC-4.0** | | Yes | **Disqualified**: non-commercial |
| embeddinggemma-300m | | | Gemma terms | | | **Encumbered**: custom use restrictions need legal review |
| gte-multilingual, arctic-embed-m-v2, nomic-embed | | | | | **Yes** | **Avoided**: require `trust_remote_code` |

### 2.2 Reranking

| Model | Params | Licence | Multilingual | Notes |
|---|---|---|---|---|
| **bge-reranker-v2-m3** (shortlist) | 568 M | Apache-2.0 | Yes | Mature cross-encoder; CPU-viable at small top-k |
| **Qwen3-Reranker-0.6B** (shortlist) | 0.6 B | Apache-2.0 | Yes | Strong published scores; LLM-style scoring, so more compute per pair |
| ms-marco-MiniLM-L6-v2 (baseline) | 22 M | Apache-2.0 | **EN only** | Lower bound for latency and quality comparison |
| Cohere Rerank (Bedrock) | managed | | | **Not available in eu-west-2** **[verify]**; would need cross-Region inference, which conflicts with in-Region data residency |

## 3. Evaluation criteria and method (to run after approval)

| Criterion | Measure | Method |
|---|---|---|
| Relevance | Recall@5/@10/@20, nDCG@10, MRR | Retrieval over a fixed corpus: a public multilingual subset (e.g. MIRACL / MTEB retrieval tasks) **plus** a Panasa-representative synthetic corpus (KYC policy, payroll FAQ), queries with labelled relevant chunks |
| Reranker uplift | Δ nDCG@10 and Δ Recall@5 vs embedding-only | Rerank the top-50 from each embedding |
| Faithfulness and answer relevancy | RAGAS Phase 1 metrics (R13) | End-to-end with a fixed generation model and fixed prompt, so only retrieval varies |
| Multilingual | Per-language Recall@10 | EN, DE, FR, ES, IT, NL, PL, AR at least; cross-lingual query→document |
| CPU/GPU requirements | Peak RSS, model size on disk, GPU memory | CPU baseline: 4 vCPU / 16 GiB (Fargate-equivalent); optional single GPU (e.g. L4) |
| Latency and throughput | p50/p95 per query; documents per second when indexing; pairs per second when reranking | Fixed batch sizes; ONNX Runtime and PyTorch CPU compared |
| Reproducibility | Identical vectors across two runs and two hosts (tolerance stated) | Pinned revision and SHA-256 of every weight file |

**Thresholds** are set before the run and never lowered to obtain a pass (the existing gate rule). Proposed starting points:
- Recall@10 at least as good as the current lexical baseline on the Panasa corpus;
- reranker p95 under 300 ms for top-20 on CPU;
- RAGAS thresholds as R13.

## 4. Deployment shape

```text
Factory / Agent Runtime ──(internal HTTP, mTLS, no egress)──► embedding-worker  (one model, one revision)
                                                         └──► rerank-worker     (one model, one revision)
```

- **Workers are separate images.** Each holds one pinned model revision, baked into the image at build time (the image goes through Build → Scan → SBOM → Sign, R31), so there is no runtime download and no internet.
- **Versioned embedding profile** stored with each Knowledge Base: `{model_id, revision, sha256 manifest, dims, normalisation, pooling, instruction prefix, max_tokens, chunking}`.
  - A query is refused if its profile does not match the index's profile.
  - Changing the profile means re-indexing into a new index, then switching over; there is no silent mixing.
- **Scaling:** CPU workers scale horizontally; GPU is an opt-in per deployment.
- **Failure:** worker unavailable means retrieval fails closed with a clear error. There is no fallback to a different model, because vectors are not comparable across models.

## 5. Security

| Control | Detail |
|---|---|
| Weight format | `safetensors` only; pickle files (`.bin`, `.pt`) refused at image build |
| Remote code | `trust_remote_code=False` enforced; candidates needing it are excluded |
| Pinning | Hugging Face commit SHA plus per-file SHA-256, verified at build |
| Runtime libraries | transformers, tokenizers, ONNX Runtime, sentence-transformers pinned and scanned. ONNX Runtime has had CVEs, so keep it patched and inside the image scan gate **[check current advisories at approval time]** |
| Network | Workers have no egress; ingress only from Runtime/Factory security groups |
| Input limits | Max tokens per text, max batch size and request timeouts bounded, so resource exhaustion is refused rather than queued |
| Data | Texts and vectors are customer data (R15): never logged and never in telemetry; only counts and latencies are emitted |
| Provenance | Model card, licence text and training-data statements archived with the image SBOM |

## 6. Licences and redistribution

- All shortlisted models are Apache-2.0. Redistribution in customer-mirrored images is permitted with the licence and NOTICE files included.
- **Legal review still required:**
  - training-data provenance statements of each shortlisted model;
  - attribution and NOTICE handling.
- Gemma terms, CC-BY-NC and any custom "acceptable use" licence are out of scope unless legal approves them separately.

## 7. Recommendation (subject to measurement)

| Role | First choice | Second | Baseline |
|---|---|---|---|
| Embedding | Qwen3-Embedding-0.6B | granite-embedding-311m-multilingual-r2 | multilingual-e5-large-instruct |
| Reranker | bge-reranker-v2-m3 | Qwen3-Reranker-0.6B | ms-marco-MiniLM-L6-v2 (EN reference) |

The final selection depends on the §3 benchmark. **Granite** wins if CPU latency or provenance dominate; **Qwen3** wins if multilingual Recall dominates.

## 8. Decisions requested

1. Approve the shortlist and the evaluation plan (§3), including the fixed thresholds.
2. Approve downloading **only** the shortlisted revisions into an isolated evaluation environment (no production promotion).
3. Approve a CPU-only baseline, with GPU as an optional profile.
4. Confirm whether Bedrock Titan V2 is acceptable as a managed alternative for customers who prefer a managed service over an in-VPC worker.
