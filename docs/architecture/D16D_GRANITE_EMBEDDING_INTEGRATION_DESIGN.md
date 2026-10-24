# Granite embedding integration: design

**Date:** 2026-10-24. **Scope:** "D16-D Next Decisions", Priority 2.

**Status:** **DESIGN ONLY.** The model is not integrated or promoted, and no product code, schema or image changes. Integration needs a separate authorization.

**Evidence base:** `D16D_EVALUATION_RESULTS.md` (quality, latency, recovery, artefact scans).

## 1. Embedding profile (the exact, versioned contract)

A **profile** is everything that determines a vector. Vectors from different profiles are never compared.

| Field | Value |
|---|---|
| `profile_id` | `granite-emb-311m-mr2/4439955/f32-cls-l2-768/v1` |
| Model | `ibm-granite/granite-embedding-311m-multilingual-r2`, Apache-2.0 |
| Revision | `44399559930365213510b1ee2eb15ded83374f0e` |
| Weights | `model.safetensors`, SHA-256 `dcb6431bfa6e817fe100a2b0521360cec3383963b03fa966b685de18ca310d31`, 623,341,952 bytes; tokenizer and config hashes as `models.lock.json` |
| Architecture | ModernBERT (`ModernBertModel`), 22 layers, hidden 768, 262,152-token vocabulary |
| Output | **768 dimensions**, CLS pooling (token 0 of `last_hidden_state`), L2-normalised, cosine similarity |
| Prompts | None for queries or documents (the model card's `prompts` are empty) |
| Input limit | 512 tokens; longer input is truncated and **counted** (metric `embedding_truncated_total`). The ingestion chunk size (800 characters by default) keeps chunks well under the limit |
| Numerics | float32 on CPU. A GPU or other precision is a **different profile** (`…/bf16-…`), never mixed in one index generation |
| Software | torch 2.14.1+cpu, transformers 5.19.0, tokenizers 0.23.2, safetensors 0.8.0 (evaluated set); pinned in the worker image lock |
| Load policy | `local_files_only=True`, `trust_remote_code=False`, `use_safetensors=True`; every file is verified against the profile's hashes at start-up, and any other file in the model directory refuses start-up |

**rag-engine mapping:** `EmbeddingIdentity(model_id="ibm-granite/granite-embedding-311m-multilingual-r2", version=<profile_id>, dimension=768, semantic=True)`. The existing `compatible()` check (model, version, dimension) then refuses any cross-profile comparison. That is already enforced by `RetrievalService` (it raises `RAGError` on a mismatch) and by ingestion (`embedding_model_mismatch`).

**Reproducibility (measured):** identical inputs give bit-identical vectors within a process and across restarts (max abs diff 0.0, CPU float32).

## 2. Serving: a separately deployable embedding worker

```text
Factory (ingestion: documents) ──┐  internal HTTPS, mTLS, private subnet
                                 ├──► embedding-worker (granite profile)   no egress, no database, no storage
Runtime (retrieval: queries) ────┘
```

| Item | Design |
|---|---|
| Image | Its own image: worker code (the evaluated `worker.py`, hardened), the pinned stack and the profile's weights **baked in at build** after lock verification. Build → ClamAV and OSV scan → SBOM → sign (R31); deployed by digest only. No runtime download |
| API | `POST /v1/embed` `{"texts": [...], "purpose": "query" \| "document"}` → `{"profile_id", "vectors", "truncated": [indices]}`. `GET /v1/health` → `{"status", "profile_id", "revision", "ready"}`. `GET /v1/metrics` → counters only |
| Client check | Every response carries `profile_id`; the rag-engine adapter **refuses** a response whose profile differs from the KB's (fail closed) |
| Authentication | mTLS with per-workload client certificates (Factory, Runtime). Plus a security group that allows only those workloads. The worker has no other inbound path |
| Statelessness | Holds no tenant data beyond the request: no persistence, no cache of texts or vectors, no request logging (ids, sizes and timings only); core dumps disabled |
| Tenant handling | Tenant-agnostic. Callers are already tenant-scoped (Factory tenant role; one runtime per tenant/agent). Requests are processed **one at a time per request**; no cross-request micro-batching in v1, so no forward pass ever mixes two callers' texts. A transformer with a padding mask does not mix sequences, but v1 avoids the question entirely |
| Egress | None (no route, no NAT; outbound sockets also refused in process, as in the evaluation worker) |
| Credentials | None: no database, object-store or secret access |

## 3. Batching, limits and resources

| Item | Value | Basis |
|---|---|---|
| Max texts per request | 64 | Evaluation client batch size |
| Max characters per text | 8,000 | Evaluation worker limit |
| Max request body | 4 MB | Evaluation worker limit |
| Internal batch | 16 sequences per forward pass | Evaluation worker |
| Request timeout | 30 s (ingestion batch), 5 s (single query) | Measured p99: 206 ms per query on 4 CPU threads |
| Concurrency | 1 in-flight request per worker process; a bounded queue (8); **503 when full** (the caller backs off) | No unbounded queue |
| Per-caller rate | Ingestion is throttled by the Factory's existing per-tenant admission; queries by runtime quotas | Existing controls |
| CPU / memory | 4 vCPU, **memory limit 3 GiB** | Measured peak RSS 1,736 MB |
| Scaling | Horizontal (stateless); separate worker pools for ingestion and queries, so bulk reindexing never delays user queries | – |
| Throughput (measured, 4 threads) | 7.7 documents/s, so ~3 minutes per 1,000 chunks for each ingestion worker | `evaluation_perf_cpu.json` |
| Start-up | ~19 s to ready, including a 1.5 s hash verification | Measured |

## 4. Embedding lifecycle

**Today:** both embedding call sites hard-wire the hashing test embedding:
- the Factory's ingestion: `control-plane/.../knowledge.py`, `HashingTestEmbedding` in the KB service;
- the runtime's retrieval: `providers-local/.../rag.py`.

Integration replaces both with one configured, profile-checked worker adapter. That is the only code path change at the call sites.

| Event | Behaviour |
|---|---|
| New KB | Created with the platform's **default profile** (a configuration value, never inferred) |
| Document ingestion | The Factory embeds chunks with the KB's **active** profile. A worker that is down refuses ingestion (the document is not activated); there is no fallback model |
| Query | The runtime embeds with the KB's active profile; a mismatch or a down worker raises `RAGError` (fail closed; no silent lexical-only fallback in v1) |
| Profile change (new model, revision, precision or settings) | A **new index generation** (§5); the active generation keeps serving throughout |
| Profile retirement | Allowed only when no KB generation uses it |

## 5. Reindexing: side-by-side generations (a required schema addition)

**Gap in today's code:** changing a KB's embedding marks it `REINDEX_REQUIRED` and `reindex()` replaces the vectors **in place** (`providers-postgres/knowledge_index.py`, `rag-engine/ingestion.py`). The consequences:
1. retrieval is refused for the whole reindex (an outage);
2. the old vectors are overwritten (no rollback).

**Design (additive migration, same RLS policy form):**

```text
knowledge_bases:  + active_generation int, + staged_generation int NULL
kb_generations:   (tenant_id, kb_id, generation, profile_id, dimension, chunking, state
                   BUILDING|VALIDATING|ACTIVE|RETAINED|DELETED, built_at, chunk_count)
kb_chunks:        + generation int   (part of the key; existing rows = generation 1)
```

1. **Build:** the Factory creates generation N+1 with the new profile and re-chunks and re-embeds every ACTIVE document from its stored text into it. Retrieval keeps using generation N, so there is no outage. The build is resumable per document and idempotent per (generation, document).
2. **Validate (gate, automatic):**
   - the chunk count equals the expected count;
   - every chunk has `vector_dims = dimension`;
   - a sample of retrieval probes per KB (the same document-level checks as the evaluation, where a tenant supplies them) reaches the pre-registered thresholds;
   - ACL and tenant probes return no leakage.

   Any failure leaves N active and N+1 `VALIDATING` for inspection.
3. **Switch:** one transaction sets `active_generation = N+1`; N becomes `RETAINED`. Queries read only the active generation, filtered in the same SQL as tenant, KB, status and ACL.
4. **Retention:** N is kept for a configurable window (default 14 days), then deleted by the Factory (chunks only; documents are shared).
5. **Storage:** two generations at most during a rebuild (about 2× vector storage for the KB).
6. **New documents during a build:** written to both N and N+1, so the switch loses nothing.

**HNSW (C3, blocked):** the design does not depend on it. When C3 is approved, an HNSW index is per (generation, dimension): a partial index or a dimension-typed column, built before the switch.

## 6. Rollback

| Level | Action | Time |
|---|---|---|
| Index | Set `active_generation` back to the retained generation (one transaction, audited) | Seconds |
| Worker | Redeploy the previous image digest (stateless) | Minutes |
| Profile | Roll back both index and worker; profiles are immutable, so "rollback" means re-activating the previous profile's retained generation | Seconds to minutes |

After the retention window, rollback means a rebuild (§5).

## 7. Isolation and security summary

| Control | Design |
|---|---|
| Tenant isolation | Unchanged: vectors are stored and searched only through the tenant-bound PostgreSQL roles and forced RLS. The worker never sees the database and is tenant-agnostic |
| Customer data | Texts and vectors are customer data (R15). The worker keeps neither; logs and metrics carry no content; nothing leaves the VPC |
| Supply chain | Pinned revision and hashes, safetensors only, no remote code, scanned and signed image, digest deployment, start-up verification |
| Availability | Fail closed on a worker failure or profile mismatch; separate ingestion and query pools; bounded queues |
| Audit | Generation build, validation result, switch and rollback are audit events (ids, counts and profile ids only) |

## 8. Tests required before integration is authorized

1. Profile: identity and `compatible()` refuse cross-profile vectors; truncation is counted.
2. Worker: integrity refusal (tampered or extra file), offline proof, limits (413 or 400 on oversize), queue-full 503, mTLS refusal without a client certificate.
3. Both engines: retrieval through the worker adapter; fail-closed behaviour when the worker is down.
4. Generations: a build while queries are served (no refusal); a validation failure keeps N active; an atomic switch; rollback; documents added during a build are present after the switch; RLS catalogue invariants still pass.
5. Performance: query p95 under load on target hardware; reindex throughput.

## 9. Decisions requested

1. Approve the profile in §1 as the first semantic profile.
2. Approve side-by-side generations (§5) as a schema addition, to be implemented with the integration.
3. Approve mTLS plus security groups for worker authentication.
4. Default when the worker is unavailable: fail closed (recommended) or a lexical-only degraded mode.
