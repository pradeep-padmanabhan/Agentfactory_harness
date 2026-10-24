"""D16-D isolated evaluation orchestrator.

Phases (``--phase all`` runs them in order):

quality   every embedding x reranker combination (the hashing/lexical baseline included)
          over dataset_v1 (English), dataset_v1_xlingual (de/fr/es queries, English
          documents) and dataset_v1_de (German). The datasets' pre-registered thresholds
          and retrieval settings are used unchanged. Also records, per refused answerable
          query, the candidates and scores (false-refusal investigation), and a min_score
          sweep recomputed from the recorded scores: DIAGNOSTIC ONLY, never a pass/fail.
perf      per model, alone: inference latency p50/p95/p99, throughput, CPU, memory.
recovery  per model: hard kill, fail-closed client behaviour while down, restart time,
          identical outputs before and after the restart.

Workers are separate processes (worker.py) on loopback; this process never imports torch.

Usage: python -I run_eval.py --models <dir> --out <dir> [--phase all|quality|perf|recovery]
"""

import argparse
import asyncio
import json
import os
import platform
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Any

import psutil

sys.path.insert(0, str(Path(__file__).resolve().parent))  # run with -I: clients.py only
from clients import (
    RecordingEmbedding,
    RecordingReranker,
    WorkerEmbedding,
    WorkerError,
    WorkerReranker,
    call,
)

from panasa_rag_engine.adapters import HashingTestEmbedding, LexicalTestReranker
from panasa_rag_engine.evaluation import evaluate
from panasa_rag_engine.metrics import percentile, recall_at_k

HERE = Path(__file__).resolve().parent
SUITES = {
    "v1": {
        "en": HERE.parent / "dataset_v1.json",
        "xlingual": HERE.parent / "dataset_v1_xlingual.json",
        "de": HERE.parent / "dataset_v1_de.json",
    },
    "v2": {
        "en": HERE.parent / "dataset_v2_large.json",
        "xlingual": HERE.parent / "dataset_v2_large_xlingual.json",
    },
}
SUITES["v1diag"] = dict(SUITES["v1"])  # diagnostic rerun of v1 into its own file
SUITES["v1check"] = {"en": SUITES["v1"]["en"]}  # code-change regression check, own file
SUITES["v3"] = {
    "en": HERE.parent / "dataset_v3_heldout.json",
    "xlingual": HERE.parent / "dataset_v3_heldout_xlingual.json",
}
V3_INSTRUCTION = (
    "Given a customer's question about a retailer's policies and services, judge whether the "
    "document answers that question"
)
V3_MARGIN = 0.10
# Pre-registered variants (D16D_RERANKER_V3_PREREGISTRATION.md section 4):
# name -> (model key, extra worker arguments, relative cut-off margin or None)
VARIANTS: dict[str, tuple[str, list[str], float | None]] = {
    "bge-reranker-v2-m3": ("bge-reranker-v2-m3", [], None),
    "qwen3-reranker-0.6b": ("qwen3-reranker-0.6b", [], None),
    "qwen3-reranker-0.6b+margin": ("qwen3-reranker-0.6b", [], V3_MARGIN),
    "qwen3-reranker-0.6b+instr": ("qwen3-reranker-0.6b", ["--instruction", V3_INSTRUCTION], None),
    "qwen3-reranker-0.6b+instr+margin": ("qwen3-reranker-0.6b", ["--instruction", V3_INSTRUCTION], V3_MARGIN),
}
DEVICE = {"device": "cpu", "dtype": "float32"}
SCORE_CACHE: dict[tuple[str, str, str], float] = {}  # (worker config, query, content) -> score


class CachedMarginReranker:
    """Wraps a worker reranker. Scores are cached per (worker configuration, query, passage):
    the workers are bit-identical across runs and restarts (evaluation_recovery_rerun.json),
    so a variant that differs only by the cut-off reuses the same scores. With a margin,
    a score below (top score - margin) becomes 0.0, which the unchanged min_score then
    excludes: exactly the pre-registered relative cut-off, applied to the same scores."""

    def __init__(self, inner: Any, config_id: str, margin: float | None) -> None:
        self._inner, self._config, self._margin = inner, config_id, margin

    @property
    def identity(self) -> Any:
        return self._inner.identity

    async def rerank(self, query: str, candidates: Any) -> list[float]:
        missing = [c for c in candidates if (self._config, query, c.content) not in SCORE_CACHE]
        if missing:
            fresh = await self._inner.rerank(query, missing)
            for c, s in zip(missing, fresh, strict=True):
                SCORE_CACHE[(self._config, query, c.content)] = float(s)
        scores = [SCORE_CACHE[(self._config, query, c.content)] for c in candidates]
        if self._margin is not None and scores:
            top = max(scores)
            scores = [s if s >= top - self._margin else 0.0 for s in scores]
        return scores


async def semantic_answers(
    dataset: dict[str, Any], calls: list[dict[str, Any]], traces: list[dict[str, Any]], embedder: Any
) -> dict[str, Any]:
    """A-sem (pre-registered): the evidence sentence with the highest cosine similarity to the
    query under the run's own embedding; passes when every expected fact is in it."""
    import re

    split = re.compile(r"(?<=[.!?])\s+|\n+")
    rows, passed, total = [], 0, 0
    for q, trace in zip(dataset["queries"], traces, strict=False):
        if q.get("no_answer"):
            continue
        call = calls[trace["call"] - 1] if trace["call"] else None
        by_ref = {c["ref"]: c for c in (call["candidates"] if call else [])}
        evidence = [by_ref[r]["content"] for r in trace["refs"] if r in by_ref]
        total += 1
        if not evidence:
            rows.append({"id": q["id"], "answer": None, "pass": False})
            continue
        sentences = [s.strip() for e in evidence for s in split.split(e) if s.strip() and not s.lstrip().startswith("#")]
        [qv] = await embedder.embed([q["query"]], "query")
        vectors = await embedder.embed(sentences, "document")
        best = max(range(len(sentences)), key=lambda i: sum(a * b for a, b in zip(qv, vectors[i], strict=True)))
        ok = all(f.lower() in sentences[best].lower() for f in q.get("expected_facts", []))
        passed += int(ok)
        rows.append({"id": q["id"], "answer": sentences[best], "pass": ok})
    return {"answer_text_semantic": round(passed / total, 3) if total else None, "rows": rows}
DATASETS = SUITES["v1"]


def write_json(path: Path, value: Any) -> None:
    """Atomic: a crash leaves either the previous complete file or the new one."""
    partial = path.with_name(path.name + ".partial")
    partial.write_text(json.dumps(value, indent=1), encoding="utf-8")
    partial.replace(path)


def stage_analysis(
    dataset: dict[str, Any], calls: list[dict[str, Any]], traces: list[dict[str, Any]]
) -> dict[str, Any]:
    """Separates the error stages per query (the dataset's own settings, nothing changed):

    retrieval_miss            no relevant document among the reranker's candidates
    rerank_miss               a relevant candidate, but none selected as evidence
    non_relevant_cited        evidence includes a non-relevant document (lowers citation
                              correctness; the reranker scored it at or above min_score)
    answer_generation_error   relevant evidence supplied and the expected fact is in it, but
                              the extractive answer sentence misses it (no language model)
    evidence_lacks_fact       relevant evidence supplied, but the fact is in none of it
    answered_unanswerable     a no-answer query received evidence
    """
    from panasa_rag_engine.evaluation import extractive_answer

    rows: list[dict[str, Any]] = []
    counts: dict[str, int] = {}
    for q, trace in zip(dataset["queries"], traces, strict=False):
        call = calls[trace["call"] - 1] if trace["call"] else None
        cands = call["candidates"] if call else []
        by_ref = {c["ref"]: c for c in cands}
        selected = [by_ref[r] for r in trace["refs"] if r in by_ref]
        relevant = {t for t, g in q["relevant"].items() if g > 0}
        titles = [c["title"] for c in selected]
        flags = []
        if q.get("no_answer"):
            if selected:
                flags.append("answered_unanswerable")
        else:
            if not relevant & {c["title"] for c in cands}:
                flags.append("retrieval_miss")
            elif not relevant & set(titles):
                flags.append("rerank_miss")
            if any(t not in relevant for t in titles):
                flags.append("non_relevant_cited")
            if relevant & set(titles):
                evidence = [c["content"] for c in selected]
                answer = extractive_answer(q["query"], evidence)
                facts = q.get("expected_facts", [])
                if not all(f.lower() in answer.lower() for f in facts):
                    joined = " ".join(evidence).lower()
                    flags.append(
                        "answer_generation_error"
                        if all(f.lower() in joined for f in facts)
                        else "evidence_lacks_fact"
                    )
        for f in flags:
            counts[f] = counts.get(f, 0) + 1
        if flags:
            rows.append({
                "id": q["id"],
                "query": q["query"],
                "flags": flags,
                "relevant": sorted(relevant),
                "cited": [{"title": c["title"], "score": round(c["score"], 4)} for c in selected],
                "best_relevant_candidate": max(
                    ({"title": c["title"], "score": round(c["score"], 4)} for c in cands if c["title"] in relevant),
                    key=lambda c: c["score"], default=None,
                ),
                "expected_facts": q.get("expected_facts"),
                "answer_sentence": extractive_answer(q["query"], [c["content"] for c in selected]) if selected else None,
            })
    answerable = [q for q in dataset["queries"] if not q.get("no_answer")]
    return {"counts": counts, "answerable": len(answerable), "examples": rows}
EMBEDDINGS = ["hashing", "qwen3-embedding-0.6b", "granite-embedding-311m-multilingual-r2"]
RERANKERS = ["lexical", "bge-reranker-v2-m3", "qwen3-reranker-0.6b"]
PORTS = {"embedding": 18101, "reranker": 18102}
THREADS = 4
SWEEP = [round(x * 0.1, 1) for x in range(10)]
WORK = Path("E:/panasa-eval/work")  # NOT the system temp folder (cleaned while runs are in progress)


def stats(values: list[float]) -> dict[str, float] | None:
    if not values:
        return None
    ordered = sorted(values)
    return {
        "n": len(ordered),
        "p50": round(percentile(ordered, 50), 2),
        "p95": round(percentile(ordered, 95), 2),
        "p99": round(percentile(ordered, 99), 2),
        "mean": round(statistics.fmean(ordered), 2),
    }


class Worker:
    def __init__(self, models: Path, key: str, port: int, logs: Path, extra: list[str] | None = None) -> None:
        self.models, self.key, self.port, self.logs = models, key, port, logs
        self.extra = list(extra or [])
        self.proc: subprocess.Popen[str] | None = None
        self.ready_s: float | None = None

    def start(self) -> dict[str, Any]:
        log = (self.logs / f"{self.key}.log").open("a", encoding="utf-8")
        started = time.perf_counter()
        self.proc = subprocess.Popen(  # noqa: S603 - fixed argv
            [sys.executable, "-I", str(HERE / "worker.py"), "--models", str(self.models),
             "--key", self.key, "--port", str(self.port), "--threads", str(THREADS),
             "--parent-pid", str(os.getpid()), "--device", DEVICE["device"], "--dtype", DEVICE["dtype"],
             *self.extra],
            stdout=subprocess.PIPE, stderr=log, text=True,
        )
        line: list[str] = []
        reader = threading.Thread(target=lambda: line.append(self.proc.stdout.readline()))  # type: ignore[union-attr]
        reader.start()
        reader.join(timeout=900)
        if not line or '"ready"' not in line[0]:
            self.kill()
            raise RuntimeError(f"{self.key} did not become ready")
        self.ready_s = time.perf_counter() - started
        health: dict[str, Any] = call(self.port, "/health")
        health["ready_wall_s"] = round(self.ready_s, 2)
        return health

    def kill(self) -> None:
        if self.proc and self.proc.poll() is None:
            self.proc.kill()
            self.proc.wait(timeout=60)

    def stop(self) -> dict[str, Any] | None:
        health = None
        if self.proc and self.proc.poll() is None:
            try:
                health = call(self.port, "/health")
            except WorkerError:
                health = None
        self.kill()
        return health


def refusal_analysis(report: dict[str, Any], dataset: dict[str, Any], calls: list[dict[str, Any]]) -> dict[str, Any]:
    by_query: dict[str, dict[str, Any]] = {}
    for c in calls:
        by_query.setdefault(c["query"], c)
    queries = {q["id"]: q for q in dataset["queries"]}
    k = dataset["retrieval"]["top_k"]
    min_score = dataset["retrieval"]["min_score"]
    refused = []
    sweep: dict[str, dict[str, float]] = {}
    answerable = [q for q in dataset["queries"] if not q.get("no_answer")]
    unanswerable = [q for q in dataset["queries"] if q.get("no_answer")]
    for row in report["per_query"]:
        q = queries[row["id"]]
        if q.get("no_answer") or row["evidence_status"] == "evidence":
            continue
        cands = sorted(by_query.get(q["query"], {}).get("candidates", []), key=lambda c: -c["score"])
        relevant = [c for c in cands if c["title"] in q["relevant"]]
        refused.append({
            "id": row["id"],
            "top": [{"title": c["title"], "score": round(c["score"], 4)} for c in cands[:3]],
            "best_relevant_score": round(relevant[0]["score"], 4) if relevant else None,
            "relevant_rank": (cands.index(relevant[0]) + 1) if relevant else None,
            "relevant_in_candidates": bool(relevant),
            "cause": (
                "relevant document never retrieved as a candidate" if not relevant
                else f"relevant document retrieved but scored below min_score {min_score}"
            ),
        })
    for m in SWEEP:
        recalls, false_ref, refused_na = [], 0, 0
        for q in answerable:
            cands = sorted(by_query.get(q["query"], {}).get("candidates", []), key=lambda c: -c["score"])
            titles: list[str] = []
            for c in cands:
                if c["score"] >= m and c["title"] not in titles:
                    titles.append(c["title"])
            titles = titles[:k]
            recalls.append(recall_at_k(titles, q["relevant"], k))
            false_ref += int(not titles)
        for q in unanswerable:
            cands = by_query.get(q["query"], {}).get("candidates", [])
            refused_na += int(not any(c["score"] >= m for c in cands))
        sweep[str(m)] = {
            "recall_at_5": round(statistics.fmean(recalls), 3),
            "false_refusal": round(false_ref / len(answerable), 3),
            "no_answer_refusal": round(refused_na / len(unanswerable), 3) if unanswerable else None,
        }
    return {"refused_answerable": refused, "min_score_sweep_DIAGNOSTIC_ONLY": sweep}


def per_language(report: dict[str, Any]) -> dict[str, dict[str, Any]]:
    groups: dict[str, list[dict[str, Any]]] = {}
    for row in report["per_query"]:
        lang = row["id"].split("-")[1] if "-" in row["id"] else "en"
        groups.setdefault(lang, []).append(row)
    out = {}
    for lang, rows in groups.items():
        ans = [r for r in rows if not r["no_answer"]]
        na = [r for r in rows if r["no_answer"]]
        out[lang] = {
            "recall_at_5": round(statistics.fmean(r["recall_at_k"] for r in ans), 3),
            "mrr": round(statistics.fmean(r["rr"] for r in ans), 3),
            "ndcg_at_5": round(statistics.fmean(r["ndcg_at_k"] for r in ans), 3),
            "false_refusal": round(sum(r["evidence_status"] != "evidence" for r in ans) / len(ans), 3),
            "citation_correctness": round(statistics.fmean(r["citation_correctness"] for r in ans if r["evidence_status"] == "evidence"), 3) if any(r["evidence_status"] == "evidence" for r in ans) else None,
            "answer_text_accuracy": round(statistics.fmean(float(r["faithful"]) for r in ans if r["faithful"] is not None), 3),
            "no_answer_refusal": round(sum(r["evidence_status"] != "evidence" for r in na) / len(na), 3) if na else None,
        }
    return out


def keep_awake() -> None:
    """Windows: keep the machine out of sleep while the evaluation runs (a sleep stalls
    in-flight requests). No admin right needed; cleared when the process exits."""
    if sys.platform == "win32":
        import ctypes

        # ES_DISPLAY_REQUIRED too: on Modern Standby laptops, a display time-out enters
        # standby (and throttles every process) even with ES_SYSTEM_REQUIRED. A closed lid
        # still enters standby; runs must be supervised with the lid open.
        es_continuous, es_system, es_display = 0x80000000, 0x00000001, 0x00000002
        ctypes.windll.kernel32.SetThreadExecutionState(es_continuous | es_system | es_display)  # type: ignore[attr-defined]


async def quality(models: Path, out: Path, logs: Path, suite: str = "v1") -> dict[str, Any]:
    datasets = SUITES[suite]
    target = out / ("evaluation_quality.json" if suite == "v1" else f"evaluation_quality_{suite}.json")
    results: dict[str, Any] = (
        json.loads(target.read_text(encoding="utf-8"))
        if target.exists()
        else {"runs": [], "workers": []}
    )
    done = {(r["embedding"], r["reranker"], r["dataset"]) for r in results["runs"]}
    for rr_key in RERANKERS:
        if all((e, rr_key, d) in done for e in EMBEDDINGS for d in datasets):
            continue
        rr_worker = None
        if rr_key == "lexical":
            reranker_inner: Any = LexicalTestReranker(allow_test_use=True)
        elif suite == "v3":
            model_key, extra, margin = VARIANTS[rr_key]
            rr_worker = Worker(models, model_key, PORTS["reranker"], logs, extra)
            health = rr_worker.start()
            results["workers"].append({"phase": "quality", "variant": rr_key, **health})
            reranker_inner = CachedMarginReranker(
                WorkerReranker(PORTS["reranker"], health), f"{model_key}|{' '.join(extra)}", margin
            )
        else:
            rr_worker = Worker(models, rr_key, PORTS["reranker"], logs)
            health = rr_worker.start()
            results["workers"].append({"phase": "quality", **health})
            reranker_inner = WorkerReranker(PORTS["reranker"], health)
        for emb_key in EMBEDDINGS:
            if all((emb_key, rr_key, d) in done for d in datasets):
                continue
            emb_worker = None
            if emb_key == "hashing":
                embedder_inner: Any = HashingTestEmbedding(allow_test_use=True)
            else:
                emb_worker = Worker(models, emb_key, PORTS["embedding"], logs)
                health = emb_worker.start()
                results["workers"].append({"phase": "quality", **health})
                embedder_inner = WorkerEmbedding(PORTS["embedding"], health)
            for name, path in datasets.items():
                if (emb_key, rr_key, name) in done:
                    continue
                dataset = json.loads(path.read_text(encoding="utf-8"))
                embedder = RecordingEmbedding(embedder_inner)
                reranker = RecordingReranker(reranker_inner)
                traces: list[dict[str, Any]] = []

                def on_trace(
                    t: Any,
                    calls: list[dict[str, Any]] = reranker.calls,
                    sink: list[dict[str, Any]] = traces,
                ) -> None:
                    sink.append({"ms": t.timings_ms["retrieval_total"], "refs": list(t.chunk_refs),
                                 "call": len(calls) if t.reranked else 0})

                with tempfile.TemporaryDirectory(dir=WORK) as work:
                    report = await evaluate(
                        path, Path(work), embedder=embedder, reranker=reranker, on_trace=on_trace,
                    )
                run = {
                    "embedding": emb_key,
                    "reranker": rr_key,
                    "dataset": name,
                    "summary": report["summary"],
                    "checks": report["checks"],
                    "passed": report["passed"],
                    "failed_checks": [k for k, v in report["checks"].items() if not v],
                    "per_language": per_language(report),
                    "latency_ms": {
                        "retrieval_total": stats([t["ms"] for t in traces]),
                        "query_embedding_client": stats(embedder.query_ms),
                        "rerank_client": stats([c["ms"] for c in reranker.calls]),
                    },
                    "investigation": refusal_analysis(report, dataset, reranker.calls),
                    **({"stages": stage_analysis(dataset, reranker.calls, traces)} if suite != "v1" else {}),
                    **({"semantic_answer": await semantic_answers(dataset, reranker.calls, traces, embedder_inner)}
                       if suite == "v3" else {}),
                    "per_query": report["per_query"],
                }
                results["runs"].append(run)
                s = report["summary"]
                print(f"{emb_key:40} {rr_key:22} {name:9} R@5={s['recall_at_5']:.3f} "
                      f"MRR={s['mrr']:.3f} nDCG={s['ndcg_at_5']:.3f} FR={s['false_refusal']:.3f} "
                      f"NA={s['insufficient_evidence_refusal']} leak={s['cross_tenant_leakage']}/"
                      f"{s['acl_leakage']} passed={report['passed']}", flush=True)
                write_json(target, results)
            if emb_worker:
                final = emb_worker.stop()
                results["workers"].append({"phase": "quality-stop", **(final or {"key": emb_key})})
        if rr_worker:
            final = rr_worker.stop()
            results["workers"].append({"phase": "quality-stop", **(final or {"key": rr_key})})
    return results


async def embedding_ranking(models: Path, logs: Path, suite: str = "v1") -> list[dict[str, Any]]:
    """Embedding-only document ranking (no reranker, no lexical fusion, no min_score): every
    unrestricted tenant-a document is ranked by cosine for every answerable query. This is
    what separates the embeddings: in the full pipeline the 13-chunk corpus fits inside
    ``candidate_limit`` (30), so every chunk reaches the reranker whatever the embedding."""
    from panasa_rag_engine.metrics import ndcg_at_k, reciprocal_rank

    rows = []
    for key in EMBEDDINGS:
        worker = None
        if key == "hashing":
            embedder: Any = HashingTestEmbedding(allow_test_use=True)
        else:
            worker = Worker(models, key, PORTS["embedding"], logs)
            embedder = WorkerEmbedding(PORTS["embedding"], worker.start())
        try:
            for name, path in SUITES[suite].items():
                data = json.loads(path.read_text(encoding="utf-8"))
                docs = [d for d in data["tenants"]["tenant-a"]["documents"] if not d.get("restricted_to")]
                doc_vectors = await embedder.embed([d["text"] for d in docs], "document")
                groups: dict[str, list[dict[str, float]]] = {}
                for q in data["queries"]:
                    if q.get("no_answer"):
                        continue
                    [qv] = await embedder.embed([q["query"]], "query")
                    scored = sorted(
                        ((sum(a * b for a, b in zip(qv, dv, strict=True)), d["title"]) for d, dv in zip(docs, doc_vectors, strict=True)),
                        key=lambda t: (-t[0], t[1]),
                    )
                    titles = [t for _, t in scored]
                    lang = q.get("language", "en" if name == "en" else name)
                    groups.setdefault(lang, []).append({
                        "r1": recall_at_k(titles, q["relevant"], 1),
                        "r3": recall_at_k(titles, q["relevant"], 3),
                        "r5": recall_at_k(titles, q["relevant"], 5),
                        "p1": float(q["relevant"].get(titles[0], 0) > 0),
                        "mrr": reciprocal_rank(titles, q["relevant"]),
                        "ndcg5": ndcg_at_k(titles, q["relevant"], 5),
                    })
                for lang, vals in groups.items():
                    row = {"embedding": key, "dataset": name, "language": lang, "queries": len(vals)}
                    for metric in ("r1", "r3", "r5", "p1", "mrr", "ndcg5"):
                        row[metric] = round(statistics.fmean(v[metric] for v in vals), 3)
                    rows.append(row)
                    print(json.dumps(row), flush=True)
        finally:
            if worker:
                worker.stop()
    return rows


def chunk_texts() -> tuple[list[str], list[str]]:
    v1 = json.loads(DATASETS["en"].read_text(encoding="utf-8"))
    docs = [d["text"] for d in v1["tenants"]["tenant-a"]["documents"]]
    queries = [q["query"] for q in v1["queries"]]
    return docs, queries


def perf(models: Path, logs: Path) -> list[dict[str, Any]]:
    docs, queries = chunk_texts()
    rows = []
    lock = json.loads((HERE / "models.lock.json").read_text(encoding="utf-8"))["models"]
    for key, spec in lock.items():
        worker = Worker(models, key, PORTS[spec["role"]], logs)
        health = worker.start()
        # The worker reports its OWN CPU time: on Windows the venv python.exe is a launcher
        # and the interpreter is its child, so the Popen pid would measure the launcher.
        cpu0 = health["cpu_seconds"]
        row: dict[str, Any] = {"key": key, "load": {k: health[k] for k in ("ready_wall_s", "verify_ms", "load_ms")},
                               "rss_after_load_mb": round(health["rss_bytes"] / 2**20)}
        if spec["role"] == "embedding":
            for warm in queries[:3]:
                call(worker.port, "/embed", {"texts": [warm], "purpose": "query"})
            client, server = [], []
            for i in range(100):
                t = time.perf_counter()
                reply = call(worker.port, "/embed", {"texts": [queries[i % len(queries)]], "purpose": "query"})
                client.append((time.perf_counter() - t) * 1000)
                server.append(reply["inference_ms"])
            row["query_embedding_ms"] = {"client": stats(client), "inference": stats(server)}
            batch = (docs * 10)[:128]
            t = time.perf_counter()
            for i in range(0, len(batch), 16):
                call(worker.port, "/embed", {"texts": batch[i : i + 16], "purpose": "document"})
            elapsed = time.perf_counter() - t
            row["document_throughput_per_s"] = round(len(batch) / elapsed, 2)
        else:
            for _ in range(2):
                call(worker.port, "/rerank", {"query": queries[0], "documents": docs})
            for size in (13, 30):
                pool = (docs * 3)[:size]
                client, server = [], []
                n = 30 if size == 13 else 10
                for i in range(n):
                    t = time.perf_counter()
                    reply = call(worker.port, "/rerank", {"query": queries[i % len(queries)], "documents": pool})
                    client.append((time.perf_counter() - t) * 1000)
                    server.append(reply["inference_ms"])
                row[f"rerank_{size}_ms"] = {"client": stats(client), "inference": stats(server)}
                row[f"rerank_{size}_pairs_per_s"] = round(size / (statistics.fmean(server) / 1000), 2)
        end = call(worker.port, "/health")
        row["cpu_seconds_benchmark"] = round(end["cpu_seconds"] - cpu0, 1)
        row["peak_rss_mb"] = round((end["peak_rss_bytes"] or end["rss_bytes"]) / 2**20)
        row["outbound_refused"] = end["outbound_refused"]
        worker.stop()
        rows.append(row)
        print(json.dumps(row), flush=True)
    return rows


def recovery(models: Path, logs: Path) -> list[dict[str, Any]]:
    docs, queries = chunk_texts()
    rows = []
    lock = json.loads((HERE / "models.lock.json").read_text(encoding="utf-8"))["models"]
    for key, spec in lock.items():
        worker = Worker(models, key, PORTS[spec["role"]], logs)
        worker.start()

        def output() -> list[float]:
            if spec["role"] == "embedding":
                vectors = call(worker.port, "/embed", {"texts": docs[:4] + queries[:4], "purpose": "document"})["vectors"]
                return [x for v in vectors for x in v]
            scores: list[float] = call(worker.port, "/rerank", {"query": queries[0], "documents": docs})["scores"]
            return scores

        first, repeat = output(), output()
        worker.kill()
        try:
            output()
            down = "worker answered after kill"
        except WorkerError:
            down = "refused (fail closed)"
        health = worker.start()
        after = output()
        worker.stop()
        row = {
            "key": key,
            "while_down": down,
            "restart_ready_s": health["ready_wall_s"],
            "max_abs_diff_same_process": max(abs(a - b) for a, b in zip(first, repeat, strict=True)),
            "max_abs_diff_across_restart": max(abs(a - b) for a, b in zip(first, after, strict=True)),
            "outbound_refused": health["outbound_refused"],
        }
        rows.append(row)
        print(json.dumps(row), flush=True)
    return rows


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--models", required=True, type=Path)
    parser.add_argument("--out", required=True, type=Path)
    parser.add_argument("--phase", default="all")
    parser.add_argument("--suite", default="v1", choices=sorted(SUITES))
    parser.add_argument("--embeddings", default=",".join(EMBEDDINGS))
    parser.add_argument("--rerankers", default=",".join(RERANKERS))
    parser.add_argument("--device", default="cpu")
    parser.add_argument("--dtype", default="float32", choices=["float32", "bfloat16", "float16"])
    args = parser.parse_args()
    DEVICE.update(device=args.device, dtype=args.dtype)
    EMBEDDINGS[:] = [e for e in args.embeddings.split(",") if e]
    RERANKERS[:] = [r for r in args.rerankers.split(",") if r]
    args.out.mkdir(parents=True, exist_ok=True)
    logs = args.out / "worker_logs"
    logs.mkdir(exist_ok=True)
    environment = {
        "python": platform.python_version(),
        "platform": platform.platform(),
        "cpu": platform.processor(),
        "logical_cpus": psutil.cpu_count(),
        "physical_cpus": psutil.cpu_count(logical=False),
        "memory_gb": round(psutil.virtual_memory().total / 2**30, 1),
        "gpu": None,
        "threads_per_worker": THREADS,
        "dtype": "float32",
    }
    (args.out / "environment.json").write_text(json.dumps(environment, indent=2), encoding="utf-8")
    keep_awake()
    WORK.mkdir(parents=True, exist_ok=True)
    suffix = "" if args.suite == "v1" else f"_{args.suite}"
    if args.phase in ("all", "embedding"):
        rows = asyncio.run(embedding_ranking(args.models, logs, args.suite))
        write_json(args.out / f"evaluation_embedding_ranking{suffix}.json", rows)
    if args.phase in ("all", "quality"):
        try:
            asyncio.run(quality(args.models, args.out, logs, args.suite))
        finally:
            for proc in psutil.Process().children(recursive=True):  # never leave a worker behind
                proc.kill()
    if args.phase in ("all", "perf"):
        (args.out / "evaluation_perf.json").write_text(json.dumps(perf(args.models, logs), indent=1), encoding="utf-8")
    if args.phase == "perf-cpu":  # re-measurement with correct CPU accounting, separate file
        write_json(args.out / "evaluation_perf_cpu.json", perf(args.models, logs))
    if args.phase == "perf-gpu":  # GPU latency benchmark (pre-registered v3 section 6)
        write_json(args.out / f"evaluation_perf_gpu_{DEVICE['dtype']}.json", perf(args.models, logs))
    if args.phase == "recovery-rerun":  # re-measurement outside standby, separate file
        write_json(args.out / "evaluation_recovery_rerun.json", recovery(args.models, logs))
    if args.phase in ("all", "recovery"):
        (args.out / "evaluation_recovery.json").write_text(json.dumps(recovery(args.models, logs), indent=1), encoding="utf-8")


if __name__ == "__main__":
    main()
