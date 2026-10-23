"""Clients for the D16-D inference workers, implementing the rag-engine protocols.

``WorkerEmbedding`` / ``WorkerReranker`` call a worker over loopback HTTP. Any failure
raises (fail closed): retrieval never silently continues without the model.
``Recording`` wraps either one and records, per call, the client round-trip time and,
for reranking, the candidate titles and scores (the false-refusal investigation).
"""

import asyncio
import json
import time
import urllib.request
from collections.abc import Sequence
from typing import Any

from panasa_rag_engine.interfaces import EmbeddingPurpose
from panasa_rag_engine.models import Candidate, EmbeddingIdentity, RerankerIdentity


class WorkerError(RuntimeError):
    pass


def call(port: int, path: str, body: dict[str, Any] | None = None, timeout: float = 900) -> Any:
    data = None if body is None else json.dumps(body).encode()
    request = urllib.request.Request(
        f"http://127.0.0.1:{port}{path}",
        data=data,
        headers={"Content-Type": "application/json"},
        method="GET" if body is None else "POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310 - loopback
            return json.load(response)
    except Exception as exc:  # noqa: BLE001 - any failure is a worker failure
        raise WorkerError(f"worker_unavailable:{path}") from exc


class WorkerEmbedding:
    def __init__(self, port: int, health: dict[str, Any]) -> None:
        self._port = port
        self._identity = EmbeddingIdentity(
            model_id=health["key"],
            version=health["revision"],
            dimension=int(health["dimension"]),
            semantic=True,
        )

    @property
    def identity(self) -> EmbeddingIdentity:
        return self._identity

    async def embed(self, texts: Sequence[str], purpose: EmbeddingPurpose) -> list[list[float]]:
        out: list[list[float]] = []
        for i in range(0, len(texts), 64):
            reply = await asyncio.to_thread(
                call, self._port, "/embed", {"texts": list(texts[i : i + 64]), "purpose": purpose}
            )
            out.extend(reply["vectors"])
        return out


class WorkerReranker:
    def __init__(self, port: int, health: dict[str, Any]) -> None:
        self._port = port
        self._identity = RerankerIdentity(
            model_id=health["key"], version=health["revision"], semantic=True
        )

    @property
    def identity(self) -> RerankerIdentity:
        return self._identity

    async def rerank(self, query: str, candidates: Sequence[Candidate]) -> list[float]:
        reply = await asyncio.to_thread(
            call,
            self._port,
            "/rerank",
            {"query": query, "documents": [c.content for c in candidates]},
        )
        scores: list[float] = reply["scores"]
        return scores


class RecordingEmbedding:
    def __init__(self, inner: Any) -> None:
        self._inner = inner
        self.query_ms: list[float] = []

    @property
    def identity(self) -> EmbeddingIdentity:
        identity: EmbeddingIdentity = self._inner.identity
        return identity

    async def embed(self, texts: Sequence[str], purpose: EmbeddingPurpose) -> list[list[float]]:
        started = time.perf_counter()
        vectors: list[list[float]] = await self._inner.embed(texts, purpose)
        if purpose == "query":
            self.query_ms.append((time.perf_counter() - started) * 1000)
        return vectors


class RecordingReranker:
    def __init__(self, inner: Any) -> None:
        self._inner = inner
        self.calls: list[dict[str, Any]] = []

    @property
    def identity(self) -> RerankerIdentity:
        identity: RerankerIdentity = self._inner.identity
        return identity

    async def rerank(self, query: str, candidates: Sequence[Candidate]) -> list[float]:
        started = time.perf_counter()
        scores: list[float] = await self._inner.rerank(query, candidates)
        self.calls.append(
            {
                "query": query,
                "ms": (time.perf_counter() - started) * 1000,
                "candidates": [
                    {
                        "title": c.document_title,
                        "ref": c.chunk_ref,
                        "fused": c.fused_score,
                        "score": float(s),
                        "content": c.content,  # synthetic evaluation data only
                    }
                    for c, s in zip(candidates, scores, strict=True)
                ],
            }
        )
        return scores
