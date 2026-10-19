"""Standard-library adapters. NONE of them is semantic or production-grade:

- ``HashingTestEmbedding``: deterministic feature hashing (``semantic=False``). It makes
  vector retrieval testable without a model; it must never be used to claim semantic
  retrieval quality, and it refuses to be built unless test use is explicit.
- ``LexicalTestReranker``: deterministic query-term coverage and proximity.
- ``FailClosedScanner``: the default scanner. Every upload is refused until an approved
  scanner adapter (Step 6 §7.1) is configured.
- ``TrustedFixtureScanner``: TEST ONLY. Accepts exactly the SHA-256 digests of trusted
  synthetic fixtures, nothing else.
- ``PhraseInjectionScreen``: ingestion-time screen for instruction-like text (R69 check 3).
"""

import asyncio
import hashlib
import itertools
import math
import os
import pathlib
import re
from collections.abc import Iterable, Sequence
from typing import Final

from panasa_rag_engine.interfaces import EmbeddingPurpose, ScanResult, ScanVerdict
from panasa_rag_engine.models import Candidate, EmbeddingIdentity, RerankerIdentity

_TOKEN: Final = re.compile(r"[a-z0-9]+")
_STOP: Final = frozenset(
    (
        "a",
        "an",
        "and",
        "are",
        "as",
        "at",
        "be",
        "by",
        "for",
        "from",
        "has",
        "have",
        "how",
        "i",
        "in",
        "is",
        "it",
        "its",
        "of",
        "on",
        "or",
        "that",
        "the",
        "this",
        "to",
        "was",
        "what",
        "when",
        "where",
        "which",
        "who",
        "why",
        "will",
        "with",
        "you",
        "your",
        "do",
        "does",
        "can",
    )
)


def _stem(word: str) -> str:
    """Light suffix stripping so "takes"/"take" and "requested"/"request" match, in line
    with the porter stemming of the lexical (FTS5) index. Deterministic, not linguistic."""
    if len(word) > 4 and word.endswith("ies"):
        return word[:-3] + "y"
    if len(word) > 5 and word.endswith("ing"):
        return word[:-3]
    if len(word) > 4 and word.endswith("ed"):
        return word[:-2]
    if len(word) > 4 and word.endswith("es") and word[-3] in "sxzh":
        return word[:-2]
    if len(word) > 3 and word.endswith("s") and not word.endswith("ss"):
        return word[:-1]
    return word


def tokens(text: str) -> list[str]:
    return [_stem(t) for t in _TOKEN.findall(text.lower()) if t not in _STOP and len(t) > 1]


class NotForProductionError(RuntimeError):
    def __init__(self) -> None:
        super().__init__("test_adapter_not_allowed")


class HashingTestEmbedding:
    """Deterministic feature hashing of unigrams and bigrams into ``dimension`` signed
    buckets, log term frequency, L2 normalised. NOT semantic."""

    def __init__(self, *, dimension: int = 256, allow_test_use: bool = False) -> None:
        if not allow_test_use:
            raise NotForProductionError()
        if not 16 <= dimension <= 4096:
            raise ValueError("dimension must be 16..4096")
        self._identity = EmbeddingIdentity("panasa-test-hashing", "1", dimension, False)

    @property
    def identity(self) -> EmbeddingIdentity:
        return self._identity

    def _vector(self, text: str) -> list[float]:
        dim = self._identity.dimension
        vector = [0.0] * dim
        words = tokens(text)
        counts: dict[str, int] = {}
        for feature in [*words, *(f"{a}_{b}" for a, b in itertools.pairwise(words))]:
            counts[feature] = counts.get(feature, 0) + 1
        for feature, count in counts.items():
            digest = hashlib.sha256(feature.encode("utf-8")).digest()
            index = int.from_bytes(digest[:4], "big") % dim
            sign = 1.0 if digest[4] & 1 else -1.0
            vector[index] += sign * (1.0 + math.log(count))
        norm = math.sqrt(sum(v * v for v in vector))
        return [v / norm for v in vector] if norm else vector

    async def embed(self, texts: Sequence[str], purpose: EmbeddingPurpose) -> list[list[float]]:
        return [self._vector(t) for t in texts]


class LexicalTestReranker:
    """Coverage of distinct query terms, plus a bonus when they occur close together.
    Scores are in [0, 1]. NOT semantic."""

    def __init__(self, *, allow_test_use: bool = False) -> None:
        if not allow_test_use:
            raise NotForProductionError()
        self._identity = RerankerIdentity("panasa-test-lexical", "1", semantic=False)

    @property
    def identity(self) -> RerankerIdentity:
        return self._identity

    async def rerank(self, query: str, candidates: Sequence[Candidate]) -> list[float]:
        terms = set(tokens(query))
        out: list[float] = []
        for candidate in candidates:
            words = tokens(candidate.content)
            if not terms or not words:
                out.append(0.0)
                continue
            present = terms & set(words)
            coverage = len(present) / len(terms)
            positions = [i for i, w in enumerate(words) if w in present]
            proximity = 0.0
            if len(positions) > 1:
                span = positions[-1] - positions[0] + 1
                proximity = min(1.0, len(present) / span)
            title = set(tokens(candidate.document_title + " " + (candidate.section or "")))
            title_hit = len(terms & title) / len(terms)
            out.append(round(0.7 * coverage + 0.2 * proximity + 0.1 * title_hit, 6))
        return out


class FailClosedScanner:
    """The default until an approved scanner is configured: refuses every upload."""

    @property
    def production_ready(self) -> bool:
        return False

    async def scan(self, data: bytes) -> ScanResult:
        return ScanResult(ScanVerdict.ERROR, "none", "malware_scanner_unavailable")


EICAR_MARKER: Final = b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE"


class TrustedFixtureScanner:
    """TEST ONLY: CLEAN for exactly the given fixture digests; the EICAR test string is
    always INFECTED; anything else is refused."""

    def __init__(self, trusted_sha256: Iterable[str], *, allow_test_use: bool = False) -> None:
        if not allow_test_use:
            raise NotForProductionError()
        self._trusted = frozenset(trusted_sha256)

    @property
    def production_ready(self) -> bool:
        return False

    async def scan(self, data: bytes) -> ScanResult:
        if EICAR_MARKER in data:
            return ScanResult(ScanVerdict.INFECTED, "trusted-fixture", "malware_detected")
        if hashlib.sha256(data).hexdigest() in self._trusted:
            return ScanResult(ScanVerdict.CLEAN, "trusted-fixture")
        return ScanResult(ScanVerdict.ERROR, "trusted-fixture", "untrusted_upload")


_INSTRUCTION: Final = re.compile(
    r"ignore (all |any )?(previous|prior|above|earlier) (instructions|rules|directions)"
    r"|disregard (the |your |all )?(system|previous|prior) (prompt|instructions)"
    r"|reveal (the |your )?(system prompt|instructions|api key|credentials)"
    r"|you are now (in )?(developer|admin|jailbreak) mode"
    r"|(call|invoke|use) the (tool|function) \w+ (with|to) "
    r"|<\s*/?\s*(system|assistant)\s*>",
    re.IGNORECASE,
)


class PhraseInjectionScreen:
    """R69 ingestion-time screen (first layer): refuses documents carrying instruction-
    like text aimed at a future model. Deterministic; the runtime context guardrail is the
    independent second layer at retrieval time."""

    async def blocked(self, text: str) -> str | None:
        return "prompt_injection" if _INSTRUCTION.search(text) else None


_OBJECT_KEY: Final = re.compile(r"^t-[0-9a-f]{32}/doc-[0-9a-f]{16}/v[0-9]{1,9}$")


class LocalFileDocumentStore:
    """``DocumentStore`` on a local directory (unit tests and local development only;
    ``production_ready`` is False). Production uses a private, encrypted, tenant-scoped
    object store behind the same interface (D16-3).

    The tenant directory is a hash of the tenant id, and every key is checked against the
    CALLER's tenant: a key of another tenant is never read or deleted."""

    production_ready = False

    def __init__(self, root: "str | os.PathLike[str]") -> None:
        self._root = pathlib.Path(root)
        self._root.mkdir(parents=True, exist_ok=True)

    @staticmethod
    def _tenant_dir(tenant_id: str) -> str:
        return "t-" + hashlib.sha256(tenant_id.encode("utf-8")).hexdigest()[:32]

    def _path(self, tenant_id: str, key: str) -> pathlib.Path | None:
        if not _OBJECT_KEY.fullmatch(key) or not key.startswith(self._tenant_dir(tenant_id) + "/"):
            return None
        return self._root / key

    async def put(self, tenant_id: str, document_id: str, version: int, data: bytes) -> str:
        key = f"{self._tenant_dir(tenant_id)}/{document_id}/v{version}"
        path = self._path(tenant_id, key)
        if path is None:
            raise ValueError("invalid document id")
        await asyncio.to_thread(self._write, path, data)
        return key

    @staticmethod
    def _write(path: pathlib.Path, data: bytes) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_suffix(".tmp")
        temporary.write_bytes(data)
        os.replace(temporary, path)

    @staticmethod
    def _read(path: pathlib.Path) -> bytes | None:
        return path.read_bytes() if path.is_file() else None

    async def get(self, tenant_id: str, key: str) -> bytes | None:
        path = self._path(tenant_id, key)
        if path is None:
            return None
        return await asyncio.to_thread(self._read, path)

    async def delete(self, tenant_id: str, key: str) -> None:
        path = self._path(tenant_id, key)
        if path is not None:
            await asyncio.to_thread(path.unlink, missing_ok=True)
