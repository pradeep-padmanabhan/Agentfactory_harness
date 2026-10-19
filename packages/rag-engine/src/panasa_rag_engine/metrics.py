"""Retrieval and citation metrics (Step 6.9). Definitions, for one query:

- ``retrieved``: ranked ids returned (the first K are considered);
- ``relevant``: a mapping id → graded relevance (> 0 means relevant).

Recall@K    = |relevant ∩ top-K| / |relevant|                (undefined, None, if no relevant)
Precision@K = |relevant ∩ top-K| / K
MRR         = 1 / rank of the first relevant id in the full ranking (0 if none)
nDCG@K      = DCG@K / IDCG@K, DCG = Σ (2^rel - 1) / log2(rank + 1)
Citation correctness = |cited ∩ supplied ∩ relevant| / |cited|   (1.0 when nothing cited
                       and nothing relevant existed; 0.0 when citations are invented)

Macro averages are taken over the queries where a metric is defined.
"""

import math
from collections.abc import Iterable, Mapping, Sequence


def recall_at_k(retrieved: Sequence[str], relevant: Mapping[str, float], k: int) -> float | None:
    wanted = {r for r, grade in relevant.items() if grade > 0}
    if not wanted:
        return None
    return len(wanted & set(retrieved[:k])) / len(wanted)


def precision_at_k(retrieved: Sequence[str], relevant: Mapping[str, float], k: int) -> float:
    wanted = {r for r, grade in relevant.items() if grade > 0}
    return len(wanted & set(retrieved[:k])) / k if k else 0.0


def reciprocal_rank(retrieved: Sequence[str], relevant: Mapping[str, float]) -> float:
    for rank, item in enumerate(retrieved, start=1):
        if relevant.get(item, 0) > 0:
            return 1.0 / rank
    return 0.0


def ndcg_at_k(retrieved: Sequence[str], relevant: Mapping[str, float], k: int) -> float | None:
    gains = sorted((g for g in relevant.values() if g > 0), reverse=True)
    if not gains:
        return None
    dcg = sum(
        (2 ** relevant.get(item, 0) - 1) / math.log2(rank + 1)
        for rank, item in enumerate(retrieved[:k], start=1)
    )
    ideal = sum((2**g - 1) / math.log2(rank + 1) for rank, g in enumerate(gains[:k], start=1))
    return dcg / ideal if ideal else None


def citation_correctness(
    cited: Iterable[str], supplied: Iterable[str], relevant: Mapping[str, float]
) -> float:
    cited_set, supplied_set = set(cited), set(supplied)
    wanted = {r for r, grade in relevant.items() if grade > 0}
    if not cited_set:
        return 1.0 if not wanted else 0.0
    return len(cited_set & supplied_set & wanted) / len(cited_set)


def mean(values: Iterable[float | None]) -> float | None:
    defined = [v for v in values if v is not None]
    return sum(defined) / len(defined) if defined else None


def percentile(values: Sequence[float], p: float) -> float:
    """Nearest-rank percentile (p in 0..100)."""
    if not values:
        raise ValueError("no values")
    ordered = sorted(values)
    rank = max(1, math.ceil(p / 100 * len(ordered)))
    return ordered[rank - 1]
