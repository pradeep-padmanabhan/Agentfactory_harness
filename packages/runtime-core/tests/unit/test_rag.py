import pytest
from pydantic import ValidationError

from panasa_runtime_core.contracts import RAGQuery, RetrievalResult, RetrievedChunk
from panasa_runtime_core.testing.builders import KB_REF


@pytest.mark.parametrize("top_k", [0, 51])
def test_top_k_bounds(top_k: int) -> None:
    with pytest.raises(ValidationError):
        RAGQuery(knowledge_base=KB_REF, query="q", top_k=top_k)


def test_query_defaults() -> None:
    query = RAGQuery(knowledge_base=KB_REF, query="refund policy")
    assert query.top_k == 5
    assert query.filters == {}


def test_result_is_bounded() -> None:
    chunk = RetrievedChunk(content="c", source_ref="doc-1#0", score=0.8)
    assert len(RetrievalResult(chunks=(chunk,) * 50).chunks) == 50
    with pytest.raises(ValidationError):
        RetrievalResult(chunks=(chunk,) * 51)


def test_filters_bounded() -> None:
    with pytest.raises(ValidationError):
        RAGQuery(knowledge_base=KB_REF, query="q", filters={f"k{i}": "v" for i in range(33)})
