"""draft.15 (Step 6): retrieval provenance, citations and RAG settings, all backward
compatible: existing providers, consumers and definition hashes are unchanged."""

import json

import pytest
from pydantic import ValidationError

from panasa_runtime_core.config.integrity import canonical_definition_json
from panasa_runtime_core.contracts.rag import RetrievalResult, RetrievedChunk
from panasa_runtime_core.contracts.responses import AgentResponse, Citation, RunStatus
from panasa_runtime_core.testing.builders import make_definition

RAG = {
    "rag": {
        "knowledge_base": {"kb_id": "kb-policies", "provider_kb_ref": "local:kb-policies"},
        "top_k": 5,
    }
}


def test_a_pre_draft15_chunk_and_result_still_validate() -> None:
    chunk = RetrievedChunk(content="Refunds within 30 days.", source_ref="doc-1#0", score=0.7)
    assert chunk.chunk_ref is None and chunk.document_id is None and chunk.location is None
    result = RetrievalResult(chunks=(chunk,))
    assert result.evidence_status == "evidence" and result.semantic is None
    assert RetrievalResult.model_validate_json(result.model_dump_json()) == result


def test_provenance_is_bounded_and_typed() -> None:
    chunk = RetrievedChunk(
        content="x",
        source_ref="kb-1:doc-1:v1:0",
        kb_id="kb-1",
        document_id="doc-1",
        document_title="Refund policy",
        chunk_ref="kb-1:doc-1:v1:0",
        location={"chunk": 0, "section": "Refunds"},
    )
    assert chunk.location == {"chunk": 0, "section": "Refunds"}
    with pytest.raises(ValidationError):
        RetrievedChunk(content="x", source_ref="r", location={str(i): i for i in range(9)})
    with pytest.raises(ValidationError):
        RetrievedChunk(content="x", source_ref="r", document_title="t" * 257)
    with pytest.raises(ValidationError):
        RetrievalResult(evidence_status="made_up")  # type: ignore[arg-type]


def test_citations_are_optional_and_legacy_responses_still_parse() -> None:
    legacy = {
        "run_id": "run-" + "a" * 32,
        "session_id": "s-1",
        "status": "completed",
        "output_text": "ok",
    }
    response = AgentResponse.model_validate(legacy)
    assert response.citations == ()
    cited = response.model_copy(
        update={
            "citations": (
                Citation(
                    citation_id="c1",
                    kb_id="kb-1",
                    document_id="doc-1",
                    document_title="Refund policy",
                    chunk_ref="kb-1:doc-1:v1:0",
                    location={"chunk": 0},
                    score=0.82,
                ),
            )
        }
    )
    again = AgentResponse.model_validate(json.loads(cited.model_dump_json()))
    assert again.citations[0].chunk_ref == "kb-1:doc-1:v1:0"
    assert again.status is RunStatus.COMPLETED


@pytest.mark.parametrize(
    "bad",
    [
        {"citation_id": "1"},
        {"citation_id": "c0"},
        {"storage_path": "s3://bucket/key"},  # unknown fields are refused
        {"chunk_ref": ""},
    ],
)
def test_a_citation_refuses_bad_ids_and_extra_fields(bad: dict[str, object]) -> None:
    data = {"citation_id": "c1", "kb_id": "kb-1", "document_id": "doc-1", "chunk_ref": "r", **bad}
    with pytest.raises(ValidationError):
        Citation.model_validate(data)


def test_new_rag_settings_are_hash_neutral_at_default() -> None:
    plain = make_definition(capabilities=RAG)
    explicit = make_definition(
        capabilities={
            "rag": {
                **RAG["rag"],
                "candidate_limit": 30,
                "require_evidence": False,
                "max_evidence_chars": 12_000,
            }
        }
    )
    assert canonical_definition_json(plain) == canonical_definition_json(explicit)
    assert "candidate_limit" not in canonical_definition_json(plain)
    changed = make_definition(capabilities={"rag": {**RAG["rag"], "require_evidence": True}})
    assert canonical_definition_json(changed) != canonical_definition_json(plain)


def test_existing_definitions_with_a_large_top_k_stay_valid() -> None:
    """Backward compatibility: no new validator may refuse a previously valid definition."""
    definition = make_definition(capabilities={"rag": {**RAG["rag"], "top_k": 50}})
    assert definition.capabilities.rag is not None
    assert definition.capabilities.rag.candidate_limit == 30  # effective: max(30, 50)
