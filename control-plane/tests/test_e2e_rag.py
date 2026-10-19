"""Step 6 END TO END with REAL runtime processes (LOCAL_MOCK, reference engine AND
LangGraph): Factory KB → agent selection → deployment → playground → Runtime HTTP →
Harness → RAG engine → Model Gateway, with citations re-checked against the caller.

The local model is the deterministic mock and the embedding/reranker are the RAG engine's
TEST adapters: these tests prove authorisation, provenance and wiring, NOT answer or
semantic retrieval quality."""

import sqlite3
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest

from tests.conftest import Factory, wizard_body
from tests.kb_fixtures import SECRET, kb_factory, seeded_kb, upload_body
from tests.test_e2e_processes import ACTIVATION, _deploy, _log, _play, _update

BASE = "/api/v1/platform/knowledge-bases"
INSUFFICIENT = "I could not find enough information in the knowledge base to answer this question."


@pytest.fixture(params=["local", "langgraph"])
async def f(request: pytest.FixtureRequest, tmp_path: Path) -> AsyncIterator[Factory]:
    factory = await kb_factory(tmp_path, PANASA_ENGINE=request.param, **ACTIVATION)
    yield factory
    factory.services.supervisor.stop_all()
    egress = factory.services.settings.data_dir / "egress_attempts.log"
    assert not egress.exists() or not egress.read_text(encoding="utf-8").strip()


def _rag(kb_id: str, **settings: Any) -> dict[str, Any]:
    return {
        "knowledge_base": {
            "enabled": True,
            "kb_id": kb_id,
            "top_k": 3,
            "hybrid_mode": True,
            **settings,
        }
    }


async def _kb_agent(f: Factory, name: str, kb_id: str, **settings: Any) -> str:
    body = wizard_body(name, tool_instances=[], **_rag(kb_id, **settings))
    status, created = await f.call("dev", "POST", "/api/v1/agents", body)
    assert status == 201, created
    record = await _deploy(f, created["agent_id"])
    assert record["status"] == "ACTIVE", (record["failure_reason"], record["failed_stage"], _log(f))
    return str(created["agent_id"])


def _audit_types(f: Factory, agent: str) -> list[str]:
    folder = f.services.settings.runtimes_dir / "tenant-a" / agent
    out: list[str] = []
    for path in folder.rglob("audit.jsonl"):
        for line in path.read_text(encoding="utf-8").splitlines():
            if '"event_type":"' in line:
                out.append(line.split('"event_type":"')[1].split('"')[0])
    return out


async def test_single_agent_answers_with_authorised_citations(f: Factory) -> None:
    kb_id, ids = await seeded_kb(f)
    status, secret = await f.call(
        "admin",
        "POST",
        f"{BASE}/{kb_id}/documents",
        upload_body("board.txt", SECRET, title="Board minutes", allowed_principals=["usr-admin"]),
    )
    assert status == 201, secret
    agent = await _kb_agent(f, "Policy bot", kb_id)

    reply = await _play(f, agent, "How many days do I have to request a refund?")
    assert reply["run_status"] == "SUCCESS" and reply["evidence_status"] == "evidence", reply
    cited = {c["document_id"] for c in reply["citations"]}
    assert ids["refunds.md"] in cited and secret["document_id"] not in cited
    first = reply["citations"][0]
    assert first["citation_id"] == "c1" and first["chunk_ref"].startswith(f"{kb_id}:")
    assert set(first) <= {
        "citation_id",
        "kb_id",
        "document_id",
        "document_title",
        "chunk_ref",
        "location",
        "score",
    }
    assert reply["metrics"]["kb_retrievals"] == len(reply["citations"])
    stages = reply["metrics"]["latency"]["stages_ms"]
    assert {"input_controls", "retrieval", "context_controls", "context_assembly", "model"} <= set(
        stages
    )
    assert "kb.retrieval" in _audit_types(f, agent)

    # Document ACL: only the permitted principal ever sees the restricted document.
    dev = await _play(f, agent, "What is the merger code name?", who="dev")
    assert secret["document_id"] not in {c["document_id"] for c in dev["citations"]}
    admin = await _play(f, agent, "What is the merger code name?", who="admin")
    assert secret["document_id"] in {c["document_id"] for c in admin["citations"]}

    # Deleting a document removes it from retrieval and citations at once.
    path = f"{BASE}/{kb_id}/documents/{ids['refunds.md']}"
    assert (await f.call("dev", "DELETE", path))[0] == 204
    after = await _play(f, agent, "How many days do I have to request a refund?")
    assert ids["refunds.md"] not in {c["document_id"] for c in after["citations"]}

    # Revoking the agent's KB access after deployment: the runtime retrieves nothing.
    revoke = {"allowed_agents": ["some-other-agent"]}
    assert (await f.call("admin", "PUT", f"{BASE}/{kb_id}/access", revoke))[0] == 200
    revoked = await _play(f, agent, "How long is the warranty?")
    assert revoked["evidence_status"] == "no_knowledge_base" and revoked["citations"] == []


async def test_required_evidence_missing_is_an_explicit_refusal(f: Factory) -> None:
    status, kb = await f.call("dev", "POST", BASE, {"name": "Empty", "source_type": "upload"})
    assert status == 201
    agent = await _kb_agent(f, "Strict bot", kb["kb_id"], require_evidence=True)
    reply = await _play(f, agent, "What is the refund policy?")
    assert reply["run_status"] == "SUCCESS" and reply["message"] == INSUFFICIENT
    assert reply["citations"] == [] and reply["evidence_status"] == "insufficient_evidence"
    assert reply["metrics"]["tokens"]["input_tokens"] in (0, None)  # no model call


async def test_orchestrator_delegates_to_a_kb_specialist_without_gaining_its_kb(
    f: Factory,
) -> None:
    kb_id, _ = await seeded_kb(f)
    specialist = await _kb_agent(f, "Policy specialist", kb_id)
    body = wizard_body("Coordinator", tool_instances=[])
    body["agent_type"] = "orchestrator"
    body["configuration"]["orchestration"] = {
        "sub_agents": [{"agent_id": specialist, "capability_description": "policy answers"}],
        "execution_mode": "sequential",
        "limits": {"tree_cost_budget_usd": 1.0},
    }
    status, created = await f.call("dev", "POST", "/api/v1/agents", body)
    assert status == 201, created
    orchestrator = created["agent_id"]
    await _update(
        f,
        specialist,
        "accept the coordinator",
        delegation_acceptance=[
            {
                "orchestrator_agent_id": orchestrator,
                "max_risk": "MEDIUM",
                "accept_delegated_subjects": True,
            }
        ],
    )
    assert (await _deploy(f, specialist))["status"] == "ACTIVE"
    await _update(f, orchestrator, "pin the accepting specialist")
    record = await _deploy(f, orchestrator)
    assert record["status"] == "ACTIVE", (record["failure_reason"], _log(f))

    reply = await _play(f, orchestrator, "How many days do I have to request a refund?")
    assert reply["run_status"] == "SUCCESS" and "mock answer" in reply["message"], reply
    assert reply["citations"] == []  # specialist evidence is not forwarded (D15-4)
    assert reply["evidence_status"] is None  # the parent has no KB of its own
    assert "kb.retrieval" in _audit_types(f, specialist)
    assert "kb.retrieval" not in _audit_types(f, orchestrator)
    # The parent's definition never names the specialist's KB.
    _, detail = await f.call("dev", "GET", f"/api/v1/agents/{orchestrator}")
    assert detail["configuration"].get("kb_id") in (None, "")
    tree = f.services.settings.tenants_dir / "tenant-a" / "tree_spend.sqlite"
    with sqlite3.connect(tree) as db:
        rows = db.execute("SELECT run_ref FROM tree_attempts").fetchall()
    assert rows  # the specialist's model call was charged to the shared tree
