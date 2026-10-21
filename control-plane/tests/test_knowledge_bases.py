"""Step 6.1 / 6.11: knowledge-base administration through the Factory API, KB selection by
agents at save and activation, tenant isolation, roles and audit."""

import asyncio
import base64
from pathlib import Path
from typing import Any

import pytest

from tests.conftest import Factory, make_factory, wizard_body
from tests.kb_fixtures import (
    DOCS,
    INJECTION,
    SECRET,
    create_kb,
    kb_factory,
    seeded_kb,
    upload_body,
)

BASE = "/api/v1/platform/knowledge-bases"


@pytest.fixture
async def f(tmp_path: Path) -> Any:
    factory = await kb_factory(tmp_path)
    yield factory
    await asyncio.to_thread(factory.services.supervisor.stop_all)


def _events(f: Factory, event_type: str) -> list[dict[str, Any]]:
    return [e for e in f.services.audit.events("tenant-a") if e["event_type"] == event_type]


async def test_uploads_fail_closed_without_a_malware_scanner(tmp_path: Path) -> None:
    f = await make_factory(tmp_path)  # no trusted fixtures: the default fail-closed scanner
    kb_id = await create_kb(f)
    status, refused = await f.call(
        "dev", "POST", f"{BASE}/{kb_id}/documents", upload_body("refunds.md", DOCS["refunds.md"])
    )
    assert status == 422 and refused["detail"][0]["code"] == "malware_scanner_unavailable"
    _, docs = await f.call("dev", "GET", f"{BASE}/{kb_id}/documents")
    assert [d["status"] for d in docs["items"]] == ["REJECTED"]
    _, record = await f.call("dev", "GET", f"{BASE}/{kb_id}")
    assert record["chunk_count"] == 0 and record["document_count"] == 0
    assert (await asyncio.to_thread(_events, f, "kb.document.rejected"))[-1]["attributes"][
        "reason_code"
    ] == ("malware_scanner_unavailable")


async def test_kb_lifecycle_in_the_legacy_record_shape(f: Factory) -> None:
    kb_id, ids = await seeded_kb(f)
    _, listed = await f.call("analyst", "GET", BASE)
    [record] = listed["items"]
    for key in (
        "kb_id",
        "tenant_id",
        "name",
        "description",
        "source_type",
        "embedding_model",
        "chunk_size_tokens",
        "chunk_overlap_pct",
        "status",
        "document_count",
        "s3_bucket",
        "created_by",
    ):
        assert key in record
    assert record["status"] == "READY" and record["document_count"] == len(DOCS)
    assert record["embedding"]["semantic"] is False  # test embedding: never a quality claim
    assert record["allowed_agents"] == ["*"] and record["chunk_count"] >= len(DOCS)
    _, docs = await f.call("auditor", "GET", f"{BASE}/{kb_id}/documents")
    assert {d["document_id"] for d in docs["items"]} == set(ids.values())
    assert all(d["status"] == "ACTIVE" and d["version"] == 1 for d in docs["items"])
    assert "body" not in docs["items"][0] and "content" not in docs["items"][0]
    assert [
        e["event_type"] for e in await asyncio.to_thread(f.services.audit.events, "tenant-a")
    ].count("kb.document.ingested") == len(DOCS)


@pytest.mark.parametrize(
    ("name", "text", "code"),
    [
        ("tool.exe", "binary", "unsupported_media_type"),
        ("hours.txt", INJECTION, "prompt_injection"),
        ("unknown.md", "A document nobody vouched for.", "untrusted_upload"),
    ],
    ids=["exe", "injection", "untrusted"],
)
async def test_malicious_and_untrusted_uploads_are_refused(
    f: Factory, name: str, text: str, code: str
) -> None:
    kb_id = await create_kb(f)
    status, refused = await f.call(
        "dev", "POST", f"{BASE}/{kb_id}/documents", upload_body(name, text)
    )
    assert status == 422 and refused["detail"][0]["code"] == code


async def test_oversized_and_malformed_bodies_are_refused(f: Factory) -> None:
    kb_id = await create_kb(f)
    big = {"filename": "big.txt", "content_base64": "A" * 3_000_001}
    assert (await f.call("dev", "POST", f"{BASE}/{kb_id}/documents", big))[0] in (413, 422)
    bad = {"filename": "a.txt", "content_base64": "%%%not-base64%%%"}
    status, body = await f.call("dev", "POST", f"{BASE}/{kb_id}/documents", bad)
    assert status == 422 and body["detail"][0]["field"] == "content_base64"
    eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    status, body = await f.call(
        "dev", "POST", f"{BASE}/{kb_id}/documents", upload_body("e.txt", eicar)
    )
    assert status == 422 and body["detail"][0]["code"] == "malware_detected"


async def test_cross_tenant_ids_get_the_same_404_as_unknown_ones(f: Factory) -> None:
    kb_id, ids = await seeded_kb(f)
    doc = ids["refunds.md"]
    for path in (
        f"{BASE}/{kb_id}",
        f"{BASE}/{kb_id}/documents",
        f"{BASE}/kb-0000000000000000",
    ):
        assert (await f.call("dev_b", "GET", path))[0] == 404
    assert (await f.call("dev_b", "DELETE", f"{BASE}/{kb_id}/documents/{doc}"))[0] == 404
    assert (await f.call("admin_b", "DELETE", f"{BASE}/{kb_id}"))[0] == 404
    _, other = await f.call("dev_b", "GET", BASE)
    assert other["items"] == []


async def test_roles_control_kb_administration(f: Factory) -> None:
    kb_id, ids = await seeded_kb(f)
    assert (await f.call("analyst", "POST", BASE, {"name": "x"}))[0] == 403
    assert (await f.call("auditor", "POST", f"{BASE}/{kb_id}/documents", {}))[0] == 403
    access = {"allowed_agents": ["agent-x"]}
    assert (await f.call("dev", "PUT", f"{BASE}/{kb_id}/access", access))[0] == 403
    doc_access = f"{BASE}/{kb_id}/documents/{ids['refunds.md']}/access"
    assert (await f.call("dev", "PUT", doc_access, {"allowed_principals": ["usr-a"]}))[0] == 403
    restricted = upload_body("board.txt", SECRET, allowed_principals=["usr-admin"])
    status, body = await f.call("dev", "POST", f"{BASE}/{kb_id}/documents", restricted)
    assert status == 403 and body["detail"][0]["code"] == "document_access_requires_admin"
    assert (await f.call("dev", "DELETE", f"{BASE}/{kb_id}"))[0] == 403
    status, updated = await f.call("admin", "PUT", f"{BASE}/{kb_id}/access", access)
    assert status == 200 and updated["allowed_agents"] == ["agent-x"]
    assert await asyncio.to_thread(_events, f, "kb.access_changed")


async def test_document_versions_deletion_and_reindexing(f: Factory) -> None:
    kb_id, ids = await seeded_kb(f)
    doc = ids["shipping.md"]
    status, v2 = await f.call(
        "dev",
        "PUT",
        f"{BASE}/{kb_id}/documents/{doc}",
        upload_body("shipping.md", "# Shipping\n\nStandard delivery now takes two working days."),
    )
    assert status == 200 and v2["version"] == 2 and v2["document_id"] == doc
    assert (await f.call("dev", "DELETE", f"{BASE}/{kb_id}/documents/{ids['warranty.txt']}"))[
        0
    ] == (204)
    _, docs = await f.call("dev", "GET", f"{BASE}/{kb_id}/documents")
    assert {d["document_id"] for d in docs["items"]} == {ids["refunds.md"], doc}
    status, configured = await f.call(
        "dev", "PUT", f"{BASE}/{kb_id}/configuration", {"chunk_size_tokens": 100}
    )
    assert status == 200 and configured["status"] == "REINDEX_REQUIRED"
    status, reindexed = await f.call("dev", "POST", f"{BASE}/{kb_id}/reindex")
    assert status == 200 and reindexed["status"] == "READY"
    assert reindexed["chunk_chars"] == 400
    assert await asyncio.to_thread(_events, f, "kb.reindexed") and await asyncio.to_thread(
        _events, f, "kb.document.deleted"
    )


async def test_agents_select_only_kbs_of_their_tenant_that_grant_them(f: Factory) -> None:
    kb_id, _ = await seeded_kb(f)
    status, created = await f.call("dev", "POST", "/api/v1/agents", wizard_body(kb_id=kb_id))
    assert status == 201, created
    agent = created["agent_id"]
    _, detail = await f.call("dev", "GET", f"/api/v1/agents/{agent}")
    assert detail["configuration"]["kb_id"] == kb_id
    version = await asyncio.to_thread(f.services.agents.version, "tenant-a", agent, 1)
    rag = version["artifact"]["definition"]["capabilities"]["rag"]
    assert rag["knowledge_base"]["kb_id"] == kb_id

    # Another tenant's KB is refused exactly like an unknown one.
    status, refused = await f.call("dev_b", "POST", "/api/v1/agents", wizard_body(kb_id=kb_id))
    assert status == 422 and refused["detail"][0]["code"] == "unknown_knowledge_base"

    # A KB restricted to other agents refuses this agent at save and at activation.
    assert (
        await f.call("admin", "PUT", f"{BASE}/{kb_id}/access", {"allowed_agents": ["agent-x"]})
    )[0] == 200
    status, refused = await f.call("dev", "POST", "/api/v1/agents", wizard_body(kb_id=kb_id))
    assert status == 422 and refused["detail"][0]["code"] == "knowledge_base_not_granted"
    status, report = await f.call("dev", "POST", f"/api/v1/agents/{agent}/generate-iac")
    assert status == 422, report  # the saved version no longer validates
    problem = await asyncio.to_thread(
        f.services.agents.kb_activation_problem, "tenant-a", agent, version["artifact"]
    )
    assert problem == "knowledge_base_not_granted"


async def test_a_kb_in_use_cannot_be_deleted(f: Factory) -> None:
    kb_id, _ = await seeded_kb(f)
    status, created = await f.call("dev", "POST", "/api/v1/agents", wizard_body(kb_id=kb_id))
    assert status == 201
    status, body = await f.call("admin", "DELETE", f"{BASE}/{kb_id}")
    assert status == 409 and body["detail"]["code"] == "knowledge_base_in_use"
    assert body["detail"]["agents"] == [created["agent_id"]]
    other = await create_kb(f)
    assert (await f.call("admin", "DELETE", f"{BASE}/{other}"))[0] == 204
    assert (await f.call("dev", "GET", f"{BASE}/{other}"))[0] == 404


async def test_unavailable_sources_and_models_are_refused_explicitly(f: Factory) -> None:
    for body, code in (
        ({"name": "S3", "source_type": "s3"}, "unsupported_configuration"),
        (
            {"name": "B", "embedding_model": "amazon.titan-embed-text-v2:0"},
            "embedding_model_not_available",
        ),
        ({"name": "C", "chunk_size_tokens": 5}, "invalid_value"),
    ):
        status, refused = await f.call("dev", "POST", BASE, body)
        assert status == 422 and refused["detail"][0]["code"] == code
    kb_id = await create_kb(f)
    status, body = await f.call("dev", "POST", f"{BASE}/{kb_id}/presigned-upload", {"files": []})
    assert status == 409 and body["detail"]["error"] == "s3_not_configured"


def test_upload_body_is_base64() -> None:
    body = upload_body("a.txt", "hello")
    assert base64.b64decode(body["content_base64"]) == b"hello"
