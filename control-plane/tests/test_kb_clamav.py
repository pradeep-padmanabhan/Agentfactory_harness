"""D16-C decision 4: KB ingestion through the Factory API with the REVIEWED ClamAV daemon of
the isolated local environment (``deploy/local/compose.yaml``: clamd on an internal network,
reached only through the loopback gateway). Synthetic documents only.

- clean documents are scanned, then indexed;
- malware, scanner outages, stale signatures and scan limits are REFUSED (fail closed),
  and a refused document is never indexed and its bytes are never stored;
- archives and binaries are refused BEFORE the scanner is called (F-C2-2);
- the daemon itself has no network egress.

Skipped when the local clamd is not running, unless ``PANASA_CLAMD_TESTS=required`` (the
gate sets it), in which case an unreachable daemon is a failure."""

import asyncio
import io
import os
import socket
import subprocess
import zipfile
from pathlib import Path
from typing import Any

import pytest
from panasa_rag_engine.interfaces import ScanResult

from tests.conftest import Factory, make_factory
from tests.kb_fixtures import create_kb, upload_body

BASE = "/api/v1/platform/knowledge-bases"
PORT = int(os.environ.get("PANASA_CLAMD_PORT", "3310"))
COMPOSE = Path(__file__).resolve().parents[2] / "deploy" / "local" / "compose.yaml"
EICAR = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
CLEAN = "Refunds over 100 GBP are processed within 30 days of the request."
# The image's bundled signatures cannot update offline (F-C2-1): the local environment
# accepts them for up to 14 days; production requires <= 24 h from a private mirror.
LOCAL_AGE_HOURS = "336"


def _reachable() -> bool:
    try:
        socket.create_connection(("127.0.0.1", PORT), timeout=2).close()
    except OSError:
        return False
    return True


pytestmark = pytest.mark.skipif(
    os.environ.get("PANASA_CLAMD_TESTS") != "required" and not _reachable(),
    reason="local clamd not running (docker compose -f deploy/local/compose.yaml up -d)",
)


class CountingScanner:
    def __init__(self, inner: Any) -> None:
        self.inner = inner
        self.calls = 0

    @property
    def production_ready(self) -> bool:
        return bool(self.inner.production_ready)

    async def scan(self, data: bytes) -> ScanResult:
        self.calls += 1
        result: ScanResult = await self.inner.scan(data)
        return result


async def _factory(tmp_path: Path, **env: str) -> Factory:
    assert _reachable(), "the local clamd gateway must be running"
    settings = {
        "PANASA_KB_SCANNER": "clamd",
        "PANASA_CLAMD_PORT": str(PORT),
        "PANASA_CLAMD_MAX_SIGNATURE_AGE_HOURS": LOCAL_AGE_HOURS,
        **env,
    }
    return await make_factory(tmp_path, **settings)


def _stored_originals(f: Factory) -> list[Path]:
    root = f.services.settings.tenants_dir / "documents"
    return [p for p in root.rglob("*") if p.is_file()] if root.exists() else []


async def _upload(f: Factory, kb_id: str, name: str, data: bytes | str) -> tuple[int, Any]:
    raw = data.encode() if isinstance(data, str) else data
    import base64

    body = {"filename": name, "content_base64": base64.b64encode(raw).decode()}
    return await f.call("dev", "POST", f"{BASE}/{kb_id}/documents", body)


async def test_a_clean_document_is_scanned_by_clamd_then_indexed(tmp_path: Path) -> None:
    f = await _factory(tmp_path)
    spy = CountingScanner(f.services.knowledge._scanner)
    f.services.knowledge._scanner = spy
    kb_id = await create_kb(f)
    status, document = await f.call(
        "dev", "POST", f"{BASE}/{kb_id}/documents", upload_body("refunds.md", CLEAN)
    )
    assert status == 201 and document["status"] == "ACTIVE", document
    assert spy.calls == 1
    _, record = await f.call("dev", "GET", f"{BASE}/{kb_id}")
    assert record["chunk_count"] >= 1 and record["document_count"] == 1
    assert len(_stored_originals(f)) == 1


async def test_malware_is_refused_never_indexed_and_never_stored(tmp_path: Path) -> None:
    f = await _factory(tmp_path)
    kb_id = await create_kb(f)
    # the standard EICAR file: its signature matches at the start of a file
    status, refused = await _upload(f, kb_id, "notes.txt", EICAR)
    assert status == 422 and refused["detail"][0]["code"] == "malware_detected"
    _, docs = await f.call("dev", "GET", f"{BASE}/{kb_id}/documents")
    assert [d["status"] for d in docs["items"]] == ["REJECTED"]
    _, record = await f.call("dev", "GET", f"{BASE}/{kb_id}")
    assert record["chunk_count"] == 0 and _stored_originals(f) == []
    events = await asyncio.to_thread(f.services.audit.events, "tenant-a")
    rejected = [e for e in events if e["event_type"] == "kb.document.rejected"]
    assert rejected[-1]["attributes"]["reason_code"] == "malware_detected"


def _zip(name: str, data: bytes) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(name, data)
    return buffer.getvalue()


@pytest.mark.parametrize(
    ("name", "code"),
    [("bundle.zip", "unsupported_media_type"), ("bundle.txt", "invalid_document_structure")],
)
async def test_archives_are_refused_before_the_scanner_runs(
    tmp_path: Path, name: str, code: str
) -> None:
    f = await _factory(tmp_path)
    spy = CountingScanner(f.services.knowledge._scanner)
    f.services.knowledge._scanner = spy
    kb_id = await create_kb(f)
    status, refused = await _upload(f, kb_id, name, _zip("a.bin", bytes(1024) + EICAR.encode()))
    assert status == 422 and refused["detail"][0]["code"] == code
    assert spy.calls == 0 and _stored_originals(f) == []


async def test_stale_signatures_refuse_every_upload(tmp_path: Path) -> None:
    f = await _factory(tmp_path, PANASA_CLAMD_MAX_SIGNATURE_AGE_HOURS="1")
    kb_id = await create_kb(f)
    status, refused = await _upload(f, kb_id, "refunds.md", CLEAN)
    assert status == 422 and refused["detail"][0]["code"] == "malware_signatures_stale"
    assert _stored_originals(f) == []


async def test_a_scanner_outage_refuses_every_upload(tmp_path: Path) -> None:
    f = await _factory(tmp_path, PANASA_CLAMD_PORT="9")  # nothing listens: an outage
    kb_id = await create_kb(f)
    status, refused = await _upload(f, kb_id, "refunds.md", CLEAN)
    assert status == 422 and refused["detail"][0]["code"] == "malware_scanner_unavailable"
    assert _stored_originals(f) == []


@pytest.mark.parametrize(
    "env",
    [
        {"PANASA_CLAMD_HOST": "10.0.0.5"},  # never a non-loopback scanner locally
        {"PANASA_CLAMD_MAX_SIGNATURE_AGE_HOURS": "100000"},
        {"PANASA_CLAMD_PORT": "not-a-port"},
    ],
)
async def test_misconfiguration_falls_back_to_refusing_not_to_skipping(
    tmp_path: Path, env: dict[str, str]
) -> None:
    f = await _factory(tmp_path, **env)
    kb_id = await create_kb(f)
    status, refused = await _upload(f, kb_id, "refunds.md", CLEAN)
    assert status == 422 and refused["detail"][0]["code"] == "malware_scanner_unavailable"


async def test_an_oversized_upload_is_refused_before_scanning(tmp_path: Path) -> None:
    f = await _factory(tmp_path)
    kb_id = await create_kb(f)
    status, _ = await _upload(f, kb_id, "big.txt", "a" * 600_000)  # over the API body limit
    assert status == 413 and _stored_originals(f) == []


def test_the_local_clamd_has_no_egress() -> None:
    probe = subprocess.run(  # noqa: S603 - fixed argv
        [  # noqa: S607 - the developer's docker CLI
            "docker",
            "compose",
            "-f",
            str(COMPOSE),
            "exec",
            "-T",
            "clamav",
            "sh",
            "-c",
            "wget -q -T 5 -O- https://1.1.1.1 >/dev/null 2>&1 && echo CONNECTED || echo refused",
        ],
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert probe.stdout.strip() == "refused", (probe.stdout, probe.stderr)
