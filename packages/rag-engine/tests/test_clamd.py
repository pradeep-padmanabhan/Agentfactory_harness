"""D16-C C2: the clamd adapter fails closed. A scripted fake daemon (real TCP, real INSTREAM
framing) answers each case; only ``stream: OK`` from fresh signatures is CLEAN.

The same adapter is exercised against the REAL ClamAV container when ``PANASA_CLAMD`` is
set (``tests/test_clamd_live.py`` and the C2 review harness)."""

import asyncio
from collections.abc import AsyncIterator, Callable
from datetime import UTC, datetime, timedelta

import pytest

from panasa_rag_engine.clamd import ClamdScanner, classify, parse_version
from panasa_rag_engine.interfaces import MalwareScanner, ScanVerdict

NOW = datetime(2026, 10, 21, 12, 0, tzinfo=UTC)
FRESH = "ClamAV 1.5.4/27801/Wed Oct 21 07:24:40 2026"
STALE = "ClamAV 1.5.4/27790/Sat Oct 10 07:24:40 2026"


class EarlyAnswerClamd:
    """Answers after ``after`` streamed bytes and closes, like clamd's size limit."""

    def __init__(self, answer: str, after: int) -> None:
        self.answer = answer
        self.after = after

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        command = (await reader.readuntil(b"\0")).rstrip(b"\0")
        if command == b"zVERSION":
            writer.write(FRESH.encode() + b"\0")
        else:
            received = 0
            while received < self.after:
                size = int.from_bytes(await reader.readexactly(4), "big")
                await reader.readexactly(size)
                received += size
            writer.write(self.answer.encode() + b"\0")
        await writer.drain()
        writer.close()


class FakeClamd:
    """``version``: the VERSION answer (or None: close without answering); ``verdict``:
    called with the streamed bytes, returns the INSTREAM answer (or None: never answer)."""

    def __init__(self, version: str | None, verdict: Callable[[bytes], str | None]) -> None:
        self.version = version
        self.verdict = verdict
        self.streams: list[bytes] = []

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        command = (await reader.readuntil(b"\0")).rstrip(b"\0")
        if command == b"zVERSION":
            if self.version is not None:
                writer.write(self.version.encode() + b"\0")
        elif command == b"zINSTREAM":
            data = bytearray()
            while True:
                size = int.from_bytes(await reader.readexactly(4), "big")
                if size == 0:
                    break
                data += await reader.readexactly(size)
            self.streams.append(bytes(data))
            answer = self.verdict(bytes(data))
            if answer is None:
                await asyncio.sleep(10)
            else:
                writer.write(answer.encode() + b"\0")
        await writer.drain()
        writer.close()


@pytest.fixture
async def daemon() -> AsyncIterator[Callable[..., ClamdScanner]]:
    servers: list[asyncio.AbstractServer] = []

    async def start(fake: FakeClamd, **kw: object) -> ClamdScanner:
        server = await asyncio.start_server(fake.handle, "127.0.0.1", 0)
        servers.append(server)
        port = server.sockets[0].getsockname()[1]
        return ClamdScanner("127.0.0.1", port, now=lambda: NOW, **kw)  # type: ignore[arg-type]

    yield start  # type: ignore[misc]
    for server in servers:
        server.close()
        await server.wait_closed()


def _eicar_aware(data: bytes) -> str:
    if b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE" in data:
        return "stream: Eicar-Test-Signature FOUND"
    return "stream: OK"


async def test_is_a_malware_scanner_and_not_yet_production_ready(daemon: object) -> None:
    scanner = await daemon(FakeClamd(FRESH, _eicar_aware))  # type: ignore[operator]
    assert isinstance(scanner, MalwareScanner)
    assert scanner.production_ready is False


async def test_clean_and_infected(daemon: object) -> None:
    fake = FakeClamd(FRESH, _eicar_aware)
    scanner = await daemon(fake)  # type: ignore[operator]
    clean = await scanner.scan(b"a plain policy document")
    assert clean.verdict is ScanVerdict.CLEAN
    infected = await scanner.scan(
        b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!"
    )
    assert infected.verdict is ScanVerdict.INFECTED and infected.reason_code == "malware_detected"
    assert fake.streams[0] == b"a plain policy document"  # streamed intact


async def test_large_documents_are_streamed_in_chunks(daemon: object) -> None:
    fake = FakeClamd(FRESH, _eicar_aware)
    scanner = await daemon(fake)  # type: ignore[operator]
    body = bytes(range(256)) * 4096  # 1 MiB
    assert (await scanner.scan(body)).verdict is ScanVerdict.CLEAN
    assert fake.streams == [body]


async def test_stale_signatures_refuse_without_scanning(daemon: object) -> None:
    fake = FakeClamd(STALE, _eicar_aware)
    scanner = await daemon(fake)  # type: ignore[operator]
    result = await scanner.scan(b"anything")
    assert result.verdict is ScanVerdict.ERROR and result.reason_code == "malware_signatures_stale"
    assert fake.streams == []


@pytest.mark.parametrize("version", [None, "garbage", "ClamAV 1.5.4"])
async def test_unknown_signature_state_refuses(daemon: object, version: str | None) -> None:
    scanner = await daemon(FakeClamd(version, _eicar_aware))  # type: ignore[operator]
    result = await scanner.scan(b"anything")
    assert result.verdict is ScanVerdict.ERROR
    assert result.reason_code == "malware_scanner_unavailable"


async def test_unreachable_daemon_refuses() -> None:
    scanner = ClamdScanner("127.0.0.1", 9, timeout_seconds=1.0, now=lambda: NOW)
    result = await scanner.scan(b"anything")
    assert result.verdict is ScanVerdict.ERROR
    assert result.reason_code == "malware_scanner_unavailable"


async def test_a_hanging_scan_times_out_and_refuses(daemon: object) -> None:
    scanner = await daemon(FakeClamd(FRESH, lambda _: None), timeout_seconds=0.5)  # type: ignore[operator]
    result = await scanner.scan(b"anything")
    assert result.verdict is ScanVerdict.ERROR
    assert result.reason_code == "malware_scanner_unavailable"


async def test_oversized_input_is_refused_before_contacting_the_daemon(daemon: object) -> None:
    fake = FakeClamd(FRESH, _eicar_aware)
    scanner = await daemon(fake, max_stream_bytes=10)  # type: ignore[operator]
    result = await scanner.scan(b"01234567890")
    assert result.reason_code == "malware_scan_too_large" and fake.streams == []


@pytest.mark.parametrize(
    ("answer", "verdict", "code"),
    [
        ("stream: OK", ScanVerdict.CLEAN, None),
        ("stream: Win.Test.EICAR_HDB-1 FOUND", ScanVerdict.INFECTED, "malware_detected"),
        (
            "stream: Heuristics.Limits.Exceeded.MaxRecursion FOUND",
            ScanVerdict.ERROR,
            "malware_scan_limits_exceeded",
        ),
        (
            "stream: Heuristics.Limits.Exceeded.MaxScanSize FOUND",
            ScanVerdict.ERROR,
            "malware_scan_limits_exceeded",
        ),
        ("INSTREAM size limit exceeded. ERROR", ScanVerdict.ERROR, "malware_scan_too_large"),
        ("stream: Can't allocate memory ERROR", ScanVerdict.ERROR, "malware_scan_failed"),
        ("", ScanVerdict.ERROR, "malware_scan_failed"),
        ("OK", ScanVerdict.ERROR, "malware_scan_failed"),
        ("stream: OK extra", ScanVerdict.ERROR, "malware_scan_failed"),
    ],
)
def test_answers_are_classified_fail_closed(
    answer: str, verdict: ScanVerdict, code: str | None
) -> None:
    result = classify(answer)
    assert result.verdict is verdict and result.reason_code == code


def test_version_parsing() -> None:
    status = parse_version(FRESH)
    assert status is not None and status.database_version == 27801
    assert status.built_at == datetime(2026, 10, 21, 7, 24, 40, tzinfo=UTC)
    assert status.age(NOW) == timedelta(hours=4, minutes=35, seconds=20)
    assert parse_version("ClamAV 1.5.4/27801/Wed Oct  1 07:24:40 2026") is not None
    assert parse_version("ClamAV 1.5.4/x/Wed Oct 21 07:24:40 2026") is None


@pytest.mark.parametrize(
    ("answer", "code"),
    [
        ("INSTREAM size limit exceeded. ERROR", "malware_scan_too_large"),
        ("stream: OK", "malware_scan_failed"),  # an OK for a partial stream is never clean
    ],
)
async def test_an_early_answer_mid_stream_is_read_and_fails_closed(
    daemon: object, answer: str, code: str
) -> None:
    scanner = await daemon(EarlyAnswerClamd(answer, after=256 * 1024))  # type: ignore[operator]
    result = await scanner.scan(bytes(8 * 1024 * 1024))
    assert result.verdict is ScanVerdict.ERROR and result.reason_code == code
