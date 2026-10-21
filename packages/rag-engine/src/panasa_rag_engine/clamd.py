"""ClamAV ``clamd`` scanner adapter (D16-C C2, UNDER REVIEW: not approved for production).

Standard library only: the clamd INSTREAM protocol over TCP. FAIL CLOSED: only a positive
``stream: OK`` answer from a daemon whose signatures are fresh is ``CLEAN``. Every other
outcome refuses the upload:

==========================================  ==========  ====================================
outcome                                     verdict     reason code
==========================================  ==========  ====================================
a signature matched (``... FOUND``)         INFECTED    ``malware_detected``
a scan limit was exceeded (requires         ERROR       ``malware_scan_limits_exceeded``
``AlertExceedsMax yes``: archive depth,
file count, scan size, decompression)
signatures older than ``max_signature_age``  ERROR       ``malware_signatures_stale``
daemon unreachable, timed out, refused      ERROR       ``malware_scanner_unavailable``
data larger than ``max_stream_bytes``       ERROR       ``malware_scan_too_large``
any other / malformed answer                ERROR       ``malware_scan_failed``
==========================================  ==========  ====================================

Freshness is checked on EVERY scan (``VERSION`` reports the daily signature build time).
clamd has no transport encryption or authentication: in a VPC it must be reachable only
from the ingestion workload (private subnet, security group), which is part of the
deployment review, not of this adapter.
"""

import asyncio
import contextlib
import re
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Final

from panasa_rag_engine.interfaces import ScanResult, ScanVerdict

ENGINE: Final = "clamav"
_CHUNK: Final = 64 * 1024
_MAX_ANSWER: Final = 4096
_TRANSPORT: Final = (OSError, TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError)
# "ClamAV 1.5.4/27801/Tue Oct 21 07:24:40 2026"
_VERSION: Final = re.compile(
    r"^ClamAV (?P<engine>[0-9.]+)/(?P<db>[0-9]+)/(?P<built>[A-Za-z]{3} [A-Za-z]{3} +\d{1,2} "
    r"\d{2}:\d{2}:\d{2} \d{4})$"
)


@dataclass(frozen=True, slots=True)
class SignatureStatus:
    engine_version: str
    database_version: int
    built_at: datetime

    def age(self, now: datetime) -> timedelta:
        return now - self.built_at


def parse_version(answer: str) -> SignatureStatus | None:
    match = _VERSION.fullmatch(answer.strip())
    if match is None:
        return None
    try:
        built = datetime.strptime(" ".join(match["built"].split()), "%a %b %d %H:%M:%S %Y")
    except ValueError:
        return None
    return SignatureStatus(match["engine"], int(match["db"]), built.replace(tzinfo=UTC))


def classify(answer: str) -> ScanResult:
    """Map one INSTREAM answer to a verdict (fail closed)."""
    text = answer.strip()
    if text == "stream: OK":
        return ScanResult(ScanVerdict.CLEAN, ENGINE)
    if text.startswith("stream: ") and text.endswith(" FOUND"):
        signature = text.removeprefix("stream: ").removesuffix(" FOUND")
        if signature.startswith("Heuristics.Limits.Exceeded"):
            return ScanResult(ScanVerdict.ERROR, ENGINE, "malware_scan_limits_exceeded")
        return ScanResult(ScanVerdict.INFECTED, ENGINE, "malware_detected")
    if text.endswith("ERROR") and "size limit exceeded" in text.lower():
        return ScanResult(ScanVerdict.ERROR, ENGINE, "malware_scan_too_large")
    return ScanResult(ScanVerdict.ERROR, ENGINE, "malware_scan_failed")


class ClamdScanner:
    """``MalwareScanner`` over a clamd TCP socket."""

    def __init__(
        self,
        host: str,
        port: int,
        *,
        max_signature_age: timedelta = timedelta(hours=24),
        max_stream_bytes: int = 25 * 1024 * 1024,
        timeout_seconds: float = 30.0,
        now: Callable[[], datetime] | None = None,
    ) -> None:
        if max_stream_bytes <= 0 or timeout_seconds <= 0:
            raise ValueError("limits must be positive")
        self._host = host
        self._port = port
        self._max_age = max_signature_age
        self._max_bytes = max_stream_bytes
        self._timeout = timeout_seconds
        self._now = now or (lambda: datetime.now(UTC))

    @property
    def production_ready(self) -> bool:
        return False  # pending the C2 review (image, transport isolation, signature mirror)

    async def _command(self, command: bytes, payload: bytes | None = None) -> tuple[str, bool]:
        """(answer, whether the WHOLE payload and its terminator were sent)."""
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(self._host, self._port), self._timeout
        )
        # The answer is read CONCURRENTLY with streaming: clamd answers early and closes
        # (e.g. "INSTREAM size limit exceeded"), after which writes fail.
        answer = asyncio.ensure_future(reader.readuntil(b"\0"))
        complete = payload is None
        try:
            try:
                writer.write(b"z" + command + b"\0")
                if payload is not None:
                    view = memoryview(payload)
                    for start in range(0, len(view), _CHUNK):
                        if answer.done():
                            break
                        piece = view[start : start + _CHUNK]
                        writer.write(len(piece).to_bytes(4, "big") + piece)
                        await writer.drain()
                    else:
                        writer.write(b"\0\0\0\0")
                        complete = True
                await writer.drain()
            except ConnectionError:
                complete = False  # the daemon answered and closed; its answer is read below
            raw = await asyncio.wait_for(answer, self._timeout)
        except BaseException:
            answer.cancel()
            raise
        finally:
            writer.close()
            with contextlib.suppress(OSError):
                await writer.wait_closed()
        if len(raw) > _MAX_ANSWER:
            raise ValueError("oversized answer")
        return raw.rstrip(b"\0").decode("utf-8", errors="replace"), complete

    async def signatures(self) -> SignatureStatus | None:
        try:
            return parse_version((await self._command(b"VERSION"))[0])
        except (*_TRANSPORT, ValueError):
            return None

    async def scan(self, data: bytes) -> ScanResult:
        if len(data) > self._max_bytes:
            return ScanResult(ScanVerdict.ERROR, ENGINE, "malware_scan_too_large")
        status = await self.signatures()
        if status is None:
            return ScanResult(ScanVerdict.ERROR, ENGINE, "malware_scanner_unavailable")
        if status.age(self._now()) > self._max_age:
            return ScanResult(ScanVerdict.ERROR, ENGINE, "malware_signatures_stale")
        try:
            answer, complete = await self._command(b"INSTREAM", data)
        except _TRANSPORT:
            return ScanResult(ScanVerdict.ERROR, ENGINE, "malware_scanner_unavailable")
        except ValueError:
            return ScanResult(ScanVerdict.ERROR, ENGINE, "malware_scan_failed")
        result = classify(answer)
        if result.verdict is ScanVerdict.CLEAN and not complete:
            # an "OK" before the whole stream was sent can only describe a partial scan
            return ScanResult(ScanVerdict.ERROR, ENGINE, "malware_scan_failed")
        return result


__all__ = ["ClamdScanner", "SignatureStatus", "classify", "parse_version"]
