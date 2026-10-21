"""D16-C C2 finding F-C2-2 mitigation: clamd trims an archive member to ``MaxFileSize`` and
scans only that prefix, WITHOUT an alert, so content past the limit inside a ZIP is never
scanned. Panasa therefore never relies on ClamAV for archive or decompression limits:
validation refuses every archive and every binary or oversized upload BEFORE the scanner
runs, whatever the file is named."""

import gzip
import io
import zipfile

import pytest

from panasa_rag_engine.ingestion import (
    MAX_DOCUMENT_BYTES,
    IngestionRefusedError,
    Upload,
    validate,
)

EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + b"EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


def _zip(name: str, data: bytes) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr(name, data)
    return buffer.getvalue()


ZIP_BOMB = _zip("zeros.bin", bytes(50 * 1024 * 1024))
EICAR_PAST_LIMIT = _zip("padded.bin", bytes(27 * 1024 * 1024) + EICAR)
GZIP_BOMB = gzip.compress(bytes(50 * 1024 * 1024))


@pytest.mark.parametrize("filename", ["bomb.zip", "bomb.gz", "archive.7z", "file.docx"])
def test_archive_types_are_unsupported(filename: str) -> None:
    with pytest.raises(IngestionRefusedError) as refused:
        validate(Upload(filename, ZIP_BOMB))
    assert refused.value.code == "unsupported_media_type"


@pytest.mark.parametrize(
    "data",
    [ZIP_BOMB, EICAR_PAST_LIMIT, GZIP_BOMB],
    ids=["zip_bomb", "eicar_past_limit", "gzip_bomb"],
)
@pytest.mark.parametrize("filename", ["notes.txt", "notes.md", "notes.json"])
def test_an_archive_renamed_as_text_is_refused_before_scanning(filename: str, data: bytes) -> None:
    assert len(data) < MAX_DOCUMENT_BYTES  # small on the wire: the size limit alone is not it
    with pytest.raises(IngestionRefusedError) as refused:
        validate(Upload(filename, data))
    assert refused.value.code == "invalid_document_structure"


def test_oversized_text_is_refused_before_scanning() -> None:
    with pytest.raises(IngestionRefusedError) as refused:
        validate(Upload("big.txt", b"a" * (MAX_DOCUMENT_BYTES + 1)))
    assert refused.value.code == "document_too_large"
