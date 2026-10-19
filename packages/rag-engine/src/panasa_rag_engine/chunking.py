"""Deterministic chunking with overlap. Paragraph-aware: chunks end on paragraph or
sentence boundaries where possible; Markdown headings become the chunk's ``section``."""

import re
from typing import Final

from panasa_rag_engine.models import ChunkingConfig, ChunkText

_HEADING: Final = re.compile(r"^\s{0,3}#{1,6}\s+(.+?)\s*#*\s*$")
_BREAKS: Final = ("\n\n", "\n", ". ", "? ", "! ", "; ", ", ", " ")


def _cut(text: str, start: int, limit: int) -> int:
    """The end of a chunk starting at ``start``: the last natural break before ``limit``."""
    end = min(len(text), start + limit)
    if end == len(text):
        return end
    window = text[start:end]
    for sep in _BREAKS:
        at = window.rfind(sep)
        if at > limit // 2:
            return start + at + len(sep)
    return end


def _sections(text: str) -> list[tuple[int, str]]:
    found: list[tuple[int, str]] = []
    offset = 0
    for line in text.splitlines(keepends=True):
        match = _HEADING.match(line)
        if match:
            found.append((offset, match.group(1)[:200]))
        offset += len(line)
    return found


def chunk_text(text: str, config: ChunkingConfig) -> list[ChunkText]:
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    sections = _sections(text)
    chunks: list[ChunkText] = []
    start = 0
    while start < len(text):
        while start < len(text) and text[start].isspace():
            start += 1
        if start >= len(text):
            break
        end = _cut(text, start, config.chunk_chars)
        body = text[start:end].strip()
        if body:
            section = None
            for offset, title in sections:
                if offset <= start:
                    section = title
                else:
                    break
            chunks.append(ChunkText(len(chunks), body, start, end, section))
        if end >= len(text):
            break
        start = max(end - config.overlap_chars, start + 1)
    return chunks
