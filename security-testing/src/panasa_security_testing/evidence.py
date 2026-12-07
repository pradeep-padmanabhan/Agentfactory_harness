"""Evidence sanitiser and store (AR §9: no secrets, signing keys or sensitive data in evidence).

Every string written as evidence is redacted, then re-scanned; a residual match refuses the
write rather than storing questionable evidence.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

REDACTED = "[REDACTED]"

_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "private_key",
        re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S),
    ),
    ("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("bearer", re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{12,}")),
    ("url_credentials", re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)[^/\s:@]+:[^/\s@]+@")),
    (
        "key_value_secret",
        re.compile(
            r"(?i)\b(password|passwd|secret|token|api[_-]?key|access[_-]?key)"
            r"(\s*[=:]\s*)(?!\[REDACTED\])[^\s,;\"']{4,}"
        ),
    ),
)


def sanitise_text(text: str) -> str:
    for name, pat in _PATTERNS:
        if name == "url_credentials":
            text = pat.sub(lambda m: f"{m.group(1)}{REDACTED}@", text)
        elif name == "key_value_secret":
            text = pat.sub(lambda m: f"{m.group(1)}{m.group(2)}{REDACTED}", text)
        else:
            text = pat.sub(REDACTED, text)
    return text


def residual_findings(text: str) -> list[str]:
    hits = []
    for name, pat in _PATTERNS:
        for m in pat.finditer(text):
            if REDACTED not in m.group(0):
                hits.append(name)
    return hits


def sanitise(value: Any) -> Any:
    if isinstance(value, str):
        return sanitise_text(value)
    if isinstance(value, dict):
        return {sanitise_text(str(k)): sanitise(v) for k, v in value.items()}
    if isinstance(value, list | tuple):
        return [sanitise(v) for v in value]
    return value


class EvidenceRefused(RuntimeError):
    pass


class EvidenceStore:
    """Writes sanitised evidence below one root directory only."""

    def __init__(self, root: Path) -> None:
        self.root = root.resolve()

    def _path(self, name: str) -> Path:
        if not re.fullmatch(r"[A-Za-z0-9_.-]{1,120}", name) or name.startswith("."):
            raise EvidenceRefused(f"invalid evidence name {name!r}")
        path = (self.root / name).resolve()
        if path.parent != self.root:
            raise EvidenceRefused("evidence must stay inside the evidence root")
        return path

    def write_text(self, name: str, text: str) -> Path:
        clean = sanitise_text(text)
        hits = residual_findings(clean)
        if hits:
            raise EvidenceRefused(f"residual sensitive patterns after sanitisation: {hits}")
        path = self._path(name)
        self.root.mkdir(parents=True, exist_ok=True)
        path.write_text(clean, encoding="utf-8", newline="\n")
        return path

    def write_json(self, name: str, data: Any) -> Path:
        return self.write_text(name, json.dumps(sanitise(data), indent=2, sort_keys=True) + "\n")
