"""Local subject-key file (``SubjectKeySecretStore``), created on first use.

The key is random (``os.urandom``), stored only in the local data directory (never in
source, catalog, definitions, checkpoints or logs), and is a DEVELOPMENT stand-in for the
customer's secret store. The file holds versions with supersede/revoke timestamps and a
monotonic generation.
"""

import base64
import contextlib
import json
import os
import threading
from collections.abc import Sequence
from datetime import datetime
from pathlib import Path
from typing import Any

from agent_harness.key_ring import StoredSubjectKey

KEY_BYTES = 32


class LocalKeyFile:
    def __init__(self, path: Path) -> None:
        self._path = path
        self._lock = threading.Lock()
        path.parent.mkdir(parents=True, exist_ok=True)
        with self._lock:
            if not path.exists():
                self._write(
                    {
                        "generation": 1,
                        "versions": {
                            "1": {
                                "material": base64.b64encode(os.urandom(KEY_BYTES)).decode(),
                                "superseded_at": None,
                                "revoked_at": None,
                            }
                        },
                    }
                )

    def _write(self, document: dict[str, Any]) -> None:
        temporary = self._path.with_suffix(".tmp")
        temporary.write_text(json.dumps(document), encoding="utf-8")
        with contextlib.suppress(OSError):
            os.chmod(temporary, 0o600)  # best effort (POSIX); Windows uses the user profile
        os.replace(temporary, self._path)

    def _read(self) -> dict[str, Any]:
        document = json.loads(self._path.read_text(encoding="utf-8"))
        if not isinstance(document, dict) or not isinstance(document.get("versions"), dict):
            raise OSError("local key file is unreadable")
        return document

    async def generation(self) -> int:
        return int(str(self._read()["generation"]))

    async def load(self) -> Sequence[StoredSubjectKey]:
        versions = self._read()["versions"]
        return [
            StoredSubjectKey(
                int(version),
                base64.b64decode(item["material"]),
                superseded_at=(
                    datetime.fromisoformat(item["superseded_at"]) if item["superseded_at"] else None
                ),
                revoked_at=datetime.fromisoformat(item["revoked_at"])
                if item["revoked_at"]
                else None,
            )
            for version, item in versions.items()
        ]

    async def revoke(self, version: int, at: datetime) -> None:
        with self._lock:
            document = self._read()
            versions = document["versions"]
            versions[str(version)]["revoked_at"] = at.isoformat()
            document["generation"] = int(str(document["generation"])) + 1
            self._write(document)
