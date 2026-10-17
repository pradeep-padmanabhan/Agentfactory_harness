"""Control-plane audit (JSONL, local). Ids, codes and actors only: never configuration
values, prompts, messages, tool arguments, tokens or passwords."""

import json
import threading
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

_ALLOWED_VALUE_TYPES = (str, int, bool, type(None))


class FactoryAudit:
    def __init__(self, path: Path) -> None:
        self._path = path
        self._lock = threading.Lock()
        path.parent.mkdir(parents=True, exist_ok=True)

    def write(
        self,
        event_type: str,
        *,
        tenant_id: str,
        actor: str,
        result: str,
        agent_id: str | None = None,
        **attributes: Any,
    ) -> None:
        safe = {
            k: v
            for k, v in attributes.items()
            if isinstance(v, _ALLOWED_VALUE_TYPES) and (not isinstance(v, str) or len(v) <= 128)
        }
        event = {
            "event_id": uuid.uuid4().hex,
            "occurred_at": datetime.now(UTC).isoformat(),
            "event_type": event_type,
            "tenant_id": tenant_id,
            "actor": actor,
            "agent_id": agent_id,
            "result": result,
            "attributes": safe,
        }
        line = json.dumps(event, sort_keys=True, separators=(",", ":"))
        with self._lock, self._path.open("a", encoding="utf-8") as handle:
            handle.write(line + "\n")

    def events(self, tenant_id: str) -> list[dict[str, Any]]:
        if not self._path.exists():
            return []
        out = []
        for line in self._path.read_text(encoding="utf-8").splitlines():
            if not line:
                continue
            event = json.loads(line)
            if event.get("tenant_id") == tenant_id:
                out.append(event)
        return out
