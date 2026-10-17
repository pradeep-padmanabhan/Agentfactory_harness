"""The model catalog the runtimes use (gateway catalog file, R37): the Factory accepts
only model ids that have a route, and ``GET /platform/models`` lists exactly those."""

import json
from pathlib import Path
from typing import Any


class ModelCatalog:
    def __init__(self, path: Path) -> None:
        self._path = path

    def routes(self) -> list[dict[str, Any]]:
        document = json.loads(self._path.read_text(encoding="utf-8"))
        routes = document.get("routes") if isinstance(document, dict) else None
        return [
            r for r in routes or [] if isinstance(r, dict) and isinstance(r.get("model_id"), str)
        ]

    def has(self, model_id: str) -> bool:
        return any(r["model_id"] == model_id for r in self.routes())

    def models(self) -> list[dict[str, Any]]:
        return [
            {
                "model_id": r["model_id"],
                # The gateway catalog has no provider field (extra keys are refused); local
                # mock routes may carry real model ids (G15) and are listed as bedrock so
                # the existing wizard's provider filter shows them.
                "model_provider": "bedrock"
                if r.get("adapter") in ("bedrock", "mock")
                else "self_hosted",
                "display_name": r["model_id"],
                "supports_knowledge_base": False,
                "adapter": r.get("adapter"),
            }
            for r in self.routes()
        ]
