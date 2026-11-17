"""Control-plane audit (D16-C): ids, codes and actors only, never configuration values,
prompts, messages, tool arguments, tokens or passwords.

Written to the tenant's tamper-evident PostgreSQL audit chain (append-only; the Factory role
holds no table privilege, only ``panasa.append_audit_event``), through the tenant's OWN
Factory credential. Factory events are marked ``"source": "factory"``.

Events with NO tenant (``tenant_id="-"``: a login that failed before any tenant is known)
are not tenant audit data: they go to the platform security log (codes only, a local
append-only file here; the identity provider's log in a VPC)."""

import json
import threading
import uuid
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from panasa_factory_api.auth_context import current_auth
from panasa_factory_api.pgdb import PgBridge

_ALLOWED_VALUE_TYPES = (str, int, bool, type(None))


NO_TENANT = "-"


class FactoryAudit:
    def __init__(self, db: PgBridge, platform_log: Path) -> None:
        self._db = db
        self._platform_log = platform_log
        self._lock = threading.Lock()
        platform_log.parent.mkdir(parents=True, exist_ok=True)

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
        correlation = current_auth()
        if correlation is not None and tenant_id != NO_TENANT:
            # G3: identity-provider correlation ids (never the token); explicit attributes win
            for key, value in correlation.audit_attributes().items():
                safe.setdefault(key, value)
        event = {
            "source": "factory",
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
        if tenant_id == NO_TENANT:
            with self._lock, self._platform_log.open("a", encoding="utf-8") as handle:
                handle.write(line + "\n")
            return
        with self._db.connect(tenant_id) as db:
            db.execute("SELECT panasa.append_audit_event(?)", (line,))

    def events(self, tenant_id: str) -> list[dict[str, Any]]:
        with self._db.connect(tenant_id) as db:
            rows = db.execute(
                "SELECT event FROM audit_events WHERE tenant_id = ? AND "
                "(event::jsonb ->> 'source') = 'factory' ORDER BY sequence",
                (tenant_id,),
            ).fetchall()
        return [json.loads(r[0]) for r in rows]
