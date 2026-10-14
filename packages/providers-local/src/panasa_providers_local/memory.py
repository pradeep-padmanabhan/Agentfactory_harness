"""SQLite ``MemoryProvider``. Partitioned by tenant, agent and subject (``MemoryScope``,
built only from a ``SecurityContext``); session memory is filtered by session (D9-5).
Expired items are never returned."""

import uuid
from datetime import datetime, timedelta

from panasa_runtime_core.contracts import (
    MemoryItem,
    MemoryKind,
    MemoryQuery,
    MemoryResult,
    MemoryWrite,
    utc_now,
)

from panasa_providers_local.db import LocalDatabase


class SqliteMemoryProvider:
    def __init__(self, db: LocalDatabase) -> None:
        self._db = db

    async def search(self, query: MemoryQuery) -> MemoryResult:
        scope = query.scope
        now = utc_now()

        def work() -> MemoryResult:
            sql = (
                "SELECT memory_id, kind, session_id, content, created_at, expires_at FROM memory "
                "WHERE tenant_id = ? AND agent_id = ? AND subject_id = ? AND kind = ?"
            )
            params: list[object] = [scope.tenant_id, scope.agent_id, scope.subject_id]
            params.append(query.kind.value)
            if query.kind is MemoryKind.SESSION:
                sql += " AND session_id = ?"
                params.append(query.session_id)
            sql += " ORDER BY seq DESC LIMIT ?"
            params.append(query.limit)
            with self._db.connect() as db:
                rows = db.execute(sql, params).fetchall()
            items = [
                MemoryItem(
                    memory_id=r[0],
                    kind=MemoryKind(r[1]),
                    session_id=r[2],
                    content=r[3],
                    created_at=datetime.fromisoformat(r[4]),
                    expires_at=datetime.fromisoformat(r[5]) if r[5] else None,
                )
                for r in rows
                if r[5] is None or datetime.fromisoformat(r[5]) > now
            ]
            return MemoryResult(items=tuple(reversed(items)))

        return await self._db.run(work)

    async def save(self, item: MemoryWrite) -> None:
        scope = item.scope
        now = utc_now()
        expires = now + timedelta(days=item.ttl_days) if item.ttl_days else None

        def work() -> None:
            with self._db.transaction() as db:
                seq = db.execute("SELECT COALESCE(MAX(seq), 0) + 1 FROM memory").fetchone()[0]
                db.execute(
                    "INSERT INTO memory VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        f"m-{uuid.uuid4().hex[:16]}",
                        scope.tenant_id,
                        scope.agent_id,
                        scope.subject_id,
                        item.kind.value,
                        item.session_id,
                        item.content,
                        now.isoformat(),
                        expires.isoformat() if expires else None,
                        seq,
                    ),
                )

        await self._db.run(work)
