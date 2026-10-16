"""SQLite ``StateProvider`` (compare-and-set) and ``CheckpointPayloadStore``.

Both refuse data belonging to another tenant or agent with the same ``LookupError`` as an
unknown id (no existence oracle).
"""

from datetime import datetime

from panasa_runtime_core.contracts import Checkpoint, CheckpointConflictError, SecurityContext

from panasa_providers_local.db import LocalDatabase


class SqliteStateProvider:
    def __init__(self, db: LocalDatabase) -> None:
        self._db = db

    async def save(self, checkpoint: Checkpoint, expected_sequence: int | None) -> None:
        def work() -> None:
            with self._db.transaction() as db:
                row = db.execute(
                    "SELECT tenant_id, agent_id, sequence FROM checkpoints WHERE run_id = ?",
                    (checkpoint.run_id,),
                ).fetchone()
                if expected_sequence is None:
                    if row is not None or checkpoint.sequence != 0:
                        raise CheckpointConflictError()
                    db.execute(
                        "INSERT INTO checkpoints VALUES (?, ?, ?, ?, ?)",
                        (
                            checkpoint.run_id,
                            checkpoint.tenant_id,
                            checkpoint.agent_id,
                            checkpoint.sequence,
                            checkpoint.model_dump_json(),
                        ),
                    )
                    return
                if (
                    row is None
                    or row[2] != expected_sequence
                    or checkpoint.sequence != expected_sequence + 1
                    or (row[0], row[1]) != (checkpoint.tenant_id, checkpoint.agent_id)
                ):
                    raise CheckpointConflictError()
                db.execute(
                    "UPDATE checkpoints SET sequence = ?, body = ? WHERE run_id = ?",
                    (checkpoint.sequence, checkpoint.model_dump_json(), checkpoint.run_id),
                )

        await self._db.run(work)

    async def load(self, run_id: str, security_context: SecurityContext) -> Checkpoint:
        def work() -> Checkpoint:
            with self._db.connect() as db:
                row = db.execute(
                    "SELECT body FROM checkpoints WHERE run_id = ? AND tenant_id = ? "
                    "AND agent_id = ?",
                    (run_id, security_context.tenant_id, security_context.agent_id),
                ).fetchone()
            if row is None:
                raise LookupError("unknown checkpoint")
            return Checkpoint.model_validate_json(row[0])

        return await self._db.run(work)

    async def run_ids(self, tenant_id: str, agent_id: str, saved_before: datetime) -> list[str]:
        """LOCAL recovery sweep only: runs of this tenant/agent whose last checkpoint is
        older than ``saved_before``. Ids only; the Harness ``recover`` decides (it refuses
        paused, terminal and fresh runs)."""

        def work() -> list[str]:
            with self._db.connect() as db:
                rows = db.execute(
                    "SELECT run_id, body FROM checkpoints WHERE tenant_id = ? AND agent_id = ?",
                    (tenant_id, agent_id),
                ).fetchall()
            return [
                str(run_id)
                for run_id, body in rows
                if Checkpoint.model_validate_json(body).created_at < saved_before
            ]

        return await self._db.run(work)


class SqlitePayloadStore:
    def __init__(self, db: LocalDatabase) -> None:
        self._db = db

    async def put(
        self, security_context: SecurityContext, run_id: str, sequence: int, payload: bytes
    ) -> str:
        ref = f"payloads/{run_id}/{sequence}"

        def work() -> None:
            with self._db.transaction() as db:
                row = db.execute(
                    "SELECT tenant_id, agent_id FROM payloads WHERE ref = ?", (ref,)
                ).fetchone()
                owner = (security_context.tenant_id, security_context.agent_id)
                if row is not None and tuple(row) != owner:
                    raise LookupError("payload reference owned by another tenant or agent")
                db.execute(
                    "INSERT OR REPLACE INTO payloads VALUES (?, ?, ?, ?)",
                    (ref, *owner, payload),
                )

        await self._db.run(work)
        return ref

    async def get(self, security_context: SecurityContext, payload_ref: str) -> bytes:
        def work() -> bytes:
            with self._db.connect() as db:
                row = db.execute(
                    "SELECT body FROM payloads WHERE ref = ? AND tenant_id = ? AND agent_id = ?",
                    (payload_ref, security_context.tenant_id, security_context.agent_id),
                ).fetchone()
            if row is None:
                raise LookupError("unknown payload")
            return bytes(row[0])

        return await self._db.run(work)
