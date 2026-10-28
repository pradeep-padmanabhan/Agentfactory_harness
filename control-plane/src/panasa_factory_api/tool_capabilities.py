"""Reviewed tool idempotency capability records (D16-C tool idempotency plan revision 3,
§3.4, D5 revised, N6).

A record states, with evidence, how ONE external operation behaves when the same
idempotency key is sent again, concurrently or with different parameters. Without an
approved, current record an operation is never retried automatically (``NONE``).

1. **Draft:** a developer authors it (every documented behaviour plus evidence); it must
   name a connector operation that the tenant's registry has APPROVED.
2. **Approve:** a DIFFERENT person who holds a capability-approver grant (issued by another
   tenant admin) approves it with a validity end. The Core model enforces the approval
   criteria (four eyes, concurrency guarantee, evidence per behaviour, takeover bound). The
   approved record and its digest are immutable (database trigger).
3. **Revoke:** an admin revokes it. Agents published later can no longer use it; a running
   agent stops using it through its activation status (the definition is signed).
4. **Use:** an agent's ``tool_instances[i].idempotency_capabilities`` names records; the
   Factory embeds each approved, current record in the published definition, where the
   definition hash (and the customer-signed activation) covers it.
"""

import json
from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Any, Final

from panasa_runtime_core.config import ToolIdempotencyCapability, capability_digest
from pydantic import ValidationError

from panasa_factory_api.agents import now_iso
from panasa_factory_api.errors import ApiError, FieldError, ValidationFailedError
from panasa_factory_api.pgdb import PgBridge

APPROVAL_FIELDS: Final = frozenset({"approved_by", "approved_at", "valid_until", "status"})
_COLUMNS: Final = (
    "capability_id, version, connector_id, operation, status, digest, authored_by, "
    "authored_at, approved_by, approved_at, revoked_by, revoked_at, record"
)


def _canonical(document: Mapping[str, Any]) -> str:
    return json.dumps(document, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _summary(row: Any) -> dict[str, Any]:
    record = json.loads(row[12]) if row[12] else None
    return {
        "capability_id": row[0],
        "version": int(row[1]),
        "connector_id": row[2],
        "operation": row[3],
        "status": row[4],
        "digest": row[5],
        "authored_by": row[6],
        "authored_at": row[7],
        "approved_by": row[8],
        "approved_at": row[9],
        "revoked_by": row[10],
        "revoked_at": row[11],
        "valid_until": None if record is None else record.get("valid_until"),
    }


def _validation_errors(error: ValidationError) -> ValidationFailedError:
    return ValidationFailedError(
        [
            FieldError(
                ".".join(str(p) for p in e.get("loc", ())) or "capability",
                "refused by the approval criteria",
                "capability_invalid",
            )
            for e in error.errors()[:20]
        ]
    )


class ToolCapabilityStore:
    def __init__(self, db: PgBridge, registry: Any) -> None:
        self._db = db
        self._registry = registry

    # --- approver grants -------------------------------------------------------------------

    def is_approver(self, tenant_id: str, user_id: str) -> bool:
        with self._db.connect(tenant_id) as db:
            row = db.execute(
                "SELECT 1 FROM capability_approvers WHERE tenant_id = ? AND user_id = ?",
                (tenant_id, user_id),
            ).fetchone()
        return row is not None

    def set_approver(self, tenant_id: str, user_id: str, grant: bool, granted_by: str) -> None:
        with self._db.transaction(tenant_id) as db:
            db.execute(
                "DELETE FROM capability_approvers WHERE tenant_id = ? AND user_id = ?",
                (tenant_id, user_id),
            )
            if grant:
                db.execute(
                    "INSERT INTO capability_approvers VALUES (?, ?, ?, ?)",
                    (tenant_id, user_id, granted_by, now_iso()),
                )

    # --- records ---------------------------------------------------------------------------

    def create_draft(self, tenant_id: str, author: str, body: Mapping[str, Any]) -> dict[str, Any]:
        """Validate the draft as far as possible without approval (the approval fields are
        filled with placeholders only for validation, never stored)."""
        if set(body) & APPROVAL_FIELDS or "authored_by" in body:
            raise ValidationFailedError(
                [FieldError("body", "approval fields are set at approval", "invalid_field")]
            )
        connector_id = body.get("connector_id")
        draft = {k: v for k, v in body.items() if k != "connector_id"}
        draft["authored_by"] = author
        if not isinstance(connector_id, str) or not connector_id:
            raise ValidationFailedError(
                [FieldError("connector_id", "a registered connector is required", "required")]
            )
        approved_ops = {
            op.operation
            for op in self._registry.operations(tenant_id, connector_id)
            if op.status.value == "APPROVED"
        }
        if self._registry.connector(tenant_id, connector_id) is None or (
            draft.get("operation") not in approved_ops
        ):
            raise ValidationFailedError(
                [
                    FieldError(
                        "operation", "not an approved connector operation", "unknown_operation"
                    )
                ]
            )
        self._check(draft, approver=f"{author}#placeholder")
        capability_id = draft.get("capability_id")
        version = draft.get("version")
        with self._db.transaction(tenant_id) as db:
            exists = db.execute(
                "SELECT 1 FROM tool_capabilities WHERE tenant_id = ? AND capability_id = ? "
                "AND version = ?",
                (tenant_id, capability_id, version),
            ).fetchone()
            if exists is not None:
                raise ApiError(409, "capability_version_exists")
            db.execute(
                "INSERT INTO tool_capabilities (tenant_id, capability_id, version, connector_id, "
                "operation, draft, status, authored_by, authored_at) VALUES "
                "(?, ?, ?, ?, ?, ?, 'draft', ?, ?)",
                (
                    tenant_id,
                    capability_id,
                    version,
                    connector_id,
                    draft["operation"],
                    _canonical(draft),
                    author,
                    now_iso(),
                ),
            )
        return {"capability_id": capability_id, "version": version, "status": "draft"}

    @staticmethod
    def _check(draft: Mapping[str, Any], *, approver: str, **approval: Any) -> Any:
        now = datetime.now(UTC)
        candidate = {
            **draft,
            "approved_by": approver,
            "approved_at": approval.get("approved_at", now),
            "valid_until": approval.get("valid_until", now.replace(year=now.year + 1)),
            "status": "approved",
        }
        try:
            return ToolIdempotencyCapability.model_validate(candidate)
        except ValidationError as error:
            raise _validation_errors(error) from None

    def approve(
        self, tenant_id: str, capability_id: str, version: int, approver: str, valid_until: Any
    ) -> dict[str, Any]:
        """Four eyes: the approver holds a grant and is not the author (also enforced by
        the database); the Core model enforces every other approval criterion."""
        try:
            until = datetime.fromisoformat(str(valid_until))
        except ValueError:
            raise ValidationFailedError(
                [FieldError("valid_until", "an ISO 8601 date-time with offset", "invalid")]
            ) from None
        if until.tzinfo is None:
            raise ValidationFailedError(
                [FieldError("valid_until", "an ISO 8601 date-time with offset", "invalid")]
            )
        with self._db.transaction(tenant_id) as db:
            row = db.execute(
                "SELECT draft, status, authored_by FROM tool_capabilities WHERE tenant_id = ? "
                "AND capability_id = ? AND version = ? FOR UPDATE",
                (tenant_id, capability_id, version),
            ).fetchone()
            if row is None:
                raise ApiError(404, "Not found")
            if row[1] != "draft":
                raise ApiError(409, "capability_not_draft")
            if row[2] == approver:
                raise ApiError(403, "capability_self_approval_refused")
            approved_at = datetime.now(UTC)
            model = self._check(
                json.loads(row[0]), approver=approver, approved_at=approved_at, valid_until=until
            )
            record = model.model_dump(mode="json")
            digest = capability_digest(model)
            db.execute(
                "UPDATE tool_capabilities SET status = 'approved', record = ?, digest = ?, "
                "approved_by = ?, approved_at = ? WHERE tenant_id = ? AND capability_id = ? "
                "AND version = ? AND status = 'draft'",
                (
                    _canonical(record),
                    digest,
                    approver,
                    approved_at.isoformat(),
                    tenant_id,
                    capability_id,
                    version,
                ),
            )
        return {"capability_id": capability_id, "version": version, "digest": digest}

    def revoke(self, tenant_id: str, capability_id: str, version: int, actor: str) -> bool:
        with self._db.transaction(tenant_id) as db:
            cursor = db.execute(
                "UPDATE tool_capabilities SET status = 'revoked', revoked_by = ?, "
                "revoked_at = ? WHERE tenant_id = ? AND capability_id = ? AND version = ? "
                "AND status = 'approved'",
                (actor, now_iso(), tenant_id, capability_id, version),
            )
            return bool(cursor.rowcount == 1)

    def list(self, tenant_id: str) -> list[dict[str, Any]]:
        with self._db.connect(tenant_id) as db:
            rows = db.execute(
                f"SELECT {_COLUMNS} FROM tool_capabilities WHERE tenant_id = ? "  # noqa: S608
                "ORDER BY capability_id, version",
                (tenant_id,),
            ).fetchall()
        return [_summary(r) for r in rows]

    def approved(
        self, tenant_id: str, capability_id: str, version: int
    ) -> ToolIdempotencyCapability | None:
        """The approved record exactly as approved (digest re-verified), or ``None``."""
        with self._db.connect(tenant_id) as db:
            row = db.execute(
                "SELECT record, digest, status FROM tool_capabilities WHERE tenant_id = ? "
                "AND capability_id = ? AND version = ?",
                (tenant_id, capability_id, version),
            ).fetchone()
        if row is None or row[2] != "approved" or not row[0]:
            return None
        model = ToolIdempotencyCapability.model_validate(json.loads(row[0]))
        return model if capability_digest(model) == row[1] else None


__all__ = ["APPROVAL_FIELDS", "ToolCapabilityStore"]
