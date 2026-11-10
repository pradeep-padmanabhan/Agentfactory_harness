"""The Decision Authority's database operations (D16-C D-B, Phase 2).

Runs ONLY with a tenant's decider login (``panasa_decider``): it can read what a decision
depends on and write only decision columns, nonces, evidence and the decision's audit
event (migrations 0015 to 0017). The transaction logic is the same code the runtime used
(``PgHITLProvider.decide_verified``, ``PgReconciliation.resolve``), run as the decider:
nonce, evidence, K-2a key status, separation of duties, current grant, D-3 fence, the
write and its audit in ONE transaction, which the database guards re-check.

Bindings never come from the caller: a review binds to the run, tool and agent version
recorded on the review row; a resolution (ACT-1, 2026-11-07) binds to the run, tool and the
ORIGINAL agent version persisted with the item and its attempt (0020), verified against the
Factory's stored definition artifact of that version. ``approved_agents`` (delegation pins)
is no longer consulted for resolutions.

Customer authorisation (§4.2, migration 0021): each binding also carries the stored
definition's hash and the time the work ran, and ``activation_records`` returns the
customer-signed activation records stored for a version. This module only READS them; the
Decision Authority verifies the signatures with trust anchors from its own configuration
(it holds the cryptography; nothing here is trusted because it is in the database)."""

from dataclasses import dataclass
from datetime import datetime
from typing import Any, Final

from panasa_runtime_core.config.artifact import DefinitionArtifact
from panasa_runtime_core.config.integrity import hashes_equal
from panasa_runtime_core.contracts import ReviewStatus
from panasa_runtime_core.contracts.operator_assertion import VerifiedOperator

from panasa_providers_postgres.pools import TenantPools, tenant_tx
from panasa_providers_postgres.runtime_stores import PgHITLProvider
from panasa_providers_postgres.tool_journal import PgReconciliation, Resolution


@dataclass(frozen=True, slots=True)
class ReviewBinding:
    run_id: str
    tool_name: str | None
    agent_version: int
    requested_at: datetime | None = None  # when the work awaiting the decision ran


@dataclass(frozen=True, slots=True)
class ItemBinding:
    run_id: str
    tool_name: str | None
    agent_version: int
    definition_hash: str = ""  # of the stored, self-consistent definition artifact
    executed_at: datetime | None = None  # the attempt's start (else the linked review's)


# Why an item's version cannot be bound (fixed codes; the item is never resolved then).
VERSION_MISSING: Final = "item_version_missing"  # predates 0020, or attempt and review disagree
VERSION_INCONSISTENT: Final = "item_version_inconsistent"
VERSION_UNREGISTERED: Final = "item_version_unregistered"
VERSION_UNVERIFIABLE: Final = "item_version_unverifiable"


async def _stored_definition_hash(db: Any, tenant: str, agent: str, version: int) -> str | None:
    """The definition hash of the Factory's stored artifact for this version, if that
    artifact is self-consistent (identity, and hash recomputed on parsing); else None. This
    proves integrity only; customer authorisation is the signed activation record."""
    stored = await db.fetchrow(
        "SELECT artifact, definition_hash FROM panasa.agent_versions WHERE tenant_id = $1 "
        "AND agent_id = $2 AND version = $3",
        tenant,
        agent,
        version,
    )
    if stored is None:
        return None
    try:
        artifact = DefinitionArtifact.model_validate_json(stored["artifact"])
    except ValueError:
        return ""
    if (artifact.tenant_id, artifact.agent_id, artifact.version) != (
        tenant,
        agent,
        version,
    ) or not hashes_equal(artifact.definition_hash, str(stored["definition_hash"])):
        return ""
    return artifact.definition_hash


class DecisionAuthorityStore:
    def __init__(self, pools: TenantPools, tenant_id: str) -> None:
        self._pools = pools
        self._tenant = tenant_id

    async def review_binding(self, agent_id: str, review_id: str) -> ReviewBinding | None:
        """What the review is about, as recorded when it was raised (immutable: 0014)."""
        async with tenant_tx(self._pools, self._tenant) as db:
            row = await db.fetchrow(
                "SELECT run_id, tool_name, agent_version, requested_at FROM panasa.reviews "
                "WHERE tenant_id = $1 AND agent_id = $2 AND review_id = $3",
                self._tenant,
                agent_id,
                review_id,
            )
        if row is None or row["agent_version"] is None:
            return None  # a review without a recorded version cannot be bound
        return ReviewBinding(
            str(row["run_id"]), row["tool_name"], int(row["agent_version"]), row["requested_at"]
        )

    async def definition_hash(self, agent_id: str, version: int) -> str | None:
        """The stored, self-consistent definition hash of a version: ``None`` when no
        definition is stored, ``""`` when the stored one fails its integrity check."""
        async with tenant_tx(self._pools, self._tenant) as db:
            return await _stored_definition_hash(db, self._tenant, agent_id, version)

    async def activation_records(self, agent_id: str, version: int) -> list[str]:
        """Every signed activation record stored for this version (raw JSON, unverified)."""
        async with tenant_tx(self._pools, self._tenant) as db:
            rows = await db.fetch(
                "SELECT signed_record FROM panasa.activation_records WHERE tenant_id = $1 AND "
                "agent_id = $2 AND version = $3 ORDER BY recorded_at, record_digest",
                self._tenant,
                agent_id,
                version,
            )
        return [str(r["signed_record"]) for r in rows]

    async def activation_revocations(self, agent_id: str, version: int) -> list[str]:
        """Every signed activation revocation stored for this version (raw JSON, unverified;
        0022). The Decision Authority verifies each with its own trust before it counts."""
        async with tenant_tx(self._pools, self._tenant) as db:
            rows = await db.fetch(
                "SELECT signed_revocation FROM panasa.activation_revocations WHERE "
                "tenant_id = $1 AND agent_id = $2 AND version = $3 "
                "ORDER BY recorded_at, revocation_digest",
                self._tenant,
                agent_id,
                version,
            )
        return [str(r["signed_revocation"]) for r in rows]

    async def revocation_state(self, environment: str) -> tuple[list[str], list[str]]:
        """B-1 (0023): every signed checkpoint and every signed revocation of this tenant in
        ``environment`` (raw JSON, unverified), read in ONE snapshot so the two agree. The
        Decision Authority verifies and judges them (``revocation_readiness``). One statement:
        one snapshot, so a checkpoint and the revocations it lists are read consistently."""
        async with tenant_tx(self._pools, self._tenant) as db:
            rows = await db.fetch(
                "SELECT 'checkpoint' AS kind, signed_checkpoint AS signed, sequence AS position, "
                "checkpoint_digest AS tie FROM panasa.activation_revocation_checkpoints "
                "WHERE tenant_id = $1 AND environment = $2 "
                "UNION ALL SELECT 'revocation', signed_revocation, "
                "extract(epoch FROM recorded_at)::bigint, revocation_digest "
                "FROM panasa.activation_revocations WHERE tenant_id = $1 AND environment = $2 "
                "ORDER BY 1, 3, 4",
                self._tenant,
                environment,
            )
        return (
            [str(r["signed"]) for r in rows if r["kind"] == "checkpoint"],
            [str(r["signed"]) for r in rows if r["kind"] == "revocation"],
        )

    async def item_binding(self, agent_id: str, item_id: str) -> ItemBinding | str | None:
        """What an OPEN or resolved item is about, from the database only: its run, tool and
        the agent version persisted when it was opened (0020), which must agree with its
        attempt and review and match the Factory's stored, self-consistent definition
        artifact of that version. ``None``: no such item. A ``str``: why it cannot be bound
        (fail closed)."""
        async with tenant_tx(self._pools, self._tenant) as db:
            item = await db.fetchrow(
                "SELECT run_id, call_id, review_id, tool_name, agent_version FROM "
                "panasa.reconciliation_items WHERE tenant_id = $1 AND agent_id = $2 AND "
                "item_id = $3",
                self._tenant,
                agent_id,
                item_id,
            )
            if item is None:
                return None
            version = item["agent_version"]
            if version is None:
                return VERSION_MISSING
            attempt = review = None
            if item["call_id"] is not None:
                attempt = await db.fetchrow(
                    "SELECT agent_version, started_at FROM panasa.tool_attempts WHERE "
                    "tenant_id = $1 AND agent_id = $2 AND run_id = $3 AND call_id = $4",
                    self._tenant,
                    agent_id,
                    item["run_id"],
                    item["call_id"],
                )
            if item["review_id"] is not None:
                review = await db.fetchrow(
                    "SELECT agent_version, requested_at FROM panasa.reviews WHERE "
                    "tenant_id = $1 AND agent_id = $2 AND review_id = $3",
                    self._tenant,
                    agent_id,
                    item["review_id"],
                )
            for other in (attempt, review):
                if other is not None and other["agent_version"] not in (None, version):
                    return VERSION_INCONSISTENT
            definition = await _stored_definition_hash(db, self._tenant, agent_id, version)
        if definition is None:
            return VERSION_UNREGISTERED
        if not definition:
            return VERSION_UNVERIFIABLE
        executed_at = (
            attempt["started_at"]
            if attempt is not None
            else (review["requested_at"] if review is not None else None)
        )
        return ItemBinding(
            str(item["run_id"]), item["tool_name"], int(version), definition, executed_at
        )

    async def decide(
        self,
        agent_id: str,
        review_id: str,
        status: ReviewStatus,
        operator: VerifiedOperator,
        binding: ReviewBinding,
    ) -> bool:
        hitl = PgHITLProvider(
            self._pools, self._tenant, agent_id, version=binding.agent_version, writer="decider"
        )
        return await hitl.decide_verified(review_id, status, operator, binding.agent_version)

    async def resolve(
        self,
        agent_id: str,
        item_id: str,
        resolution: Resolution,
        operator: VerifiedOperator,
        version: int,
        at: datetime,
    ) -> bool:
        reconciliation = PgReconciliation(
            self._pools, self._tenant, agent_id, runtime_version=version, writer="decider"
        )
        return await reconciliation.resolve(item_id, resolution, operator, at, version=version)


__all__ = ["DecisionAuthorityStore", "ItemBinding", "ReviewBinding"]
