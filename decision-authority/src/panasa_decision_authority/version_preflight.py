"""READ-ONLY preflight for migration 0021 and customer authorisation (D16-C, 2026-11-09).

    python -m panasa_decision_authority.version_preflight --tenant <id> \\
        [--trust <activation trust file>] [--environment production|development|test]

Run with the tenant's DECIDER login (``PANASA_DB_*``), the identity its Decision Authority
uses, so row-level security limits it to that tenant. One READ ONLY transaction; it writes
nothing and creates nothing (no synthetic approvals). It reports, as JSON:

* the schema (ledger, whether 0021 is applied) and the minimum application release;
* every unresolved review (``pending``) and reconciliation item (unresolved), with the agent
  version it is bound to and when its work ran;
* for every relevant (agent, version): the stored definition's integrity, and every stored
  customer-signed activation record with its exact defects (``activation_trust``), including
  records that approve OTHER content (conflicting evidence), and every stored customer-signed
  revocation (0022, when applied) with its defects;
* per unresolved work item: whether the Decision Authority would accept a decision for it;
* the tenant's trust-file and environment configuration as given;
* the revocation readiness state (B-1, 0023, when applied): ``ready`` is required.

Exit 0 only when every unresolved work item is authorised and the configuration is complete;
otherwise ``NOT_READY`` (6)."""

import argparse
import asyncio
import contextlib
import json
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Final

from panasa_providers_postgres.connection import connect
from panasa_providers_postgres.settings import DatabaseSettings
from panasa_runtime_core.config.artifact import DefinitionArtifact
from panasa_runtime_core.config.integrity import hashes_equal
from panasa_runtime_core.registry.descriptors import RuntimeEnvironment

from panasa_decision_authority.activation_trust import (
    ActivationTrust,
    TrustConfigurationError,
    effective_revocations,
    record_defects,
    revocation_defects,
)
from panasa_decision_authority.revocation_readiness import (
    DEFAULT_MAX_AGE,
    ReadinessState,
    assess,
)

NOT_READY: Final = 6
MINIMUM_RELEASE: Final = "d1ba603"  # the first release that knows 0021 (proposed rollback floor)


async def _definition(db: Any, tenant: str, agent: str, version: int) -> tuple[str, str]:
    """(state, hash): ``verified`` with the hash, else ``missing`` / ``unverifiable``."""
    row = await db.fetchrow(
        "SELECT artifact, definition_hash FROM panasa.agent_versions WHERE tenant_id = $1 AND "
        "agent_id = $2 AND version = $3",
        tenant,
        agent,
        version,
    )
    if row is None:
        return "missing", ""
    try:
        artifact = DefinitionArtifact.model_validate_json(row["artifact"])
    except ValueError:
        return "unverifiable", ""
    if (artifact.tenant_id, artifact.agent_id, artifact.version) != (tenant, agent, version):
        return "unverifiable", ""
    if not hashes_equal(artifact.definition_hash, str(row["definition_hash"])):
        return "unverifiable", ""
    return "verified", artifact.definition_hash


async def preflight(
    db: Any,
    tenant: str,
    trust: ActivationTrust | None,
    environment: RuntimeEnvironment | None,
    configuration: dict[str, Any],
    max_age: timedelta = DEFAULT_MAX_AGE,
) -> dict[str, Any]:
    async with db.transaction(readonly=True, isolation="repeatable_read"):
        await db.execute("SELECT set_config('app.tenant_id', $1, true)", tenant)
        ledger = [
            int(r["version"])
            for r in await db.fetch("SELECT version FROM panasa.schema_migrations ORDER BY version")
        ]
        has_records = bool(
            await db.fetchval("SELECT to_regclass('panasa.activation_records') IS NOT NULL")
        )
        has_revocations = bool(
            await db.fetchval("SELECT to_regclass('panasa.activation_revocations') IS NOT NULL")
        )
        has_checkpoints = bool(
            await db.fetchval(
                "SELECT to_regclass('panasa.activation_revocation_checkpoints') IS NOT NULL"
            )
        )
        judged_env = (environment or RuntimeEnvironment.PRODUCTION).value
        state_checkpoints = (
            [
                str(r["signed_checkpoint"])
                for r in await db.fetch(
                    "SELECT signed_checkpoint FROM panasa.activation_revocation_checkpoints "
                    "WHERE tenant_id = $1 AND environment = $2",
                    tenant,
                    judged_env,
                )
            ]
            if has_checkpoints
            else []
        )
        state_revocations = (
            [
                str(r["signed_revocation"])
                for r in await db.fetch(
                    "SELECT signed_revocation FROM panasa.activation_revocations "
                    "WHERE tenant_id = $1 AND environment = $2",
                    tenant,
                    judged_env,
                )
            ]
            if has_revocations
            else []
        )
        reviews = await db.fetch(
            "SELECT review_id, agent_id, agent_version, requested_at FROM panasa.reviews "
            "WHERE tenant_id = $1 AND status = 'pending' ORDER BY requested_at, review_id",
            tenant,
        )
        items = await db.fetch(
            "SELECT i.item_id, i.agent_id, i.agent_version, i.run_id, "
            "coalesce(a.started_at, r.requested_at) AS ran_at "
            "FROM panasa.reconciliation_items i "
            "LEFT JOIN panasa.tool_attempts a ON a.tenant_id = i.tenant_id AND "
            "a.agent_id = i.agent_id AND a.run_id = i.run_id AND a.call_id = i.call_id "
            "LEFT JOIN panasa.reviews r ON r.tenant_id = i.tenant_id AND "
            "r.agent_id = i.agent_id AND r.review_id = i.review_id "
            "WHERE i.tenant_id = $1 AND i.resolution IS NULL ORDER BY i.detected_at, i.item_id",
            tenant,
        )
        work = [
            {
                "kind": "review",
                "id": str(r["review_id"]),
                "agent_id": str(r["agent_id"]),
                "version": r["agent_version"],
                "ran_at": r["requested_at"],
            }
            for r in reviews
        ] + [
            {
                "kind": "reconciliation_item",
                "id": str(i["item_id"]),
                "agent_id": str(i["agent_id"]),
                "version": i["agent_version"],
                "ran_at": i["ran_at"],
            }
            for i in items
        ]
        versions: dict[tuple[str, int], dict[str, Any]] = {}
        for entry in work:
            if entry["version"] is None:
                continue
            key = (entry["agent_id"], int(entry["version"]))
            if key in versions:
                continue
            state, definition_hash = await _definition(db, tenant, *key)
            raws = (
                [
                    str(r["signed_record"])
                    for r in await db.fetch(
                        "SELECT signed_record FROM panasa.activation_records WHERE "
                        "tenant_id = $1 AND agent_id = $2 AND version = $3 "
                        "ORDER BY recorded_at, record_digest",
                        tenant,
                        *key,
                    )
                ]
                if has_records
                else []
            )
            revocations = (
                [
                    str(r["signed_revocation"])
                    for r in await db.fetch(
                        "SELECT signed_revocation FROM panasa.activation_revocations WHERE "
                        "tenant_id = $1 AND agent_id = $2 AND version = $3 "
                        "ORDER BY recorded_at, revocation_digest",
                        tenant,
                        *key,
                    )
                ]
                if has_revocations
                else []
            )
            versions[key] = {
                "definition": state,
                "hash": definition_hash,
                "records": raws,
                "revocations": revocations,
            }
    env = environment or RuntimeEnvironment.PRODUCTION  # judged strictly when not given
    readiness = assess(
        trust,
        state_checkpoints,
        state_revocations,
        tenant=tenant,
        environment=env,
        now=datetime.now(UTC),
        max_age=max_age,
    )
    for (agent, version), info in versions.items():
        info["revoked"] = effective_revocations(
            trust,
            info["revocations"],
            tenant=tenant,
            agent=agent,
            version=version,
            environment=env,
        )
    report_work, report_versions = [], []
    for entry in work:
        result: dict[str, Any] = {k: v for k, v in entry.items() if k != "ran_at"}
        result["ran_at"] = None if entry["ran_at"] is None else entry["ran_at"].isoformat()
        if entry["version"] is None:
            result.update(authorised=False, reasons=["version_missing"])
        else:
            info = versions[(entry["agent_id"], int(entry["version"]))]
            defects = [
                record_defects(
                    trust,
                    raw,
                    tenant=tenant,
                    agent=entry["agent_id"],
                    version=int(entry["version"]),
                    definition_hash=info["hash"],
                    environment=env,
                    ran_at=entry["ran_at"],
                    revoked=readiness.revoked
                    if readiness.state is ReadinessState.READY
                    else info["revoked"],
                )
                for raw in info["records"]
            ]
            ok = any(not d for d in defects)
            reasons = (
                []
                if ok
                else (
                    ["no_signed_record"] if not defects else sorted({c for d in defects for c in d})
                )
            )
            if info["definition"] != "verified":
                ok, reasons = False, [f"stored_definition_{info['definition']}", *reasons]
            if readiness.state is not ReadinessState.READY:  # B-1: refused before anything
                ok, reasons = False, [readiness.state.value, *reasons]
            result.update(authorised=ok, reasons=reasons)
        report_work.append(result)
    for (agent, version), info in sorted(versions.items()):
        hashes: set[str] = set()
        evaluated: list[list[str]] = []
        for raw in info["records"]:
            found = record_defects(
                trust,
                raw,
                tenant=tenant,
                agent=agent,
                version=version,
                definition_hash=info["hash"],
                environment=env,
                ran_at=None,
            )
            # the validity window is judged per unresolved work item, not per version
            evaluated.append([d for d in found if d != "execution_time_unknown"])
            with contextlib.suppress(ValueError, KeyError, TypeError):
                hashes.add(str(json.loads(raw)["record"]["definition_hash"]))
        report_versions.append(
            {
                "agent_id": agent,
                "version": version,
                "stored_definition": info["definition"],
                "signed_records": len(info["records"]),
                "record_defects": evaluated,
                "signed_revocations": len(info["revocations"]),
                "revocation_defects": [
                    revocation_defects(
                        trust, raw, tenant=tenant, agent=agent, version=version, environment=env
                    )
                    for raw in info["revocations"]
                ],
                "revoked_activations": sorted(info["revoked"]),
                "conflicting_evidence": len(hashes) > 1
                or any("definition_hash_mismatch" in d for d in evaluated),
            }
        )
    configuration_gaps = [
        name
        for name, present in (
            ("activation_trust_file", trust is not None),
            ("environment", environment is not None),
        )
        if not present
    ]
    return {
        "tenant_id": tenant,
        "read_only": True,
        "schema": {
            "ledger": ledger,
            "migration_0021_applied": has_records,
            "migration_0022_applied": has_revocations,
            "migration_0023_applied": has_checkpoints,
            "minimum_application_release_after_0021": MINIMUM_RELEASE,
        },
        "configuration": configuration,
        "configuration_gaps": configuration_gaps,
        "revocation_readiness": {
            "state": readiness.state.value,
            "checkpoint_sequence": readiness.sequence,
            "ignored_checkpoints": readiness.ignored_checkpoints,
            "missing_revocations": list(readiness.missing_revocations),
            "max_age_seconds": int(max_age.total_seconds()),
        },
        "unresolved_work": report_work,
        "versions": report_versions,
        "summary": {
            "unresolved_reviews": len(reviews),
            "unresolved_items": len(items),
            "authorised": sum(1 for w in report_work if w["authorised"]),
            "not_authorised": sum(1 for w in report_work if not w["authorised"]),
            "versions_with_conflicting_evidence": sum(
                1 for v in report_versions if v["conflicting_evidence"]
            ),
        },
        "ready": not configuration_gaps
        and readiness.state is ReadinessState.READY
        and all(w["authorised"] for w in report_work),
    }


async def _main(args: argparse.Namespace) -> int:
    trust: ActivationTrust | None = None
    configuration: dict[str, Any] = {"trust_file": args.trust, "environment": args.environment}
    if args.trust:
        try:
            trust = ActivationTrust.from_file(Path(args.trust))
        except TrustConfigurationError as refused:
            configuration["trust_file_error"] = str(refused)
    environment = RuntimeEnvironment(args.environment) if args.environment else None
    connection = await connect(DatabaseSettings.from_env(), application_name="da-preflight")
    try:
        report = await preflight(connection, args.tenant, trust, environment, configuration)
    finally:
        await connection.close()
    print(json.dumps(report, indent=2, sort_keys=True, default=str))
    return 0 if report["ready"] else NOT_READY


def main() -> None:
    parser = argparse.ArgumentParser(prog="panasa-da-preflight")
    parser.add_argument("--tenant", required=True)
    parser.add_argument("--trust", help="the tenant's activation trust file (public keys)")
    parser.add_argument("--environment", choices=[e.value for e in RuntimeEnvironment])
    sys.exit(asyncio.run(_main(parser.parse_args())))


if __name__ == "__main__":
    main()
