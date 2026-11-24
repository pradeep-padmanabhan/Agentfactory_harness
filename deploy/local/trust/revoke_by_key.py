"""D16F F7-D3 (AR-1124-5): emergency revocation of every activation signed with a key.

CUSTOMER-SIDE operational tool: run by the customer under its approval-writer identity (the only
principal the activation table's resource policy lets write). It is never run by, shipped with,
or given to the Factory or the runtime, and it holds no private key: revoking needs none.

    by-key            list (default) or --execute revoke every ACTIVE activation of a tenant whose
                      record was signed with --key-id (irreversible; the existing writer path).
    reconcile-restore after a point-in-time restore: list (or --execute revoke) every activation
                      that is REVOKED in the source table but ACTIVE in the restored table, so a
                      restored backup can never re-activate a revoked record. Run BEFORE the
                      runtime is redirected to the restored table (runbook).

Safeguards: an explicit --profile (ambient credential variables are refused); the caller's STS
identity must be the assumed-role form of --expected-writer-role; nothing is written without
--execute; every run writes an evidence file (caller, tenant, key, every record, every write and
its audit event). Codes only on errors; no secret, token or record content is printed.

Usage (providers-aws venv)::

    python deploy/local/trust/revoke_by_key.py by-key --profile approval-writer \
        --region eu-west-2 --table panasa-nonprod-activations --tenant synthetic-a \
        --key-id customer-p256-2026a --anchors-file anchors.json \
        --expected-writer-role arn:aws:iam::111111111111:role/customer-approval-writer \
        --evidence-dir evidence/revocation [--execute] [--reason-code key_compromised]
"""

import argparse
import asyncio
import json
import os
import re
import sys
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

AMBIENT: Final = ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_PROFILE")
_ROLE: Final = re.compile(r"^arn:aws[a-z-]*:iam::(?P<acct>[0-9]{12}):role/(?:.+/)?(?P<name>[^/]+)$")
_REASON: Final = re.compile(r"^[a-z][a-z0-9_]{2,63}$")


class ToolRefusedError(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class Found:
    agent_id: str
    activation_id: str
    version: int
    key_id: str


def check_environment(env: Mapping[str, str]) -> None:
    """Every call names its principal's profile: ambient credentials are refused."""
    if any(env.get(name) for name in AMBIENT):
        raise ToolRefusedError("ambient_credentials_present")


def check_identity(caller_arn: str, expected_role_arn: str) -> None:
    """The caller must be EXACTLY the customer approval-writer role (assumed-role form)."""
    role = _ROLE.fullmatch(expected_role_arn)
    if role is None:
        raise ToolRefusedError("expected_writer_role_invalid")
    pattern = rf"^arn:aws[a-z-]*:sts::{role['acct']}:assumed-role/{re.escape(role['name'])}/[^/]+$"
    if re.fullmatch(pattern, caller_arn) is None:
        raise ToolRefusedError("caller_not_the_approval_writer")


async def _scan(client: Any, table: str, tenant: str) -> list[dict[str, Any]]:
    from panasa_providers_aws import _sdk

    items: list[dict[str, Any]] = []
    start: dict[str, Any] | None = None
    while True:
        kwargs: dict[str, Any] = {
            "TableName": table,
            "ConsistentRead": True,
            "FilterExpression": "begins_with(PK, :p) AND begins_with(SK, :a)",
            "ExpressionAttributeValues": {
                ":p": {"S": f"TENANT#{tenant}#AGENT#"},
                ":a": {"S": "ACTIVATION#"},
            },
        }
        if start is not None:
            kwargs["ExclusiveStartKey"] = start
        page = await _sdk.call(client.scan, **kwargs)
        items.extend(page.get("Items", []))
        start = page.get("LastEvaluatedKey")
        if not start:
            return items


def _found(item: Mapping[str, Any]) -> tuple[Found, str]:
    from panasa_runtime_core.config import SignedActivationRecord

    signed = SignedActivationRecord.model_validate_json(item["signed_record"]["S"])
    record = signed.record
    found = Found(
        agent_id=record.agent_id,
        activation_id=item["activation_id"]["S"],
        version=record.version,
        key_id=record.key_id,
    )
    return found, item["state"]["S"]


async def find_active_by_key(client: Any, table: str, tenant: str, key_id: str) -> list[Found]:
    """Every ACTIVE activation of ``tenant`` signed with ``key_id`` (consistent reads)."""
    out = []
    for item in await _scan(client, table, tenant):
        found, state = _found(item)
        if state == "ACTIVE" and found.key_id == key_id:
            out.append(found)
    return sorted(out, key=lambda f: (f.agent_id, f.version, f.activation_id))


async def restored_reactivations(
    source_client: Any, source_table: str, restored_client: Any, restored_table: str, tenant: str
) -> list[Found]:
    """Activations REVOKED in the source but ACTIVE in the restored table."""
    revoked = {
        _found(i)[0].activation_id
        for i in await _scan(source_client, source_table, tenant)
        if i["state"]["S"] == "REVOKED"
    }
    out = []
    for item in await _scan(restored_client, restored_table, tenant):
        found, state = _found(item)
        if state == "ACTIVE" and found.activation_id in revoked:
            out.append(found)
    return sorted(out, key=lambda f: (f.agent_id, f.version, f.activation_id))


class EvidenceAudit:
    """The writer's audit sink for this run: every event is kept for the evidence file."""

    def __init__(self) -> None:
        self.events: list[dict[str, Any]] = []

    async def write(self, event: Any) -> None:
        self.events.append(json.loads(event.model_dump_json()))


async def revoke_all(
    writer: Any, tenant: str, found: Sequence[Found], *, reason_code: str, execute: bool
) -> list[dict[str, Any]]:
    from panasa_runtime_core.contracts.auth import AgentIdentity

    if not _REASON.fullmatch(reason_code):
        raise ToolRefusedError("reason_code_invalid")
    results = []
    for f in found:
        entry: dict[str, Any] = {**asdict(f), "action": "revoke" if execute else "would_revoke"}
        if execute:
            try:
                write = await writer.revoke(
                    AgentIdentity(tenant_id=tenant, agent_id=f.agent_id),
                    f.activation_id,
                    reason_code=reason_code,
                )
            except Exception as exc:  # recorded per record; the run continues with the rest
                entry["result"] = getattr(exc, "reason", None) or type(exc).__name__
            else:
                entry["result"] = "revoked"
                entry["generation"] = write.generation
        results.append(entry)
    return results


def write_evidence(directory: Path, document: dict[str, Any]) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    path = directory / f"revocation-{document['command']}-{stamp}-{uuid.uuid4().hex[:8]}.json"
    path.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return path


async def run(args: argparse.Namespace, env: Mapping[str, str]) -> int:
    from agent_harness.signing import load_trust_anchors

    from panasa_providers_aws import _sdk
    from panasa_providers_aws.activation_store import DynamoDbActivationWriter

    check_environment(env)
    client_for = _sdk.f6_acceptance_client_for_profile
    caller = client_for("sts", args.profile, args.region).get_caller_identity()["Arn"]
    check_identity(str(caller), args.expected_writer_role)
    try:
        raw = await asyncio.to_thread(Path(args.anchors_file).read_bytes)
        verifier = load_trust_anchors(raw)
    except Exception:
        raise ToolRefusedError("anchors_file_invalid") from None
    dynamodb = client_for("dynamodb", args.profile, args.region)
    audit = EvidenceAudit()
    table = args.restored_table if args.command == "reconcile-restore" else args.table
    writer = DynamoDbActivationWriter(
        dynamodb, table, verifier, audit, principal_id="customer-revocation-tool"
    )
    if args.command == "by-key":
        found = await find_active_by_key(dynamodb, table, args.tenant, args.key_id)
    else:
        found = await restored_reactivations(
            dynamodb, args.source_table, dynamodb, args.restored_table, args.tenant
        )
    results = await revoke_all(
        writer, args.tenant, found, reason_code=args.reason_code, execute=args.execute
    )
    path = write_evidence(
        Path(args.evidence_dir),
        {
            "command": args.command,
            "executed": args.execute,
            "caller_arn": caller,
            "tenant_id": args.tenant,
            "key_id": getattr(args, "key_id", None),
            "table": table,
            "source_table": getattr(args, "source_table", None),
            "reason_code": args.reason_code,
            "at": datetime.now(UTC).isoformat(),
            "records": results,
            "audit_events": audit.events,
        },
    )
    print(json.dumps({"evidence": str(path), "records": len(results), "executed": args.execute}))
    failed = [r for r in results if args.execute and r.get("result") != "revoked"]
    return 1 if failed else 0


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    sub = p.add_subparsers(dest="command", required=True)
    for name in ("by-key", "reconcile-restore"):
        s = sub.add_parser(name)
        s.add_argument("--profile", required=True)
        s.add_argument("--region", required=True)
        s.add_argument("--tenant", required=True)
        s.add_argument("--anchors-file", required=True)
        s.add_argument("--expected-writer-role", required=True)
        s.add_argument("--evidence-dir", required=True)
        s.add_argument("--reason-code", default="key_compromised")
        s.add_argument("--execute", action="store_true")
        if name == "by-key":
            s.add_argument("--table", required=True)
            s.add_argument("--key-id", required=True)
        else:
            s.add_argument("--source-table", required=True)
            s.add_argument("--restored-table", required=True)
    return p


def main(argv: Sequence[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        return asyncio.run(run(args, os.environ))
    except ToolRefusedError as refused:
        print(json.dumps({"refused": refused.reason}), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
