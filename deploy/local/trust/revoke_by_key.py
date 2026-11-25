"""D16F F7.1 (F71-D1, F71-D1b, F71-D3, F71-D4; AR-1124-9): the customer's revocation tool.

CUSTOMER-SIDE operational tool. Never run by, shipped with, or given to the Factory or the
runtime, and it holds no private key. Two SEPARATE customer identities, each with its own named
profile and checked by STS against its expected role (assumed-role form; ambient credentials are
refused; the two roles must differ):

* the TRUST PUBLISHER (``--publisher-profile`` / ``--expected-publisher-role``): reads and
  writes the durable revocation ledger (``revocations/<tenant>/<sequence>.json``, write-once,
  Object Lock) and signs entries with the customer's revocation KMS key (``kms:Sign``);
* the APPROVAL WRITER (``--writer-profile`` / ``--expected-writer-role``): the only principal
  the activation table lets write; reconciles the table AFTER the ledger.

Subcommands (nothing is written without ``--execute``; every run writes an evidence file)::

    publish-keys       publish a ledger entry revoking --key-id (repeatable)
    heartbeat          publish a new entry with the same sets and a new expiry
    checkpoint         publish a new entry with the same sets, flagged as a checkpoint
    revoke-activation  LEDGER FIRST: publish --activation-id (repeatable), re-read and confirm,
                       THEN revoke them in --table (writer); complete only after both
    by-key             LEDGER FIRST: publish --key-id, confirm, THEN revoke every ACTIVE
                       activation signed with it in --table
    reconcile-restore  from the LEDGER ALONE: revoke in --restored-table every ACTIVE activation
                       whose id is in the ledger or whose key is revoked; repeat until the
                       ledger's high-water sequence is stable; refuse (non-zero) on missing,
                       incomplete or unverifiable ledger evidence; "ready_to_redirect" only
                       when clean

Re-running is always safe: ids already in the ledger are not published again; records already
REVOKED in the table count as reconciled, so an interrupted run is repaired by re-running it.
Codes only on errors; no secret, token, signature or record content is printed.

Usage (providers-aws venv)::

    python deploy/local/trust/revoke_by_key.py by-key --region eu-west-2 --tenant synthetic-a \
        --key-id customer-p256-2026a --anchors-file anchors.json \
        --ledger-bucket customer-trust-ledger --ledger-bucket-owner 222222222222 \
        --ledger-kms-key-arn arn:aws:kms:eu-west-2:222222222222:key/ledger \
        --publisher-profile trust-publisher \
        --expected-publisher-role arn:aws:iam::111111111111:role/customer-trust-publisher \
        --revocation-kms-key-arn arn:aws:kms:eu-west-2:111111111111:key/revocation \
        --revocation-key-id customer-revocation-2026a \
        --writer-profile approval-writer \
        --expected-writer-role arn:aws:iam::111111111111:role/customer-approval-writer \
        --table panasa-nonprod-activations --evidence-dir evidence/revocation [--execute]
"""

import argparse
import asyncio
import importlib.util
import json
import os
import re
import sys
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import ModuleType
from typing import Any, Final

AMBIENT: Final = ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_PROFILE")
_ROLE: Final = re.compile(r"^arn:aws[a-z-]*:iam::(?P<acct>[0-9]{12}):role/(?:.+/)?(?P<name>[^/]+)$")
_REASON: Final = re.compile(r"^[a-z][a-z0-9_]{2,63}$")
LEDGER_COMMANDS: Final = ("publish-keys", "heartbeat", "checkpoint")
TABLE_COMMANDS: Final = ("revoke-activation", "by-key", "reconcile-restore")
MAX_RECONCILE_ROUNDS: Final = 5


def _load_helper() -> ModuleType:
    name = "panasa_ledger_publish"
    if name in sys.modules:
        return sys.modules[name]
    path = Path(__file__).resolve().parent / "ledger_publish.py"
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise ImportError(name)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


LEDGER: Final = _load_helper()
LedgerEvidenceError = LEDGER.LedgerEvidenceError


def _unavailable(exc: BaseException) -> str:
    return f"ledger_unavailable:{getattr(exc, 'reason', None) or 'error'}"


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


def check_identity(
    caller_arn: str, expected_role_arn: str, *, role: str = "approval_writer"
) -> None:
    """The caller must be EXACTLY the expected customer role (assumed-role form)."""
    match = _ROLE.fullmatch(expected_role_arn)
    if match is None:
        raise ToolRefusedError(f"expected_{role}_role_invalid")
    pattern = (
        rf"^arn:aws[a-z-]*:sts::{match['acct']}:assumed-role/{re.escape(match['name'])}/[^/]+$"
    )
    if re.fullmatch(pattern, caller_arn) is None:
        raise ToolRefusedError(f"caller_not_the_{role}")


def check_separate_roles(publisher_role: str, writer_role: str) -> None:
    if publisher_role == writer_role:
        raise ToolRefusedError("publisher_and_writer_must_differ")


# --- activation table ----------------------------------------------------------------------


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


async def table_records(client: Any, table: str, tenant: str) -> list[tuple[Found, str]]:
    records = [_found(item) for item in await _scan(client, table, tenant)]
    return sorted(records, key=lambda r: (r[0].agent_id, r[0].version, r[0].activation_id))


async def find_active_by_key(client: Any, table: str, tenant: str, key_id: str) -> list[Found]:
    """Every ACTIVE activation of ``tenant`` signed with ``key_id`` (consistent reads)."""
    return [
        f
        for f, state in await table_records(client, table, tenant)
        if state == "ACTIVE" and f.key_id == key_id
    ]


def revoked_by(
    records: Sequence[tuple[Found, str]], key_ids: set[str], activation_ids: set[str]
) -> tuple[list[Found], list[Found]]:
    """(ACTIVE records the given revocations cover, records already REVOKED that they cover)."""
    active, done = [], []
    for found, state in records:
        if found.activation_id in activation_ids or found.key_id in key_ids:
            (active if state == "ACTIVE" else done).append(found)
    return active, done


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


# --- operations (clients injected; ``run`` builds them from the two named profiles) ---------


@dataclass
class Ledger:
    """The trust publisher's view: reader, publisher (``None`` for read-only commands), the
    signing key (``None`` when nothing is signed) and the public revocation anchors."""

    reader: Any
    keys: Any
    publisher: Any = None
    signing: Any = None
    checkpoint_interval: int = LEDGER.DEFAULT_CHECKPOINT_INTERVAL
    validity: timedelta = LEDGER.DEFAULT_VALIDITY
    clock: Callable[[], datetime] | None = None

    async def state(self, tenant: str) -> Any:
        try:
            return LEDGER.verify_chain(tenant, await self.reader.read(tenant), self.keys)
        except LedgerEvidenceError:
            raise
        except Exception as exc:  # unreadable ledger: never treated as "nothing revoked"
            raise LedgerEvidenceError(_unavailable(exc)) from None

    async def publish(self, tenant: str, **kwargs: Any) -> Any:
        if self.publisher is None or self.signing is None:
            raise ToolRefusedError("publisher_not_configured")
        try:
            return await LEDGER.publish(
                self.reader,
                self.publisher,
                self.signing,
                self.keys,
                tenant,
                checkpoint_interval=self.checkpoint_interval,
                validity=self.validity,
                clock=self.clock,
                **kwargs,
            )
        except LedgerEvidenceError:
            raise
        except Exception as exc:
            raise LedgerEvidenceError(_unavailable(exc)) from None


@dataclass
class Report:
    status: str = "listed"
    ledger: dict[str, Any] = field(default_factory=dict)
    sequences_written: list[int] = field(default_factory=list)
    sequences_observed: list[int] = field(default_factory=list)
    records: list[dict[str, Any]] = field(default_factory=list)
    rounds: int = 0
    refused: str | None = None
    table_error: str | None = None

    @property
    def exit_code(self) -> int:
        if self.refused is not None:
            return 2
        return 0 if self.status in {"listed", "published", "complete", "ready_to_redirect"} else 1


def _outcome(report: Report, outcome: Any) -> None:
    report.sequences_observed += outcome.observed_sequences
    if outcome.written_sequence is not None:
        report.sequences_written.append(outcome.written_sequence)
    report.ledger = outcome.confirmed.evidence()


async def publish_command(
    ledger: Ledger, tenant: str, command: str, *, key_ids: Sequence[str] = (), execute: bool
) -> Report:
    """``publish-keys``, ``heartbeat`` or ``checkpoint`` (the trust publisher only)."""
    report = Report()
    state = await ledger.state(tenant)
    report.sequences_observed.append(state.high_water)
    report.ledger = state.evidence()
    if command == "publish-keys" and not key_ids:
        raise ToolRefusedError("key_id_required")
    if command == "heartbeat" and state.high_water == 0:
        raise LedgerEvidenceError("ledger_empty")
    if not execute:
        return report
    outcome = await ledger.publish(
        tenant,
        add_key_ids=key_ids,
        always=command != "publish-keys",
        checkpoint=command == "checkpoint",
    )
    _outcome(report, outcome)
    report.status = "published"
    return report


async def revoke_command(
    ledger: Ledger,
    writer: Any,
    dynamodb: Any,
    table: str,
    tenant: str,
    *,
    key_ids: Sequence[str] = (),
    activation_ids: Sequence[str] = (),
    reason_code: str,
    execute: bool,
) -> Report:
    """LEDGER FIRST (F71-D4): publish and confirm the ledger entry, THEN reconcile the table.
    Complete only when the ledger evidence is confirmed AND every covered table record is
    REVOKED. A ledger failure leaves the table untouched and nothing reported complete."""
    if not _REASON.fullmatch(reason_code):
        raise ToolRefusedError("reason_code_invalid")
    if not key_ids and not activation_ids:
        raise ToolRefusedError("nothing_to_revoke")
    keys = set(LEDGER.check_key_ids(key_ids))
    ids = set(LEDGER.check_activation_ids(activation_ids))
    report = Report()
    state = await ledger.state(tenant)
    report.sequences_observed.append(state.high_water)
    report.ledger = state.evidence()
    if not execute:
        active, _ = revoked_by(await table_records(dynamodb, table, tenant), keys, ids)
        report.records = await revoke_all(
            writer, tenant, active, reason_code=reason_code, execute=False
        )
        return report
    report.status = "ledger_publishing"
    _outcome(report, await ledger.publish(tenant, add_key_ids=keys, add_activation_ids=ids))
    report.status = "ledger_confirmed"
    try:
        records = await table_records(dynamodb, table, tenant)
    except Exception as exc:  # the ledger evidence stands; re-running repairs the table
        report.status = "table_incomplete"
        report.table_error = getattr(exc, "reason", None) or type(exc).__name__
        return report
    active, already = revoked_by(records, keys, ids)
    report.records = [{**asdict(f), "action": "none", "result": "already_revoked"} for f in already]
    report.records += await revoke_all(
        writer, tenant, active, reason_code=reason_code, execute=True
    )
    present = {f.activation_id for f, _ in records}
    report.records += [
        {"activation_id": i, "action": "none", "result": "not_in_table"}
        for i in sorted(ids - present)
    ]
    ok = {"revoked", "already_revoked", "not_in_table"}
    report.status = (
        "complete" if all(r["result"] in ok for r in report.records) else "table_incomplete"
    )
    return report


async def reconcile_restore(
    ledger: Ledger,
    writer: Any,
    dynamodb: Any,
    restored_table: str,
    tenant: str,
    *,
    reason_code: str,
    execute: bool,
    max_rounds: int = MAX_RECONCILE_ROUNDS,
) -> Report:
    """From the LEDGER ALONE (no source table): revoke in the restored table every ACTIVE
    activation the ledger covers, re-read the ledger and repeat until its high-water sequence is
    stable. Missing, incomplete or unverifiable evidence refuses the redirect."""
    if not _REASON.fullmatch(reason_code):
        raise ToolRefusedError("reason_code_invalid")
    report = Report()
    state = await ledger.state(tenant)
    if state.high_water == 0:
        raise LedgerEvidenceError("ledger_empty")
    for round_number in range(1, max_rounds + 1):
        report.rounds = round_number
        report.sequences_observed.append(state.high_water)
        report.ledger = state.evidence()
        active, _ = revoked_by(
            await table_records(dynamodb, restored_table, tenant),
            state.revoked_key_ids,
            state.revoked_activation_ids,
        )
        results = await revoke_all(writer, tenant, active, reason_code=reason_code, execute=execute)
        report.records += [{**r, "round": round_number} for r in results]
        after = await ledger.state(tenant)
        if not execute:
            report.status = "listed"
            return report
        failed = [r for r in results if r.get("result") != "revoked"]
        if failed:
            report.sequences_observed.append(after.high_water)
            report.status = "table_incomplete"
            return report
        if after.high_water == state.high_water and not active:
            report.sequences_observed.append(after.high_water)
            report.status = "ready_to_redirect"
            return report
        state = after
    raise LedgerEvidenceError("ledger_not_stable")


# --- CLI ------------------------------------------------------------------------------------


def _caller(client_for: Callable[..., Any], profile: str, region: str) -> str:
    return str(client_for("sts", profile, region).get_caller_identity()["Arn"])


async def run(args: argparse.Namespace, env: Mapping[str, str], document: dict[str, Any]) -> int:
    from panasa_providers_aws import _sdk
    from panasa_providers_aws.revocation_ledger import (
        LedgerLocation,
        LedgerPublisher,
        LedgerReader,
    )

    check_environment(env)
    table_command = args.command in TABLE_COMMANDS
    if table_command:
        check_separate_roles(args.expected_publisher_role, args.expected_writer_role)
    client_for = _sdk.f6_acceptance_client_for_profile
    publisher_arn = _caller(client_for, args.publisher_profile, args.region)
    document["publisher_caller_arn"] = publisher_arn
    check_identity(publisher_arn, args.expected_publisher_role, role="trust_publisher")
    if table_command:
        writer_arn = _caller(client_for, args.writer_profile, args.region)
        document["writer_caller_arn"] = writer_arn
        check_identity(writer_arn, args.expected_writer_role, role="approval_writer")
    try:
        raw = await asyncio.to_thread(Path(args.anchors_file).read_bytes)
        keys = LEDGER.RevocationKeys.from_anchor_document(raw)
    except Exception:
        raise ToolRefusedError("anchors_file_invalid") from None
    s3 = client_for("s3", args.publisher_profile, args.region)
    location = LedgerLocation(
        args.ledger_bucket, args.ledger_bucket_owner, kms_key_arn=args.ledger_kms_key_arn
    )
    signs = args.command != "reconcile-restore"
    ledger = Ledger(
        reader=LedgerReader(s3, location),
        keys=keys,
        publisher=LedgerPublisher(s3, location) if signs else None,
        signing=LEDGER.SigningKey(
            client_for("kms", args.publisher_profile, args.region),
            args.revocation_kms_key_arn,
            args.revocation_key_id,
        )
        if signs
        else None,
        checkpoint_interval=args.checkpoint_interval,
        validity=timedelta(hours=args.validity_hours),
    )
    audit = EvidenceAudit()
    try:
        if not table_command:
            key_ids = getattr(args, "key_id", None) or []
            report = await publish_command(
                ledger, args.tenant, args.command, key_ids=key_ids, execute=args.execute
            )
        else:
            from agent_harness.signing import load_trust_anchors

            from panasa_providers_aws.activation_store import DynamoDbActivationWriter

            try:
                verifier = load_trust_anchors(raw)
            except Exception:
                raise ToolRefusedError("anchors_file_invalid") from None
            dynamodb = client_for("dynamodb", args.writer_profile, args.region)
            table = args.restored_table if args.command == "reconcile-restore" else args.table
            document["table"] = table
            writer = DynamoDbActivationWriter(
                dynamodb, table, verifier, audit, principal_id="customer-revocation-tool"
            )
            if args.command == "reconcile-restore":
                report = await reconcile_restore(
                    ledger,
                    writer,
                    dynamodb,
                    table,
                    args.tenant,
                    reason_code=args.reason_code,
                    execute=args.execute,
                )
            else:
                report = await revoke_command(
                    ledger,
                    writer,
                    dynamodb,
                    table,
                    args.tenant,
                    key_ids=getattr(args, "key_id", None) or [],
                    activation_ids=getattr(args, "activation_id", None) or [],
                    reason_code=args.reason_code,
                    execute=args.execute,
                )
    except LedgerEvidenceError as exc:
        report = Report(status="refused", refused=exc.reason)
    except ToolRefusedError:
        raise
    except Exception as exc:  # evidence is still written; nothing is reported complete
        report = Report(status="failed")
        report.table_error = getattr(exc, "reason", None) or type(exc).__name__
    document.update(
        {
            "status": report.status,
            "refused": report.refused,
            "ledger": report.ledger,
            "ledger_sequences_written": report.sequences_written,
            "ledger_sequences_observed": report.sequences_observed,
            "rounds": report.rounds,
            "table_error": report.table_error,
            "records": report.records,
            "audit_events": audit.events,
        }
    )
    return report.exit_code


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    sub = p.add_subparsers(dest="command", required=True)
    for name in (*LEDGER_COMMANDS, *TABLE_COMMANDS):
        s = sub.add_parser(name)
        s.add_argument("--region", required=True)
        s.add_argument("--tenant", required=True)
        s.add_argument("--anchors-file", required=True)
        s.add_argument("--evidence-dir", required=True)
        s.add_argument("--ledger-bucket", required=True)
        s.add_argument("--ledger-bucket-owner", required=True)
        s.add_argument("--ledger-kms-key-arn", required=True)
        s.add_argument("--publisher-profile", required=True)
        s.add_argument("--expected-publisher-role", required=True)
        s.add_argument("--execute", action="store_true")
        if name != "reconcile-restore":
            s.add_argument("--revocation-kms-key-arn", required=True)
            s.add_argument("--revocation-key-id", required=True)
            s.add_argument(
                "--checkpoint-interval", type=int, default=LEDGER.DEFAULT_CHECKPOINT_INTERVAL
            )
            s.add_argument("--validity-hours", type=int, default=24)
        else:
            s.add_argument("--checkpoint-interval", type=int, default=0, help=argparse.SUPPRESS)
            s.add_argument("--validity-hours", type=int, default=24, help=argparse.SUPPRESS)
        if name in TABLE_COMMANDS:
            s.add_argument("--writer-profile", required=True)
            s.add_argument("--expected-writer-role", required=True)
            s.add_argument("--reason-code", default="key_compromised")
        if name in ("publish-keys", "by-key"):
            s.add_argument("--key-id", action="append", required=True)
        if name == "revoke-activation":
            s.add_argument("--activation-id", action="append", required=True)
        if name in ("revoke-activation", "by-key"):
            s.add_argument("--table", required=True)
        if name == "reconcile-restore":
            s.add_argument("--restored-table", required=True)
    return p


def main(argv: Sequence[str] | None = None, env: Mapping[str, str] | None = None) -> int:
    args = parser().parse_args(argv)
    environment = os.environ if env is None else env
    document: dict[str, Any] = {
        "command": args.command,
        "executed": args.execute,
        "tenant_id": args.tenant,
        "at": datetime.now(UTC).isoformat(),
        "status": "refused",
        "refused": None,
        "records": [],
    }
    try:
        code = asyncio.run(run(args, environment, document))
    except ToolRefusedError as refused:
        document.update({"status": "refused", "refused": refused.reason, "executed": False})
        path = write_evidence(Path(args.evidence_dir), document)
        print(json.dumps({"refused": refused.reason, "evidence": str(path)}), file=sys.stderr)
        return 2
    path = write_evidence(Path(args.evidence_dir), document)
    summary = {
        "evidence": str(path),
        "status": document["status"],
        "refused": document["refused"],
        "records": len(document["records"]),
        "executed": args.execute,
    }
    print(json.dumps(summary))
    return code


if __name__ == "__main__":
    sys.exit(main())
