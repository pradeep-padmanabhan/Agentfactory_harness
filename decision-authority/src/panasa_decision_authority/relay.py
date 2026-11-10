"""``python -m panasa_decision_authority.relay``: the CUSTOMER APPROVAL RELAY for ONE tenant
(D16-C D3, 2026-11-10; migration 0022). LOCAL IMPLEMENTATION: not deployed anywhere.

The relay brings customer-signed approvals into the tenant's database, where the Decision
Authority reads them. It is a separate process with its own database login
(``pt_<digest>_relay``, group ``panasa_record_relay``) that may only INSERT activation records
and revocations of its own tenant: it cannot read them back, change or delete them, read any
other table, or decide anything.

For every item from its source (``*.json`` files in one directory, read-only) it:

1. parses it as a ``SignedActivationRecord``, a ``SignedActivationRevocation`` or (B-1,
   0023) a ``SignedRevocationCheckpoint``;
2. checks it names this tenant and this deployment's environment;
3. verifies the customer's signature with ITS OWN copy of the customer trust anchors
   (public keys only; a private key in the trust file is refused);
4. inserts it idempotently (``ON CONFLICT DO NOTHING``: re-running the relay, or relaying the
   same signed item twice, changes nothing) and appends an audit event in the same
   transaction. A rejected item is never inserted; its rejection is audited with reason
   codes only.

The relay CANNOT MINT an approval: it holds no private key and has no signing code (checked by
a static test). Its verification is an ingestion filter only: the Decision Authority never
relies on it and re-verifies every record and revocation with its own trust file at decision
time, so a row that reached the table by any other path is still refused.

Environment only:

* ``PANASA_RELAY_TENANT`` and ``PANASA_RELAY_ENVIRONMENT`` (``production`` | ``development`` |
  ``test``);
* ``PANASA_RELAY_ACTIVATION_TRUST``: the customer's activation trust anchors (public keys);
* ``PANASA_RELAY_SOURCE``: the directory of signed items;
* ``PANASA_DB_*``: the tenant's RELAY login, password from a FILE.

Exit 0: every item inserted or already present. ``REJECTED`` (7): at least one item was
rejected (the others were still processed). ``REFUSED`` (3): configuration, login or schema
not acceptable; nothing processed. The JSON report on stdout holds file names, kinds,
outcomes, reason codes and digests only, never content."""

import asyncio
import hashlib
import json
import os
import sys
from collections.abc import Iterator
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Final, Literal, Protocol

from panasa_providers_postgres.pools import SingleTenantPools, tenant_tx
from panasa_providers_postgres.settings import DatabaseSettings, DatabaseSettingsError
from panasa_runtime_core.config.activation import SignedActivationRecord
from panasa_runtime_core.registry.descriptors import RuntimeEnvironment
from pydantic import ValidationError

from panasa_decision_authority.activation_revocation import (
    MAX_SIGNED_LENGTH,
    SignedActivationRevocation,
)
from panasa_decision_authority.activation_trust import ActivationTrust, TrustConfigurationError
from panasa_decision_authority.revocation_readiness import (
    MAX_MAX_AGE,
    SignedRevocationCheckpoint,
    checkpoint_defects,
)

REFUSED: Final = 3
REJECTED: Final = 7
RELAY_SCHEMA_VERSION: Final = 23  # 0022 revocations and grants; 0023 checkpoints (B-1)
MAX_CHECKPOINT_LENGTH: Final = 1048576  # the 0023 column limit
REQUIRED: Final = (
    "PANASA_RELAY_TENANT",
    "PANASA_RELAY_ENVIRONMENT",
    "PANASA_RELAY_ACTIVATION_TRUST",
    "PANASA_RELAY_SOURCE",
)

Kind = Literal["activation_record", "activation_revocation", "revocation_checkpoint", "unknown"]
Result = Literal["inserted", "duplicate", "rejected"]

INSERT_RECORD: Final = (
    "INSERT INTO panasa.activation_records (tenant_id, agent_id, version, environment, "
    "record_digest, signed_record) VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT DO NOTHING"
)
INSERT_CHECKPOINT: Final = (
    "INSERT INTO panasa.activation_revocation_checkpoints (tenant_id, environment, sequence, "
    "checkpoint_digest, signed_checkpoint) VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING"
)
INSERT_REVOCATION: Final = (
    "INSERT INTO panasa.activation_revocations (tenant_id, agent_id, version, environment, "
    "activation_digest, revocation_digest, signed_revocation) "
    "VALUES ($1, $2, $3, $4, $5, $6, $7) ON CONFLICT DO NOTHING"
)


class RecordSource(Protocol):
    """Where signed items come from (the customer's approval system delivers them)."""

    def items(self) -> Iterator[tuple[str, bytes]]:
        """(name, raw bytes) pairs, in a stable order."""
        ...


class DirectorySource:
    """Every ``*.json`` regular file in one directory, by name. Read-only: nothing is moved
    or deleted (idempotent ingestion makes re-reading safe)."""

    def __init__(self, folder: Path) -> None:
        self._folder = folder

    def items(self) -> Iterator[tuple[str, bytes]]:
        for path in sorted(self._folder.glob("*.json")):
            if path.is_file() and not path.is_symlink():
                with path.open("rb") as handle:
                    yield path.name, handle.read(MAX_CHECKPOINT_LENGTH + 1)


@dataclass(frozen=True, slots=True)
class Outcome:
    source: str
    kind: Kind
    result: Result
    reasons: tuple[str, ...] = ()
    agent_id: str | None = None
    version: int | None = None
    digest: str | None = None


@dataclass(frozen=True, slots=True)
class _Validated:
    kind: Kind
    agent_id: str
    version: int
    environment: str
    digest: str
    normalised: str
    activation_digest: str | None = None


def _digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def validate(
    raw: bytes, *, trust: ActivationTrust, tenant: str, environment: RuntimeEnvironment
) -> tuple[Kind, _Validated | list[str]]:
    """Classify and verify one item. Returns reason codes (never content) on rejection."""
    if len(raw) > MAX_CHECKPOINT_LENGTH:
        return "unknown", ["too_large"]
    try:
        text = raw.decode("utf-8")
        document = json.loads(text)
    except (UnicodeDecodeError, ValueError):
        return "unknown", ["unparsable"]
    if not isinstance(document, dict):
        return "unknown", ["unparsable"]
    if set(document) == {"checkpoint", "algorithm", "signature_b64"}:
        # B-1 (0023). The window is checked against the longest allowed max age here; the
        # Decision Authority judges freshness with its own configured max age.
        defects = checkpoint_defects(
            trust, text, tenant=tenant, environment=environment, max_age=MAX_MAX_AGE
        )
        if defects:
            reasons = ["tenant_mismatch" if d == "identity_mismatch" else d for d in defects]
            return "revocation_checkpoint", reasons
        checkpoint = SignedRevocationCheckpoint.model_validate_json(text)
        normalised = checkpoint.model_dump_json()
        return "revocation_checkpoint", _Validated(
            "revocation_checkpoint",
            "",
            checkpoint.checkpoint.sequence,
            checkpoint.checkpoint.environment.value,
            _digest(normalised),
            normalised,
        )
    if len(raw) > MAX_SIGNED_LENGTH:
        return "unknown", ["too_large"]
    if "record" in document and "revocation" not in document:
        try:
            record = SignedActivationRecord.model_validate_json(text)
        except (ValidationError, ValueError):
            return "activation_record", ["unparsable"]
        r = record.record
        reasons = []
        if r.tenant_id != tenant:
            reasons.append("tenant_mismatch")
        if r.environment is not environment:
            reasons.append("environment_mismatch")
        if not trust.verifies(record):
            reasons.append("signature_untrusted_or_invalid")
        if reasons:
            return "activation_record", reasons
        normalised = record.model_dump_json()
        return "activation_record", _Validated(
            "activation_record",
            r.agent_id,
            r.version,
            r.environment.value,
            _digest(normalised),
            normalised,
        )
    if "revocation" in document and "record" not in document:
        try:
            revocation = SignedActivationRevocation.model_validate_json(text)
        except (ValidationError, ValueError):
            return "activation_revocation", ["unparsable"]
        v = revocation.revocation
        reasons = []
        if v.tenant_id != tenant:
            reasons.append("tenant_mismatch")
        if v.environment is not environment:
            reasons.append("environment_mismatch")
        if not trust.verifies_revocation(revocation):
            reasons.append("signature_untrusted_or_invalid")
        if reasons:
            return "activation_revocation", reasons
        normalised = revocation.model_dump_json()
        return "activation_revocation", _Validated(
            "activation_revocation",
            v.agent_id,
            v.version,
            v.environment.value,
            _digest(normalised),
            normalised,
            v.activation_digest,
        )
    return "unknown", ["unknown_kind"]


def _event(outcome: Outcome) -> str:
    return json.dumps(
        {
            "type": "activation.relay." + outcome.result,
            "kind": outcome.kind,
            "agent_id": outcome.agent_id,
            "version": outcome.version,
            "digest": outcome.digest,
            "reasons": list(outcome.reasons),
        },
        sort_keys=True,
        separators=(",", ":"),
    )


async def relay(
    pools: Any,
    tenant: str,
    source: RecordSource,
    *,
    trust: ActivationTrust,
    environment: RuntimeEnvironment,
) -> list[Outcome]:
    """Relay every item from ``source``. Each item is its own transaction."""
    outcomes: list[Outcome] = []
    for name, raw in source.items():
        kind, checked = validate(raw, trust=trust, tenant=tenant, environment=environment)
        async with tenant_tx(pools, tenant) as db:
            if isinstance(checked, list):
                outcome = Outcome(name, kind, "rejected", tuple(checked))
            else:
                if checked.kind == "revocation_checkpoint":
                    status = await db.execute(
                        INSERT_CHECKPOINT,
                        tenant,
                        checked.environment,
                        checked.version,  # the checkpoint sequence
                        checked.digest,
                        checked.normalised,
                    )
                elif checked.kind == "activation_record":
                    status = await db.execute(
                        INSERT_RECORD,
                        tenant,
                        checked.agent_id,
                        checked.version,
                        checked.environment,
                        checked.digest,
                        checked.normalised,
                    )
                else:
                    status = await db.execute(
                        INSERT_REVOCATION,
                        tenant,
                        checked.agent_id,
                        checked.version,
                        checked.environment,
                        checked.activation_digest,
                        checked.digest,
                        checked.normalised,
                    )
                outcome = Outcome(
                    name,
                    kind,
                    "inserted" if status == "INSERT 0 1" else "duplicate",
                    (),
                    checked.agent_id or None,
                    checked.version,
                    checked.digest,
                )
            await db.fetchval("SELECT panasa.append_audit_event($1)", _event(outcome))
        outcomes.append(outcome)
    return outcomes


async def check_login(pools: Any, tenant: str) -> str | None:
    """The reason this login/schema must not be used, or None."""
    try:
        async with tenant_tx(pools, tenant) as db:
            user = await db.fetchval("SELECT session_user")
            bound = await db.fetchval("SELECT panasa.session_tenant()")
            ledger = await db.fetchval("SELECT max(version) FROM panasa.schema_migrations")
    except Exception:
        return "database_unavailable_or_not_a_relay_login"
    if not str(user).endswith("_relay"):
        return "not_a_relay_login"
    if bound != tenant:
        return "login_not_bound_to_tenant"
    if ledger is None or int(ledger) < RELAY_SCHEMA_VERSION:
        return "schema_without_relay_tables"
    return None


def preflight(env: dict[str, str]) -> str | None:
    missing = [name for name in REQUIRED if not env.get(name)]
    if missing:
        return "missing " + ",".join(missing)
    try:
        RuntimeEnvironment(env["PANASA_RELAY_ENVIRONMENT"])
    except ValueError:
        return "panasa_relay_environment_invalid"
    try:
        ActivationTrust.from_file(Path(env["PANASA_RELAY_ACTIVATION_TRUST"]))
    except TrustConfigurationError as refused:
        return f"activation_trust:{refused}"
    if not Path(env["PANASA_RELAY_SOURCE"]).is_dir():
        return "panasa_relay_source_unreadable"
    return None


async def run(env: dict[str, str]) -> int:
    try:
        settings = DatabaseSettings.from_env(env)
    except DatabaseSettingsError:
        print("refused: database_settings", file=sys.stderr)
        return REFUSED
    tenant = env["PANASA_RELAY_TENANT"]
    pools = SingleTenantPools(tenant, settings, application_name="record-relay")
    try:
        refusal = await check_login(pools, tenant)
        if refusal is not None:
            print(f"refused: {refusal}", file=sys.stderr)
            return REFUSED
        outcomes = await relay(
            pools,
            tenant,
            DirectorySource(Path(env["PANASA_RELAY_SOURCE"])),
            trust=ActivationTrust.from_file(Path(env["PANASA_RELAY_ACTIVATION_TRUST"])),
            environment=RuntimeEnvironment(env["PANASA_RELAY_ENVIRONMENT"]),
        )
    finally:
        await pools.close()
    print(json.dumps([asdict(o) for o in outcomes], indent=2, sort_keys=True))
    return REJECTED if any(o.result == "rejected" for o in outcomes) else 0


def main() -> None:
    env = dict(os.environ)
    refusal = preflight(env)
    if refusal is not None:
        print(f"refused: {refusal}", file=sys.stderr)
        sys.exit(REFUSED)
    sys.exit(asyncio.run(run(env)))


if __name__ == "__main__":
    main()


__all__ = [
    "REFUSED",
    "REJECTED",
    "DirectorySource",
    "Outcome",
    "RecordSource",
    "check_login",
    "preflight",
    "relay",
    "run",
    "validate",
]
