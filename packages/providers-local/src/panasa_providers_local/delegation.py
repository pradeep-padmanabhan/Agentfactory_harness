"""Local (development and test) providers for the draft.11 delegation slice.

- ``SqliteNonceCache`` and ``SqliteDelegationLedger``: DURABLE single-use nonces and
  delegation idempotency in the local SQLite database (``BEGIN IMMEDIATE``), so a restart
  or a second process never re-admits a nonce or re-executes a delegation key.
- ``LocalAgentRegistry``: the admin-managed list of APPROVED agent versions (exact hash,
  checked against the local definition store at approval time); ``SpecialistPinResolver``.
- ``LocalDelegationSigner``: an Ed25519 key file in the local data directory, a
  DEVELOPMENT stand-in for the customer's KMS key (never production grade).
- ``LocalDelegationTransport``: runtime-to-runtime delivery between separate local Harness
  instances; every call crosses as JSON bytes and is routed by the EXACT audience pin.

No AWS account, credential or network is involved.
"""

import contextlib
import hmac
import json
import os
import sqlite3
import threading
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any

from agent_harness.delegation_receiver import DelegationReceiver
from agent_harness.delegation_signing import delegation_trust_domain
from agent_harness.signing import AsymmetricSignatureVerifier, TrustAnchor
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from panasa_runtime_core.config import (
    AgentDefinitionSource,
    SignatureAlgorithm,
    SpecialistRecord,
)
from panasa_runtime_core.contracts import SecurityContext, utc_now
from panasa_runtime_core.contracts.auth import AgentIdentity
from panasa_runtime_core.contracts.delegation import (
    DelegationAssertion,
    DelegationOperation,
    DelegationRequest,
    DelegationResult,
    LedgerBegin,
    LedgerOutcome,
    TenantKeyTrustDomain,
)
from panasa_runtime_core.contracts.lineage import SpecialistPin
from panasa_runtime_core.registry import RuntimeEnvironment

from panasa_providers_local.db import LocalDatabase

_Clock = Callable[[], datetime]


class SqliteNonceCache:
    def __init__(self, db: LocalDatabase, clock: _Clock = utc_now) -> None:
        self._db = db
        self._clock = clock

    async def remember(self, tenant_id: str, nonce: str, until: datetime) -> bool:
        now = self._clock().isoformat()

        def work() -> bool:
            with self._db.transaction() as db:
                db.execute("DELETE FROM delegation_nonces WHERE until < ?", (now,))
                try:
                    db.execute(
                        "INSERT INTO delegation_nonces VALUES (?, ?, ?)",
                        (tenant_id, nonce, until.isoformat()),
                    )
                except sqlite3.IntegrityError:
                    return False
                return True

        return await self._db.run(work)


def _pin_columns(audience: SpecialistPin) -> tuple[str, int, str]:
    return (audience.agent_id, audience.version, audience.definition_hash)


class SqliteDelegationLedger:
    def __init__(self, db: LocalDatabase, clock: Callable[[], datetime] = utc_now) -> None:
        self._db = db
        self._clock = clock

    async def begin(
        self,
        tenant_id: str,
        audience: SpecialistPin,
        delegation_key: str,
        request_digest: str,
        origin: str,
    ) -> LedgerBegin:
        key = (tenant_id, *_pin_columns(audience), delegation_key)

        def work() -> LedgerBegin:
            with self._db.transaction() as db:
                row = db.execute(
                    "SELECT request_digest, origin, result FROM delegation_ledger WHERE "
                    "tenant_id = ? AND agent_id = ? AND version = ? AND definition_hash = ? "
                    "AND delegation_key = ?",
                    key,
                ).fetchone()
                if row is None:
                    db.execute(
                        "INSERT INTO delegation_ledger VALUES (?, ?, ?, ?, ?, ?, ?, NULL)",
                        (*key, request_digest, origin),
                    )
                    db.execute(
                        "INSERT OR REPLACE INTO delegation_began VALUES (?, ?, ?, ?, ?, ?)",
                        (*key, self._clock().isoformat()),
                    )
                    return LedgerBegin(outcome=LedgerOutcome.NEW)
            if (row[0], row[1]) != (request_digest, origin):
                return LedgerBegin(outcome=LedgerOutcome.CONFLICT)
            result = DelegationResult.model_validate_json(row[2]) if row[2] else None
            return LedgerBegin(outcome=LedgerOutcome.DUPLICATE, result=result)

        return await self._db.run(work)

    async def record(
        self, tenant_id: str, audience: SpecialistPin, result: DelegationResult
    ) -> None:
        key = (tenant_id, *_pin_columns(audience), result.delegation_key)

        def work() -> None:
            with self._db.transaction() as db:
                updated = db.execute(
                    "UPDATE delegation_ledger SET result = ? WHERE tenant_id = ? AND "
                    "agent_id = ? AND version = ? AND definition_hash = ? AND delegation_key = ?",
                    (result.model_dump_json(), *key),
                ).rowcount
                if updated != 1:
                    raise LookupError("unknown delegation")

        await self._db.run(work)

    async def lookup(
        self, tenant_id: str, audience: SpecialistPin, delegation_key: str, origin: str
    ) -> DelegationResult | None:
        key = (tenant_id, *_pin_columns(audience), delegation_key)

        def work() -> DelegationResult | None:
            with self._db.connect() as db:
                row = db.execute(
                    "SELECT origin, result FROM delegation_ledger WHERE tenant_id = ? AND "
                    "agent_id = ? AND version = ? AND definition_hash = ? AND delegation_key = ?",
                    key,
                ).fetchone()
            if row is None or row[0] != origin or not row[1]:
                return None
            return DelegationResult.model_validate_json(row[1])

        return await self._db.run(work)

    async def abandon_stale(
        self,
        tenant_id: str,
        audience: SpecialistPin,
        delegation_key: str,
        origin: str,
        began_before: datetime,
        result: DelegationResult,
    ) -> DelegationResult | None:
        key = (tenant_id, *_pin_columns(audience), delegation_key)
        where = (
            "tenant_id = ? AND agent_id = ? AND version = ? AND definition_hash = ? "
            "AND delegation_key = ?"
        )

        def work() -> DelegationResult | None:
            with self._db.transaction() as db:
                row = db.execute(
                    f"SELECT origin, result FROM delegation_ledger WHERE {where}",  # noqa: S608 - {where} is a fixed column list; values bound
                    key,
                ).fetchone()
                if row is None or not hmac.compare_digest(row[0], origin):
                    return None
                if row[1]:
                    return DelegationResult.model_validate_json(row[1])
                began = db.execute(
                    f"SELECT began_at FROM delegation_began WHERE {where}",  # noqa: S608 - {where} is a fixed column list; values bound
                    key,
                ).fetchone()
                if began is None or datetime.fromisoformat(began[0]) >= began_before:
                    return None  # unknown start (pre-draft.13 row) or still inside its lease
                db.execute(
                    f"UPDATE delegation_ledger SET result = ? WHERE {where}",  # noqa: S608 - {where} is a fixed column list; values bound
                    (result.model_dump_json(), *key),
                )
                return result

        return await self._db.run(work)


class LocalAgentRegistry:
    """Admin-approved agent versions for one local workspace (``SpecialistPinResolver``)."""

    def __init__(self, db: LocalDatabase, definitions: AgentDefinitionSource) -> None:
        self._db = db
        self._definitions = definitions

    async def approve(self, tenant_id: str, agent_id: str, version: int) -> SpecialistRecord:
        """Approve the EXACT stored artifact (its verified hash is recorded)."""
        artifact = await self._definitions.load(
            AgentIdentity(tenant_id=tenant_id, agent_id=agent_id), version
        )
        record = SpecialistRecord(
            tenant_id=artifact.tenant_id,
            agent_id=artifact.agent_id,
            version=artifact.version,
            definition_hash=artifact.definition_hash,
            approved=True,
        )

        def work() -> None:
            with self._db.transaction() as db:
                db.execute(
                    "INSERT OR REPLACE INTO approved_agents VALUES (?, ?, ?, ?, 1)",
                    (record.tenant_id, record.agent_id, record.version, record.definition_hash),
                )

        await self._db.run(work)
        return record

    async def revoke(self, tenant_id: str, agent_id: str, version: int) -> None:
        def work() -> None:
            with self._db.transaction() as db:
                db.execute(
                    "UPDATE approved_agents SET approved = 0 WHERE tenant_id = ? AND "
                    "agent_id = ? AND version = ?",
                    (tenant_id, agent_id, version),
                )

        await self._db.run(work)

    async def resolve_specialist_pin(
        self, tenant_id: str, agent_id: str, version: int
    ) -> SpecialistRecord | None:
        def work() -> SpecialistRecord | None:
            with self._db.connect() as db:
                row = db.execute(
                    "SELECT definition_hash, approved FROM approved_agents WHERE "
                    "tenant_id = ? AND agent_id = ? AND version = ?",
                    (tenant_id, agent_id, version),
                ).fetchone()
            if row is None:
                return None
            return SpecialistRecord(
                tenant_id=tenant_id,
                agent_id=agent_id,
                version=version,
                definition_hash=row[0],
                approved=bool(row[1]),
            )

        return await self._db.run(work)


class LocalDelegationSigner:
    """Ed25519 key file, created on first use, readable only through ``sign``. DEVELOPMENT
    stand-in for the customer's KMS key: ``is_production_grade`` is always False, so the
    Harness refuses it in production."""

    is_production_grade = False
    algorithm = SignatureAlgorithm.ED25519

    def __init__(self, path: Path, tenant_id: str) -> None:
        self._path = path
        self.key_id = f"local-delegation-{tenant_id}"
        self._lock = threading.Lock()
        with self._lock:
            if not path.exists():
                path.parent.mkdir(parents=True, exist_ok=True)
                pem = ed25519.Ed25519PrivateKey.generate().private_bytes(
                    serialization.Encoding.PEM,
                    serialization.PrivateFormat.PKCS8,
                    serialization.NoEncryption(),
                )
                temporary = path.with_suffix(".tmp")
                temporary.write_bytes(pem)
                with contextlib.suppress(OSError):
                    os.chmod(temporary, 0o600)  # best effort (POSIX)
                os.replace(temporary, path)

    def _private(self) -> ed25519.Ed25519PrivateKey:
        key = serialization.load_pem_private_key(self._path.read_bytes(), password=None)
        if not isinstance(key, ed25519.Ed25519PrivateKey):
            raise OSError("local delegation key file is not an Ed25519 key")
        return key

    async def sign(self, payload: bytes) -> bytes:
        return self._private().sign(payload)

    def public_key_pem(self) -> bytes:
        """The PUBLIC verification key only (SubjectPublicKeyInfo PEM)."""
        return (
            self._private()
            .public_key()
            .public_bytes(
                serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
            )
        )

    def anchor(self) -> TrustAnchor:
        return TrustAnchor(self.key_id, SignatureAlgorithm.ED25519, self.public_key_pem())


def local_delegation_trust(
    signer: LocalDelegationSigner, tenant_id: str, environment: RuntimeEnvironment
) -> TenantKeyTrustDomain:
    """The specialist's trust domain for the local tenant key (public key only)."""
    return delegation_trust_domain(
        AsymmetricSignatureVerifier([signer.anchor()]), {signer.key_id: tenant_id}, environment
    )


def encode_call(
    operation: DelegationOperation,
    assertion: DelegationAssertion,
    request: DelegationRequest | None,
) -> bytes:
    return json.dumps(
        {
            "operation": operation.value,
            "assertion": assertion.model_dump(mode="json"),
            "request": None if request is None else request.model_dump(mode="json"),
        },
        sort_keys=True,
    ).encode("utf-8")


def decode_call(
    data: bytes,
) -> tuple[DelegationOperation, DelegationAssertion, DelegationRequest | None]:
    document: Any = json.loads(data)
    if not isinstance(document, dict) or set(document) != {"operation", "assertion", "request"}:
        raise ValueError("malformed delegation call")
    request = document["request"]
    return (
        DelegationOperation(document["operation"]),
        DelegationAssertion.model_validate(document["assertion"]),
        None if request is None else DelegationRequest.model_validate(request),
    )


class LocalDelegationTransport:
    """``DelegationProvider`` between separate local runtimes. The parent's
    ``SecurityContext`` is never sent; only the signed assertion and the request body."""

    def __init__(self) -> None:
        self._receivers: dict[tuple[str, int, str], DelegationReceiver] = {}

    def register(self, pin: SpecialistPin, receiver: DelegationReceiver) -> None:
        self._receivers[_pin_columns(pin)] = receiver

    async def _deliver(self, wire: bytes) -> bytes:
        operation, assertion, request = decode_call(wire)
        receiver = self._receivers.get(_pin_columns(assertion.claims.audience))
        if receiver is None:
            raise ConnectionError("no runtime serves this specialist pin")
        result = await receiver.receive(operation, assertion, request)
        return result.model_dump_json().encode("utf-8")

    async def delegate(
        self,
        assertion: DelegationAssertion,
        request: DelegationRequest,
        security_context: SecurityContext,
    ) -> DelegationResult:
        wire = encode_call(DelegationOperation.DELEGATE, assertion, request)
        return DelegationResult.model_validate_json(await self._deliver(wire))

    async def status(
        self, assertion: DelegationAssertion, security_context: SecurityContext
    ) -> DelegationResult:
        wire = encode_call(DelegationOperation.STATUS, assertion, None)
        return DelegationResult.model_validate_json(await self._deliver(wire))

    async def cancel(
        self, assertion: DelegationAssertion, security_context: SecurityContext
    ) -> DelegationResult:
        wire = encode_call(DelegationOperation.CANCEL, assertion, None)
        return DelegationResult.model_validate_json(await self._deliver(wire))


__all__ = [
    "LocalAgentRegistry",
    "LocalDelegationSigner",
    "LocalDelegationTransport",
    "SqliteDelegationLedger",
    "SqliteNonceCache",
    "decode_call",
    "encode_call",
    "local_delegation_trust",
]
