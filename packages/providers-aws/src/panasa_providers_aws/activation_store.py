"""Customer activation store on DynamoDB (Phase 4A.5-1; decisions P4A4-D3/D4, approved).

Single base table, composite key (approved)::

    PK = TENANT#<tenant_id>#AGENT#<agent_id>
    SK = ACTIVATION#<activation_id>     one item per signed activation (immutable record)
    SK = VERSION#<version:010d>         pointer: current activation of a definition version
    SK = GENERATION                     monotonic generation counter of the agent

``activation_id`` is IMMUTABLE and content-addressed: the SHA-256 of the canonical signed
activation record (``activation_digest``). The runtime recomputes it from its own verified
record, so a status can only ever describe the exact activation (identity, version,
definition hash, environment, approval and key id) the runtime verified.

Writes (customer approval system only; ``DynamoDbActivationWriter``) are single
``TransactWriteItems`` with conditions on every item:
- the agent generation advances by exactly one per write (monotonic; concurrent writers →
  exactly one wins, the others get ``ActivationWriteConflictError``);
- an activation id can be written once (``attribute_not_exists``) — a revoked activation can
  never become ACTIVE again (revocation is irreversible; re-approval means a new record);
- activating a version supersedes (revokes) its previous ACTIVE activation atomically.

Reads (agent runtime; ``DynamoDbActivationStatus``) use only strongly consistent base-table
``GetItem`` calls, validate every bound field, verify the stored record's signature LOCALLY
against the customer trust anchors (no KMS call), and fail closed: missing → typed UNKNOWN;
revoked → REVOKED; any mismatch, tampering, regression, throttling or outage → raise (the
Core check maps it to ``activation_status_unavailable``).
"""

import base64
import binascii
import contextlib
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Final

from agent_harness.signing import AsymmetricSignatureVerifier
from panasa_runtime_core.config import (
    ActivationState,
    ActivationStatus,
    KnownActivationStatus,
    SignedActivationRecord,
    UnknownActivationStatus,
    UnknownReason,
    activation_digest,
    canonical_activation_payload,
)
from panasa_runtime_core.contracts import (
    AuditEvent,
    AuditEventType,
    AuditResult,
    AuditSink,
    utc_now,
)
from panasa_runtime_core.contracts.auth import AgentIdentity
from pydantic import ValidationError

from panasa_providers_aws import _sdk

GENERATION_SK: Final = "GENERATION"
STATE_ACTIVE: Final = "ACTIVE"
STATE_REVOKED: Final = "REVOKED"
MAX_VERSION: Final = 9_999_999_999


class ActivationStoreUnavailableError(ConnectionError):
    """The activation store could not be read or written (throttling, outage, timeout).
    An ``OSError``: Core start-up maps it to a refused activation; status checks fail closed."""

    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__(f"activation store unavailable: {reason}")


class ActivationIntegrityError(LookupError):
    """Stored activation data is inconsistent, tampered, unverifiable or regressed. Never
    trusted; carries a reason code only."""

    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__(f"activation integrity: {reason}")


class ActivationWriteConflictError(Exception):
    """A conditional write lost (concurrent writer, reused activation id, already revoked,
    unknown activation). Nothing was written."""

    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__(f"activation write refused: {reason}")


def partition_key(tenant_id: str, agent_id: str) -> str:
    if "#" in tenant_id or "#" in agent_id:
        raise ValueError("identifiers must not contain '#'")
    return f"TENANT#{tenant_id}#AGENT#{agent_id}"


def activation_sort_key(activation_id: str) -> str:
    return f"ACTIVATION#{activation_id}"


def version_sort_key(version: int) -> str:
    if not 1 <= version <= MAX_VERSION:
        raise ValueError("version out of range")
    return f"VERSION#{version:010d}"


def _s(value: str) -> dict[str, str]:
    return {"S": value}


def _n(value: int) -> dict[str, str]:
    return {"N": str(value)}


def _str(item: Mapping[str, Any], name: str) -> str:
    value = item.get(name, {}).get("S")
    if not isinstance(value, str):
        raise ActivationIntegrityError(f"missing_{name}")
    return value


def _int(item: Mapping[str, Any], name: str, default: int | None = None) -> int:
    raw = item.get(name, {}).get("N")
    if raw is None:
        if default is None:
            raise ActivationIntegrityError(f"missing_{name}")
        return default
    try:
        return int(raw)
    except ValueError:
        raise ActivationIntegrityError(f"invalid_{name}") from None


@dataclass(frozen=True, slots=True)
class StoredActivation:
    """A validated activation item (never constructed from unvalidated data)."""

    signed: SignedActivationRecord
    activation_id: str
    state: str
    generation_activated: int
    generation_revoked: int

    @property
    def generation(self) -> int:
        return max(self.generation_activated, self.generation_revoked)


def _parse_activation(
    item: Mapping[str, Any], identity: AgentIdentity, expected_id: str | None = None
) -> StoredActivation:
    pk = partition_key(identity.tenant_id, identity.agent_id)
    if _str(item, "PK") != pk:
        raise ActivationIntegrityError("partition_mismatch")
    sort_key = _str(item, "SK")
    if not sort_key.startswith("ACTIVATION#"):
        raise ActivationIntegrityError("sort_key_mismatch")
    activation_id = sort_key.removeprefix("ACTIVATION#")
    if expected_id is not None and activation_id != expected_id:
        raise ActivationIntegrityError("activation_id_mismatch")
    if _str(item, "activation_id") != activation_id:
        raise ActivationIntegrityError("activation_id_mismatch")
    try:
        signed = SignedActivationRecord.model_validate_json(_str(item, "signed_record"))
    except ValidationError:
        raise ActivationIntegrityError("invalid_record") from None
    record = signed.record
    digest = activation_digest(record)
    if digest != activation_id or _str(item, "activation_hash") != digest:
        raise ActivationIntegrityError("activation_hash_mismatch")
    if (
        _str(item, "tenant_id"),
        _str(item, "agent_id"),
        record.tenant_id,
        record.agent_id,
    ) != (identity.tenant_id, identity.agent_id, identity.tenant_id, identity.agent_id):
        raise ActivationIntegrityError("identity_mismatch")
    if _int(item, "version") != record.version:
        raise ActivationIntegrityError("version_mismatch")
    if _str(item, "definition_hash") != record.definition_hash:
        raise ActivationIntegrityError("definition_hash_mismatch")
    if _str(item, "environment") != record.environment.value:
        raise ActivationIntegrityError("environment_mismatch")
    state = _str(item, "state")
    activated = _int(item, "generation_activated")
    revoked = _int(item, "generation_revoked", 0)
    if state == STATE_ACTIVE and revoked != 0:
        raise ActivationIntegrityError("revocation_reverted")
    if state == STATE_REVOKED and revoked <= activated:
        raise ActivationIntegrityError("invalid_revocation_generation")
    if state not in (STATE_ACTIVE, STATE_REVOKED):
        raise ActivationIntegrityError("invalid_state")
    return StoredActivation(signed, activation_id, state, activated, revoked)


async def _verify_signature(
    verifier: AsymmetricSignatureVerifier, signed: SignedActivationRecord
) -> None:
    """LOCAL verification against customer trust anchors (no KMS). Compromised (revoked)
    key ids are never trusted."""
    record = signed.record
    if not verifier.trusts(record.key_id, signed.algorithm):
        raise ActivationIntegrityError("untrusted_key")
    try:
        signature = base64.b64decode(signed.signature_b64, validate=True)
    except (binascii.Error, ValueError):
        raise ActivationIntegrityError("invalid_signature") from None
    if not await verifier.verify(
        record.key_id, signed.algorithm, canonical_activation_payload(record), signature
    ):
        raise ActivationIntegrityError("invalid_signature")


class _Store:
    def __init__(self, client: Any, table: str) -> None:
        self._client = client
        self._table = table

    async def get(self, pk: str, sk: str) -> dict[str, Any] | None:
        try:
            response = await _sdk.call(
                self._client.get_item,
                TableName=self._table,
                Key={"PK": _s(pk), "SK": _s(sk)},
                ConsistentRead=True,  # strongly consistent base-table read (never a GSI)
            )
        except Exception as exc:
            code = _sdk.error_code(exc)
            raise ActivationStoreUnavailableError(
                "throttled" if code in _sdk.THROTTLING_CODES else (code or "unreachable")
            ) from None
        item = response.get("Item")
        return item if isinstance(item, dict) else None


class DynamoDbActivationStatus:
    """Runtime side: ``ActivationStatusProvider`` and ``ActivationRecordSource`` (read only).

    Also enforces, per process, that observed generations never go backwards and that an
    activation once seen REVOKED is never reported ACTIVE again (defence against a
    misconfigured, eventually consistent replica)."""

    def __init__(
        self,
        client: Any,
        table: str,
        verifier: AsymmetricSignatureVerifier,
        clock: Callable[[], datetime] = utc_now,
    ) -> None:
        if not isinstance(verifier, AsymmetricSignatureVerifier):
            raise TypeError("a customer-anchored verifier is required")
        self._store = _Store(client, table)
        self._verifier = verifier
        self._clock = clock
        self._observed: dict[tuple[str, str, int], int] = {}
        self._revoked_seen: set[str] = set()

    async def _current(self, identity: AgentIdentity, version: int) -> StoredActivation | None:
        pk = partition_key(identity.tenant_id, identity.agent_id)
        pointer = await self._store.get(pk, version_sort_key(version))
        if pointer is None:
            return None
        activation_id = _str(pointer, "current_activation_id")
        pointer_generation = _int(pointer, "generation")
        item = await self._store.get(pk, activation_sort_key(activation_id))
        if item is None:
            raise ActivationIntegrityError("dangling_version_pointer")
        stored = _parse_activation(item, identity, expected_id=activation_id)
        if stored.signed.record.version != version:
            raise ActivationIntegrityError("version_mismatch")
        if stored.generation_activated != pointer_generation:
            raise ActivationIntegrityError("pointer_generation_mismatch")
        await _verify_signature(self._verifier, stored.signed)
        key = (identity.tenant_id, identity.agent_id, version)
        if stored.generation < self._observed.get(key, 0):
            raise ActivationIntegrityError("generation_regressed")
        if stored.state == STATE_ACTIVE and stored.activation_id in self._revoked_seen:
            raise ActivationIntegrityError("revocation_reverted")
        self._observed[key] = max(self._observed.get(key, 0), stored.generation)
        if stored.state == STATE_REVOKED:
            self._revoked_seen.add(stored.activation_id)
        return stored

    async def status(self, identity: AgentIdentity, version: int) -> ActivationStatus:
        stored = await self._current(identity, version)
        if stored is None:
            return UnknownActivationStatus(
                tenant_id=identity.tenant_id,
                agent_id=identity.agent_id,
                version=version,
                reason=UnknownReason.NOT_FOUND,
                checked_at=self._clock(),
            )
        record = stored.signed.record
        return KnownActivationStatus(
            tenant_id=record.tenant_id,
            agent_id=record.agent_id,
            version=record.version,
            definition_hash=record.definition_hash,
            environment=record.environment,
            activation_digest=stored.activation_id,
            state=ActivationState.ACTIVE
            if stored.state == STATE_ACTIVE
            else ActivationState.REVOKED,
            checked_at=self._clock(),
        )

    async def load(self, identity: AgentIdentity, version: int) -> SignedActivationRecord:
        """``ActivationRecordSource`` for start-up: the CURRENT, ACTIVE signed record of the
        version. Missing or revoked → ``LookupError``; outage → ``OSError`` (both refuse)."""
        stored = await self._current(identity, version)
        if stored is None:
            raise LookupError("no activation for this version")
        if stored.state != STATE_ACTIVE:
            raise LookupError("activation revoked")
        return stored.signed


@dataclass(frozen=True, slots=True)
class ActivationWrite:
    activation_id: str
    version: int
    generation: int
    superseded_activation_id: str | None = None


class DynamoDbActivationWriter:
    """Customer approval-system side (separate IAM role). Never used by the agent runtime."""

    def __init__(
        self,
        client: Any,
        table: str,
        verifier: AsymmetricSignatureVerifier,
        audit: AuditSink,
        *,
        principal_id: str,
        clock: Callable[[], datetime] = utc_now,
    ) -> None:
        self._client = client
        self._store = _Store(client, table)
        self._table = table
        self._verifier = verifier
        self._audit = audit
        self._principal = principal_id
        self._clock = clock

    async def _generation(self, pk: str) -> int:
        item = await self._store.get(pk, GENERATION_SK)
        return 0 if item is None else _int(item, "generation")

    def _generation_put(self, pk: str, current: int) -> dict[str, Any]:
        put: dict[str, Any] = {
            "TableName": self._table,
            "Item": {"PK": _s(pk), "SK": _s(GENERATION_SK), "generation": _n(current + 1)},
        }
        if current == 0:
            put["ConditionExpression"] = "attribute_not_exists(PK)"
        else:
            put["ConditionExpression"] = "generation = :g"
            put["ExpressionAttributeValues"] = {":g": _n(current)}
        return {"Put": put}

    async def _transact(self, items: list[dict[str, Any]]) -> None:
        try:
            await _sdk.call(self._client.transact_write_items, TransactItems=items)
        except Exception as exc:
            code = _sdk.error_code(exc)
            if code == "TransactionCanceledException" and any(
                c == "ConditionalCheckFailed" for c in _sdk.cancellation_codes(exc)
            ):
                raise ActivationWriteConflictError("condition_failed") from None
            if code in ("TransactionCanceledException", "TransactionConflictException"):
                raise ActivationWriteConflictError("concurrent_transaction") from None
            raise ActivationStoreUnavailableError(
                "throttled" if code in _sdk.THROTTLING_CODES else (code or "unreachable")
            ) from None

    async def activate(self, signed: SignedActivationRecord) -> ActivationWrite:
        """Record a customer-signed activation and make it the current activation of its
        version (superseding — irreversibly revoking — the previous ACTIVE one)."""
        await _verify_signature(self._verifier, signed)  # never store an unverifiable record
        record = signed.record
        identity = AgentIdentity(tenant_id=record.tenant_id, agent_id=record.agent_id)
        pk = partition_key(record.tenant_id, record.agent_id)
        activation_id = activation_digest(record)
        current = await self._generation(pk)
        new = current + 1
        now = self._clock().isoformat()
        pointer = await self._store.get(pk, version_sort_key(record.version))
        items: list[dict[str, Any]] = [
            self._generation_put(pk, current),
            {
                "Put": {
                    "TableName": self._table,
                    "Item": {
                        "PK": _s(pk),
                        "SK": _s(activation_sort_key(activation_id)),
                        "activation_id": _s(activation_id),
                        "activation_hash": _s(activation_id),
                        "tenant_id": _s(record.tenant_id),
                        "agent_id": _s(record.agent_id),
                        "version": _n(record.version),
                        "definition_hash": _s(record.definition_hash),
                        "environment": _s(record.environment.value),
                        "key_id": _s(record.key_id),
                        "signed_record": _s(signed.model_dump_json()),
                        "state": _s(STATE_ACTIVE),
                        "generation_activated": _n(new),
                        "created_at": _s(now),
                    },
                    # immutable ids: written once, never re-activated after revocation
                    "ConditionExpression": "attribute_not_exists(PK)",
                }
            },
        ]
        pointer_put: dict[str, Any] = {
            "TableName": self._table,
            "Item": {
                "PK": _s(pk),
                "SK": _s(version_sort_key(record.version)),
                "current_activation_id": _s(activation_id),
                "generation": _n(new),
            },
        }
        superseded: str | None = None
        if pointer is None:
            pointer_put["ConditionExpression"] = "attribute_not_exists(PK)"
        else:
            pointer_put["ConditionExpression"] = "generation = :pg"
            pointer_put["ExpressionAttributeValues"] = {":pg": _n(_int(pointer, "generation"))}
            previous_id = _str(pointer, "current_activation_id")
            previous = await self._store.get(pk, activation_sort_key(previous_id))
            if previous is None:
                raise ActivationIntegrityError("dangling_version_pointer")
            previous_state = _parse_activation(previous, identity, previous_id).state
            if previous_state == STATE_ACTIVE:
                superseded = previous_id
                items.append(self._revoke_update(pk, previous_id, new, "superseded", now))
        items.append({"Put": pointer_put})
        await self._transact(items)
        result = ActivationWrite(activation_id, record.version, new, superseded)
        await self._audit_event(
            identity,
            AuditEventType.ACTIVATION_RECORDED,
            {
                "activation_id": activation_id,
                "version": record.version,
                "generation": new,
                "superseded_activation_id": superseded or "",
            },
        )
        return result

    def _revoke_update(
        self, pk: str, activation_id: str, generation: int, reason: str, now: str
    ) -> dict[str, Any]:
        return {
            "Update": {
                "TableName": self._table,
                "Key": {"PK": _s(pk), "SK": _s(activation_sort_key(activation_id))},
                "UpdateExpression": (
                    "SET #state = :revoked, generation_revoked = :gen, "
                    "revoked_reason = :reason, revoked_at = :at"
                ),
                # irreversible: only ACTIVE -> REVOKED exists, and only once
                "ConditionExpression": "attribute_exists(PK) AND #state = :active",
                "ExpressionAttributeNames": {"#state": "state"},
                "ExpressionAttributeValues": {
                    ":revoked": _s(STATE_REVOKED),
                    ":active": _s(STATE_ACTIVE),
                    ":gen": _n(generation),
                    ":reason": _s(reason),
                    ":at": _s(now),
                },
            }
        }

    async def revoke(
        self, identity: AgentIdentity, activation_id: str, *, reason_code: str
    ) -> ActivationWrite:
        """Irreversibly revoke an activation. Unknown or already revoked → conflict."""
        pk = partition_key(identity.tenant_id, identity.agent_id)
        item = await self._store.get(pk, activation_sort_key(activation_id))
        if item is None:
            raise ActivationWriteConflictError("unknown_activation")
        stored = _parse_activation(item, identity, activation_id)
        current = await self._generation(pk)
        new = current + 1
        await self._transact(
            [
                self._generation_put(pk, current),
                self._revoke_update(pk, activation_id, new, reason_code, self._clock().isoformat()),
            ]
        )
        result = ActivationWrite(activation_id, stored.signed.record.version, new)
        await self._audit_event(
            identity,
            AuditEventType.ACTIVATION_REVOKED,
            {
                "activation_id": activation_id,
                "version": result.version,
                "generation": new,
                "reason_code": reason_code,
            },
        )
        return result

    async def _audit_event(
        self, identity: AgentIdentity, event_type: AuditEventType, attributes: dict[str, str | int]
    ) -> None:
        with contextlib.suppress(Exception):  # the write is durable; audit must not undo it
            await self._audit.write(
                AuditEvent(
                    event_id=f"activation-{uuid.uuid4().hex}",
                    timestamp=self._clock(),
                    tenant_id=identity.tenant_id,
                    agent_id=identity.agent_id,
                    event_type=event_type,
                    principal_id=self._principal,
                    action="activation.write",
                    resource=f"activation:{attributes['activation_id']}",
                    result=AuditResult.SUCCESS,
                    attributes=attributes,
                )
            )
