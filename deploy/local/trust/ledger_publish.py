"""D16F F7.1 (F71-D1, F71-D3, F71-D4; AR-1124-9): customer-side revocation LEDGER publishing.

Shared helper of the customer revocation tool (``revoke_by_key.py``). Runs ONLY under the
customer trust-publisher identity. It holds no private key: entries are signed by the customer's
revocation KMS key (``kms:Sign``) and checked against the customer's PUBLIC revocation anchors
before they are written.

Ledger entries (the fixed specification the Harness verifier implements)::

    key      revocations/<tenant_id>/<sequence:010d>.json
    body     {"payload_b64", "key_id", "algorithm": "ECDSA_P256_SHA256", "signature_b64"}
    payload  {"format": "panasa.trust-revocations/v2", "tenant_id", "sequence",
              "previous_sha256" (hex of the previous PAYLOAD bytes; null only at 1),
              "checkpoint", "issued_at", "expires_at", "revoked_key_ids",
              "revoked_activation_ids"}

Every entry is CUMULATIVE; a heartbeat is a new entry with the same sets; a checkpoint is an
ordinary entry flagged ``checkpoint`` (the first entry, and at least every
``checkpoint_interval`` entries). Publishing re-reads and verifies the chain, builds the next
entry and writes it conditionally; on a conflict (another publisher won) it re-reads and
retries with the next sequence, so concurrent publishers never lose a revocation."""

import base64
import binascii
import hashlib
import json
import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Final

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import load_pem_public_key

FORMAT: Final = "panasa.trust-revocations/v2"
ALGORITHM: Final = "ECDSA_P256_SHA256"
KMS_ALGORITHM: Final = "ECDSA_SHA_256"
MAX_RAW_MESSAGE_BYTES: Final = 4096  # KMS MessageType=RAW limit; larger payloads use DIGEST
DEFAULT_VALIDITY: Final = timedelta(hours=24)
VALIDITY_BOUNDS: Final = (timedelta(hours=1), timedelta(days=7))
DEFAULT_CHECKPOINT_INTERVAL: Final = 16
MAX_PUBLISH_ATTEMPTS: Final = 5
MAX_ID_CHARS: Final = 128
_ENVELOPE_KEYS: Final = frozenset({"payload_b64", "key_id", "algorithm", "signature_b64"})
_PAYLOAD_KEYS: Final = frozenset(
    {
        "format",
        "tenant_id",
        "sequence",
        "previous_sha256",
        "checkpoint",
        "issued_at",
        "expires_at",
        "revoked_key_ids",
        "revoked_activation_ids",
    }
)
_TIME: Final = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
_HEX64: Final = re.compile(r"^[0-9a-f]{64}$")
_KEY_ID: Final = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/+=@-]{0,127}$")


class LedgerEvidenceError(Exception):
    """The ledger evidence is missing, incomplete or unverifiable (reason code only)."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def utc_text(moment: datetime) -> str:
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def check_key_ids(values: Iterable[str]) -> list[str]:
    out = sorted(set(values))
    if not all(isinstance(v, str) and _KEY_ID.fullmatch(v) for v in out):
        raise LedgerEvidenceError("key_id_invalid")
    return out


def check_activation_ids(values: Iterable[str]) -> list[str]:
    out = sorted(set(values))
    if not all(isinstance(v, str) and _HEX64.fullmatch(v) for v in out):
        raise LedgerEvidenceError("activation_id_invalid")
    return out


class RevocationKeys:
    """The customer's PUBLIC revocation anchors (from the customer anchor document). Only
    ECDSA P-256 anchors whose ``usage`` includes ``revocation`` (or that carry no ``usage``,
    legacy documents) and that are not in ``revoked_key_ids`` may sign ledger entries."""

    def __init__(
        self, keys: Mapping[str, ec.EllipticCurvePublicKey], document: bytes = b""
    ) -> None:
        if not keys:
            raise LedgerEvidenceError("no_revocation_anchors")
        self._keys = dict(keys)
        self.document = document
        """The anchor document itself: the Harness verifier re-checks every entry with it."""

    @classmethod
    def from_anchor_document(cls, raw: bytes, *, allow_combined: bool = False) -> "RevocationKeys":
        """F71-D2: only anchors with ``revocation`` usage may sign ledger entries; a legacy
        anchor without ``usage`` (combined) is refused unless ``allow_combined`` (explicit
        local development only)."""
        try:
            document = json.loads(raw)
            revoked = set(document.get("revoked_key_ids", []))
            keys: dict[str, ec.EllipticCurvePublicKey] = {}
            for anchor in document["anchors"]:
                usage = anchor.get("usage")
                if usage is None and not allow_combined:
                    raise LedgerEvidenceError("anchors_usage_not_separated")
                if usage is not None and "revocation" not in usage:
                    continue
                if anchor["algorithm"] != ALGORITHM or anchor["key_id"] in revoked:
                    continue
                key = load_pem_public_key(anchor["public_key_pem"].encode("ascii"))
                if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(
                    key.curve, ec.SECP256R1
                ):
                    continue
                keys[str(anchor["key_id"])] = key
        except (ValueError, TypeError, KeyError, AttributeError):
            raise LedgerEvidenceError("anchors_file_invalid") from None
        return cls(keys, bytes(raw))

    def verify(self, key_id: str, payload: bytes, signature: bytes) -> bool:
        key = self._keys.get(key_id)
        if key is None:
            return False
        try:
            key.verify(signature, payload, ec.ECDSA(hashes.SHA256()))
        except InvalidSignature:
            return False
        return True

    @property
    def key_ids(self) -> frozenset[str]:
        return frozenset(self._keys)


@dataclass(frozen=True)
class Entry:
    sequence: int
    payload: dict[str, Any]
    payload_bytes: bytes
    sha256: str
    signer_key_id: str


def _entry(tenant: str, sequence: int, body: bytes, keys: RevocationKeys) -> Entry:
    try:
        envelope = json.loads(body)
        if not isinstance(envelope, dict) or set(envelope) != _ENVELOPE_KEYS:
            raise LedgerEvidenceError("entry_malformed")
        payload_bytes = base64.b64decode(envelope["payload_b64"], validate=True)
        signature = base64.b64decode(envelope["signature_b64"], validate=True)
        payload = json.loads(payload_bytes)
    except (ValueError, TypeError, binascii.Error):
        raise LedgerEvidenceError("entry_malformed") from None
    if envelope["algorithm"] != ALGORITHM or not isinstance(envelope["key_id"], str):
        raise LedgerEvidenceError("entry_signature_invalid")
    if not keys.verify(envelope["key_id"], payload_bytes, signature):
        raise LedgerEvidenceError("entry_signature_invalid")
    if not isinstance(payload, dict) or set(payload) != _PAYLOAD_KEYS:
        raise LedgerEvidenceError("entry_malformed")
    if payload["format"] != FORMAT or payload["tenant_id"] != tenant:
        raise LedgerEvidenceError("entry_tenant_or_format_mismatch")
    if payload["sequence"] != sequence or isinstance(payload["sequence"], bool):
        raise LedgerEvidenceError("entry_sequence_mismatch")
    if not isinstance(payload["checkpoint"], bool):
        raise LedgerEvidenceError("entry_malformed")
    for name in ("issued_at", "expires_at"):
        if not isinstance(payload[name], str) or not _TIME.fullmatch(payload[name]):
            raise LedgerEvidenceError("entry_malformed")
    previous = payload["previous_sha256"]
    if (sequence == 1) != (previous is None) or (
        previous is not None and not (isinstance(previous, str) and _HEX64.fullmatch(previous))
    ):
        raise LedgerEvidenceError("entry_chain_broken")
    for name in ("revoked_key_ids", "revoked_activation_ids"):
        values = payload[name]
        if not isinstance(values, list) or not all(isinstance(v, str) and v for v in values):
            raise LedgerEvidenceError("entry_malformed")
    return Entry(
        sequence,
        payload,
        payload_bytes,
        hashlib.sha256(payload_bytes).hexdigest(),
        envelope["key_id"],
    )


@dataclass
class ChainState:
    """What the verified ledger proves. ``high_water`` 0 means an empty ledger."""

    high_water: int = 0
    sha256: str | None = None
    last_checkpoint: int = 0
    revoked_key_ids: set[str] = field(default_factory=set)
    revoked_activation_ids: set[str] = field(default_factory=set)
    newest_expires_at: str | None = None
    verified_from: int = 0

    def evidence(self) -> dict[str, Any]:
        return {
            "high_water_sequence": self.high_water,
            "latest_checkpoint": self.last_checkpoint,
            "verified_from_sequence": self.verified_from,
            "newest_payload_sha256": self.sha256,
            "newest_expires_at": self.newest_expires_at,
            "revoked_key_ids": sorted(self.revoked_key_ids),
            "revoked_activation_ids": sorted(self.revoked_activation_ids),
        }


def _run_to_completion(coroutine: Any) -> Any:
    """Drive a coroutine that performs no I/O (the Harness verifier over in-memory bodies) to
    completion from synchronous code; a coroutine that suspends is refused."""
    try:
        coroutine.send(None)
    except StopIteration as done:
        return done.value
    coroutine.close()
    raise LedgerEvidenceError("verification_suspended")


def harness_verify(tenant: str, listing: Any, keys: RevocationKeys) -> None:
    """The AUTHORITATIVE check: exactly the Harness verifier the runtime uses
    (``agent_harness.trust_revocation``): revocation-authority usage, retired keys verified
    historically, signers revoked by an earlier entry refused, validity and clock skew."""
    if not keys.document:
        raise LedgerEvidenceError("anchors_file_invalid")
    from agent_harness.errors import TrustAnchorError
    from agent_harness.signing import load_trust_anchors
    from agent_harness.trust_revocation import (
        CHECKPOINT_INTERVAL_BOUNDS,
        MAX_VALIDITY_SECONDS_BOUNDS,
        RevocationState,
        TrustRevocationError,
    )

    try:
        verifier = load_trust_anchors(keys.document)
    except TrustAnchorError as refused:
        raise LedgerEvidenceError(f"anchors_{refused.reason}") from None
    bodies = {obj.key: obj.body for obj in listing.objects if obj.body is not None}

    async def fetch(wanted: list[str]) -> Mapping[str, bytes]:
        return {k: bodies[k] for k in wanted if k in bodies}

    state = RevocationState(
        tenant,
        max_validity_seconds=MAX_VALIDITY_SECONDS_BOUNDS[1],
        checkpoint_interval=CHECKPOINT_INTERVAL_BOUNDS[1],
    )
    try:
        _run_to_completion(state.reconcile(listing.objects, listing.complete, fetch, verifier))
    except TrustRevocationError as refused:
        raise LedgerEvidenceError(f"harness_{refused.reason}") from None


def verify_chain(tenant: str, listing: Any, keys: RevocationKeys) -> ChainState:
    """Structural and cryptographic check of one tenant's ledger, from the latest checkpoint:
    complete listing, only well-formed keys, one version per key and no delete markers,
    contiguous sequences, valid signatures, ``previous_sha256`` links and cumulative sets.
    Anything else is ``LedgerEvidenceError`` (fail closed: never repaired here)."""
    if not getattr(listing, "complete", False):
        raise LedgerEvidenceError("ledger_listing_incomplete")
    by_sequence: dict[int, bytes] = {}
    for obj in listing.objects:
        if obj.sequence is None:
            raise LedgerEvidenceError("ledger_unexpected_key")
        if obj.delete_marker:
            raise LedgerEvidenceError("ledger_delete_marker")
        if obj.version_count != 1:
            raise LedgerEvidenceError("ledger_entry_replaced")
        if obj.body is None:
            raise LedgerEvidenceError("ledger_entry_unreadable")
        by_sequence[obj.sequence] = obj.body
    state = ChainState()
    if not by_sequence:
        return state
    high = max(by_sequence)
    entries: dict[int, Entry] = {}
    start: int | None = None
    for sequence in range(high, 0, -1):  # walk back to the latest checkpoint
        if sequence not in by_sequence:
            raise LedgerEvidenceError("ledger_entry_missing")
        entries[sequence] = _entry(tenant, sequence, by_sequence[sequence], keys)
        if entries[sequence].payload["checkpoint"]:
            start = sequence
            break
    if start is None:
        raise LedgerEvidenceError("ledger_no_checkpoint")
    previous: Entry | None = None
    if start > 1 and start - 1 in by_sequence:  # the checkpoint still links to its predecessor
        previous = _entry(tenant, start - 1, by_sequence[start - 1], keys)
    for sequence in range(start, high + 1):
        entry = entries[sequence]
        if previous is not None:
            if entry.payload["previous_sha256"] != previous.sha256:
                raise LedgerEvidenceError("ledger_chain_broken")
            for name in ("revoked_key_ids", "revoked_activation_ids"):
                if not set(previous.payload[name]) <= set(entry.payload[name]):
                    raise LedgerEvidenceError("ledger_not_cumulative")
        previous = entry
    harness_verify(tenant, listing, keys)  # fail closed on anything the runtime would refuse
    newest = entries[high]
    state.high_water = high
    state.sha256 = newest.sha256
    state.last_checkpoint = start
    state.verified_from = start if start == 1 or start - 1 not in by_sequence else start - 1
    state.revoked_key_ids = set(newest.payload["revoked_key_ids"])
    state.revoked_activation_ids = set(newest.payload["revoked_activation_ids"])
    state.newest_expires_at = newest.payload["expires_at"]
    return state


@dataclass(frozen=True)
class SigningKey:
    """The customer's revocation KMS key: ``kms_key_arn`` signs, ``key_id`` names its anchor."""

    kms: Any
    kms_key_arn: str
    key_id: str


async def sign_envelope(signing: SigningKey, payload_bytes: bytes) -> bytes:
    from panasa_providers_aws import _sdk

    if len(payload_bytes) <= MAX_RAW_MESSAGE_BYTES:
        message, kind = payload_bytes, "RAW"
    else:
        message, kind = hashlib.sha256(payload_bytes).digest(), "DIGEST"
    try:
        response = await _sdk.call(
            signing.kms.sign,
            KeyId=signing.kms_key_arn,
            Message=message,
            MessageType=kind,
            SigningAlgorithm=KMS_ALGORITHM,
        )
    except Exception as exc:
        raise LedgerEvidenceError(_sdk.error_code(exc) or "kms_unreachable") from None
    signature = response.get("Signature")
    if not isinstance(signature, bytes | bytearray) or not signature:
        raise LedgerEvidenceError("kms_signature_invalid")
    envelope = {
        "payload_b64": base64.b64encode(payload_bytes).decode("ascii"),
        "key_id": signing.key_id,
        "algorithm": ALGORITHM,
        "signature_b64": base64.b64encode(bytes(signature)).decode("ascii"),
    }
    return json.dumps(envelope, sort_keys=True).encode("utf-8")


def next_payload(
    tenant: str,
    state: ChainState,
    *,
    add_key_ids: Iterable[str] = (),
    add_activation_ids: Iterable[str] = (),
    checkpoint: bool = False,
    checkpoint_interval: int = DEFAULT_CHECKPOINT_INTERVAL,
    validity: timedelta = DEFAULT_VALIDITY,
    now: datetime | None = None,
) -> bytes:
    if not VALIDITY_BOUNDS[0] <= validity <= VALIDITY_BOUNDS[1]:
        raise LedgerEvidenceError("validity_out_of_range")
    if not 1 <= checkpoint_interval <= 10_000:
        raise LedgerEvidenceError("checkpoint_interval_invalid")
    issued = (now or datetime.now(UTC)).replace(microsecond=0)
    sequence = state.high_water + 1
    payload = {
        "format": FORMAT,
        "tenant_id": tenant,
        "sequence": sequence,
        "previous_sha256": state.sha256,
        "checkpoint": checkpoint
        or sequence == 1
        or state.high_water - state.last_checkpoint + 1 >= checkpoint_interval,
        "issued_at": utc_text(issued),
        "expires_at": utc_text(issued + validity),
        "revoked_key_ids": sorted(state.revoked_key_ids | set(add_key_ids)),
        "revoked_activation_ids": sorted(state.revoked_activation_ids | set(add_activation_ids)),
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


@dataclass
class PublishOutcome:
    written_sequence: int | None
    confirmed: ChainState
    attempts: int
    conflicts: int
    observed_sequences: list[int]


async def publish(
    reader: Any,
    publisher: Any,
    signing: SigningKey,
    keys: RevocationKeys,
    tenant: str,
    *,
    add_key_ids: Iterable[str] = (),
    add_activation_ids: Iterable[str] = (),
    always: bool = False,
    checkpoint: bool = False,
    checkpoint_interval: int = DEFAULT_CHECKPOINT_INTERVAL,
    validity: timedelta = DEFAULT_VALIDITY,
    max_attempts: int = MAX_PUBLISH_ATTEMPTS,
    clock: Callable[[], datetime] | None = None,
) -> PublishOutcome:
    """Publish the next cumulative entry (or nothing, if the ledger already holds every
    requested id and ``always`` is false), then RE-READ and confirm it. On a conditional-write
    conflict, re-read and retry with the next sequence (bounded): no revocation is lost."""
    from panasa_providers_aws.revocation_ledger import LedgerConflictError

    if signing.key_id not in keys.key_ids:
        raise LedgerEvidenceError("signing_key_not_a_revocation_anchor")
    key_ids = check_key_ids(add_key_ids)
    activation_ids = check_activation_ids(add_activation_ids)
    observed: list[int] = []
    conflicts = 0
    for attempt in range(1, max_attempts + 1):
        state = verify_chain(tenant, await reader.read(tenant), keys)
        observed.append(state.high_water)
        satisfied = (
            set(key_ids) <= state.revoked_key_ids
            and set(activation_ids) <= state.revoked_activation_ids
        )
        if satisfied and not always:
            return PublishOutcome(None, state, attempt, conflicts, observed)
        payload = next_payload(
            tenant,
            state,
            add_key_ids=key_ids,
            add_activation_ids=activation_ids,
            checkpoint=checkpoint,
            checkpoint_interval=checkpoint_interval,
            validity=validity,
            now=clock() if clock else None,
        )
        body = await sign_envelope(signing, payload)
        if _entry(tenant, state.high_water + 1, body, keys).payload_bytes != payload:
            raise LedgerEvidenceError("entry_self_check_failed")
        try:
            await publisher.publish(tenant, state.high_water + 1, body)
        except LedgerConflictError:
            conflicts += 1
            continue
        confirmed = verify_chain(tenant, await reader.read(tenant), keys)
        observed.append(confirmed.high_water)
        if (
            confirmed.high_water < state.high_water + 1
            or not set(key_ids) <= confirmed.revoked_key_ids
            or not set(activation_ids) <= confirmed.revoked_activation_ids
        ):
            raise LedgerEvidenceError("ledger_entry_not_confirmed")
        return PublishOutcome(state.high_water + 1, confirmed, attempt, conflicts, observed)
    raise LedgerEvidenceError("ledger_publish_contended")
