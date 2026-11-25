"""D16F F7-D3 / F7.1 (AR-1124-5, AR-1124-9): durable, one-way revocation of customer signing
keys and of individual activations, from the customer's revocation LEDGER.

The ledger is a customer-owned, write-once, Object-Lock-protected S3 prefix per tenant
(``revocations/<tenant>/<sequence:010d>.json``). Each object is a signed entry; this module
verifies the ledger as a whole and maintains the host's revocation state. Reading the ledger
(listing object versions, fetching bodies) is the provider's job; this module never touches
storage and holds no private key.

Rules (each is tested):

* **Revoke only.** Entries can only ADD key ids and activation ids. Anchors and algorithms come
  only from the pinned trust-anchor document.
* **Separate authority (F71-D2).** Entries are signed by an anchor with ``revocation`` usage,
  not revoked (statically, at run time, or by an EARLIER ledger entry). A retired revocation key
  still verifies entries issued at or before its retirement (historical verification).
* **Tenant-scoped.** ``tenant_id`` equals the host's tenant; the provider reads only the
  tenant's prefix.
* **Whole-ledger integrity (F71-D1).** A listing must be complete; every key must be a
  sequence key with exactly one object version and no delete marker (Object Lock alone does not
  stop a new VERSION under an existing key: that is detected here as logical replacement);
  sequences are contiguous from the latest checkpoint to the newest entry; each entry names its
  predecessor's payload digest (``previous_sha256``) and is cumulative (a superset of the
  predecessor's lists); an entry already applied must still exist unchanged.
* **No reversal.** The newest sequence can never go below the host's high-water mark or the
  deployer-pinned floor; the in-memory sets only grow. A restart rebuilds the same state from
  the ledger (all replicas read the same strongly consistent ledger).
* **Bounded reconstruction.** A cumulative checkpoint entry appears at least every
  ``checkpoint_interval`` entries, so start-up verifies at most that many entries.
* **Two freshness clocks (F71-D3).** Document validity: the newest entry's signed ``expires_at``
  (at most ``max_validity_seconds`` after ``issued_at``); re-reading the same entry never
  extends it, only a new heartbeat entry does. Connectivity: the time since the last complete,
  verified read, at most ``max_stale_seconds``. Either one lapsing makes EVERY key untrusted.
* **Fail closed.** Any failure leaves the revoked sets as they were (never smaller) and lets
  the connectivity clock advance.

Entry (object body, JSON, at most 64 KiB)::

    {"payload_b64": "...", "key_id": "...", "algorithm": "ECDSA_P256_SHA256",
     "signature_b64": "..."}

    payload: {"format": "panasa.trust-revocations/v2", "tenant_id": "...", "sequence": 7,
              "previous_sha256": "<hex of entry 6's payload>" | null, "checkpoint": false,
              "issued_at": "2026-11-24T10:00:00Z", "expires_at": "2026-11-25T10:00:00Z",
              "revoked_key_ids": ["..."], "revoked_activation_ids": ["..."]}

Maximum propagation delay: a published entry is applied by every running host within one poll
interval plus the provider's request timeouts (``max_propagation_seconds``).
"""

import base64
import binascii
import hashlib
import json
import re
import time
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Final, Protocol

from panasa_runtime_core.config import SignatureAlgorithm

from agent_harness.signing import AsymmetricSignatureVerifier

FORMAT: Final = "panasa.trust-revocations/v2"
MAX_DOCUMENT_BYTES: Final = 64 * 1024
MAX_REVOKED: Final = 4096
MAX_ID_CHARS: Final = 128
ISSUED_AT_SKEW: Final = timedelta(minutes=5)
KEY_PATTERN: Final = re.compile(r"^revocations/(?P<tenant>[^/]+)/(?P<seq>[0-9]{10})\.json$")

POLL_SECONDS_DEFAULT: Final = 60
POLL_SECONDS_BOUNDS: Final = (30, 900)
MAX_STALE_SECONDS_DEFAULT: Final = 900
MAX_STALE_SECONDS_BOUNDS: Final = (120, 3600)
MAX_VALIDITY_SECONDS_DEFAULT: Final = 86400
MAX_VALIDITY_SECONDS_BOUNDS: Final = (3600, 604800)
CHECKPOINT_INTERVAL_DEFAULT: Final = 100
CHECKPOINT_INTERVAL_BOUNDS: Final = (10, 1000)
PROVIDER_TIMEOUT_SECONDS: Final = 8
"""Upper bound of one ledger read (listing plus fetches, short SDK timeouts, small retry
budget); used for the documented propagation bound."""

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
_HEX64: Final = re.compile(r"^[0-9a-f]{64}$")


class TrustRevocationError(Exception):
    """The ledger was not applied. ``reason`` is a code (no content)."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class RevocationGuard(Protocol):
    def denial(self, key_id: str) -> str | None: ...

    def activation_denial(self, activation_id: str) -> str | None: ...

    def is_revoked(self, key_id: str) -> bool: ...


class LedgerObjectView(Protocol):
    """What the provider reports per object key (bodies are fetched separately)."""

    @property
    def key(self) -> str: ...

    @property
    def version_count(self) -> int: ...

    @property
    def delete_marker(self) -> bool: ...


Fetch = Callable[[list[str]], Awaitable[Mapping[str, bytes]]]


def validate_limits(
    poll_seconds: float,
    max_stale_seconds: float,
    max_validity_seconds: float = MAX_VALIDITY_SECONDS_DEFAULT,
    checkpoint_interval: int = CHECKPOINT_INTERVAL_DEFAULT,
) -> list[str]:
    """Reason codes for settings outside the approved limits (AR-1124-5, AR-1124-9)."""
    problems = []
    if not POLL_SECONDS_BOUNDS[0] <= poll_seconds <= POLL_SECONDS_BOUNDS[1]:
        problems.append("trust_revocation_poll_seconds_out_of_bounds")
    if not MAX_STALE_SECONDS_BOUNDS[0] <= max_stale_seconds <= MAX_STALE_SECONDS_BOUNDS[1]:
        problems.append("trust_revocation_max_stale_seconds_out_of_bounds")
    elif max_stale_seconds < 2 * poll_seconds:
        problems.append("trust_revocation_max_stale_below_two_polls")
    if not MAX_VALIDITY_SECONDS_BOUNDS[0] <= max_validity_seconds <= MAX_VALIDITY_SECONDS_BOUNDS[1]:
        problems.append("trust_revocation_max_validity_seconds_out_of_bounds")
    if not CHECKPOINT_INTERVAL_BOUNDS[0] <= checkpoint_interval <= CHECKPOINT_INTERVAL_BOUNDS[1]:
        problems.append("trust_ledger_checkpoint_interval_out_of_bounds")
    return problems


def max_propagation_seconds(poll_seconds: float) -> float:
    """Documented upper bound between a published entry and its enforcement on every running
    host: one poll interval plus one complete ledger read."""
    return poll_seconds + PROVIDER_TIMEOUT_SECONDS


def ledger_key(tenant_id: str, sequence: int) -> str:
    return f"revocations/{tenant_id}/{sequence:010d}.json"


@dataclass(frozen=True)
class LedgerEntry:
    tenant_id: str
    sequence: int
    previous_sha256: str | None
    checkpoint: bool
    issued_at: datetime
    expires_at: datetime
    revoked_key_ids: frozenset[str]
    revoked_activation_ids: frozenset[str]
    payload_sha256: str
    signer_key_id: str


def _time(value: Any, reason: str) -> datetime:
    if not isinstance(value, str) or not value.endswith("Z"):
        raise TrustRevocationError(reason)
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        raise TrustRevocationError(reason) from None
    if parsed.tzinfo is None or parsed.utcoffset() != timedelta(0):
        raise TrustRevocationError(reason)
    return parsed


def _b64(value: Any, reason: str) -> bytes:
    if not isinstance(value, str):
        raise TrustRevocationError(reason)
    try:
        return base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raise TrustRevocationError(reason) from None


def _ids(value: Any) -> frozenset[str]:
    if not isinstance(value, list) or len(value) > MAX_REVOKED:
        raise TrustRevocationError("revocation_ids_invalid")
    if not all(isinstance(v, str) and 0 < len(v) <= MAX_ID_CHARS for v in value):
        raise TrustRevocationError("revocation_ids_invalid")
    return frozenset(value)


async def parse_entry(
    raw: bytes,
    verifier: AsymmetricSignatureVerifier,
    *,
    revoked_before: frozenset[str] = frozenset(),
    max_validity: timedelta = timedelta(seconds=MAX_VALIDITY_SECONDS_DEFAULT),
) -> LedgerEntry:
    """Parse and AUTHENTICATE one ledger entry (no state change). ``revoked_before``: keys
    revoked by earlier entries of the ledger being verified (they can no longer sign)."""
    if not isinstance(raw, bytes | bytearray) or len(raw) > MAX_DOCUMENT_BYTES:
        raise TrustRevocationError("revocation_document_too_large")
    try:
        envelope = json.loads(raw)
    except (ValueError, UnicodeDecodeError):
        raise TrustRevocationError("revocation_document_malformed") from None
    if not isinstance(envelope, dict) or set(envelope) != _ENVELOPE_KEYS:
        raise TrustRevocationError("revocation_document_malformed")
    try:
        algorithm = SignatureAlgorithm(envelope["algorithm"])
    except (ValueError, TypeError):
        raise TrustRevocationError("revocation_algorithm_unknown") from None
    key_id = envelope["key_id"]
    if not isinstance(key_id, str) or not key_id:
        raise TrustRevocationError("revocation_document_malformed")
    payload = _b64(envelope["payload_b64"], "revocation_document_malformed")
    signature = _b64(envelope["signature_b64"], "revocation_signature_invalid")
    try:
        body = json.loads(payload)
    except (ValueError, UnicodeDecodeError):
        raise TrustRevocationError("revocation_payload_malformed") from None
    if not isinstance(body, dict) or set(body) != _PAYLOAD_KEYS:
        raise TrustRevocationError("revocation_payload_malformed")
    if body["format"] != FORMAT:
        raise TrustRevocationError("revocation_format_unsupported")
    issued_at = _time(body["issued_at"], "revocation_issued_at_invalid")
    expires_at = _time(body["expires_at"], "revocation_expires_at_invalid")
    if not await verifier.verify_revocation_document(
        key_id, algorithm, payload, signature, issued_at, revoked_before
    ):
        raise TrustRevocationError("revocation_signature_invalid")
    tenant, sequence, previous = body["tenant_id"], body["sequence"], body["previous_sha256"]
    if not isinstance(tenant, str) or not tenant:
        raise TrustRevocationError("revocation_payload_malformed")
    if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 1:
        raise TrustRevocationError("revocation_sequence_invalid")
    if previous is not None and not (isinstance(previous, str) and _HEX64.fullmatch(previous)):
        raise TrustRevocationError("revocation_previous_invalid")
    if (sequence == 1) != (previous is None):
        raise TrustRevocationError("revocation_previous_invalid")
    if not isinstance(body["checkpoint"], bool):
        raise TrustRevocationError("revocation_payload_malformed")
    if expires_at <= issued_at or expires_at - issued_at > max_validity:
        raise TrustRevocationError("revocation_validity_invalid")
    return LedgerEntry(
        tenant_id=tenant,
        sequence=sequence,
        previous_sha256=previous,
        checkpoint=body["checkpoint"] or sequence == 1,
        issued_at=issued_at,
        expires_at=expires_at,
        revoked_key_ids=_ids(body["revoked_key_ids"]),
        revoked_activation_ids=_ids(body["revoked_activation_ids"]),
        payload_sha256=hashlib.sha256(payload).hexdigest(),
        signer_key_id=key_id,
    )


def _utc_now() -> datetime:
    return datetime.now(UTC)


class RevocationState:
    """The host's revocation state (one per tenant host, shared by every agent)."""

    def __init__(
        self,
        tenant_id: str,
        *,
        min_sequence: int = 0,
        max_stale_seconds: float = MAX_STALE_SECONDS_DEFAULT,
        max_validity_seconds: float = MAX_VALIDITY_SECONDS_DEFAULT,
        checkpoint_interval: int = CHECKPOINT_INTERVAL_DEFAULT,
        monotonic: Callable[[], float] = time.monotonic,
        now: Callable[[], datetime] = _utc_now,
    ) -> None:
        if min_sequence < 0:
            raise ValueError("trust_revocation_min_sequence_invalid")
        self.tenant_id = tenant_id
        self.min_sequence = min_sequence
        self.max_stale_seconds = max_stale_seconds
        self.max_validity = timedelta(seconds=max_validity_seconds)
        self.checkpoint_interval = checkpoint_interval
        self._monotonic = monotonic
        self._now = now
        self._revoked: frozenset[str] = frozenset()
        self._revoked_activations: frozenset[str] = frozenset()
        self._sequence: int | None = None
        self._digest: str | None = None
        self._issued_at: datetime | None = None
        self._expires_at: datetime | None = None
        self._last_success: float | None = None
        self.applied = 0
        self.unchanged = 0
        self.failures = 0
        self.last_failure: str | None = None

    # --- guard ------------------------------------------------------------------------------

    @property
    def revoked(self) -> frozenset[str]:
        return self._revoked

    @property
    def revoked_activations(self) -> frozenset[str]:
        return self._revoked_activations

    @property
    def sequence(self) -> int | None:
        return self._sequence

    def is_revoked(self, key_id: str) -> bool:
        return key_id in self._revoked

    @property
    def document_expired(self) -> bool:
        return self._expires_at is None or self._now() >= self._expires_at

    @property
    def connectivity_stale(self) -> bool:
        return (
            self._last_success is None
            or self._monotonic() - self._last_success > self.max_stale_seconds
        )

    @property
    def stale(self) -> bool:
        return self.connectivity_stale or self.document_expired

    def _stale_reason(self) -> str | None:
        if self.connectivity_stale:
            return "trust_revocation_stale"
        if self.document_expired:
            return "trust_revocation_expired"
        return None

    def denial(self, key_id: str) -> str | None:
        if key_id in self._revoked:
            return "trust_key_revoked"
        return self._stale_reason()

    def activation_denial(self, activation_id: str) -> str | None:
        if activation_id in self._revoked_activations:
            return "trust_activation_revoked"
        return self._stale_reason()

    # --- ledger reconciliation ----------------------------------------------------------------

    def record_failure(self, reason: str) -> None:
        """A read or verification failure: nothing is un-revoked; the connectivity clock keeps
        advancing."""
        self.failures += 1
        self.last_failure = reason

    async def reconcile(
        self,
        objects: Sequence[LedgerObjectView],
        complete: bool,
        fetch: Fetch,
        verifier: AsymmetricSignatureVerifier,
    ) -> str:
        """Verify the tenant's ledger listing and apply it: ``applied`` (state advanced) or
        ``unchanged``. Raises ``TrustRevocationError`` (recorded) on any integrity failure."""
        try:
            outcome = await self._reconcile(objects, complete, fetch, verifier)
        except TrustRevocationError as refused:
            self.record_failure(refused.reason)
            raise
        return outcome

    async def _reconcile(
        self,
        objects: Sequence[LedgerObjectView],
        complete: bool,
        fetch: Fetch,
        verifier: AsymmetricSignatureVerifier,
    ) -> str:
        if not complete:
            raise TrustRevocationError("ledger_listing_incomplete")
        by_seq: dict[int, str] = {}
        for obj in objects:
            match = KEY_PATTERN.fullmatch(obj.key)
            if match is None or match["tenant"] != self.tenant_id:
                raise TrustRevocationError("ledger_unexpected_object")
            if obj.delete_marker or obj.version_count != 1:
                raise TrustRevocationError("ledger_object_replaced")
            sequence = int(match["seq"])
            if sequence < 1 or sequence in by_seq:
                raise TrustRevocationError("ledger_unexpected_object")
            by_seq[sequence] = obj.key
        if not by_seq:
            raise TrustRevocationError("ledger_empty")
        newest, oldest = max(by_seq), min(by_seq)
        if sorted(by_seq) != list(range(oldest, newest + 1)):
            raise TrustRevocationError("ledger_gap")
        if newest < self.min_sequence:
            raise TrustRevocationError("ledger_below_floor")
        if self._sequence is not None and newest < self._sequence:
            raise TrustRevocationError("ledger_regressed")
        if self._sequence is not None and self._sequence not in by_seq:
            raise TrustRevocationError("ledger_entry_missing")

        if self._sequence is None:
            entries = await self._from_checkpoint(by_seq, newest, oldest, fetch, verifier)
        else:
            entries = await self._since(by_seq, newest, fetch, verifier)

        revoked, activations = self._revoked, self._revoked_activations
        for entry in entries:
            if entry.tenant_id != self.tenant_id:
                raise TrustRevocationError("revocation_tenant_mismatch")
        latest = entries[-1]
        now = self._now()
        for entry in entries:
            if entry.issued_at > now + ISSUED_AT_SKEW:
                raise TrustRevocationError("revocation_issued_in_future")
        for entry in entries:
            revoked = revoked | entry.revoked_key_ids
            activations = activations | entry.revoked_activation_ids
        changed = latest.sequence != self._sequence
        self._revoked, self._revoked_activations = revoked, activations
        self._sequence = latest.sequence
        self._digest = latest.payload_sha256
        self._issued_at = latest.issued_at
        self._expires_at = latest.expires_at
        self._last_success = self._monotonic()
        if changed:
            self.applied += 1
            return "applied"
        self.unchanged += 1
        return "unchanged"

    async def _fetch(self, fetch: Fetch, keys: list[str]) -> Mapping[str, bytes]:
        try:
            bodies = await fetch(keys)
        except TrustRevocationError:
            raise
        except Exception as exc:
            raise TrustRevocationError(
                getattr(exc, "reason", None) or "ledger_unavailable"
            ) from None
        if any(key not in bodies for key in keys):
            raise TrustRevocationError("ledger_entry_missing")
        return bodies

    async def _chain(
        self,
        sequences: list[int],
        by_seq: Mapping[int, str],
        bodies: Mapping[str, bytes],
        verifier: AsymmetricSignatureVerifier,
        previous: LedgerEntry | None,
    ) -> list[LedgerEntry]:
        """Verify consecutive entries in order: key sequence, chain digest, monotonic time,
        cumulative lists, and that no entry is signed by a key revoked before it."""
        out: list[LedgerEntry] = []
        revoked_so_far = self._revoked if previous is None else previous.revoked_key_ids
        for sequence in sequences:
            entry = await parse_entry(
                bodies[by_seq[sequence]],
                verifier,
                revoked_before=revoked_so_far | self._revoked,
                max_validity=self.max_validity,
            )
            if entry.sequence != sequence:
                raise TrustRevocationError("ledger_sequence_mismatch")
            if previous is not None:
                if entry.previous_sha256 != previous.payload_sha256:
                    raise TrustRevocationError("ledger_chain_broken")
                if entry.issued_at < previous.issued_at:
                    raise TrustRevocationError("revocation_issued_at_regressed")
                if not (
                    previous.revoked_key_ids <= entry.revoked_key_ids
                    and previous.revoked_activation_ids <= entry.revoked_activation_ids
                ):
                    raise TrustRevocationError("revocation_not_cumulative")
            out.append(entry)
            previous = entry
            revoked_so_far = entry.revoked_key_ids
        return out

    async def _from_checkpoint(
        self,
        by_seq: Mapping[int, str],
        newest: int,
        oldest: int,
        fetch: Fetch,
        verifier: AsymmetricSignatureVerifier,
    ) -> list[LedgerEntry]:
        """Start-up: find the newest checkpoint within ``checkpoint_interval`` entries of the
        newest entry and verify forward from it (bounded reconstruction)."""
        window_start = max(oldest, newest - self.checkpoint_interval)
        window = list(range(window_start, newest + 1))
        bodies = await self._fetch(fetch, [by_seq[s] for s in window])
        checkpoint: int | None = None
        for sequence in reversed(window):
            try:
                envelope = json.loads(bodies[by_seq[sequence]])
                body = json.loads(base64.b64decode(envelope["payload_b64"], validate=True))
                flagged = bool(body.get("checkpoint")) or body.get("sequence") == 1
            except Exception:
                raise TrustRevocationError("revocation_document_malformed") from None
            if flagged:
                checkpoint = sequence
                break
        if checkpoint is None:
            raise TrustRevocationError("ledger_checkpoint_missing")
        entries = await self._chain(
            list(range(checkpoint, newest + 1)), by_seq, bodies, verifier, None
        )
        if not entries[0].checkpoint:
            raise TrustRevocationError("ledger_checkpoint_missing")
        return entries

    async def _since(
        self,
        by_seq: Mapping[int, str],
        newest: int,
        fetch: Fetch,
        verifier: AsymmetricSignatureVerifier,
    ) -> list[LedgerEntry]:
        """Running host: re-check the applied entry is unchanged, then verify new entries."""
        current = self._current_entry()
        sequences = list(range(current.sequence, newest + 1))
        bodies = await self._fetch(fetch, [by_seq[s] for s in sequences])
        try:
            raw = json.loads(bodies[by_seq[current.sequence]])["payload_b64"]
            applied_payload = base64.b64decode(raw, validate=True)
        except Exception:
            raise TrustRevocationError("ledger_entry_changed") from None
        if hashlib.sha256(applied_payload).hexdigest() != current.payload_sha256:
            raise TrustRevocationError("ledger_entry_changed")
        if newest == current.sequence:
            return [current]  # re-reading never extends the signed validity
        return await self._chain(sequences[1:], by_seq, bodies, verifier, current)

    def _current_entry(self) -> LedgerEntry:
        """The applied state as an entry (the chain predecessor of the next new entry)."""
        if (
            self._sequence is None
            or self._digest is None
            or self._issued_at is None
            or self._expires_at is None
        ):
            raise TrustRevocationError("ledger_state_invalid")
        return LedgerEntry(
            tenant_id=self.tenant_id,
            sequence=self._sequence,
            previous_sha256=None,
            checkpoint=False,
            issued_at=self._issued_at,
            expires_at=self._expires_at,
            revoked_key_ids=self._revoked,
            revoked_activation_ids=self._revoked_activations,
            payload_sha256=self._digest,
            signer_key_id="",
        )

    def snapshot(self) -> dict[str, Any]:
        """Operational counters (identifiers only, never key material or content)."""
        age = None if self._last_success is None else self._monotonic() - self._last_success
        return {
            "stale": self.stale,
            "connectivity_stale": self.connectivity_stale,
            "document_expired": self.document_expired,
            "sequence": self._sequence,
            "min_sequence": self.min_sequence,
            "revoked_key_ids": sorted(self._revoked),
            "revoked_activations": len(self._revoked_activations),
            "expires_at": None if self._expires_at is None else self._expires_at.isoformat(),
            "seconds_since_success": None if age is None else round(age, 1),
            "max_stale_seconds": self.max_stale_seconds,
            "applied": self.applied,
            "unchanged": self.unchanged,
            "failures": self.failures,
            "last_failure": self.last_failure,
        }
