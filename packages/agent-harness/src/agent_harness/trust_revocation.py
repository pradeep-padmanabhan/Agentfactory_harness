"""D16F F7-D3 (AR-1124-5): one-way runtime revocation of customer signing keys.

The trust-anchor document (pinned by digest, two-party) is loaded once at start-up. A key the
customer must revoke URGENTLY cannot wait for a successful redeploy, so the host also reads a
separate, customer-signed **revocation document** every poll interval and applies it here.

Rules (each is tested):

* **Revoke only.** A document can only ADD key ids to the revoked set. Nothing here adds an
  anchor or an algorithm; anchors come only from the pinned trust-anchor document.
* **Authenticated.** The document is signed by a currently trusted customer anchor that is not
  itself revoked (``AsymmetricSignatureVerifier.verify_revocation_document``). The Harness holds
  no private key and cannot sign.
* **Tenant-scoped.** ``tenant_id`` must be this host's tenant.
* **No reversal.** ``sequence`` never goes backwards (rollback / older document refused); a
  reused sequence with different content is refused (replay); every document must contain
  every key already revoked (cumulative); the in-memory set only grows. Across a RESTART the
  floor is ``min_sequence`` (pinned by the deployer) plus the pinned anchor document's own
  ``revoked_key_ids``.
* **Fresh.** ``issued_at`` may not be in the future (beyond a small skew) or earlier than the
  last applied document's; an ``expires_at`` in the past makes the information stale.
* **Safe when missing, invalid or stale.** A failed read never removes a revocation. While no
  document has been applied, or the last successful application is older than
  ``max_stale_seconds``, EVERY key is untrusted (``trust_revocation_stale``): new runs,
  resumes, delegations and sensitive tool actions are refused until a valid read succeeds.

Document (JSON, at most 64 KiB)::

    {"payload_b64": "<base64 of the exact payload bytes>", "key_id": "...",
     "algorithm": "ECDSA_P256_SHA256", "signature_b64": "<base64 signature over those bytes>"}

    payload: {"format": "panasa.trust-revocations/v1", "tenant_id": "...", "sequence": 3,
              "issued_at": "2026-11-24T10:00:00Z", "expires_at": null,
              "revoked_key_ids": ["..."]}
"""

import base64
import binascii
import hashlib
import json
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Final, Protocol

from panasa_runtime_core.config import SignatureAlgorithm

from agent_harness.signing import AsymmetricSignatureVerifier

FORMAT: Final = "panasa.trust-revocations/v1"
MAX_DOCUMENT_BYTES: Final = 64 * 1024
MAX_REVOKED_KEYS: Final = 1024
MAX_KEY_ID_CHARS: Final = 128
ISSUED_AT_SKEW: Final = timedelta(minutes=5)

POLL_SECONDS_DEFAULT: Final = 60
POLL_SECONDS_BOUNDS: Final = (30, 900)
MAX_STALE_SECONDS_DEFAULT: Final = 900
MAX_STALE_SECONDS_BOUNDS: Final = (120, 3600)
"""Approved limits (AR-1124-5): the stale threshold is configurable between 2 minutes and
1 hour and must be at least twice the poll interval."""

_ENVELOPE_KEYS: Final = frozenset({"payload_b64", "key_id", "algorithm", "signature_b64"})
_PAYLOAD_KEYS: Final = frozenset(
    {"format", "tenant_id", "sequence", "issued_at", "expires_at", "revoked_key_ids"}
)
_REQUIRED_PAYLOAD_KEYS: Final = _PAYLOAD_KEYS - {"expires_at"}


class TrustRevocationError(Exception):
    """A revocation document was not applied. ``reason`` is a code (no content)."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class RevocationGuard(Protocol):
    def denial(self, key_id: str) -> str | None: ...

    def is_revoked(self, key_id: str) -> bool: ...


def validate_limits(poll_seconds: float, max_stale_seconds: float) -> list[str]:
    """Reason codes for poll/stale settings outside the approved limits."""
    problems = []
    if not POLL_SECONDS_BOUNDS[0] <= poll_seconds <= POLL_SECONDS_BOUNDS[1]:
        problems.append("trust_revocation_poll_seconds_out_of_bounds")
    if not MAX_STALE_SECONDS_BOUNDS[0] <= max_stale_seconds <= MAX_STALE_SECONDS_BOUNDS[1]:
        problems.append("trust_revocation_max_stale_seconds_out_of_bounds")
    elif max_stale_seconds < 2 * poll_seconds:
        problems.append("trust_revocation_max_stale_below_two_polls")
    return problems


@dataclass(frozen=True)
class RevocationDocument:
    tenant_id: str
    sequence: int
    issued_at: datetime
    expires_at: datetime | None
    revoked_key_ids: frozenset[str]
    digest: str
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


async def parse_revocation_document(
    raw: bytes, verifier: AsymmetricSignatureVerifier
) -> RevocationDocument:
    """Parse and AUTHENTICATE a revocation document (no state change)."""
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
    if not await verifier.verify_revocation_document(key_id, algorithm, payload, signature):
        raise TrustRevocationError("revocation_signature_invalid")
    try:
        body = json.loads(payload)
    except (ValueError, UnicodeDecodeError):
        raise TrustRevocationError("revocation_payload_malformed") from None
    if (
        not isinstance(body, dict)
        or not set(body) <= _PAYLOAD_KEYS
        or not set(body) >= _REQUIRED_PAYLOAD_KEYS
    ):
        raise TrustRevocationError("revocation_payload_malformed")
    if body["format"] != FORMAT:
        raise TrustRevocationError("revocation_format_unsupported")
    tenant, sequence, revoked = body["tenant_id"], body["sequence"], body["revoked_key_ids"]
    if not isinstance(tenant, str) or not tenant:
        raise TrustRevocationError("revocation_payload_malformed")
    if isinstance(sequence, bool) or not isinstance(sequence, int) or sequence < 0:
        raise TrustRevocationError("revocation_sequence_invalid")
    if not isinstance(revoked, list) or len(revoked) > MAX_REVOKED_KEYS:
        raise TrustRevocationError("revocation_key_ids_invalid")
    if not all(isinstance(k, str) and 0 < len(k) <= MAX_KEY_ID_CHARS for k in revoked):
        raise TrustRevocationError("revocation_key_ids_invalid")
    expires = body.get("expires_at")
    return RevocationDocument(
        tenant_id=tenant,
        sequence=sequence,
        issued_at=_time(body["issued_at"], "revocation_issued_at_invalid"),
        expires_at=None if expires is None else _time(expires, "revocation_expires_at_invalid"),
        revoked_key_ids=frozenset(revoked),
        digest=hashlib.sha256(payload).hexdigest(),
        signer_key_id=key_id,
    )


def _utc_now() -> datetime:
    return datetime.now(UTC)


class RevocationState:
    """The host's runtime revocation set (one per tenant host, shared by every agent)."""

    def __init__(
        self,
        tenant_id: str,
        *,
        min_sequence: int = 0,
        max_stale_seconds: float = MAX_STALE_SECONDS_DEFAULT,
        monotonic: Callable[[], float] = time.monotonic,
        now: Callable[[], datetime] = _utc_now,
    ) -> None:
        if min_sequence < 0:
            raise ValueError("trust_revocation_min_sequence_invalid")
        self.tenant_id = tenant_id
        self.min_sequence = min_sequence
        self.max_stale_seconds = max_stale_seconds
        self._monotonic = monotonic
        self._now = now
        self._revoked: frozenset[str] = frozenset()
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
    def sequence(self) -> int | None:
        return self._sequence

    def is_revoked(self, key_id: str) -> bool:
        return key_id in self._revoked

    @property
    def stale(self) -> bool:
        if self._last_success is None:
            return True
        if self._monotonic() - self._last_success > self.max_stale_seconds:
            return True
        return self._expires_at is not None and self._now() >= self._expires_at

    def denial(self, key_id: str) -> str | None:
        if key_id in self._revoked:
            return "trust_key_revoked"
        if self.stale:
            return "trust_revocation_stale"
        return None

    # --- updates ----------------------------------------------------------------------------

    def record_failure(self, reason: str) -> None:
        """A read or validation failure. Nothing is un-revoked; staleness keeps advancing."""
        self.failures += 1
        self.last_failure = reason

    async def apply(self, raw: bytes, verifier: AsymmetricSignatureVerifier) -> str:
        """Authenticate and apply a document: ``"applied"`` (revoked set or sequence advanced)
        or ``"unchanged"`` (the same document again; refreshes freshness). Raises
        ``TrustRevocationError`` (recorded as a failure) otherwise."""
        try:
            document = await parse_revocation_document(raw, verifier)
            return self._apply(document)
        except TrustRevocationError as refused:
            self.record_failure(refused.reason)
            raise

    def _apply(self, document: RevocationDocument) -> str:
        now = self._now()
        if document.tenant_id != self.tenant_id:
            raise TrustRevocationError("revocation_tenant_mismatch")
        if document.sequence < self.min_sequence:
            raise TrustRevocationError("revocation_sequence_below_floor")
        if document.issued_at > now + ISSUED_AT_SKEW:
            raise TrustRevocationError("revocation_issued_in_future")
        if document.expires_at is not None and document.expires_at <= now:
            raise TrustRevocationError("revocation_document_expired")
        if self._sequence is not None:
            if document.sequence < self._sequence:
                raise TrustRevocationError("revocation_sequence_rollback")
            if document.sequence == self._sequence:
                if document.digest != self._digest:
                    raise TrustRevocationError("revocation_sequence_reused")
                self._last_success = self._monotonic()
                self.unchanged += 1
                return "unchanged"
            if self._issued_at is not None and document.issued_at < self._issued_at:
                raise TrustRevocationError("revocation_issued_at_regressed")
        if not self._revoked <= document.revoked_key_ids:
            raise TrustRevocationError("revocation_not_cumulative")
        self._revoked = self._revoked | document.revoked_key_ids
        self._sequence = document.sequence
        self._digest = document.digest
        self._issued_at = document.issued_at
        self._expires_at = document.expires_at
        self._last_success = self._monotonic()
        self.applied += 1
        return "applied"

    def snapshot(self) -> dict[str, Any]:
        """Operational counters (key ids are identifiers, never key material)."""
        age = None if self._last_success is None else self._monotonic() - self._last_success
        return {
            "stale": self.stale,
            "sequence": self._sequence,
            "min_sequence": self.min_sequence,
            "revoked_key_ids": sorted(self._revoked),
            "seconds_since_success": None if age is None else round(age, 1),
            "max_stale_seconds": self.max_stale_seconds,
            "applied": self.applied,
            "unchanged": self.unchanged,
            "failures": self.failures,
            "last_failure": self.last_failure,
        }
