"""K-2 operator-assertion trust document v2: validator and in-memory cache.

LOCAL DESIGN VALIDATION ONLY (D16-C D4, 2026-11-10). NOT WIRED: neither the service
(``__main__``/``app``) nor any runtime imports this module, and there is no fetcher for a
real store (SSM or otherwise). Production signing and trust distribution are not deployed.
It exists so that the K-2 rules (D16C_D1_FOLLOWUP_DESIGNS.md §1.3-1.6, decisions K-1, K-2 of
2026-10-29) are executable and tested before the infrastructure is approved.

Format (K-1 keeps Ed25519, so the only algorithm is ``EdDSA``; the per-key ``alg`` is pinned
by the document, never taken from a token)::

    {"format": "panasa.operator-assertion-trust.v2",
     "issuer": "panasa-factory:<deployment>", "version": 7, "not_after": "<ISO 8601>",
     "keys": {"<kid>": {"alg": "EdDSA", "public_key_pem": "-----BEGIN PUBLIC KEY-----...",
                        "not_before": "<ISO>", "not_after": "<ISO>"}}}

Cache rules (§1.4, §1.6):

* the issuer is pinned by configuration; a document for another issuer is refused;
* ``version`` is monotonic: a lower version is refused (no rollback to a document that still
  trusts a retired key); the same version with different content is refused (conflict);
* a document whose ``not_after`` has passed, with more than ``MAX_KEYS`` keys, a private
  key, a non-Ed25519 key or a non-allowlisted algorithm is refused;
* a refused document never replaces the last good one, and is reported as a security alert;
* the last good document is usable for at most ``MAX_STALENESS`` after it was last accepted
  or re-confirmed, and never after its own ``not_after``: then every lookup fails closed;
* an unknown key id may trigger at most one refresh per ``UNKNOWN_KID_REFRESH_INTERVAL``;
  until a refresh succeeds it is never accepted;
* a key is usable only inside its own validity window.

Emergency revocation does NOT depend on this cache: K-2a revokes in the decision transaction
(the ``operator_signing_keys`` registry), so a revoked key stops at the next decision."""

import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Any, Final

from cryptography.hazmat.primitives.asymmetric import ed25519
from cryptography.hazmat.primitives.serialization import load_pem_public_key

FORMAT: Final = "panasa.operator-assertion-trust.v2"
ALGORITHMS: Final = frozenset({"EdDSA"})  # K-1: Ed25519 only, no contract change
MAX_KEYS: Final = 8
MAX_DOCUMENT_BYTES: Final = 65536
POLL_INTERVAL: Final = timedelta(seconds=60)  # R
MAX_STALENESS: Final = timedelta(minutes=15)  # S
UNKNOWN_KID_REFRESH_INTERVAL: Final = timedelta(seconds=10)
PUBLIC_PEM_HEADER: Final = "-----BEGIN PUBLIC KEY-----"


class TrustDocumentError(ValueError):
    """A document was refused (a reason code, never content)."""


class TrustUnavailableError(Exception):
    """No usable trust: fail closed (``503 identity_trust_unavailable``)."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True, slots=True)
class TrustKey:
    kid: str
    alg: str
    key: ed25519.Ed25519PublicKey = field(repr=False)
    not_before: datetime
    not_after: datetime

    def usable(self, now: datetime) -> bool:
        return self.not_before <= now < self.not_after


@dataclass(frozen=True, slots=True)
class TrustDocumentV2:
    issuer: str
    version: int
    not_after: datetime
    keys: Mapping[str, TrustKey]
    digest: str  # identity of the exact accepted content


def _time(value: Any, code: str) -> datetime:
    if not isinstance(value, str):
        raise TrustDocumentError(code)
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        raise TrustDocumentError(code) from None
    if parsed.tzinfo is None:
        raise TrustDocumentError(code)
    return parsed


def _key(kid: Any, entry: Any) -> TrustKey:
    if not isinstance(kid, str) or not 0 < len(kid) <= 128:
        raise TrustDocumentError("invalid_key_id")
    if not isinstance(entry, dict) or set(entry) != {
        "alg",
        "public_key_pem",
        "not_before",
        "not_after",
    }:
        raise TrustDocumentError("invalid_key_entry")
    if entry["alg"] not in ALGORITHMS:
        raise TrustDocumentError("algorithm_not_allowed")
    pem = entry["public_key_pem"]
    if not isinstance(pem, str):
        raise TrustDocumentError("invalid_key_entry")
    if "PRIVATE KEY" in pem:
        raise TrustDocumentError("private_key_not_allowed")
    if not pem.lstrip().startswith(PUBLIC_PEM_HEADER):
        raise TrustDocumentError("not_a_public_key_pem")
    try:
        key = load_pem_public_key(pem.encode("ascii"))
    except (ValueError, TypeError, UnicodeEncodeError):
        raise TrustDocumentError("unparsable_public_key") from None
    if not isinstance(key, ed25519.Ed25519PublicKey):
        raise TrustDocumentError("key_type_does_not_match_algorithm")
    not_before = _time(entry["not_before"], "invalid_key_window")
    not_after = _time(entry["not_after"], "invalid_key_window")
    if not_before >= not_after:
        raise TrustDocumentError("invalid_key_window")
    return TrustKey(kid, entry["alg"], key, not_before, not_after)


def parse(raw: bytes, *, expected_issuer: str) -> TrustDocumentV2:
    """Validate a v2 document (structure, issuer, keys). Time and monotonicity are judged by
    the cache, which knows ``now`` and what it has seen."""

    if len(raw) > MAX_DOCUMENT_BYTES:
        raise TrustDocumentError("document_too_large")
    try:
        document = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise TrustDocumentError("unparsable") from None
    if not isinstance(document, dict) or set(document) != {
        "format",
        "issuer",
        "version",
        "not_after",
        "keys",
    }:
        raise TrustDocumentError("invalid_document")
    if document["format"] != FORMAT:
        raise TrustDocumentError("unknown_format")
    if document["issuer"] != expected_issuer:
        raise TrustDocumentError("issuer_mismatch")
    version = document["version"]
    if not isinstance(version, int) or isinstance(version, bool) or version < 1:
        raise TrustDocumentError("invalid_version")
    entries = document["keys"]
    if not isinstance(entries, dict) or not 1 <= len(entries) <= MAX_KEYS:
        raise TrustDocumentError("key_count")
    keys = {kid: _key(kid, entry) for kid, entry in entries.items()}
    canonical = json.dumps(document, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return TrustDocumentV2(
        issuer=document["issuer"],
        version=version,
        not_after=_time(document["not_after"], "invalid_not_after"),
        keys=keys,
        digest=hashlib.sha256(canonical).hexdigest(),
    )


@dataclass(frozen=True, slots=True)
class Offer:
    accepted: bool
    reason: str | None = None
    security_alert: bool = False


class TrustCache:
    """The last good v2 document, in memory only (never written to disk)."""

    def __init__(self, expected_issuer: str) -> None:
        self._issuer = expected_issuer
        self._document: TrustDocumentV2 | None = None
        self._confirmed_at: datetime | None = None
        self._highest_version = 0
        self._last_unknown_kid_refresh: datetime | None = None

    @property
    def version(self) -> int:
        return self._highest_version

    def offer(self, raw: bytes, now: datetime) -> Offer:
        """A freshly fetched document. Refusals keep the last good document."""
        try:
            document = parse(raw, expected_issuer=self._issuer)
        except TrustDocumentError as refused:
            return Offer(False, str(refused), security_alert=True)
        if document.not_after <= now:
            return Offer(False, "document_expired", security_alert=True)
        if document.version < self._highest_version:
            return Offer(False, "version_rollback", security_alert=True)
        current = self._document
        if document.version == self._highest_version and current is not None:
            if document.digest != current.digest:
                return Offer(False, "version_conflict", security_alert=True)
            self._confirmed_at = now  # the same document re-confirmed: refreshes staleness
            return Offer(True)
        self._document, self._confirmed_at = document, now
        self._highest_version = document.version
        return Offer(True)

    def refresh_failed(self) -> None:
        """A fetch failed (network, store unavailable): nothing changes; staleness runs on."""

    def current(self, now: datetime) -> TrustDocumentV2:
        document, confirmed = self._document, self._confirmed_at
        if document is None or confirmed is None:
            raise TrustUnavailableError("no_trust_document")
        if document.not_after <= now:
            raise TrustUnavailableError("document_expired")
        if now - confirmed > MAX_STALENESS:
            raise TrustUnavailableError("document_stale")
        return document

    def key(self, kid: str, now: datetime) -> TrustKey | None:
        """The usable key for ``kid``, or None (unknown or outside its window). Raises
        ``TrustUnavailableError`` when there is no usable document at all."""
        found = self.current(now).keys.get(kid)
        if found is None or not found.usable(now):
            return None
        return found

    def may_refresh_for_unknown_kid(self, now: datetime) -> bool:
        """At most one refresh per interval is triggered by unknown key ids."""
        last = self._last_unknown_kid_refresh
        if last is not None and now - last < UNKNOWN_KID_REFRESH_INTERVAL:
            return False
        self._last_unknown_kid_refresh = now
        return True

    def poll_due(self, now: datetime) -> bool:
        confirmed = self._confirmed_at
        return confirmed is None or now - confirmed >= POLL_INTERVAL


__all__ = [
    "ALGORITHMS",
    "FORMAT",
    "MAX_KEYS",
    "MAX_STALENESS",
    "POLL_INTERVAL",
    "UNKNOWN_KID_REFRESH_INTERVAL",
    "Offer",
    "TrustCache",
    "TrustDocumentError",
    "TrustDocumentV2",
    "TrustKey",
    "TrustUnavailableError",
    "parse",
]
