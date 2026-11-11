"""K-2 trust distribution: the customer-controlled PUBLISHER and the workload FETCHER for the
trust document v2 (D16-C D-1, 2026-11-10; IaC ``deploy/aws/k2_trust``).

LOCAL DESIGN VALIDATION ONLY. NOT WIRED: no service module imports this (a test asserts
it), trust v2 stays disconnected from the live Decision Authority, and there is no AWS SDK:
both sides talk to a ``ParameterStore`` protocol (in production an SSM client, to be added
with D-1's approval; in tests an in-memory fake with SSM's version-history semantics).

Publisher (runs as the customer's publisher role; Panasa never runs it):

* builds the next document from the CURRENT KMS public keys and the previous document: the
  signed ``version`` is the previous version + 1, never derived from the SSM version;
* refuses a private key, a non-Ed25519 key, too many keys or a broken key window, by running
  the same validator the workloads run (``trust_v2.parse``) before writing anything;
* publishes above the highest signed version the parameter has EVER held (SSM history), so a
  restored old value can never make it re-use a version workloads have already seen;
* with ``expected_previous``, refuses if another publisher moved the store since it read.

Fetcher (workloads; read-only):

* ``start``: fail closed until one document is accepted (``TrustUnavailableError``);
* ``refresh``: every ``POLL_INTERVAL``, and once (rate-limited) on an unknown key id; a store
  failure keeps the last good document until ``MAX_STALENESS``, then every lookup fails
  closed; a refused document (rollback, conflict, invalid) is a security alert and never
  replaces the last good one."""

import json
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Protocol

from panasa_decision_authority.trust_signed import (
    RootTrust,
    SignedTrustCache,
    SignedTrustError,
    verify_envelope,
)
from panasa_decision_authority.trust_v2 import (
    FORMAT,
    MAX_DOCUMENT_BYTES,
    Offer,
    TrustCache,
    TrustDocumentError,
    TrustKey,
    TrustUnavailableError,
    parse,
)

DEFAULT_DOCUMENT_LIFETIME = timedelta(days=7)


class ParameterStore(Protocol):
    """The subset of SSM Parameter Store both sides use."""

    def get(self, name: str) -> str:
        """The current value; raises on any failure (network, permission, missing)."""
        ...

    def put(self, name: str, value: str) -> int:
        """Overwrite the value; returns the store's own version. The publisher only."""
        ...

    def history(self, name: str) -> list[str]:
        """Every value the parameter has held (``GetParameterHistory``). The publisher only."""
        ...


@dataclass(frozen=True, slots=True)
class PublishedKey:
    kid: str
    public_key_pem: str
    not_before: datetime
    not_after: datetime


class PublishRefusedError(Exception):
    """The publisher refused to write (a reason code, never content)."""


def _current_version(store: ParameterStore, name: str, issuer: str) -> int:
    """The highest SIGNED version the parameter has EVER held. A restore of an old value
    (SSM history) therefore cannot make the publisher re-use a version workloads have seen:
    it always publishes above everything it ever published."""
    try:
        values = store.history(name)
    except Exception:
        values = []
    highest = 0
    for raw in values:
        try:
            highest = max(highest, parse(raw.encode("utf-8"), expected_issuer=issuer).version)
        except TrustDocumentError:
            continue  # the Terraform placeholder or an invalid value
    return highest


def build_document(
    issuer: str,
    version: int,
    keys: Mapping[str, PublishedKey],
    not_after: datetime,
) -> str:
    document = {
        "format": FORMAT,
        "issuer": issuer,
        "version": version,
        "not_after": not_after.isoformat(),
        "keys": {
            kid: {
                "alg": "EdDSA",
                "public_key_pem": key.public_key_pem,
                "not_before": key.not_before.isoformat(),
                "not_after": key.not_after.isoformat(),
            }
            for kid, key in keys.items()
        },
    }
    return json.dumps(document, sort_keys=True, separators=(",", ":"))


def publish(
    store: ParameterStore,
    name: str,
    *,
    issuer: str,
    keys: Mapping[str, PublishedKey],
    now: datetime,
    lifetime: timedelta = DEFAULT_DOCUMENT_LIFETIME,
    expected_previous: int | None = None,
) -> int:
    """Publish the next trust document; returns its signed ``version``."""
    previous = _current_version(store, name, issuer)
    if expected_previous is not None and previous != expected_previous:
        raise PublishRefusedError("store_moved_since_read")
    raw = build_document(issuer, previous + 1, keys, now + lifetime)
    if len(raw.encode("utf-8")) > MAX_DOCUMENT_BYTES:
        raise PublishRefusedError("document_too_large")
    try:
        parse(raw.encode("utf-8"), expected_issuer=issuer)  # the workloads' own validator
    except TrustDocumentError as refused:
        raise PublishRefusedError(str(refused)) from None
    store.put(name, raw)
    return previous + 1


def highest_signed_version(
    store: ParameterStore,
    name: str,
    *,
    issuer: str,
    root: RootTrust,
    tenant_id: str,
    environment: str,
) -> int:
    """K2-D1: the highest version among the SIGNED, VERIFIED documents the parameter ever held.
    Unverifiable values (a forgery by an SSM writer, the placeholder) are ignored, so a forged
    huge version cannot push the customer's next version out of reach."""
    try:
        values = store.history(name)
    except Exception:
        values = []
    highest = 0
    for raw in values:
        try:
            inner = verify_envelope(
                raw.encode("utf-8"), root, tenant_id=tenant_id, environment=environment
            )
            highest = max(highest, parse(inner, expected_issuer=issuer).version)
        except (SignedTrustError, TrustDocumentError):
            continue
    return highest


def publish_signed(
    store: ParameterStore,
    name: str,
    signed_envelope: str,
    *,
    issuer: str,
    root: RootTrust,
    tenant_id: str,
    environment: str,
    now: datetime,
) -> int:
    """K2-D1: the publisher (an SSM writer, NOT a signer) writes a document the customer's
    trust-signing role already signed. It runs the workloads' own checks first and refuses
    anything they would refuse: a bad signature, another tenant or environment, an expired
    document, or a version not above every verified version ever published."""
    try:
        inner = verify_envelope(
            signed_envelope.encode("utf-8"), root, tenant_id=tenant_id, environment=environment
        )
        document = parse(inner, expected_issuer=issuer)
    except (SignedTrustError, TrustDocumentError) as refused:
        raise PublishRefusedError(str(refused)) from None
    if document.not_after <= now:
        raise PublishRefusedError("document_expired")
    previous = highest_signed_version(
        store, name, issuer=issuer, root=root, tenant_id=tenant_id, environment=environment
    )
    if document.version <= previous:
        raise PublishRefusedError("version_not_above_published")
    store.put(name, signed_envelope)
    return document.version


class TrustFetcher:
    """A workload's read-only view: SSM parameter -> ``TrustCache``."""

    def __init__(
        self,
        store: ParameterStore,
        name: str,
        issuer: str,
        *,
        cache: "TrustCache | SignedTrustCache | None" = None,
    ) -> None:
        """``cache``: a ``trust_signed.SignedTrustCache`` for customer-signed documents
        (K2-D1); by default the unsigned v2 cache (local design validation only)."""
        self._store = store
        self._name = name
        self.cache: TrustCache | SignedTrustCache = cache or TrustCache(issuer)
        self.alerts: list[str] = []

    def refresh(self, now: datetime) -> Offer | None:
        """One fetch. None: the store failed (the cache keeps its last good document)."""
        try:
            raw = self._store.get(self._name)
        except Exception:
            self.cache.refresh_failed()
            return None
        offer = self.cache.offer(raw.encode("utf-8"), now)
        if offer.security_alert and offer.reason:
            self.alerts.append(offer.reason)
        return offer

    def start(self, now: datetime) -> None:
        """Fail-closed start: raises until a document is accepted."""
        self.refresh(now)
        self.cache.current(now)  # raises TrustUnavailableError when nothing usable

    def poll(self, now: datetime) -> None:
        if self.cache.poll_due(now):
            self.refresh(now)

    def key(self, kid: str, now: datetime) -> TrustKey | None:
        """The usable key, refreshing at most once (rate-limited) for an unknown kid."""
        found = self.cache.key(kid, now)
        if found is None and self.cache.may_refresh_for_unknown_kid(now):
            self.refresh(now)
            found = self.cache.key(kid, now)
        return found


__all__ = [
    "DEFAULT_DOCUMENT_LIFETIME",
    "ParameterStore",
    "PublishRefusedError",
    "PublishedKey",
    "TrustFetcher",
    "TrustUnavailableError",
    "build_document",
    "highest_signed_version",
    "publish",
    "publish_signed",
]
