"""Customer-controlled APPROVAL DELIVERY adapter for the relay (D16-C Decision C, 2026-11-10).
LOCAL DESIGN VALIDATION ONLY: not deployed, not wired into the relay CLI.

The customer's approval system (authoritative; never written by Panasa) publishes signed
items into a delivery location IT controls (locally: a directory; in a VPC: e.g. a customer
S3 prefix or queue, to be designed with the customer). Alongside the items it publishes a
customer-signed MANIFEST per batch. The relay only READS the location.

* **Authentication:** every item is self-authenticating (customer signature, re-verified by
  the relay and again by the Decision Authority). The manifest is signed with a key from the
  same customer trust anchors (domain ``panasa.approval-delivery.v1\\n``), so the batch
  boundaries, order and contents are the customer's, not the transport's.
* **Authorisation:** write access to the location is the customer's (its IAM); the relay's
  identity can only read it. The relay's database login can only insert (0022).
* **Tenant binding:** the manifest names tenant, environment and channel; all must match the
  relay's configuration. Each item is still checked individually (``relay.validate``).
* **Ordering:** ``sequence`` is contiguous per channel and each manifest names the digest of
  the previous one (a hash chain). Manifests are applied strictly in order; a GAP stops
  ingestion (``delivery_gap``) rather than skipping: a missing batch may hold a revocation.
* **Integrity:** each listed item has its SHA-256; a missing, extra-large or altered item
  rejects the whole manifest (nothing from it is applied; the cursor does not move).
* **Idempotency and replay protection:** inserts are idempotent and append-only and
  revocations are irreversible, so applying anything twice changes nothing. A manifest at or
  below the cursor is a replay: skipped and audited. The same sequence with a different digest
  is a ``replay_conflict`` (security alert); it is never applied.
* **Retries:** a transient failure (store or database) raises before the cursor moves; the
  next run re-applies the same manifest idempotently. ``deliver(..., attempts=n)`` retries in
  process with back-off.
* **Audit evidence:** per manifest, in the tenant's audit chain through the relay login:
  ``activation.delivery.applied`` / ``replay`` / ``gap`` / ``rejected`` / ``replay_conflict``
  with channel, sequence, manifest digest, item count and reason codes (no content), plus the
  relay's per-item events.
* **Recovery:** the cursor (channel, sequence, manifest digest) is local state written
  atomically after a manifest is fully applied. If it is lost, delete it: every manifest is
  re-applied from sequence 1, idempotently, with the chain re-verified.

The adapter never creates an approval and never writes to the customer's location."""

import asyncio
import hashlib
import json
import os
from collections.abc import Awaitable, Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Any, Final, Literal

from panasa_runtime_core.config.activation import SignatureAlgorithm
from panasa_runtime_core.contracts.common import CoreModel, Identifier, TenantId
from panasa_runtime_core.registry.descriptors import RuntimeEnvironment
from pydantic import AwareDatetime, Field, PositiveInt, StringConstraints, ValidationError

from panasa_decision_authority.activation_revocation import MAX_SIGNED_LENGTH
from panasa_decision_authority.activation_trust import ActivationTrust
from panasa_decision_authority.relay import Outcome, relay

MANIFEST_DOMAIN: Final = b"panasa.approval-delivery.v1\n"
MAX_ITEMS: Final = 1000
MAX_MANIFEST_BYTES: Final = 262144

Digest = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]
ItemName = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9._-]{1,128}\.json$")]


class DeliveryItem(CoreModel):
    name: ItemName
    sha256: Digest


class DeliveryManifest(CoreModel):
    manifest_schema_version: Literal["1"] = "1"
    tenant_id: TenantId
    environment: RuntimeEnvironment
    channel: Identifier
    sequence: PositiveInt
    previous_manifest_digest: Digest | None
    created_at: AwareDatetime
    items: Annotated[list[DeliveryItem], Field(min_length=1, max_length=MAX_ITEMS)]
    key_id: Identifier


class SignedDeliveryManifest(CoreModel):
    manifest: DeliveryManifest
    algorithm: SignatureAlgorithm
    signature_b64: Annotated[
        str, StringConstraints(min_length=1, max_length=1024, pattern=r"^[A-Za-z0-9+/=]+$")
    ]


def canonical_manifest_payload(manifest: DeliveryManifest) -> bytes:
    return MANIFEST_DOMAIN + json.dumps(
        manifest.model_dump(mode="json"),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def manifest_digest(manifest: DeliveryManifest) -> str:
    return hashlib.sha256(canonical_manifest_payload(manifest)).hexdigest()


@dataclass(frozen=True, slots=True)
class Cursor:
    channel: str
    sequence: int
    manifest_digest: str | None

    @classmethod
    def load(cls, path: Path, channel: str) -> "Cursor":
        if not path.is_file():
            return cls(channel, 0, None)
        data = json.loads(path.read_text(encoding="utf-8"))
        if data.get("channel") != channel:
            raise ValueError("cursor_for_another_channel")
        return cls(channel, int(data["sequence"]), data.get("manifest_digest"))

    def save(self, path: Path) -> None:
        temporary = path.with_suffix(".tmp")
        temporary.write_text(
            json.dumps(
                {
                    "channel": self.channel,
                    "sequence": self.sequence,
                    "manifest_digest": self.manifest_digest,
                }
            ),
            encoding="utf-8",
        )
        os.replace(temporary, path)  # atomic: the cursor is either old or new


Verdict = Literal["apply", "replay", "replay_conflict", "gap", "rejected"]


@dataclass(frozen=True, slots=True)
class Batch:
    """A verified manifest and its items, ready to relay (a ``RecordSource``)."""

    file: str
    manifest: DeliveryManifest | None
    digest: str | None
    verdict: Verdict
    reasons: tuple[str, ...] = ()
    contents: tuple[tuple[str, bytes], ...] = ()

    def items(self) -> Iterator[tuple[str, bytes]]:
        yield from self.contents


def _read(path: Path, limit: int) -> bytes | None:
    if not path.is_file() or path.is_symlink():
        return None
    with path.open("rb") as handle:
        data = handle.read(limit + 1)
    return None if len(data) > limit else data


def plan(
    folder: Path,
    cursor: Cursor,
    *,
    trust: ActivationTrust,
    tenant: str,
    environment: RuntimeEnvironment,
) -> list[Batch]:
    """Every manifest in ``folder``, classified against ``cursor``: replays and conflicts
    first, then the contiguous run that can be applied, then (at most) one gap or rejection,
    after which nothing further is planned."""
    verified: list[Batch] = []
    for path in sorted(folder.glob("manifest-*.json")):
        raw = _read(path, MAX_MANIFEST_BYTES)
        reasons: list[str] = []
        try:
            signed = SignedDeliveryManifest.model_validate_json(raw or b"")
        except (ValidationError, ValueError):
            verified.append(Batch(path.name, None, None, "rejected", ("manifest_unparsable",)))
            continue
        m = signed.manifest
        if m.tenant_id != tenant:
            reasons.append("tenant_mismatch")
        if m.environment is not environment:
            reasons.append("environment_mismatch")
        if m.channel != cursor.channel:
            reasons.append("channel_mismatch")
        if not trust.verifies_payload(
            m.key_id, signed.algorithm, canonical_manifest_payload(m), signed.signature_b64
        ):
            reasons.append("signature_untrusted_or_invalid")
        if len({i.name for i in m.items}) != len(m.items):
            reasons.append("duplicate_item_name")
        verdict: Verdict = "rejected" if reasons else "apply"
        verified.append(Batch(path.name, m, manifest_digest(m), verdict, tuple(reasons)))

    planned: list[Batch] = []
    rejected = [b for b in verified if b.verdict == "rejected"]
    candidates = sorted(
        (b for b in verified if b.verdict == "apply" and b.manifest is not None),
        key=lambda b: (b.manifest.sequence if b.manifest else 0, b.file),
    )
    expected_sequence, previous = cursor.sequence + 1, cursor.manifest_digest
    known: dict[int, str | None] = {cursor.sequence: cursor.manifest_digest}
    digests_by_sequence: dict[int, set[str]] = {}
    for batch in candidates:
        assert batch.manifest is not None and batch.digest is not None
        digests_by_sequence.setdefault(batch.manifest.sequence, set()).add(batch.digest)
    for batch in candidates:
        assert batch.manifest is not None
        seq = batch.manifest.sequence
        if seq < expected_sequence:
            # a replay of an applied (or older) manifest: harmless when identical; the same
            # sequence with other content is a security alert and stops ingestion
            seen = known.get(seq)
            replayed: Verdict = "replay" if seen in (None, batch.digest) else "replay_conflict"
            why: tuple[str, ...] = () if replayed == "replay" else ("sequence_conflict",)
            planned.append(Batch(batch.file, batch.manifest, batch.digest, replayed, why))
            if replayed == "replay_conflict":
                break
            continue
        if seq > expected_sequence:
            planned.append(
                Batch(batch.file, batch.manifest, batch.digest, "gap", ("delivery_gap",))
            )
            break
        if len(digests_by_sequence[seq]) > 1:  # two different manifests claim this sequence
            planned.append(
                Batch(
                    batch.file,
                    batch.manifest,
                    batch.digest,
                    "replay_conflict",
                    ("sequence_conflict",),
                )
            )
            break
        if batch.manifest.previous_manifest_digest != previous:
            planned.append(
                Batch(batch.file, batch.manifest, batch.digest, "rejected", ("chain_broken",))
            )
            break
        contents: list[tuple[str, bytes]] = []
        problem = None
        for item in batch.manifest.items:
            data = _read(folder / item.name, MAX_SIGNED_LENGTH)
            if data is None:
                problem = "item_missing_or_too_large"
                break
            if hashlib.sha256(data).hexdigest() != item.sha256:
                problem = "item_digest_mismatch"
                break
            contents.append((item.name, data))
        if problem:
            planned.append(Batch(batch.file, batch.manifest, batch.digest, "rejected", (problem,)))
            break
        planned.append(
            Batch(batch.file, batch.manifest, batch.digest, "apply", (), tuple(contents))
        )
        known[seq] = batch.digest
        expected_sequence, previous = seq + 1, batch.digest
    return rejected + planned


@dataclass(frozen=True, slots=True)
class DeliveryReport:
    applied: tuple[int, ...]
    skipped_replays: tuple[int, ...]
    stopped: str | None
    cursor: Cursor
    outcomes: tuple[Outcome, ...]


RelayFn = Callable[..., Awaitable[list[Outcome]]]


async def _audit(pools: Any, tenant: str, batch: Batch, kind: str) -> None:
    from panasa_providers_postgres.pools import tenant_tx

    event = json.dumps(
        {
            "type": "activation.delivery." + kind,
            "file": batch.file,
            "channel": batch.manifest.channel if batch.manifest else None,
            "sequence": batch.manifest.sequence if batch.manifest else None,
            "manifest_digest": batch.digest,
            "items": len(batch.manifest.items) if batch.manifest else 0,
            "reasons": list(batch.reasons),
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    async with tenant_tx(pools, tenant) as db:
        await db.fetchval("SELECT panasa.append_audit_event($1)", event)


async def deliver(
    pools: Any,
    tenant: str,
    folder: Path,
    cursor_path: Path,
    *,
    channel: str,
    trust: ActivationTrust,
    environment: RuntimeEnvironment,
    attempts: int = 1,
    backoff_seconds: float = 1.0,
    relay_fn: RelayFn = relay,
    sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
) -> DeliveryReport:
    """Apply every manifest that can be applied, in order. The cursor moves only after a
    manifest's items are ALL inserted or already present."""
    cursor = Cursor.load(cursor_path, channel)
    batches = plan(folder, cursor, trust=trust, tenant=tenant, environment=environment)
    applied: list[int] = []
    replays: list[int] = []
    outcomes: list[Outcome] = []
    stopped: str | None = None
    for batch in batches:
        if batch.verdict == "replay":
            assert batch.manifest is not None
            replays.append(batch.manifest.sequence)
            await _audit(pools, tenant, batch, "replay")
            continue
        if batch.verdict != "apply":
            stopped = batch.reasons[0] if batch.reasons else batch.verdict
            await _audit(pools, tenant, batch, batch.verdict)
            if batch.verdict == "rejected" and batch.manifest is None:
                continue  # an unparsable stray file stops nothing that follows in order
            break
        assert batch.manifest is not None and batch.digest is not None
        for attempt in range(1, attempts + 1):
            try:
                result = await relay_fn(pools, tenant, batch, trust=trust, environment=environment)
                break
            except Exception:
                if attempt == attempts:
                    raise  # the cursor has not moved: the next run re-applies idempotently
                await sleep(backoff_seconds * attempt)
        outcomes.extend(result)
        if any(o.result == "rejected" for o in result):
            stopped = "item_rejected_by_relay"
            await _audit(
                pools,
                tenant,
                Batch(batch.file, batch.manifest, batch.digest, "rejected", (stopped,)),
                "rejected",
            )
            break
        cursor = Cursor(channel, batch.manifest.sequence, batch.digest)
        cursor.save(cursor_path)
        applied.append(batch.manifest.sequence)
        await _audit(pools, tenant, batch, "applied")
    return DeliveryReport(tuple(applied), tuple(replays), stopped, cursor, tuple(outcomes))


__all__ = [
    "MANIFEST_DOMAIN",
    "Batch",
    "Cursor",
    "DeliveryItem",
    "DeliveryManifest",
    "DeliveryReport",
    "SignedDeliveryManifest",
    "canonical_manifest_payload",
    "deliver",
    "manifest_digest",
    "plan",
]
