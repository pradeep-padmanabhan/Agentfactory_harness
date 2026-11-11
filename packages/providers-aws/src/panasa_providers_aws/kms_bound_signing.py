"""K-1: customer-KMS signing BOUND to one tenant, environment and purpose per key (D16-C,
2026-11-11). PREPARED, NOT WIRED, NOT DEPLOYED: no service composes this module and no AWS
account has been targeted. PV-K1 (``pv_k1``) must pass in the target account first.

Who runs it: the CUSTOMER's systems, inside the customer account. The customer approval
system signs activation records, activation revocations, revocation checkpoints and delivery
manifests; the Factory signs ``pa1`` operator assertions. Each purpose has its own keys and
its own signing principal (``deploy/aws/k1_signing``): the Factory can never sign an approval
item, the approval system can never sign an operator assertion. The private keys never leave
KMS.

Algorithms (no contract change):

* operator assertions: Ed25519 only (``pa1``; K-1). KMS ``ECC_NIST_EDWARDS25519`` /
  ``ED25519_SHA_512`` requires ``MessageType=RAW``, which KMS limits to 4096 bytes; a ``pa1``
  signing input is at most 4096 characters, so it always fits.
* approval items: ECDSA P-256 (``ECDSA_P256_SHA256``, approved P4A4-D3) signed with
  ``MessageType=DIGEST`` over the locally computed SHA-256 of the exact signed bytes. That is
  the same signature as ECDSA-SHA256 over the bytes themselves, so verifiers are unchanged, and
  it has no size limit. Ed25519 is accepted for approval keys too, but only for payloads of at
  most 4096 bytes: a revocation checkpoint listing more than about 55 revocations, or a large
  delivery manifest, CANNOT be signed with Ed25519 in KMS (finding K1-F1).

What every signature must satisfy before it is released:

1. **Exact binding.** The key is selected by the item's own ``key_id`` (a selector, as for
   verifiers). The key's configured purpose, tenant and environment must equal the item's;
   the signed bytes are produced HERE from the parsed item, so a caller cannot sign one thing
   while claiming another. Operator assertions must also be canonical, name this signer's
   issuer and the runtime audience of their own tenant and agent, live at most 60 s and be
   issued now.
2. **Key configuration.** Full key ARNs only (no alias), in the configured customer account and
   region, not multi-region, origin ``AWS_KMS`` or ``AWS_CLOUDHSM`` (imported key material is
   refused), enabled, ``SIGN_VERIFY`` with the expected key spec. The public key is pinned at
   start-up and, when the trust anchors are supplied, must equal the published one.
3. **Rotation and compromise.** At most one ``current`` key per (purpose, tenant,
   environment). A ``retired`` key never signs but stays published (old items still verify).
   A compromised key is REMOVED from the configuration (it can then sign nothing) and listed
   in the verifiers' ``revoked_key_ids``; see the runbook in the K-1 report.
4. **Replay and rollback.** Sequenced items (checkpoints, delivery manifests) go through a
   durable ledger: a lower sequence than one already signed is refused, the same sequence with
   different bytes is refused (it would make the Decision Authority see a
   ``checkpoint_conflict``/``replay_conflict``), the same bytes again are idempotent. The
   ledger is written BEFORE KMS is called. Operator-assertion nonces are refused if seen
   before (in this process; the decision store still consumes each nonce once).
5. **Signature verification.** KMS's answer must name the same key and algorithm, and the
   signature must verify locally with the pinned public key; otherwise nothing is released.
6. **Audit.** An audit event (ids, digests, never content or signatures) is written before the
   signature is released; if it cannot be written, the signature is withheld (fail closed).

Errors are reason codes only (``SigningRefusedError.reason``): never key material, payloads
or signatures."""

import base64
import binascii
import hashlib
import json
import os
import re
import threading
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import asdict, dataclass
from datetime import datetime, timedelta
from enum import StrEnum
from pathlib import Path
from typing import Any, Final, Literal, Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    PublicFormat,
    load_der_public_key,
    load_pem_public_key,
)
from panasa_runtime_core.config import (
    ActivationRecord,
    SignatureAlgorithm,
    SignedActivationRecord,
    canonical_activation_payload,
)
from panasa_runtime_core.contracts import utc_now
from panasa_runtime_core.contracts.operator_assertion import (
    CLOCK_SKEW_SECONDS,
    MAX_LIFETIME_SECONDS,
    MAX_TOKEN_CHARS,
    PREFIX,
    OperatorAssertionClaims,
    audience,
    encode_payload,
)
from panasa_runtime_core.registry.descriptors import RuntimeEnvironment
from pydantic import AwareDatetime, TypeAdapter, ValidationError

from panasa_providers_aws import _sdk


class Purpose(StrEnum):
    ACTIVATION = "activation"
    REVOCATION = "activation_revocation"
    CHECKPOINT = "revocation_checkpoint"
    DELIVERY_MANIFEST = "delivery_manifest"
    OPERATOR_ASSERTION = "operator_assertion"
    TRUST_DOCUMENT = "trust_document"
    """K2-D1: the customer trust-signing role signs operator-assertion trust documents."""


APPROVAL_PURPOSES: Final = frozenset(
    {Purpose.ACTIVATION, Purpose.REVOCATION, Purpose.CHECKPOINT, Purpose.DELIVERY_MANIFEST}
)
"""Signed by the customer approval system only."""

DOMAINS: Final[Mapping[Purpose, bytes]] = {
    Purpose.REVOCATION: b"panasa.activation-revocation.v1\n",
    Purpose.CHECKPOINT: b"panasa.revocation-checkpoint.v1\n",
    Purpose.DELIVERY_MANIFEST: b"panasa.approval-delivery.v1\n",
}
"""Domain labels of the Decision Authority's signed formats (``activation_revocation``,
``revocation_readiness``, ``delivery``). Pinned by golden vectors in both packages."""

FIELDS: Final[Mapping[Purpose, frozenset[str]]] = {
    Purpose.REVOCATION: frozenset(
        {
            "revocation_schema_version",
            "tenant_id",
            "agent_id",
            "version",
            "environment",
            "activation_digest",
            "effective_from",
            "revoked_by_ref",
            "revoked_at",
            "reason_code",
            "key_id",
        }
    ),
    Purpose.CHECKPOINT: frozenset(
        {
            "checkpoint_schema_version",
            "tenant_id",
            "environment",
            "sequence",
            "issued_at",
            "valid_until",
            "revocation_digests",
            "issuer_ref",
            "key_id",
        }
    ),
    Purpose.DELIVERY_MANIFEST: frozenset(
        {
            "manifest_schema_version",
            "tenant_id",
            "environment",
            "channel",
            "sequence",
            "previous_manifest_digest",
            "created_at",
            "items",
            "key_id",
        }
    ),
}
"""The EXACT field sets of the Decision Authority models (``extra="forbid"``): a document with
any other field set would be signed but never parse, so it is refused."""

TIMESTAMPS: Final[Mapping[Purpose, tuple[str, ...]]] = {
    Purpose.REVOCATION: ("effective_from", "revoked_at"),
    Purpose.CHECKPOINT: ("issued_at", "valid_until"),
    Purpose.DELIVERY_MANIFEST: ("created_at",),
}

ALLOWED_ALGORITHMS: Final[Mapping[Purpose, frozenset[SignatureAlgorithm]]] = {
    Purpose.OPERATOR_ASSERTION: frozenset({SignatureAlgorithm.ED25519}),
    Purpose.TRUST_DOCUMENT: frozenset({SignatureAlgorithm.ECDSA_P256_SHA256}),
    **{p: frozenset({SignatureAlgorithm.ECDSA_P256_SHA256}) for p in APPROVAL_PURPOSES},
}
"""K1-D1 (approved 2026-11-11): Ed25519 for operator assertions only; ECDSA P-256 (SHA-256,
KMS DIGEST mode, DER signatures) for customer approval items and trust documents."""

TRUST_ENVELOPE_FORMAT: Final = "panasa.operator-assertion-trust.signed.v1"
TRUST_SIGNED_DOMAIN: Final = b"panasa.operator-assertion-trust.signed.v1\n"
TRUST_INNER_FORMAT: Final = "panasa.operator-assertion-trust.v2"
"""Pinned against ``decision-authority/trust_signed.py`` by tests in both packages."""

MAX_RAW_MESSAGE_BYTES: Final = 4096  # KMS limit for MessageType=RAW
CHECKPOINT_DEFAULT_WINDOW: Final = timedelta(hours=1)  # the Decision Authority's DEFAULT_MAX_AGE
CHECKPOINT_MAX_WINDOW: Final = timedelta(hours=24)  # the Decision Authority's MAX_MAX_AGE
ISSUE_SKEW: Final = timedelta(minutes=5)  # runtime-core CLOCK_SKEW
ALLOWED_ORIGINS: Final = frozenset({"AWS_KMS", "AWS_CLOUDHSM"})
KEY_ARN: Final = re.compile(
    r"^arn:(aws|aws-cn|aws-us-gov):kms:([a-z]{2}(?:-[a-z]+)+-\d):(\d{12}):key/([0-9a-f-]{36})$"
)
"""A full single-region key ARN. Aliases and multi-region keys (``mrk-``) do not match."""


@dataclass(frozen=True, slots=True)
class KmsProfile:
    key_spec: str
    signing_algorithm: str
    message_type: Literal["RAW", "DIGEST"]


KMS_PROFILES: Final[Mapping[SignatureAlgorithm, KmsProfile]] = {
    SignatureAlgorithm.ECDSA_P256_SHA256: KmsProfile("ECC_NIST_P256", "ECDSA_SHA_256", "DIGEST"),
    SignatureAlgorithm.ED25519: KmsProfile("ECC_NIST_EDWARDS25519", "ED25519_SHA_512", "RAW"),
}


class SigningRefusedError(Exception):
    """Signing refused or failed. A reason code only."""

    def __init__(self, reason: str) -> None:
        super().__init__(f"signing refused: {reason}")
        self.reason = reason


@dataclass(frozen=True, slots=True)
class KeyBinding:
    key_id: str
    """The Panasa key id: the selector items carry (``key_id``/``kid``)."""
    key_arn: str
    purpose: Purpose
    tenant_id: str
    environment: RuntimeEnvironment
    algorithm: SignatureAlgorithm
    state: Literal["current", "retired"] = "current"

    @property
    def scope(self) -> tuple[Purpose, str, RuntimeEnvironment]:
        return (self.purpose, self.tenant_id, self.environment)


# --- audit -----------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class SigningEvent:
    at: str
    principal_id: str
    purpose: str
    tenant_id: str
    environment: str
    key_id: str
    key_arn: str
    payload_sha256: str
    sequence: int | None
    """Ids, digests and the sequence only: never content, keys or signatures."""


class SigningAudit(Protocol):
    def write(self, event: SigningEvent) -> None:
        """Durably record the event; raise if it cannot be recorded."""
        ...


class FileSigningAudit:
    """Local evidence: an append-only JSONL file, each line hash-chained to the previous one
    (tampering with or deleting a line breaks ``verify_chain``), fsync'd per event."""

    def __init__(self, path: Path) -> None:
        self._path = path
        self._lock = threading.Lock()

    def _last_hash(self) -> str:
        if not self._path.is_file():
            return "0" * 64
        last = ""
        with self._path.open("r", encoding="utf-8") as handle:
            for line in handle:
                if line.strip():
                    last = line
        return str(json.loads(last)["hash"]) if last else "0" * 64

    def write(self, event: SigningEvent) -> None:
        with self._lock:
            previous = self._last_hash()
            body = json.dumps(asdict(event), sort_keys=True, separators=(",", ":"))
            digest = hashlib.sha256(f"{previous}\n{body}".encode()).hexdigest()
            line = json.dumps({"event": asdict(event), "prev": previous, "hash": digest})
            with self._path.open("a", encoding="utf-8") as handle:
                handle.write(line + "\n")
                handle.flush()
                os.fsync(handle.fileno())


def verify_chain(path: Path) -> int:
    """The number of events, or ``ValueError("audit_chain_broken")``."""
    previous, count = "0" * 64, 0
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        entry = json.loads(line)
        body = json.dumps(entry["event"], sort_keys=True, separators=(",", ":"))
        expected = hashlib.sha256(f"{previous}\n{body}".encode()).hexdigest()
        if entry["prev"] != previous or entry["hash"] != expected:
            raise ValueError("audit_chain_broken")
        previous, count = entry["hash"], count + 1
    return count


# --- sequence ledger (replay and rollback protection) -----------------------------------


class SequenceLedger(Protocol):
    def last(self, scope: str) -> tuple[int, str] | None: ...

    def record(self, scope: str, sequence: int, digest: str) -> None:
        """Durably record; raise if it cannot be recorded."""
        ...


class FileSequenceLedger:
    """Durable JSON map ``scope -> [sequence, payload digest]``: written to a temporary file,
    fsync'd, then renamed over the old one. One writer per ledger file (the customer's
    approval system is the single issuer of its checkpoints and manifests)."""

    def __init__(self, path: Path) -> None:
        self._path = path

    def _read(self) -> dict[str, list[Any]]:
        if not self._path.is_file():
            return {}
        data: dict[str, list[Any]] = json.loads(self._path.read_text(encoding="utf-8"))
        return data

    def last(self, scope: str) -> tuple[int, str] | None:
        entry = self._read().get(scope)
        return (int(entry[0]), str(entry[1])) if entry else None

    def record(self, scope: str, sequence: int, digest: str) -> None:
        data = self._read()
        data[scope] = [sequence, digest]
        temporary = self._path.with_suffix(".tmp")
        with temporary.open("wb") as handle:
            handle.write(json.dumps(data, sort_keys=True).encode("utf-8"))
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, self._path)


# --- helpers ---------------------------------------------------------------------------


def canonical_document_payload(purpose: Purpose, document: Mapping[str, Any]) -> bytes:
    """The exact signed bytes of a Decision Authority item: its domain label, then UTF-8 JSON
    with sorted keys and no whitespace (identical to the DA's ``canonical_*_payload``)."""
    return DOMAINS[purpose] + json.dumps(
        dict(document), sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


_TIMESTAMP: Final = TypeAdapter(AwareDatetime)


def _canonical_timestamps(purpose: Purpose, document: Mapping[str, Any]) -> None:
    """Every timestamp must already be in the verifiers' JSON form (pydantic ``mode="json"``:
    ``...Z`` for UTC). The verifier re-serialises the parsed model, so ``+00:00`` would be
    signed over bytes it never reconstructs: the signature could never verify. Refused rather
    than rewritten, so the stored item and the signed bytes cannot differ."""
    for name in TIMESTAMPS[purpose]:
        value = document.get(name)
        try:
            canonical = _TIMESTAMP.dump_python(_TIMESTAMP.validate_python(value), mode="json")
        except ValidationError:
            raise SigningRefusedError(f"invalid_{name}") from None
        if canonical != value:
            raise SigningRefusedError("document_not_canonical")


def _aware(value: Any, code: str) -> datetime:
    if not isinstance(value, str):
        raise SigningRefusedError(code)
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        raise SigningRefusedError(code) from None
    if parsed.tzinfo is None:
        raise SigningRefusedError(code)
    return parsed


def _positive_int(value: Any, code: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise SigningRefusedError(code)
    return value


def _verify(key: Any, algorithm: SignatureAlgorithm, payload: bytes, signature: bytes) -> bool:
    try:
        if algorithm is SignatureAlgorithm.ED25519:
            if len(signature) != 64:
                return False
            key.verify(signature, payload)
        else:
            if not signature or signature[0] != 0x30:  # DER only, as the verifiers require
                return False
            key.verify(signature, payload, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        return False
    return True


def _expected_type(algorithm: SignatureAlgorithm, key: Any) -> bool:
    if algorithm is SignatureAlgorithm.ED25519:
        return isinstance(key, ed25519.Ed25519PublicKey)
    return isinstance(key, ec.EllipticCurvePublicKey) and isinstance(key.curve, ec.SECP256R1)


def _raw(key: Any) -> bytes:
    return bytes(key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo))


# --- the signer ------------------------------------------------------------------------


class KmsBoundSigner:
    """Synchronous (the SDK is blocking); ``asign_*`` run off the event loop."""

    def __init__(
        self,
        kms_client: Any,
        bindings: Iterable[KeyBinding],
        *,
        account_id: str,
        region: str,
        audit: SigningAudit,
        ledger: SequenceLedger,
        principal_id: str,
        expected_public_keys: Mapping[str, str] | None = None,
        checkpoint_max_window: timedelta = CHECKPOINT_DEFAULT_WINDOW,
        clock: Callable[[], datetime] = utc_now,
    ) -> None:
        """``checkpoint_max_window`` MUST equal the Decision Authority's
        ``PANASA_DA_REVOCATION_MAX_AGE_SECONDS``: the DA ignores a checkpoint whose validity
        window exceeds it (finding K1-F3), so a longer window would sign a checkpoint that
        reads as ``no_checkpoint``."""
        if not timedelta(minutes=1) <= checkpoint_max_window <= CHECKPOINT_MAX_WINDOW:
            raise SigningRefusedError("checkpoint_max_window_out_of_range")
        self._checkpoint_window = checkpoint_max_window
        self._kms = kms_client
        self._audit = audit
        self._ledger = ledger
        self._principal = principal_id
        self._clock = clock
        self._lock = threading.Lock()
        self._nonces: dict[str, int] = {}
        self._bindings: dict[str, KeyBinding] = {}
        currents: set[tuple[Purpose, str, RuntimeEnvironment]] = set()
        for binding in bindings:
            if binding.key_id in self._bindings:
                raise SigningRefusedError("duplicate_key_id")
            match = KEY_ARN.fullmatch(binding.key_arn)
            if match is None:
                raise SigningRefusedError("key_arn_not_a_single_region_key_arn")
            if match.group(3) != account_id:
                raise SigningRefusedError("key_in_another_account")
            if match.group(2) != region:
                raise SigningRefusedError("key_in_another_region")
            if binding.algorithm not in ALLOWED_ALGORITHMS[binding.purpose]:
                raise SigningRefusedError("algorithm_not_allowed_for_purpose")
            if binding.state == "current":
                if binding.scope in currents:
                    raise SigningRefusedError("two_current_keys_for_one_scope")
                currents.add(binding.scope)
            self._bindings[binding.key_id] = binding
        if not self._bindings:
            raise SigningRefusedError("no_signing_keys")
        self._public = {
            b.key_id: self._pin(b, (expected_public_keys or {}).get(b.key_id))
            for b in self._bindings.values()
        }

    # --- start-up ----------------------------------------------------------------------

    def _pin(self, binding: KeyBinding, expected_pem: str | None) -> Any:
        profile = KMS_PROFILES[binding.algorithm]
        try:
            meta = self._kms.describe_key(KeyId=binding.key_arn)["KeyMetadata"]
            public = self._kms.get_public_key(KeyId=binding.key_arn)
        except Exception as exc:
            raise SigningRefusedError(_sdk.error_code(exc) or "kms_unreachable") from None
        spec = meta.get("KeySpec", meta.get("CustomerMasterKeySpec"))
        # GetPublicKey documents the key ARN; emulators return the bare key id. Either must
        # name THIS key (PV-K1 records what the target account returns).
        named = public.get("KeyId")
        if meta.get("Arn") != binding.key_arn or named not in (
            binding.key_arn,
            binding.key_arn.rsplit("/", 1)[1],
        ):
            raise SigningRefusedError("kms_key_mismatch")
        if meta.get("KeyState") != "Enabled":
            raise SigningRefusedError("key_not_enabled")
        if meta.get("MultiRegion"):
            raise SigningRefusedError("multi_region_key_not_allowed")
        if meta.get("Origin") not in ALLOWED_ORIGINS:
            raise SigningRefusedError("key_origin_not_allowed")
        if meta.get("KeyUsage") != "SIGN_VERIFY" or spec != profile.key_spec:
            raise SigningRefusedError("key_spec_mismatch")
        if profile.signing_algorithm not in (public.get("SigningAlgorithms") or []):
            raise SigningRefusedError("key_spec_mismatch")
        try:
            key = load_der_public_key(bytes(public["PublicKey"]))
        except (ValueError, TypeError, KeyError):
            raise SigningRefusedError("invalid_public_key") from None
        if not _expected_type(binding.algorithm, key):
            raise SigningRefusedError("key_spec_mismatch")
        if expected_pem is not None:
            try:
                expected = load_pem_public_key(expected_pem.encode("ascii"))
            except (ValueError, TypeError, UnicodeEncodeError):
                raise SigningRefusedError("invalid_expected_public_key") from None
            if _raw(expected) != _raw(key):
                raise SigningRefusedError("public_key_differs_from_trust_anchor")
        return key

    # --- public keys (for trust anchors and the operator trust document) ---------------

    def public_key_pem(self, key_id: str) -> str:
        key = self._public[key_id]
        return str(key.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo).decode())

    def bindings(self) -> list[KeyBinding]:
        return list(self._bindings.values())

    def current(
        self, purpose: Purpose, tenant_id: str, environment: RuntimeEnvironment
    ) -> KeyBinding:
        for binding in self._bindings.values():
            if binding.scope == (purpose, tenant_id, environment) and binding.state == "current":
                return binding
        raise SigningRefusedError("no_current_key")

    def anchor_document(
        self,
        tenant_id: str,
        environment: RuntimeEnvironment,
        *,
        revoked_key_ids: Iterable[str] = (),
    ) -> dict[str, Any]:
        """Decision Authority / runtime activation trust anchors for one tenant and environment:
        every configured approval key (current and retired), public keys only."""
        revoked = sorted(set(revoked_key_ids))
        anchors = [
            {
                "key_id": b.key_id,
                "algorithm": b.algorithm.value,
                "public_key_pem": self.public_key_pem(b.key_id),
            }
            for b in sorted(self._bindings.values(), key=lambda b: b.key_id)
            if b.purpose in APPROVAL_PURPOSES
            and b.tenant_id == tenant_id
            and b.environment is environment
            and b.key_id not in revoked
        ]
        return {"anchors": anchors, "revoked_key_ids": revoked}

    # --- the one signing path ----------------------------------------------------------

    def _binding_for(self, key_id: Any, purpose: Purpose) -> KeyBinding:
        binding = self._bindings.get(key_id) if isinstance(key_id, str) else None
        if binding is None:
            raise SigningRefusedError("unknown_key_id")
        if binding.purpose is not purpose:
            raise SigningRefusedError("key_purpose_mismatch")
        if binding.state != "current":
            raise SigningRefusedError("key_retired")
        return binding

    def _sign(
        self,
        binding: KeyBinding,
        payload: bytes,
        *,
        sequence_scope: str | None = None,
        sequence: int | None = None,
    ) -> bytes:
        profile = KMS_PROFILES[binding.algorithm]
        if profile.message_type == "RAW" and len(payload) > MAX_RAW_MESSAGE_BYTES:
            raise SigningRefusedError("payload_exceeds_kms_raw_limit")
        digest = hashlib.sha256(payload).hexdigest()
        if sequence_scope is not None and sequence is not None:
            try:
                last = self._ledger.last(sequence_scope)
            except Exception:
                raise SigningRefusedError("ledger_unavailable") from None
            if last is not None:
                if sequence < last[0]:
                    raise SigningRefusedError("sequence_rollback")
                if sequence == last[0] and digest != last[1]:
                    raise SigningRefusedError("sequence_conflict")
            if last is None or sequence > last[0]:
                try:  # BEFORE KMS: a crash after signing can never leave it unrecorded
                    self._ledger.record(sequence_scope, sequence, digest)
                except Exception:
                    raise SigningRefusedError("ledger_unavailable") from None
        message = hashlib.sha256(payload).digest() if profile.message_type == "DIGEST" else payload
        try:
            response = self._kms.sign(
                KeyId=binding.key_arn,
                Message=message,
                MessageType=profile.message_type,
                SigningAlgorithm=profile.signing_algorithm,
            )
        except Exception as exc:
            raise SigningRefusedError(_sdk.error_code(exc) or "kms_unreachable") from None
        if response.get("KeyId") != binding.key_arn:
            raise SigningRefusedError("kms_key_mismatch")
        if response.get("SigningAlgorithm", profile.signing_algorithm) != profile.signing_algorithm:
            raise SigningRefusedError("kms_algorithm_mismatch")
        signature = response.get("Signature")
        if not isinstance(signature, bytes | bytearray) or not signature:
            raise SigningRefusedError("invalid_kms_response")
        signature = bytes(signature)
        if not _verify(self._public[binding.key_id], binding.algorithm, payload, signature):
            raise SigningRefusedError("kms_signature_invalid")
        try:
            self._audit.write(
                SigningEvent(
                    at=self._clock().isoformat(),
                    principal_id=self._principal,
                    purpose=binding.purpose.value,
                    tenant_id=binding.tenant_id,
                    environment=binding.environment.value,
                    key_id=binding.key_id,
                    key_arn=binding.key_arn,
                    payload_sha256=digest,
                    sequence=sequence,
                )
            )
        except Exception:
            raise SigningRefusedError("audit_unavailable") from None
        return signature

    # --- approval items ----------------------------------------------------------------

    def sign_activation(self, record: ActivationRecord) -> SignedActivationRecord:
        with self._lock:
            binding = self._binding_for(record.key_id, Purpose.ACTIVATION)
            if record.tenant_id != binding.tenant_id:
                raise SigningRefusedError("tenant_mismatch")
            if record.environment is not binding.environment:
                raise SigningRefusedError("environment_mismatch")
            signature = self._sign(binding, canonical_activation_payload(record))
        return SignedActivationRecord(
            record=record,
            algorithm=binding.algorithm,
            signature_b64=base64.b64encode(signature).decode("ascii"),
        )

    def sign_document(
        self, purpose: Purpose, document: Mapping[str, Any]
    ) -> tuple[SignatureAlgorithm, str]:
        """Sign a revocation, checkpoint or delivery manifest given as its JSON form
        (``model.model_dump(mode="json")``). Returns ``(algorithm, signature_b64)``."""
        if purpose not in DOMAINS:
            raise SigningRefusedError("purpose_not_a_document")
        if set(document) != FIELDS[purpose]:
            raise SigningRefusedError("document_fields_mismatch")
        _canonical_timestamps(purpose, document)
        with self._lock:
            binding = self._binding_for(document.get("key_id"), purpose)
            if document.get("tenant_id") != binding.tenant_id:
                raise SigningRefusedError("tenant_mismatch")
            if document.get("environment") != binding.environment.value:
                raise SigningRefusedError("environment_mismatch")
            scope, sequence = self._document_rules(purpose, binding, document)
            try:
                payload = canonical_document_payload(purpose, document)
            except (TypeError, ValueError):
                raise SigningRefusedError("document_not_canonical_json") from None
            signature = self._sign(binding, payload, sequence_scope=scope, sequence=sequence)
        return binding.algorithm, base64.b64encode(signature).decode("ascii")

    def _document_rules(
        self, purpose: Purpose, binding: KeyBinding, document: Mapping[str, Any]
    ) -> tuple[str | None, int | None]:
        now = self._clock()
        base = f"{purpose.value}|{binding.tenant_id}|{binding.environment.value}"
        if purpose is Purpose.REVOCATION:
            if document.get("revocation_schema_version") != "1":
                raise SigningRefusedError("unsupported_schema_version")
            _aware(document.get("effective_from"), "invalid_effective_from")
            return None, None  # irreversible and idempotent: a replay changes nothing
        if purpose is Purpose.CHECKPOINT:
            if document.get("checkpoint_schema_version") != "1":
                raise SigningRefusedError("unsupported_schema_version")
            sequence = _positive_int(document.get("sequence"), "invalid_sequence")
            issued = _aware(document.get("issued_at"), "invalid_issued_at")
            until = _aware(document.get("valid_until"), "invalid_valid_until")
            if not timedelta(0) < until - issued <= self._checkpoint_window:
                raise SigningRefusedError("checkpoint_window_invalid")
            if abs(issued - now) > ISSUE_SKEW:
                raise SigningRefusedError("checkpoint_not_issued_now")
            digests = document.get("revocation_digests")
            if not isinstance(digests, list) or digests != sorted(set(digests)):
                raise SigningRefusedError("revocation_digests_not_sorted_unique")
            return base, sequence
        if document.get("manifest_schema_version") != "1":
            raise SigningRefusedError("unsupported_schema_version")
        sequence = _positive_int(document.get("sequence"), "invalid_sequence")
        created = _aware(document.get("created_at"), "invalid_created_at")
        if abs(created - now) > ISSUE_SKEW:
            raise SigningRefusedError("manifest_not_created_now")
        channel = document.get("channel")
        if not isinstance(channel, str) or not channel:
            raise SigningRefusedError("invalid_channel")
        return f"{base}|{channel}", sequence

    # --- trust documents (K2-D1) --------------------------------------------------------

    def sign_trust_document(
        self,
        trust_document: Mapping[str, Any],
        *,
        key_id: str,
        tenant_id: str,
        environment: RuntimeEnvironment,
    ) -> str:
        """The signed envelope (JSON text) for one operator-assertion trust document v2 of one
        tenant and environment. Its ``version`` goes through the sequence ledger: never
        lower, never the same version with other content."""
        document = dict(trust_document)
        if document.get("format") != TRUST_INNER_FORMAT or set(document) != {
            "format",
            "issuer",
            "version",
            "not_after",
            "keys",
        }:
            raise SigningRefusedError("trust_document_invalid")
        version = _positive_int(document.get("version"), "invalid_version")
        if _aware(document.get("not_after"), "invalid_not_after") <= self._clock():
            raise SigningRefusedError("trust_document_expired")
        keys = document.get("keys")
        if (
            not isinstance(keys, dict)
            or not keys
            or any(
                not isinstance(k, dict) or k.get("alg") != "EdDSA" or "PRIVATE KEY" in str(k)
                for k in keys.values()
            )
        ):
            raise SigningRefusedError("trust_document_keys_invalid")
        payload = TRUST_SIGNED_DOMAIN + json.dumps(
            {"environment": environment.value, "tenant_id": tenant_id, "trust": document},
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8")
        with self._lock:
            binding = self._binding_for(key_id, Purpose.TRUST_DOCUMENT)
            if binding.tenant_id != tenant_id:
                raise SigningRefusedError("tenant_mismatch")
            if binding.environment is not environment:
                raise SigningRefusedError("environment_mismatch")
            scope = f"{Purpose.TRUST_DOCUMENT.value}|{tenant_id}|{environment.value}"
            signature = self._sign(binding, payload, sequence_scope=scope, sequence=version)
        return json.dumps(
            {
                "format": TRUST_ENVELOPE_FORMAT,
                "key_id": key_id,
                "algorithm": SignatureAlgorithm.ECDSA_P256_SHA256.value,
                "payload_b64": base64.b64encode(payload).decode("ascii"),
                "signature_b64": base64.b64encode(signature).decode("ascii"),
            },
            sort_keys=True,
            separators=(",", ":"),
        )

    def trust_root_document(self, tenant_id: str, environment: RuntimeEnvironment) -> str:
        """The BOOTSTRAP verification file (``panasa.trust-root.v1``) for one tenant and
        environment: every configured trust-document key's public key. Distributed to the
        workloads out of band (read-only mount), never through SSM."""
        keys = [
            {
                "key_id": b.key_id,
                "algorithm": b.algorithm.value,
                "public_key_pem": self.public_key_pem(b.key_id),
            }
            for b in sorted(self._bindings.values(), key=lambda b: b.key_id)
            if b.scope == (Purpose.TRUST_DOCUMENT, tenant_id, environment)
        ]
        if not keys:
            raise SigningRefusedError("no_trust_document_keys")
        return json.dumps(
            {
                "format": "panasa.trust-root.v1",
                "tenant_id": tenant_id,
                "environment": environment.value,
                "keys": keys,
            },
            sort_keys=True,
            separators=(",", ":"),
        )

    async def asign_activation(self, record: ActivationRecord) -> SignedActivationRecord:
        return await _sdk.call(self.sign_activation, record)

    async def asign_document(
        self, purpose: Purpose, document: Mapping[str, Any]
    ) -> tuple[SignatureAlgorithm, str]:
        return await _sdk.call(self.sign_document, purpose, document)

    # --- operator assertions (pa1) -----------------------------------------------------

    def sign_operator_assertion(
        self,
        signing_input: bytes,
        *,
        issuer: str,
        tenant_id: str,
        environment: RuntimeEnvironment,
        now: float,
    ) -> tuple[str, bytes]:
        """``(kid, signature)``. The claims are parsed from the signing input itself."""
        try:
            text = signing_input.decode("ascii")
        except UnicodeDecodeError:
            raise SigningRefusedError("assertion_invalid") from None
        if not text.startswith(PREFIX) or len(text) > MAX_TOKEN_CHARS:
            raise SigningRefusedError("assertion_invalid")
        payload = text[len(PREFIX) :]
        try:
            raw = base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4))
            claims = OperatorAssertionClaims.model_validate(json.loads(raw))
        except (binascii.Error, ValueError, ValidationError):
            raise SigningRefusedError("assertion_invalid") from None
        if encode_payload(claims) != payload:
            raise SigningRefusedError("assertion_not_canonical")
        with self._lock:
            binding = self._binding_for(claims.kid, Purpose.OPERATOR_ASSERTION)
            if binding.tenant_id != tenant_id or claims.t != tenant_id:
                raise SigningRefusedError("tenant_mismatch")
            if binding.environment is not environment:
                raise SigningRefusedError("environment_mismatch")
            if claims.iss != issuer:
                raise SigningRefusedError("issuer_mismatch")
            if claims.aud != audience(claims.t, claims.a):
                raise SigningRefusedError("audience_mismatch")
            if not 0 < claims.exp - claims.iat <= MAX_LIFETIME_SECONDS:
                raise SigningRefusedError("lifetime_invalid")
            if abs(claims.iat - now) > CLOCK_SKEW_SECONDS:
                raise SigningRefusedError("not_issued_now")
            horizon = now - MAX_LIFETIME_SECONDS - CLOCK_SKEW_SECONDS
            self._nonces = {n: exp for n, exp in self._nonces.items() if exp >= horizon}
            if claims.n in self._nonces:
                raise SigningRefusedError("nonce_reused")
            signature = self._sign(binding, signing_input)
            self._nonces[claims.n] = claims.exp
        return binding.key_id, signature


class KmsOperatorAssertionSigner:
    """The Factory's ``Signer`` protocol (``panasa_factory_api.operator_assertion``) over KMS,
    for ONE tenant and environment. Replaces ``FileKeyRing`` in production (not wired)."""

    def __init__(
        self,
        signer: KmsBoundSigner,
        *,
        issuer: str,
        tenant_id: str,
        environment: RuntimeEnvironment,
        clock: Callable[[], float] = time.time,
    ) -> None:
        self._signer = signer
        self._issuer = issuer
        self._tenant = tenant_id
        self._environment = environment
        self._clock = clock
        signer.current(Purpose.OPERATOR_ASSERTION, tenant_id, environment)  # fail at start-up

    @property
    def issuer(self) -> str:
        return self._issuer

    @property
    def current_kid(self) -> str:
        return self._signer.current(
            Purpose.OPERATOR_ASSERTION, self._tenant, self._environment
        ).key_id

    def sign(self, message: bytes) -> tuple[str, bytes]:
        return self._signer.sign_operator_assertion(
            message,
            issuer=self._issuer,
            tenant_id=self._tenant,
            environment=self._environment,
            now=self._clock(),
        )

    def trust_document(self) -> dict[str, Any]:
        keys = {
            b.key_id: self._signer.public_key_pem(b.key_id)
            for b in self._signer.bindings()
            if b.scope == (Purpose.OPERATOR_ASSERTION, self._tenant, self._environment)
        }
        return {"issuer": self._issuer, "keys": keys}


__all__ = [
    "ALLOWED_ALGORITHMS",
    "APPROVAL_PURPOSES",
    "DOMAINS",
    "FIELDS",
    "KMS_PROFILES",
    "TRUST_ENVELOPE_FORMAT",
    "TRUST_SIGNED_DOMAIN",
    "FileSequenceLedger",
    "FileSigningAudit",
    "KeyBinding",
    "KmsBoundSigner",
    "KmsOperatorAssertionSigner",
    "Purpose",
    "SequenceLedger",
    "SigningAudit",
    "SigningEvent",
    "SigningRefusedError",
    "canonical_document_payload",
    "verify_chain",
]
