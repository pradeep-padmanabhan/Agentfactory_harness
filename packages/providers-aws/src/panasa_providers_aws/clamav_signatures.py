"""D16-E G4 / F-C2-1: a private ClamAV signature mirror for VPCs without egress. PREPARED, NOT
WIRED: nothing composes it, no bucket, role, schedule or task exists, and it has been exercised
only against in-process emulation (moto) and a local rehearsal. It never contacts AWS by itself:
the caller supplies the SDK clients (built with ``_sdk``).

Two roles, never the same principal:

* ACQUISITION (``SignatureAcquisition``) - a separate scheduled job, the ONLY component in the
  scanning path with egress (to the ClamAV upstream, through the egress allowlist/proxy). It
  fetches full ``main``/``daily``/``bytecode`` CVDs plus their detached ``.cvd.sign`` files,
  verifies them offline (CVD header parse, body MD5, ``sigtool --info`` and ``sigtool --verify``
  in the pinned ClamAV image), refuses stale sets and any version older than the last published
  manifest (rollback protection), and publishes write-once (``If-None-Match: *``) into a private
  versioned bucket: content-addressed objects plus one signed manifest per sequence number.
  ``rollback`` is the only way to republish an older set: an explicit operator command that
  requires an approval reference and writes an audited ``rollback: true`` manifest.
* INSTALL (``SignatureInstaller``) - runs in the scanner task (an init step before clamd starts
  and a periodic refresh) with a READ-ONLY role through the S3 VPC endpoint and no egress. It
  verifies the manifest signature against a pinned public key, every object's size and SHA-256,
  the CVD headers against the manifest, the CVD signatures again locally, and freshness, then
  installs atomically (staged, hard-link backup, ``os.replace``). Any failure keeps the previous
  set; the scanner's own freshness check then refuses uploads once that set is stale.

Freshness is the EXISTING policy: the newest ``daily`` build may be at most 14 days old
(``MAX_SIGNATURE_AGE``, the ceiling ``panasa_factory_api.knowledge`` enforces for clamd). A lower
limit may be configured; a higher one is refused.

Every run returns a sanitised ``RunReport`` (reason codes, versions, digests, timestamps; no
credentials, no account identifiers) for audit evidence, and failures go to an ``AlertSink``
(``SnsAlertSink`` publishes that same sanitised report). The calls are synchronous: both roles are
batch jobs, not request handlers on an event loop.
"""

import base64
import hashlib
import json
import os
import re
import shutil
import subprocess
import tempfile
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Final, Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec

from panasa_providers_aws import _sdk

DATABASES: Final = ("main", "daily", "bytecode")
FRESHNESS_DATABASE: Final = "daily"
MAX_SIGNATURE_AGE: Final = timedelta(days=14)  # the existing policy ceiling; never raised here
MAX_FUTURE_SKEW: Final = timedelta(hours=24)
MAX_HEADER_SKEW: Final = timedelta(hours=24)
MAX_CVD_BYTES: Final = 512 * 1024 * 1024
MAX_SIGN_BYTES: Final = 64 * 1024
MAX_MANIFEST_BYTES: Final = 256 * 1024
MAX_LIST_PAGES: Final = 10_000
CVD_HEADER_BYTES: Final = 512
CHUNK: Final = 1024 * 1024

MANIFEST_SCHEMA: Final = "panasa.clamav-signatures.manifest/v1"
SIGNATURE_ALGORITHM: Final = "ECDSA_P256_SHA256"
KMS_SIGNING_ALGORITHM: Final = "ECDSA_SHA_256"
STATEMENT_PREFIX: Final = b"panasa-clamav-signature-manifest/v1\n"
DEFAULT_PREFIX: Final = "clamav-signatures/"
STATE_FILE: Final = ".panasa-signature-state.json"
STAGING_PREFIX: Final = ".panasa-staging-"
BACKUP_PREFIX: Final = ".panasa-previous-"

_PREFIX = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}/$")
_DIGEST = re.compile(r"^[0-9a-f]{64}$")
_MD5 = re.compile(r"^[0-9a-f]{32}$")
_KEY_ID = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
_REF = re.compile(r"^[A-Za-z0-9_.:@/-]{1,128}$")
_HOST = re.compile(r"^[a-z0-9.-]{1,253}$")

# --- reason codes -------------------------------------------------------------------------
FETCH_FAILED: Final = "fetch_failed"
FETCH_URL_REFUSED: Final = "fetch_url_refused"
FILE_MISSING: Final = "file_missing"
FILE_TOO_LARGE: Final = "file_too_large"
HEADER_INVALID: Final = "cvd_header_invalid"
HEADER_INCONSISTENT: Final = "cvd_header_inconsistent"
MD5_MISMATCH: Final = "cvd_md5_mismatch"
CVD_SIGNATURE_INVALID: Final = "cvd_signature_invalid"
DETACHED_SIGNATURE_MISSING: Final = "detached_signature_missing"
SIGNATURES_STALE: Final = "signatures_stale"
BUILD_TIME_IN_FUTURE: Final = "build_time_in_future"
VERSION_REGRESSION: Final = "version_regression"
MANIFEST_MISSING: Final = "manifest_missing"
MANIFEST_INVALID: Final = "manifest_invalid"
MANIFEST_SIGNATURE_INVALID: Final = "manifest_signature_invalid"
MANIFEST_SEQUENCE_CONFLICT: Final = "manifest_sequence_conflict"
MANIFEST_SEQUENCE_REGRESSION: Final = "manifest_sequence_regression"
MANIFEST_MISMATCH: Final = "cvd_does_not_match_manifest"
OBJECT_MISSING: Final = "object_missing"
OBJECT_CONFLICT: Final = "object_conflict"
SHA256_MISMATCH: Final = "sha256_mismatch"
SIZE_MISMATCH: Final = "size_mismatch"
STORE_UNAVAILABLE: Final = "store_unavailable"
SIGNING_FAILED: Final = "manifest_signing_failed"
INSTALL_FAILED: Final = "install_failed"
ROLLBACK_APPROVAL_MISSING: Final = "rollback_approval_missing"
ROLLBACK_TARGET_MISSING: Final = "rollback_target_missing"

_PRECONDITION_CODES: Final = frozenset({"PreconditionFailed", "ConditionalRequestConflict"})
_MISSING_CODES: Final = frozenset({"NoSuchKey", "404", "NotFound"})


class SignatureMirrorError(Exception):
    """A reason code (never a path, URL, bucket, key value or credential)."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _utc(value: datetime) -> datetime:
    if value.tzinfo is None:
        raise ValueError("naive datetime")
    return value.astimezone(UTC)


def _iso(value: datetime) -> str:
    return _utc(value).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_iso(value: Any) -> datetime:
    if not isinstance(value, str):
        raise SignatureMirrorError(MANIFEST_INVALID)
    try:
        return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    except ValueError as exc:
        raise SignatureMirrorError(MANIFEST_INVALID) from exc


def validated_max_age(max_age: timedelta) -> timedelta:
    """The freshness limit: positive and never above the existing 14-day policy."""
    if not timedelta(0) < max_age <= MAX_SIGNATURE_AGE:
        raise ValueError("max_signature_age must be > 0 and <= 14 days")
    return max_age


# --- CVD headers ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CvdHeader:
    """The 512-byte CVD header: ``ClamAV-VDB:<time>:<version>:<sigs>:<flevel>:<md5>:<dsig>:
    <builder>:<unix build time>`` (the text time uses ``HH-MM``, so ``:`` splits cleanly)."""

    name: str
    version: int
    build_time: datetime
    signatures: int
    functionality_level: int
    md5: str
    builder: str


def parse_cvd_header(raw: bytes, name: str) -> CvdHeader:
    if len(raw) < CVD_HEADER_BYTES:
        raise SignatureMirrorError(HEADER_INVALID)
    try:
        text = raw[:CVD_HEADER_BYTES].decode("ascii").rstrip(" \x00")
    except UnicodeDecodeError as exc:
        raise SignatureMirrorError(HEADER_INVALID) from exc
    fields = text.split(":")
    if len(fields) != 9 or fields[0] != "ClamAV-VDB":
        raise SignatureMirrorError(HEADER_INVALID)
    try:
        text_time = datetime.strptime(fields[1], "%d %b %Y %H-%M %z").astimezone(UTC)
        version, signatures, level = int(fields[2]), int(fields[3]), int(fields[4])
        build_time = datetime.fromtimestamp(int(fields[8]), UTC)
    except (ValueError, OverflowError, OSError) as exc:
        raise SignatureMirrorError(HEADER_INVALID) from exc
    md5 = fields[5].lower()
    if version <= 0 or signatures < 0 or level <= 0 or not _MD5.fullmatch(md5) or not fields[6]:
        raise SignatureMirrorError(HEADER_INVALID)
    if abs(build_time - text_time) > MAX_HEADER_SKEW:
        raise SignatureMirrorError(HEADER_INCONSISTENT)
    return CvdHeader(name, version, build_time, signatures, level, md5, fields[7])


@dataclass(frozen=True)
class CheckedFile:
    sha256: str
    size: int


@dataclass(frozen=True)
class CheckedCvd:
    header: CvdHeader
    cvd: CheckedFile
    sign_file: str
    sign: CheckedFile


def _digest_file(path: Path, limit: int) -> tuple[CheckedFile, bytes, str]:
    """``(sha256/size, first 512 bytes, md5 of everything after the header)``, streamed."""
    sha, md5 = hashlib.sha256(), hashlib.md5(usedforsecurity=False)
    size, head = 0, b""
    try:
        with path.open("rb") as handle:
            while chunk := handle.read(CHUNK):
                size += len(chunk)
                if size > limit:
                    raise SignatureMirrorError(FILE_TOO_LARGE)
                sha.update(chunk)
                if len(head) < CVD_HEADER_BYTES:
                    need = CVD_HEADER_BYTES - len(head)
                    head, chunk = head + chunk[:need], chunk[need:]
                md5.update(chunk)
    except FileNotFoundError as exc:
        raise SignatureMirrorError(FILE_MISSING) from exc
    return CheckedFile(sha.hexdigest(), size), head, md5.hexdigest()


def sign_file_name(name: str, version: int) -> str:
    return f"{name}-{version}.cvd.sign"


def check_cvd(directory: Path, name: str) -> CheckedCvd:
    """Parse and integrity-check ``<name>.cvd`` (header, body MD5) and locate its detached
    signature. Cryptographic verification is the ``CvdVerifier``'s job (``sigtool``)."""
    checked, head, body_md5 = _digest_file(directory / f"{name}.cvd", MAX_CVD_BYTES)
    header = parse_cvd_header(head, name)
    if body_md5 != header.md5:
        raise SignatureMirrorError(MD5_MISMATCH)
    sign_name = sign_file_name(name, header.version)
    sign_path = directory / sign_name
    if not sign_path.is_file():
        raise SignatureMirrorError(DETACHED_SIGNATURE_MISSING)
    sign, _, _ = _digest_file(sign_path, MAX_SIGN_BYTES)
    return CheckedCvd(header, checked, sign_name, sign)


# --- CVD signature verification (sigtool, injectable) ---------------------------------------


class CvdVerifier(Protocol):
    def verify(self, directory: Path, cvd_file: str, sign_file: str) -> None:
        """Raise ``SignatureMirrorError(CVD_SIGNATURE_INVALID)`` unless both the CVD's own RSA
        signature and its detached ``.sign`` verify."""


Runner = Callable[[Path, list[str]], "subprocess.CompletedProcess[str]"]


def local_sigtool_runner(directory: Path, args: list[str]) -> "subprocess.CompletedProcess[str]":
    """Run ``sigtool`` (from the pinned ClamAV release) in ``directory``; argv, never a shell."""
    return subprocess.run(  # noqa: S603 - fixed argv list, never a shell
        ["sigtool", *args],  # noqa: S607 - the pinned ClamAV release's sigtool on PATH
        cwd=directory,
        capture_output=True,
        text=True,
        timeout=600,
        check=False,
    )


class SigtoolVerifier:
    """``sigtool --info`` (CVD header RSA signature + MD5) and ``sigtool --verify`` (the 1.5.x
    detached X.509/PKCS7 signature against ClamAV's root CA). Both must exit 0 AND print their
    success marker; anything else is a verification failure (fail closed)."""

    def __init__(self, runner: Runner = local_sigtool_runner, cvd_certs_dir: str | None = None):
        self._runner = runner
        self._certs = cvd_certs_dir

    def verify(self, directory: Path, cvd_file: str, sign_file: str) -> None:
        if not (directory / sign_file).is_file():
            raise SignatureMirrorError(DETACHED_SIGNATURE_MISSING)
        verify_args = ["--verify", cvd_file]
        if self._certs:
            verify_args += ["--cvdcertsdir", self._certs]
        for args, marker in ((["--info", cvd_file], "Verification OK"), (verify_args, "verified")):
            try:
                result = self._runner(directory, args)
            except (OSError, subprocess.SubprocessError) as exc:
                raise SignatureMirrorError(CVD_SIGNATURE_INVALID) from exc
            output = f"{result.stdout}\n{result.stderr}"
            if result.returncode != 0 or marker not in output or "ERROR" in output:
                raise SignatureMirrorError(CVD_SIGNATURE_INVALID)


# --- manifest -------------------------------------------------------------------------------


@dataclass(frozen=True)
class DatabaseEntry:
    name: str
    file: str
    sha256: str
    size: int
    cvd_version: int
    build_time: datetime
    functionality_level: int
    md5: str
    sign_file: str
    sign_sha256: str
    sign_size: int
    acquired_at: datetime

    def to_json(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "file": self.file,
            "sha256": self.sha256,
            "size": self.size,
            "cvd_version": self.cvd_version,
            "build_time": _iso(self.build_time),
            "functionality_level": self.functionality_level,
            "md5": self.md5,
            "sign_file": self.sign_file,
            "sign_sha256": self.sign_sha256,
            "sign_size": self.sign_size,
            "acquired_at": _iso(self.acquired_at),
        }

    @staticmethod
    def from_json(data: Any) -> "DatabaseEntry":
        if not isinstance(data, dict) or set(data) != set(_ENTRY_FIELDS):
            raise SignatureMirrorError(MANIFEST_INVALID)
        name = data["name"]
        ints = (data["size"], data["cvd_version"], data["functionality_level"], data["sign_size"])
        if (
            name not in DATABASES
            or data["file"] != f"{name}.cvd"
            or not all(isinstance(v, int) and not isinstance(v, bool) and v > 0 for v in ints)
            or not isinstance(data["sha256"], str)
            or not _DIGEST.fullmatch(data["sha256"])
            or not isinstance(data["sign_sha256"], str)
            or not _DIGEST.fullmatch(data["sign_sha256"])
            or not isinstance(data["md5"], str)
            or not _MD5.fullmatch(data["md5"])
            or data["sign_file"] != sign_file_name(name, data["cvd_version"])
        ):
            raise SignatureMirrorError(MANIFEST_INVALID)
        return DatabaseEntry(
            name=name,
            file=data["file"],
            sha256=data["sha256"],
            size=data["size"],
            cvd_version=data["cvd_version"],
            build_time=_parse_iso(data["build_time"]),
            functionality_level=data["functionality_level"],
            md5=data["md5"],
            sign_file=data["sign_file"],
            sign_sha256=data["sign_sha256"],
            sign_size=data["sign_size"],
            acquired_at=_parse_iso(data["acquired_at"]),
        )


_ENTRY_FIELDS: Final = (
    "name",
    "file",
    "sha256",
    "size",
    "cvd_version",
    "build_time",
    "functionality_level",
    "md5",
    "sign_file",
    "sign_sha256",
    "sign_size",
    "acquired_at",
)
_MANIFEST_FIELDS: Final = frozenset(
    {"schema", "sequence", "published_at", "databases", "verification", "publisher", "rollback"}
)


@dataclass(frozen=True)
class Manifest:
    sequence: int
    published_at: datetime
    databases: tuple[DatabaseEntry, ...]
    publisher: Mapping[str, str | None]
    verification: Mapping[str, str]
    rollback: Mapping[str, Any] | None = None

    def entry(self, name: str) -> DatabaseEntry:
        return next(e for e in self.databases if e.name == name)

    def versions(self) -> dict[str, int]:
        return {e.name: e.cvd_version for e in self.databases}

    def to_json(self) -> dict[str, Any]:
        return {
            "schema": MANIFEST_SCHEMA,
            "sequence": self.sequence,
            "published_at": _iso(self.published_at),
            "databases": [e.to_json() for e in self.databases],
            "verification": dict(self.verification),
            "publisher": dict(self.publisher),
            "rollback": dict(self.rollback) if self.rollback is not None else None,
        }

    @staticmethod
    def from_json(data: Any) -> "Manifest":
        if not isinstance(data, dict) or set(data) != _MANIFEST_FIELDS:
            raise SignatureMirrorError(MANIFEST_INVALID)
        sequence, entries = data["sequence"], data["databases"]
        if (
            data["schema"] != MANIFEST_SCHEMA
            or not isinstance(sequence, int)
            or isinstance(sequence, bool)
            or sequence <= 0
            or not isinstance(entries, list)
            or not isinstance(data["publisher"], dict)
            or not isinstance(data["verification"], dict)
            or not (data["rollback"] is None or isinstance(data["rollback"], dict))
        ):
            raise SignatureMirrorError(MANIFEST_INVALID)
        databases = tuple(DatabaseEntry.from_json(e) for e in entries)
        if sorted(e.name for e in databases) != sorted(DATABASES):
            raise SignatureMirrorError(MANIFEST_INVALID)
        rollback = data["rollback"]
        if rollback is not None and not (
            isinstance(rollback.get("of_sequence"), int)
            and isinstance(rollback.get("approval_ref"), str)
            and _REF.fullmatch(rollback["approval_ref"])
        ):
            raise SignatureMirrorError(MANIFEST_INVALID)
        return Manifest(
            sequence=sequence,
            published_at=_parse_iso(data["published_at"]),
            databases=databases,
            publisher=data["publisher"],
            verification=data["verification"],
            rollback=rollback,
        )


def canonical(document: Mapping[str, Any]) -> bytes:
    return json.dumps(document, sort_keys=True, separators=(",", ":")).encode("utf-8")


def signing_statement(manifest_json: Mapping[str, Any]) -> bytes:
    """What is signed: a fixed prefix and the SHA-256 of the canonical manifest (always far
    below KMS's 4096-byte RAW limit, whatever the manifest size)."""
    return STATEMENT_PREFIX + hashlib.sha256(canonical(manifest_json)).hexdigest().encode()


class ManifestSigner(Protocol):
    key_id: str

    def sign(self, statement: bytes) -> bytes:
        """A DER ECDSA P-256/SHA-256 signature over ``statement``."""


class KmsManifestSigner:
    """Signs with the deployment's KMS ECC_NIST_P256 key (acquisition role: ``kms:Sign`` on that
    key only). The scanner never calls KMS: it verifies with the pinned public key."""

    def __init__(self, kms_client: Any, kms_key_arn: str, key_id: str) -> None:
        if not _KEY_ID.fullmatch(key_id):
            raise ValueError("invalid key_id")
        self._kms, self._arn, self.key_id = kms_client, kms_key_arn, key_id

    def sign(self, statement: bytes) -> bytes:
        try:
            response = self._kms.sign(
                KeyId=self._arn,
                Message=statement,
                MessageType="RAW",
                SigningAlgorithm=KMS_SIGNING_ALGORITHM,
            )
        except Exception as exc:
            raise SignatureMirrorError(SIGNING_FAILED) from exc
        return bytes(response["Signature"])


class EcdsaManifestSigner:
    """A local P-256 key (tests and the local rehearsal only; never key material from env)."""

    def __init__(self, private_key: ec.EllipticCurvePrivateKey, key_id: str) -> None:
        if not isinstance(private_key.curve, ec.SECP256R1) or not _KEY_ID.fullmatch(key_id):
            raise ValueError("P-256 key and a valid key_id required")
        self._key, self.key_id = private_key, key_id

    def sign(self, statement: bytes) -> bytes:
        return self._key.sign(statement, ec.ECDSA(hashes.SHA256()))


def seal(manifest: Manifest, signer: ManifestSigner) -> bytes:
    """The single manifest object: the manifest and its signature, written atomically."""
    body = manifest.to_json()
    signature = signer.sign(signing_statement(body))
    envelope = {
        "manifest": body,
        "signature": {
            "algorithm": SIGNATURE_ALGORITHM,
            "key_id": signer.key_id,
            "value": base64.b64encode(signature).decode("ascii"),
        },
    }
    return canonical(envelope)


class ManifestVerifier:
    """Pinned public keys (``{key_id: P-256 public key}``), shipped with the scanner task
    configuration. An unknown key, a bad signature or a malformed manifest are all refused."""

    def __init__(self, public_keys: Mapping[str, ec.EllipticCurvePublicKey]) -> None:
        if not public_keys or not all(
            isinstance(k.curve, ec.SECP256R1) and _KEY_ID.fullmatch(i)
            for i, k in public_keys.items()
        ):
            raise ValueError("at least one P-256 public key required")
        self._keys = dict(public_keys)

    def open(self, raw: bytes) -> Manifest:
        if len(raw) > MAX_MANIFEST_BYTES:
            raise SignatureMirrorError(MANIFEST_INVALID)
        try:
            envelope = json.loads(raw)
        except (ValueError, UnicodeDecodeError) as exc:
            raise SignatureMirrorError(MANIFEST_INVALID) from exc
        if not isinstance(envelope, dict) or set(envelope) != {"manifest", "signature"}:
            raise SignatureMirrorError(MANIFEST_INVALID)
        signature, body = envelope["signature"], envelope["manifest"]
        if not isinstance(signature, dict) or not isinstance(body, dict):
            raise SignatureMirrorError(MANIFEST_INVALID)
        key = self._keys.get(signature.get("key_id"))  # type: ignore[arg-type]
        if key is None or signature.get("algorithm") != SIGNATURE_ALGORITHM:
            raise SignatureMirrorError(MANIFEST_SIGNATURE_INVALID)
        try:
            value = base64.b64decode(str(signature.get("value")), validate=True)
            key.verify(value, signing_statement(body), ec.ECDSA(hashes.SHA256()))
        except (InvalidSignature, ValueError) as exc:
            raise SignatureMirrorError(MANIFEST_SIGNATURE_INVALID) from exc
        return Manifest.from_json(body)


# --- policy checks (pure) -------------------------------------------------------------------


def check_freshness(build_time: datetime, now: datetime, max_age: timedelta) -> None:
    age = _utc(now) - _utc(build_time)
    if age < -MAX_FUTURE_SKEW:
        raise SignatureMirrorError(BUILD_TIME_IN_FUTURE)
    if age > validated_max_age(max_age):
        raise SignatureMirrorError(SIGNATURES_STALE)


def check_not_older(candidate: Mapping[str, int], reference: Mapping[str, int]) -> None:
    """Rollback protection: no database may go back to an older version."""
    if any(candidate[name] < reference.get(name, 0) for name in DATABASES):
        raise SignatureMirrorError(VERSION_REGRESSION)


# --- the private bucket ---------------------------------------------------------------------


def _code(exc: BaseException) -> str | None:
    return _sdk.error_code(exc)


class SignatureStore:
    """Write-once access to the signature bucket. Layout under ``prefix``:
    ``objects/sha256/<hex>`` (content-addressed CVD and .sign bodies) and
    ``manifests/<sequence:012d>.json`` (signed envelopes; the highest sequence is current).
    Nothing is ever overwritten or deleted by this code."""

    def __init__(self, s3_client: Any, bucket: str, prefix: str = DEFAULT_PREFIX) -> None:
        if not _PREFIX.fullmatch(prefix):
            raise ValueError("invalid prefix")
        self._s3, self._bucket, self.prefix = s3_client, bucket, prefix
        self._manifest_key = re.compile(rf"^{re.escape(prefix)}manifests/(\d{{12}})\.json$")

    def object_key(self, sha256: str) -> str:
        return f"{self.prefix}objects/sha256/{sha256}"

    def manifest_key(self, sequence: int) -> str:
        return f"{self.prefix}manifests/{sequence:012d}.json"

    def latest_sequence(self) -> int | None:
        best: int | None = None
        token: str | None = None
        for _ in range(MAX_LIST_PAGES):
            kwargs: dict[str, Any] = {"Bucket": self._bucket, "Prefix": f"{self.prefix}manifests/"}
            if token:
                kwargs["ContinuationToken"] = token
            try:
                page = self._s3.list_objects_v2(**kwargs)
            except Exception as exc:
                raise SignatureMirrorError(STORE_UNAVAILABLE) from exc
            for item in page.get("Contents", []) or []:
                match = self._manifest_key.fullmatch(str(item.get("Key", "")))
                if match:
                    best = max(best or 0, int(match.group(1)))
            if not page.get("IsTruncated"):
                return best
            token = page.get("NextContinuationToken")
        raise SignatureMirrorError(STORE_UNAVAILABLE)

    def read_manifest(self, sequence: int) -> bytes:
        return self._get_bytes(self.manifest_key(sequence), MAX_MANIFEST_BYTES, MANIFEST_MISSING)

    def _get_bytes(self, key: str, limit: int, missing: str) -> bytes:
        try:
            response = self._s3.get_object(Bucket=self._bucket, Key=key)
            raw = response["Body"].read(limit + 1)
        except Exception as exc:
            code = _code(exc)
            raise SignatureMirrorError(
                missing if code in _MISSING_CODES else STORE_UNAVAILABLE
            ) from exc
        if len(raw) > limit:
            raise SignatureMirrorError(FILE_TOO_LARGE)
        return bytes(raw)

    def download(self, sha256: str, target: Path, limit: int) -> None:
        """Stream an object to ``target``. Truncation is caught by the caller's digest check."""
        try:
            response = self._s3.get_object(Bucket=self._bucket, Key=self.object_key(sha256))
            body = response["Body"]
            written = 0
            with target.open("wb") as handle:
                while chunk := body.read(CHUNK):
                    written += len(chunk)
                    if written > limit:
                        raise SignatureMirrorError(FILE_TOO_LARGE)
                    handle.write(chunk)
        except SignatureMirrorError:
            raise
        except Exception as exc:
            code = _code(exc)
            raise SignatureMirrorError(
                OBJECT_MISSING if code in _MISSING_CODES else STORE_UNAVAILABLE
            ) from exc

    def object_exists(self, sha256: str) -> bool:
        try:
            self._s3.head_object(Bucket=self._bucket, Key=self.object_key(sha256))
        except Exception as exc:
            if _code(exc) in _MISSING_CODES:
                return False
            raise SignatureMirrorError(STORE_UNAVAILABLE) from exc
        return True

    def put_object_once(self, sha256: str, path: Path) -> None:
        """Content-addressed, write-once. An existing object under the same digest key is the
        same content by construction (and the installer re-verifies every digest)."""
        digest = base64.b64encode(bytes.fromhex(sha256)).decode("ascii")
        try:
            with path.open("rb") as handle:
                self._s3.put_object(
                    Bucket=self._bucket,
                    Key=self.object_key(sha256),
                    Body=handle,
                    IfNoneMatch="*",
                    ChecksumAlgorithm="SHA256",
                    ChecksumSHA256=digest,
                    ContentType="application/octet-stream",
                )
        except Exception as exc:
            if _code(exc) in _PRECONDITION_CODES:
                return
            raise SignatureMirrorError(STORE_UNAVAILABLE) from exc

    def put_manifest_once(self, sequence: int, body: bytes) -> None:
        digest = base64.b64encode(hashlib.sha256(body).digest()).decode("ascii")
        try:
            self._s3.put_object(
                Bucket=self._bucket,
                Key=self.manifest_key(sequence),
                Body=body,
                IfNoneMatch="*",
                ChecksumAlgorithm="SHA256",
                ChecksumSHA256=digest,
                ContentType="application/json",
            )
        except Exception as exc:
            if _code(exc) in _PRECONDITION_CODES:
                raise SignatureMirrorError(MANIFEST_SEQUENCE_CONFLICT) from exc
            raise SignatureMirrorError(STORE_UNAVAILABLE) from exc


# --- fetchers (acquisition only) ------------------------------------------------------------


class Fetcher(Protocol):
    def fetch(self, destination: Path) -> None:
        """Write ``<name>.cvd`` and ``<name>-<version>.cvd.sign`` for every database into the
        empty ``destination`` directory, or raise ``SignatureMirrorError``."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None  # a redirect is a refusal, never followed


class HttpsFetcher:
    """Full-file download from a configured HTTPS upstream on an explicit host allowlist (for
    example a customer-operated ``cvdupdate`` mirror). HTTPS only, no redirects, bounded sizes,
    written as ``.part`` and renamed. The official ClamAV CDN must be fetched with ``cvdupdate``
    or ``freshclam`` instead (``CommandFetcher``): it refuses scripted downloads."""

    def __init__(
        self,
        base_url: str,
        allowed_hosts: Iterable[str],
        *,
        timeout_seconds: float = 120.0,
        opener: Callable[[str, float], Any] | None = None,
    ) -> None:
        hosts = frozenset(h.lower() for h in allowed_hosts)
        parsed = urllib.parse.urlsplit(base_url)
        if (
            parsed.scheme != "https"
            or not parsed.hostname
            or parsed.hostname.lower() not in hosts
            or not all(_HOST.fullmatch(h) for h in hosts)
            or parsed.username
            or parsed.password
            or parsed.query
            or parsed.fragment
        ):
            raise SignatureMirrorError(FETCH_URL_REFUSED)
        self._base = base_url.rstrip("/") + "/"
        self._timeout = timeout_seconds
        if opener is None:
            built = urllib.request.build_opener(_NoRedirect)

            def opener(url: str, timeout: float) -> Any:
                return built.open(url, timeout=timeout)

        self._open = opener

    def _get(self, file_name: str, target: Path, limit: int) -> None:
        part = target.with_name(target.name + ".part")
        try:
            with self._open(self._base + file_name, self._timeout) as response:
                if getattr(response, "status", 200) != 200:
                    raise SignatureMirrorError(FETCH_FAILED)
                written = 0
                with part.open("wb") as handle:
                    while chunk := response.read(CHUNK):
                        written += len(chunk)
                        if written > limit:
                            raise SignatureMirrorError(FILE_TOO_LARGE)
                        handle.write(chunk)
        except SignatureMirrorError:
            part.unlink(missing_ok=True)
            raise
        except Exception as exc:
            part.unlink(missing_ok=True)
            raise SignatureMirrorError(FETCH_FAILED) from exc
        os.replace(part, target)

    def fetch(self, destination: Path) -> None:
        for name in DATABASES:
            target = destination / f"{name}.cvd"
            self._get(target.name, target, MAX_CVD_BYTES)
            with target.open("rb") as handle:
                header = parse_cvd_header(handle.read(CVD_HEADER_BYTES), name)
            sign = sign_file_name(name, header.version)
            self._get(sign, destination / sign, MAX_SIGN_BYTES)


class CommandFetcher:
    """Runs the pinned fetch tool (``cvdupdate`` per the D16C2 design) as an argv with a timeout,
    then copies the required files from its output directory."""

    def __init__(self, argv: list[str], output_dir: Path, *, timeout_seconds: float = 1800):
        if not argv:
            raise ValueError("argv required")
        self._argv, self._out, self._timeout = list(argv), output_dir, timeout_seconds

    def fetch(self, destination: Path) -> None:
        try:
            result = subprocess.run(  # noqa: S603 - configured argv list, never a shell
                self._argv, capture_output=True, timeout=self._timeout, check=False
            )
        except (OSError, subprocess.SubprocessError) as exc:
            raise SignatureMirrorError(FETCH_FAILED) from exc
        if result.returncode != 0:
            raise SignatureMirrorError(FETCH_FAILED)
        for name in DATABASES:
            source = self._out / f"{name}.cvd"
            if not source.is_file():
                raise SignatureMirrorError(FILE_MISSING)
            shutil.copyfile(source, destination / source.name)
            with source.open("rb") as handle:
                header = parse_cvd_header(handle.read(CVD_HEADER_BYTES), name)
            sign = self._out / sign_file_name(name, header.version)
            if not sign.is_file():
                raise SignatureMirrorError(DETACHED_SIGNATURE_MISSING)
            shutil.copyfile(sign, destination / sign.name)


# --- reporting and alerting -----------------------------------------------------------------


@dataclass
class RunReport:
    """Sanitised audit evidence for one run: codes, versions, digests and times only."""

    role: str
    status: str  # published | unchanged | installed | refused | failed | rolled_back
    started_at: datetime
    reason: str | None = None
    sequence: int | None = None
    previous_sequence: int | None = None
    databases: dict[str, dict[str, Any]] = field(default_factory=dict)
    rollback: dict[str, Any] | None = None
    installed_daily_build_time: datetime | None = None
    installed_set_fresh: bool | None = None
    finished_at: datetime | None = None

    @property
    def ok(self) -> bool:
        return self.status in {"published", "unchanged", "installed", "rolled_back"}

    def to_json(self) -> dict[str, Any]:
        return {
            "schema": "panasa.clamav-signatures.run-report/v1",
            "role": self.role,
            "status": self.status,
            "ok": self.ok,
            "reason": self.reason,
            "sequence": self.sequence,
            "previous_sequence": self.previous_sequence,
            "databases": self.databases,
            "rollback": self.rollback,
            "installed_daily_build_time": (
                _iso(self.installed_daily_build_time) if self.installed_daily_build_time else None
            ),
            "installed_set_fresh": self.installed_set_fresh,
            "started_at": _iso(self.started_at),
            "finished_at": _iso(self.finished_at) if self.finished_at else None,
        }


class AlertSink(Protocol):
    def alert(self, report: Mapping[str, Any]) -> None: ...


class SnsAlertSink:
    """Publishes the sanitised report to the deployment's alert topic (``sns:Publish`` on that
    topic only). An alerting failure never changes the run's outcome."""

    def __init__(self, sns_client: Any, topic_arn: str) -> None:
        self._sns, self._topic = sns_client, topic_arn

    def alert(self, report: Mapping[str, Any]) -> None:
        try:
            self._sns.publish(
                TopicArn=self._topic,
                Subject=f"clamav-signatures {report.get('role')} {report.get('status')}"[:100],
                Message=json.dumps(dict(report), sort_keys=True),
            )
        except Exception:
            return


def _entry_summary(entry: DatabaseEntry) -> dict[str, Any]:
    return {
        "cvd_version": entry.cvd_version,
        "build_time": _iso(entry.build_time),
        "sha256": entry.sha256,
        "size": entry.size,
    }


# --- acquisition ----------------------------------------------------------------------------


class SignatureAcquisition:
    """The scheduled acquisition/publish job (the only egress-allowed component)."""

    def __init__(
        self,
        store: SignatureStore,
        fetcher: Fetcher,
        cvd_verifier: CvdVerifier,
        signer: ManifestSigner,
        manifest_verifier: ManifestVerifier,
        *,
        work_dir: Path,
        alerts: AlertSink | None = None,
        max_signature_age: timedelta = MAX_SIGNATURE_AGE,
        publisher_image_digest: str | None = None,
        now: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._store, self._fetcher, self._cvd = store, fetcher, cvd_verifier
        self._signer, self._verifier = signer, manifest_verifier
        self._work, self._alerts = work_dir, alerts
        self._max_age = validated_max_age(max_signature_age)
        self._image = publisher_image_digest
        self._now = now

    def _latest(self) -> Manifest | None:
        sequence = self._store.latest_sequence()
        if sequence is None:
            return None
        return self._verifier.open(self._store.read_manifest(sequence))

    def _finish(self, report: RunReport) -> RunReport:
        report.finished_at = self._now()
        if not report.ok and self._alerts is not None:
            self._alerts.alert(report.to_json())
        return report

    def _verify_directory(self, directory: Path, acquired_at: datetime) -> list[DatabaseEntry]:
        entries = []
        for name in DATABASES:
            checked = check_cvd(directory, name)
            self._cvd.verify(directory, f"{name}.cvd", checked.sign_file)
            entries.append(
                DatabaseEntry(
                    name=name,
                    file=f"{name}.cvd",
                    sha256=checked.cvd.sha256,
                    size=checked.cvd.size,
                    cvd_version=checked.header.version,
                    build_time=checked.header.build_time,
                    functionality_level=checked.header.functionality_level,
                    md5=checked.header.md5,
                    sign_file=checked.sign_file,
                    sign_sha256=checked.sign.sha256,
                    sign_size=checked.sign.size,
                    acquired_at=acquired_at,
                )
            )
        return entries

    def run(self) -> RunReport:
        report = RunReport(role="acquisition", status="failed", started_at=self._now())
        self._work.mkdir(parents=True, exist_ok=True)
        staging = Path(tempfile.mkdtemp(prefix="acquire-", dir=self._work))
        try:
            latest = self._latest()
            report.previous_sequence = latest.sequence if latest else None
            self._fetcher.fetch(staging)
            entries = self._verify_directory(staging, self._now())
            versions = {e.name: e.cvd_version for e in entries}
            report.databases = {e.name: _entry_summary(e) for e in entries}
            daily = next(e for e in entries if e.name == FRESHNESS_DATABASE)
            check_freshness(daily.build_time, self._now(), self._max_age)
            if latest is not None:
                check_not_older(versions, latest.versions())
                if {e.name: e.sha256 for e in entries} == {
                    e.name: e.sha256 for e in latest.databases
                }:
                    report.status, report.sequence = "unchanged", latest.sequence
                    return self._finish(report)
            for entry in entries:
                self._store.put_object_once(entry.sha256, staging / entry.file)
                self._store.put_object_once(entry.sign_sha256, staging / entry.sign_file)
            manifest = Manifest(
                sequence=(latest.sequence if latest else 0) + 1,
                published_at=self._now(),
                databases=tuple(entries),
                publisher={"role": "acquisition", "image_digest": self._image},
                verification={
                    "cvd_md5": "ok",
                    "sigtool_info": "ok",
                    "detached_signature": "ok",
                    "freshness": "ok",
                    "version_monotonic": "ok",
                },
            )
            self._store.put_manifest_once(manifest.sequence, seal(manifest, self._signer))
            report.status, report.sequence = "published", manifest.sequence
        except SignatureMirrorError as exc:
            report.status, report.reason = "refused", exc.reason
        except Exception:
            report.status, report.reason = "failed", FETCH_FAILED
        finally:
            shutil.rmtree(staging, ignore_errors=True)
        return self._finish(report)

    def rollback(
        self, target_sequence: int, *, approval_ref: str, operator_ref: str, reason_code: str
    ) -> RunReport:
        """The ONLY path that republishes older signatures: an explicit operator command with a
        recorded approval. The target set is re-verified (digests, headers, sigtool) and must
        still be fresh; it is then published under a NEW sequence marked ``rollback``."""
        report = RunReport(role="rollback", status="refused", started_at=self._now())
        if not (
            _REF.fullmatch(approval_ref)
            and _REF.fullmatch(operator_ref)
            and _REF.fullmatch(reason_code)
        ):
            report.reason = ROLLBACK_APPROVAL_MISSING
            return self._finish(report)
        report.rollback = {
            "of_sequence": target_sequence,
            "approval_ref": approval_ref,
            "operator_ref": operator_ref,
            "reason_code": reason_code,
        }
        self._work.mkdir(parents=True, exist_ok=True)
        staging = Path(tempfile.mkdtemp(prefix="rollback-", dir=self._work))
        try:
            latest = self._latest()
            if latest is None:
                raise SignatureMirrorError(ROLLBACK_TARGET_MISSING)
            report.previous_sequence = latest.sequence
            if not 0 < target_sequence < latest.sequence:
                raise SignatureMirrorError(ROLLBACK_TARGET_MISSING)
            try:
                target = self._verifier.open(self._store.read_manifest(target_sequence))
            except SignatureMirrorError as exc:
                if exc.reason == MANIFEST_MISSING:
                    raise SignatureMirrorError(ROLLBACK_TARGET_MISSING) from exc
                raise
            materialise(self._store, target, staging)
            for entry in target.databases:
                self._cvd.verify(staging, entry.file, entry.sign_file)
            check_freshness(target.entry(FRESHNESS_DATABASE).build_time, self._now(), self._max_age)
            report.databases = {e.name: _entry_summary(e) for e in target.databases}
            manifest = Manifest(
                sequence=latest.sequence + 1,
                published_at=self._now(),
                databases=target.databases,
                publisher={"role": "rollback", "image_digest": self._image},
                verification={
                    "object_sha256": "ok",
                    "sigtool_info": "ok",
                    "detached_signature": "ok",
                    "freshness": "ok",
                    "version_monotonic": "overridden_by_approved_rollback",
                },
                rollback=report.rollback,
            )
            self._store.put_manifest_once(manifest.sequence, seal(manifest, self._signer))
            report.status, report.sequence = "rolled_back", manifest.sequence
        except SignatureMirrorError as exc:
            report.reason = exc.reason
        finally:
            shutil.rmtree(staging, ignore_errors=True)
        return self._finish(report)


def materialise(store: SignatureStore, manifest: Manifest, directory: Path) -> None:
    """Download every object of ``manifest`` into ``directory`` and check size, SHA-256 and the
    CVD header (version, build time, MD5) against the manifest. Raises on the first mismatch."""
    for entry in manifest.databases:
        for file_name, sha256, size, limit in (
            (entry.file, entry.sha256, entry.size, MAX_CVD_BYTES),
            (entry.sign_file, entry.sign_sha256, entry.sign_size, MAX_SIGN_BYTES),
        ):
            target = directory / file_name
            store.download(sha256, target, limit)
            checked, _, _ = _digest_file(target, limit)
            if checked.size != size:
                raise SignatureMirrorError(SIZE_MISMATCH)
            if checked.sha256 != sha256:
                raise SignatureMirrorError(SHA256_MISMATCH)
        cvd = check_cvd(directory, entry.name)
        if (
            cvd.header.version != entry.cvd_version
            or cvd.header.build_time != entry.build_time
            or cvd.header.md5 != entry.md5
            or cvd.sign_file != entry.sign_file
        ):
            raise SignatureMirrorError(MANIFEST_MISMATCH)


# --- installation (scanner side) ------------------------------------------------------------


@dataclass(frozen=True)
class InstalledSet:
    versions: dict[str, int]
    sha256: dict[str, str]
    daily_build_time: datetime | None
    sequence: int | None


def read_installed(database_dir: Path) -> InstalledSet:
    """What is installed now, from the CVD headers themselves (so an image-bundled set counts)
    and the state file written by the last successful install."""
    versions: dict[str, int] = {}
    digests: dict[str, str] = {}
    daily: datetime | None = None
    for name in DATABASES:
        try:
            checked, head, _ = _digest_file(database_dir / f"{name}.cvd", MAX_CVD_BYTES)
            header = parse_cvd_header(head, name)
        except SignatureMirrorError:
            continue
        versions[name], digests[name] = header.version, checked.sha256
        if name == FRESHNESS_DATABASE:
            daily = header.build_time
    sequence: int | None = None
    try:
        state = json.loads((database_dir / STATE_FILE).read_text(encoding="utf-8"))
        if isinstance(state.get("sequence"), int):
            sequence = state["sequence"]
    except (OSError, ValueError, AttributeError):
        sequence = None
    return InstalledSet(versions, digests, daily, sequence)


class SignatureInstaller:
    """Scanner-side install/refresh (read-only role, VPC endpoint, no egress)."""

    def __init__(
        self,
        store: SignatureStore,
        manifest_verifier: ManifestVerifier,
        cvd_verifier: CvdVerifier,
        database_dir: Path,
        *,
        alerts: AlertSink | None = None,
        max_signature_age: timedelta = MAX_SIGNATURE_AGE,
        reload: Callable[[], None] | None = None,
        replace: Callable[[Path, Path], None] = os.replace,
        now: Callable[[], datetime] = lambda: datetime.now(UTC),
    ) -> None:
        self._store, self._verifier, self._cvd = store, manifest_verifier, cvd_verifier
        self._dir, self._alerts = database_dir, alerts
        self._max_age = validated_max_age(max_signature_age)
        self._reload, self._replace, self._now = reload, replace, now

    def _finish(self, report: RunReport) -> RunReport:
        installed = read_installed(self._dir)
        report.installed_daily_build_time = installed.daily_build_time
        if installed.daily_build_time is None:
            report.installed_set_fresh = False
        else:
            try:
                check_freshness(installed.daily_build_time, self._now(), self._max_age)
                report.installed_set_fresh = True
            except SignatureMirrorError:
                report.installed_set_fresh = False
        report.finished_at = self._now()
        if (not report.ok or not report.installed_set_fresh) and self._alerts is not None:
            self._alerts.alert(report.to_json())
        return report

    def install(self) -> RunReport:
        report = RunReport(role="install", status="refused", started_at=self._now())
        self._dir.mkdir(parents=True, exist_ok=True)
        installed = read_installed(self._dir)
        report.previous_sequence = installed.sequence
        staging: Path | None = None
        try:
            sequence = self._store.latest_sequence()
            if sequence is None:
                raise SignatureMirrorError(MANIFEST_MISSING)
            manifest = self._verifier.open(self._store.read_manifest(sequence))
            if manifest.sequence != sequence:
                raise SignatureMirrorError(MANIFEST_INVALID)
            report.sequence = manifest.sequence
            report.rollback = dict(manifest.rollback) if manifest.rollback else None
            report.databases = {e.name: _entry_summary(e) for e in manifest.databases}
            if installed.sequence is not None and manifest.sequence < installed.sequence:
                raise SignatureMirrorError(MANIFEST_SEQUENCE_REGRESSION)
            if manifest.rollback is None:
                check_not_older(manifest.versions(), installed.versions)
            check_freshness(
                manifest.entry(FRESHNESS_DATABASE).build_time, self._now(), self._max_age
            )
            if installed.sha256 == {e.name: e.sha256 for e in manifest.databases}:
                self._write_state(manifest)
                report.status = "unchanged"
                return self._finish(report)
            staging = Path(tempfile.mkdtemp(prefix=STAGING_PREFIX, dir=self._dir))
            materialise(self._store, manifest, staging)
            for entry in manifest.databases:
                self._cvd.verify(staging, entry.file, entry.sign_file)
            self._swap(manifest, staging)
            self._write_state(manifest)
            report.status = "installed"
            if self._reload is not None:
                try:
                    self._reload()
                except Exception:
                    report.reason = "reload_failed"  # installed; clamd SelfCheck will pick it up
        except SignatureMirrorError as exc:
            report.status, report.reason = "refused", exc.reason
        except Exception:
            report.status, report.reason = "failed", INSTALL_FAILED
        finally:
            if staging is not None:
                shutil.rmtree(staging, ignore_errors=True)
        return self._finish(report)

    def _swap(self, manifest: Manifest, staging: Path) -> None:
        """All files were verified in ``staging`` (same filesystem). Every current file is
        hard-linked to a backup first, so a target never disappears and any failure part-way
        restores the previous set exactly."""
        backup = Path(tempfile.mkdtemp(prefix=BACKUP_PREFIX, dir=self._dir))
        moves: list[tuple[Path, Path]] = []
        for entry in manifest.databases:
            moves += [
                (staging / entry.file, self._dir / entry.file),
                (staging / entry.sign_file, self._dir / entry.sign_file),
            ]
        obsolete = [
            p
            for entry in manifest.databases
            for p in [self._dir / f"{entry.name}.cld", *self._dir.glob(f"{entry.name}-*.cvd.sign")]
            if p.name != entry.sign_file
        ]
        saved: list[Path] = []
        try:
            for target in {t for _, t in moves} | set(obsolete):
                if target.exists():
                    _link_or_copy(target, backup / target.name)
                    saved.append(target)
            created = [t for _, t in moves if not t.exists()]
            try:
                for source, target in moves:
                    self._replace(source, target)
                for path in obsolete:
                    path.unlink(missing_ok=True)
            except BaseException:
                for target in created:
                    target.unlink(missing_ok=True)
                for target in saved:
                    os.replace(backup / target.name, target)
                raise
        finally:
            shutil.rmtree(backup, ignore_errors=True)

    def _write_state(self, manifest: Manifest) -> None:
        state = {
            "sequence": manifest.sequence,
            "versions": manifest.versions(),
            "installed_at": _iso(self._now()),
            "rollback": manifest.rollback is not None,
        }
        temp = self._dir / f"{STATE_FILE}.tmp"
        temp.write_text(json.dumps(state, sort_keys=True), encoding="utf-8")
        os.replace(temp, self._dir / STATE_FILE)


def _link_or_copy(source: Path, target: Path) -> None:
    try:
        os.link(source, target)
    except OSError:
        shutil.copy2(source, target)


__all__ = [
    "DATABASES",
    "MAX_SIGNATURE_AGE",
    "CommandFetcher",
    "CvdHeader",
    "CvdVerifier",
    "EcdsaManifestSigner",
    "HttpsFetcher",
    "KmsManifestSigner",
    "Manifest",
    "ManifestVerifier",
    "RunReport",
    "SignatureAcquisition",
    "SignatureInstaller",
    "SignatureMirrorError",
    "SignatureStore",
    "SigtoolVerifier",
    "SnsAlertSink",
    "check_cvd",
    "check_freshness",
    "check_not_older",
    "parse_cvd_header",
    "read_installed",
    "seal",
]
