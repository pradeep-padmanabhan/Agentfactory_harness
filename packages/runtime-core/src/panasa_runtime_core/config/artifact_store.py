"""Published agent artifacts: content-addressed, tenant-scoped, write-once (D16F-F2-R3,
D-R3-1..6, AR-1120-1).

An artifact store is TRANSPORT, never authorisation. Storing an artifact activates nothing and
authorises nothing: a tenant runtime activates a version only when the authoritative
desired-version record (PostgreSQL, D-R3-5) asks for it, the bytes verify against the exact
pin here (tenant, agent, version, definition hash) and the Harness then verifies the
customer-signed activation (production) exactly as before. A stored artifact that is not
desired, or whose activation is revoked, never serves.

Keys are content addresses inside the tenant's own prefix:

    tenants/<tenant_id>/artifacts/sha256-<definition hash>.json   (the DefinitionArtifact)
    tenants/<tenant_id>/catalogs/sha256-<sha256 of the bytes>.json (the model catalog)

so a key can only ever hold the bytes it names; a new version is a new key, and "replacing" a
published artifact is impossible by construction. Writes are write-once: re-publishing the
identical bytes is idempotent, different bytes under an existing key are refused.

No tokens, private keys, credentials or other secrets are ever stored here (D-R3-6): only the
definition artifact and the model catalog, which are tenant-visible configuration.

``FileArtifactStore`` is the local implementation (a directory; development, tests and the
local shared-runtime topology). The AWS implementation (S3 Object Lock, tenant-scoped KMS) is
``panasa_providers_aws.artifact_store`` and has the same shape."""

import asyncio
import contextlib
import hashlib
import json
import os
import re
import uuid
from pathlib import Path
from typing import Final, Literal, Protocol

from pydantic import ValidationError

from panasa_runtime_core.config.artifact import DefinitionArtifact, DefinitionPin, verify_artifact
from panasa_runtime_core.config.errors import DefinitionIntegrityError

Kind = Literal["artifacts", "catalogs"]
KINDS: Final[tuple[Kind, ...]] = ("artifacts", "catalogs")
MAX_PUBLISHED_BYTES: Final = 5 * 1024 * 1024  # the definition source's own bound
TENANT: Final = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
DIGEST: Final = re.compile(r"^[0-9a-f]{64}$")


class ArtifactStoreError(Exception):
    """A reason code only (never content, keys of another tenant or connection details)."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


class ArtifactNotFoundError(ArtifactStoreError):
    def __init__(self) -> None:
        super().__init__("artifact_not_found")


class ArtifactConflictError(ArtifactStoreError):
    """Different bytes under an existing content address: refused, never overwritten."""

    def __init__(self) -> None:
        super().__init__("artifact_conflict")


def digest_of(definition_hash: str) -> str:
    """``sha256:<hex>`` → ``<hex>`` (the content address of a definition artifact)."""
    prefix, _, hex_digest = definition_hash.partition(":")
    if prefix != "sha256" or not DIGEST.fullmatch(hex_digest):
        raise ArtifactStoreError("definition_hash_invalid")
    return hex_digest


def bytes_digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def object_key(tenant_id: str, kind: Kind, digest: str) -> str:
    if not TENANT.fullmatch(tenant_id) or tenant_id in {".", ".."}:
        raise ArtifactStoreError("tenant_invalid")
    if kind not in KINDS:
        raise ArtifactStoreError("kind_invalid")
    if not DIGEST.fullmatch(digest):
        raise ArtifactStoreError("digest_invalid")
    return f"tenants/{tenant_id}/{kind}/sha256-{digest}.json"


def same_content(stored: bytes, offered: bytes) -> bool:
    """Write-once idempotency: the identical bytes, or the identical JSON value serialised
    differently (key order, whitespace). Anything else under an existing address conflicts;
    the first stored bytes are never replaced."""
    if stored == offered:
        return True
    try:
        return bool(json.loads(stored) == json.loads(offered))
    except ValueError:
        return False


def verify_published(raw: bytes, pin: DefinitionPin) -> DefinitionArtifact:
    """The bytes of a published artifact, verified against the EXACT pin the authoritative
    desired-version record names. Any mismatch (another tenant, agent, version or hash, or
    tampered content) raises ``ArtifactStoreError`` with a reason code. The Harness verifies
    the same pin again (and the signed activation) when it composes the version."""
    if len(raw) > MAX_PUBLISHED_BYTES:
        raise ArtifactStoreError("artifact_too_large")
    try:
        artifact = DefinitionArtifact.model_validate_json(raw)
    except ValidationError:
        raise ArtifactStoreError("artifact_malformed") from None
    try:
        verify_artifact(artifact, pin)
    except DefinitionIntegrityError:
        raise ArtifactStoreError("artifact_pin_mismatch") from None
    return artifact


def verify_catalog(raw: bytes, catalog_hash: str) -> bytes:
    if len(raw) > MAX_PUBLISHED_BYTES:
        raise ArtifactStoreError("catalog_too_large")
    if bytes_digest(raw) != digest_of(catalog_hash):
        raise ArtifactStoreError("catalog_hash_mismatch")
    return raw


class ArtifactStore(Protocol):
    """Publisher (``put``) and tenant runtime (``get``) roles may be different identities with
    different permissions (in AWS: a write-only publisher, a read-only tenant runtime)."""

    async def put(self, tenant_id: str, kind: Kind, digest: str, raw: bytes) -> str: ...

    async def get(self, tenant_id: str, kind: Kind, digest: str) -> bytes: ...


class FileArtifactStore:
    """A directory store: ``<root>/tenants/<tenant>/<kind>/sha256-<digest>.json``.

    Write-once by an exclusive hard link of a complete temporary file (never a partial file
    under a final name, never an overwrite). Reads are bounded. ``tenant_id`` scopes every
    path; a key outside the root is refused."""

    def __init__(self, root: Path) -> None:
        self._root = Path(root).resolve()

    def _path(self, tenant_id: str, kind: Kind, digest: str) -> Path:
        path = (self._root / object_key(tenant_id, kind, digest)).resolve()
        if not path.is_relative_to(self._root):
            raise ArtifactStoreError("key_outside_store")
        return path

    async def put(self, tenant_id: str, kind: Kind, digest: str, raw: bytes) -> str:
        if len(raw) > MAX_PUBLISHED_BYTES:
            raise ArtifactStoreError("artifact_too_large")
        if kind == "catalogs" and bytes_digest(raw) != digest:
            raise ArtifactStoreError("catalog_hash_mismatch")
        path = self._path(tenant_id, kind, digest)
        await asyncio.to_thread(self._write_once, path, raw)
        return object_key(tenant_id, kind, digest)

    @staticmethod
    def _write_once(path: Path, raw: bytes) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
        with temporary.open("xb") as handle:
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.link(temporary, path)  # atomic and exclusive: fails if the key exists
        except FileExistsError:
            if not same_content(path.read_bytes(), raw):
                raise ArtifactConflictError() from None
        finally:
            with contextlib.suppress(OSError):
                temporary.unlink()

    async def get(self, tenant_id: str, kind: Kind, digest: str) -> bytes:
        path = self._path(tenant_id, kind, digest)
        try:
            return await asyncio.to_thread(self._read, path)
        except FileNotFoundError:
            raise ArtifactNotFoundError() from None

    @staticmethod
    def _read(path: Path) -> bytes:
        with path.open("rb") as handle:
            raw = handle.read(MAX_PUBLISHED_BYTES + 1)
        if len(raw) > MAX_PUBLISHED_BYTES:
            raise ArtifactStoreError("artifact_too_large")
        return raw


__all__ = [
    "KINDS",
    "MAX_PUBLISHED_BYTES",
    "ArtifactConflictError",
    "ArtifactNotFoundError",
    "ArtifactStore",
    "ArtifactStoreError",
    "FileArtifactStore",
    "Kind",
    "bytes_digest",
    "digest_of",
    "object_key",
    "same_content",
    "verify_catalog",
    "verify_published",
]
