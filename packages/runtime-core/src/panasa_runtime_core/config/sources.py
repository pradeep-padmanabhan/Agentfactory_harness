"""Definition sources (D3). The runtime loads exactly the pinned version and verifies it.

Core provides a local/mounted file source and an in-memory source (standard library
only). Object-store sources (S3 etc.) and the legacy registry adapter (DT-20) belong to
the cloud adapters, outside Core. No source here reads Factory registry tables.
"""

import asyncio
import re
from pathlib import Path
from typing import Final, Protocol, runtime_checkable

from pydantic import ValidationError

from panasa_runtime_core.config.activation import VerifiedActivation
from panasa_runtime_core.config.artifact import (
    DefinitionArtifact,
    DefinitionPin,
    verify_artifact,
)
from panasa_runtime_core.config.errors import DefinitionIntegrityError, DefinitionNotFoundError
from panasa_runtime_core.config.verified import VerifiedDefinition, _issue_verified_definition
from panasa_runtime_core.contracts.auth import AgentIdentity

MAX_ARTIFACT_BYTES: Final = 5 * 1024 * 1024
_PATH_SEGMENT: Final = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


@runtime_checkable
class AgentDefinitionSource(Protocol):
    async def load(self, identity: AgentIdentity, version: int) -> DefinitionArtifact:
        """Return exactly ``version`` for ``identity``, or raise ``DefinitionNotFoundError``.
        Never substitute another version."""
        ...


class InMemoryDefinitionSource:
    def __init__(self) -> None:
        self._artifacts: dict[tuple[str, str, int], DefinitionArtifact] = {}

    def put(self, artifact: DefinitionArtifact) -> None:
        self._artifacts[(artifact.tenant_id, artifact.agent_id, artifact.version)] = artifact

    async def load(self, identity: AgentIdentity, version: int) -> DefinitionArtifact:
        try:
            return self._artifacts[(identity.tenant_id, identity.agent_id, version)]
        except KeyError:
            raise DefinitionNotFoundError("Pinned agent definition version not found") from None


class FileDefinitionSource:
    """Reads ``<root>/<tenant_id>/<agent_id>/<version>.json`` (e.g. a mounted volume)."""

    def __init__(self, root: Path) -> None:
        self._root = Path(root).resolve()

    def path_for(self, identity: AgentIdentity, version: int) -> Path:
        for segment in (identity.tenant_id, identity.agent_id):
            if not _PATH_SEGMENT.fullmatch(segment) or segment in {".", ".."}:
                raise DefinitionNotFoundError("Agent identity is not a safe path segment")
        if not isinstance(version, int) or isinstance(version, bool) or version < 1:
            raise DefinitionNotFoundError("Definition version must be a positive integer")
        path = (self._root / identity.tenant_id / identity.agent_id / f"{version}.json").resolve()
        if not path.is_relative_to(self._root):
            raise DefinitionNotFoundError("Definition path escapes the source root")
        return path

    async def load(self, identity: AgentIdentity, version: int) -> DefinitionArtifact:
        path = self.path_for(identity, version)
        try:
            raw = await asyncio.to_thread(_read_bounded, path)
        except FileNotFoundError:
            raise DefinitionNotFoundError("Pinned agent definition version not found") from None
        try:
            return DefinitionArtifact.model_validate_json(raw)
        except ValidationError as exc:
            raise DefinitionIntegrityError(["artifact_invalid"]) from exc


def _read_bounded(path: Path) -> bytes:
    with path.open("rb") as handle:
        data = handle.read(MAX_ARTIFACT_BYTES + 1)
    if len(data) > MAX_ARTIFACT_BYTES:
        raise DefinitionIntegrityError(["artifact_too_large"])
    return data


async def _load_verified(
    source: AgentDefinitionSource, pin: DefinitionPin, activation: VerifiedActivation | None
) -> VerifiedDefinition:
    identity = AgentIdentity(tenant_id=pin.tenant_id, agent_id=pin.agent_id)
    artifact = await source.load(identity, pin.version)
    verify_artifact(artifact, pin)
    return _issue_verified_definition(
        artifact.definition, pin, artifact.definition_hash, activation
    )


async def load_pinned_definition(
    source: AgentDefinitionSource, pin: DefinitionPin
) -> VerifiedDefinition:
    """Load and verify exactly the pinned version. Any mismatch or absence prevents
    start-up; there is no fallback version. The result is the only form the Harness
    accepts (draft.4 §3, P3-F4)."""
    return await _load_verified(source, pin, None)


async def load_active_definition(
    source: AgentDefinitionSource, activation: VerifiedActivation
) -> VerifiedDefinition:
    """Config-only activation (draft.4 §5): load exactly the definition the customer
    signed (``verify_activation`` succeeded), verify it against the signed pin, and attach
    the verified activation. Replaces the unsigned ``ActiveVersionPointer`` path (P3-F6)."""
    if not isinstance(activation, VerifiedActivation):
        # Duck-typed objects with ``to_pin`` (e.g. an unsigned ActiveVersionPointer) are
        # refused: only a record that passed ``verify_activation`` may activate.
        raise TypeError("load_active_definition requires a VerifiedActivation")
    return await _load_verified(source, activation.to_pin(), activation)
