"""Pull reconciliation for the shared tenant runtime (D16F-F2-R3, D-R3-2, AR-1120-1).

The tenant runtime RETRIEVES what it serves; the Factory never pushes files into it and never
calls it to activate anything (its control channel's PUT/DELETE are disabled in this mode).
Each pass:

1. reads the tenant's AUTHORITATIVE desired versions (PostgreSQL ``agent_publications``,
   through the tenant runtime's own login: row-level security confines it to its tenant);
2. for each version desired ``active`` and not yet serving at that generation: retrieves the
   artifact (and, for an orchestrator, every pinned specialist artifact) and the catalog from
   the artifact store by content address, VERIFIES the bytes against the exact pin of the
   record (tenant, agent, version, definition hash; catalog hash), writes them into the
   version's own directory and activates it through the host's existing path, where the
   Harness verifies the pin again and the customer-signed activation (production);
3. retires every serving version that is not desired ``active`` (drain, then close);
4. reports what it observed (``serving`` / ``refused`` / ``inactive``) for the Factory.

Fail closed: if the desired state cannot be read, nothing is activated or retired in that pass
(serving versions stay; the Harness still re-checks each run's activation, so a revocation is
enforced regardless). If an artifact is missing, unverifiable or the store is unreachable, that
version is refused (reported) and never served; other versions are unaffected. Publishing an
artifact activates nothing by itself, and a stored artifact that is no longer desired, or whose
activation is revoked, never serves. Reason codes only; no artifact content is logged."""

import asyncio
import contextlib
import os
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final, Protocol

from panasa_runtime_core.config import DefinitionArtifact, DefinitionPin
from panasa_runtime_core.config.artifact_store import (
    ArtifactStore,
    ArtifactStoreError,
    digest_of,
    verify_catalog,
    verify_published,
)

if TYPE_CHECKING:
    from panasa_runtime_api.tenant_host import TenantRuntimeHost

CATALOG_FILE: Final = "catalog.json"
DEFINITIONS_DIR: Final = "definitions"


class PublicationReader(Protocol):
    """The runtime side of ``panasa_providers_postgres.publications.PgPublicationStore``."""

    async def desired_versions(self, tenant_id: str) -> list[Any]: ...

    async def report(
        self,
        tenant_id: str,
        agent_id: str,
        version: int,
        *,
        generation: int,
        state: Any,
        reason: str | None = None,
        instance_id: str | None = None,
    ) -> None: ...


@dataclass
class ReconcileResult:
    activated: list[str] = field(default_factory=list)
    unchanged: list[str] = field(default_factory=list)
    retired: list[str] = field(default_factory=list)
    refused: dict[str, str] = field(default_factory=dict)
    error: str | None = None


def _prepared(root: Path, agent_id: str, version: int) -> Path:
    """The version's directory inside the tenant root, prepared by the deployer (local
    credentials); never a path outside the root."""
    data = (root / agent_id / f"v{version}").resolve()
    if not data.is_relative_to(root) or not data.is_dir():
        raise ArtifactStoreError("agent_data_not_prepared")
    return data


def _write_all(writes: list[tuple[Path, bytes]]) -> None:
    for path, raw in writes:
        _write_if_changed(path, raw)


def _write_if_changed(path: Path, raw: bytes) -> None:
    """Atomic: a complete temporary file renamed over the target (verified bytes only)."""
    with contextlib.suppress(FileNotFoundError):
        if path.read_bytes() == raw:
            return
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
    temporary.write_bytes(raw)
    os.replace(temporary, path)


class TenantReconciler:
    def __init__(
        self,
        host: "TenantRuntimeHost",
        publications: PublicationReader,
        store: ArtifactStore,
    ) -> None:
        self._host = host
        self._publications = publications
        self._store = store
        self._applied: dict[tuple[str, int], int] = {}
        self.desired: set[tuple[str, int]] | None = None
        """F7.1 (D4): the versions desired active at the last SUCCESSFUL read (``None`` before
        the first read). The host answers 503 ``agent_initializing`` for these while they are
        not yet serving, and 404 for everything else."""
        self._reported: dict[tuple[str, int], tuple[int, str, str | None]] = {}

    async def reconcile_once(self) -> ReconcileResult:
        host = self._host
        result = ReconcileResult()
        try:
            rows = await self._publications.desired_versions(host.tenant_id)
        except Exception:
            result.error = "desired_state_unavailable"  # fail closed: change nothing
            return result
        desired = {
            (r.agent_id, r.version): r
            for r in rows
            if r.tenant_id == host.tenant_id and r.desired == "active"
        }
        self.desired = set(desired)
        for (agent, version), row in sorted(desired.items()):
            label = f"{agent}@{version}"
            serving = host.get(agent, version)
            if (
                serving is not None
                and serving.definition_hash == row.definition_hash
                and self._applied.get((agent, version)) == row.generation
            ):
                result.unchanged.append(label)
                await self._report(row, "serving", None, serving.instance_id)
                continue
            try:
                await self._materialise(row)
                activation, outcome = await host.activate(
                    agent, version, _request(row.definition_hash, row.approved_orchestrators)
                )
            except ArtifactStoreError as refused:
                result.refused[label] = refused.reason
                await self._report(row, "refused", refused.reason, None)
                continue
            except Exception as refused:
                reasons = getattr(refused, "reasons", None) or ["activation_failed"]
                result.refused[label] = str(reasons[0])
                await self._report(row, "refused", str(reasons[0])[:256], None)
                continue
            self._applied[(agent, version)] = row.generation
            (result.unchanged if outcome == "unchanged" else result.activated).append(label)
            await self._report(row, "serving", None, activation.instance_id)
        for activation in host.activations():
            key = (activation.agent_id, activation.version)
            if key in desired:
                continue
            await host.deactivate(*key)
            self._applied.pop(key, None)
            result.retired.append(f"{key[0]}@{key[1]}")
        for row in rows:
            key = (row.agent_id, row.version)
            if row.desired == "inactive" and host.get(*key) is None:
                await self._report(row, "inactive", None, None)
        return result

    async def _materialise(self, row: Any) -> None:
        """Retrieve and verify the version's inputs; write them into its own directory."""
        host = self._host
        data = await asyncio.to_thread(_prepared, host.root, row.agent_id, row.version)
        pin = DefinitionPin(
            tenant_id=host.tenant_id,
            agent_id=row.agent_id,
            version=row.version,
            definition_hash=row.definition_hash,
        )
        artifact = await self._artifact(pin)
        documents: list[tuple[DefinitionArtifact, bytes]] = [artifact]
        orchestration = artifact[0].definition.capabilities.orchestration
        for ref in orchestration.specialists if orchestration is not None else ():
            documents.append(
                await self._artifact(
                    DefinitionPin(
                        tenant_id=host.tenant_id,
                        agent_id=ref.agent_id,
                        version=ref.version,
                        definition_hash=ref.definition_hash,
                    )
                )
            )
        catalog = None
        if row.catalog_hash:
            raw = await self._store.get(host.tenant_id, "catalogs", digest_of(row.catalog_hash))
            catalog = verify_catalog(raw, row.catalog_hash)
        writes = [
            (data / DEFINITIONS_DIR / a.tenant_id / a.agent_id / f"{a.version}.json", raw)
            for a, raw in documents
        ]
        if catalog is not None:
            writes.append((data / CATALOG_FILE, catalog))
        await asyncio.to_thread(_write_all, writes)

    async def _artifact(self, pin: DefinitionPin) -> tuple[DefinitionArtifact, bytes]:
        raw = await self._store.get(pin.tenant_id, "artifacts", digest_of(pin.definition_hash))
        return verify_published(raw, pin), raw

    async def _report(
        self, row: Any, state: str, reason: str | None, instance_id: str | None
    ) -> None:
        key = (row.agent_id, row.version)
        observation = (row.generation, state, reason)
        if self._reported.get(key) == observation:
            return  # unchanged: no write on every pass
        with contextlib.suppress(Exception):  # status is informational, never authoritative
            await self._publications.report(
                self._host.tenant_id,
                row.agent_id,
                row.version,
                generation=row.generation,
                state=state,
                reason=reason,
                instance_id=instance_id,
            )
            self._reported[key] = observation


def _request(definition_hash: str, approved: Any) -> Any:
    from panasa_runtime_api.tenant_host import ActivationRequest

    return ActivationRequest(
        definition_hash=definition_hash, approved_orchestrators=sorted(approved)
    )


__all__ = ["PublicationReader", "ReconcileResult", "TenantReconciler"]
