"""Shared tenant runtime supervision (D16F F2, D16F-C1, AR-1118-16), LOCAL.

``PANASA_FACTORY_RUNTIME_TOPOLOGY=per-tenant``: one ``python -m panasa_runtime_api`` process
per TENANT (``PANASA_RUNTIME_MODE=tenant-host``), never per agent. Two operations are kept
apart on purpose:

- **Provisioning a tenant runtime** (``provision_tenant``/``deprovision_tenant``): starts or
  stops the tenant's shared process with that tenant's own runtime database credential and
  its own control credential. It is tenant onboarding (and Factory start-up via
  ``prepare_tenants``), never a side effect of deploying an agent.
- **Deploying an agent version** (``start``/``stop``): writes the version's deployment inputs
  into its directory under the tenant root (the same files as per-agent supervision) and
  publishes it to the tenant runtime through its authenticated control channel. A tenant
  runtime that is not provisioned refuses the deployment (``tenant_runtime_not_provisioned``).

**Artifact-store delivery** (``PANASA_FACTORY_ARTIFACT_DELIVERY=artifact-store``, D16F-F2-R3,
AR-1120-1): the Factory never pushes a version into the runtime. Deploying writes the immutable
artifacts (the version and any pinned specialists) and the model catalog to the
content-addressed store, then records the version as desired ``active`` in PostgreSQL (gated
migration 0027) with optimistic concurrency (a stale update fails ``publication_stale`` and
changes nothing). The tenant runtime, provisioned in ``reconcile`` delivery, pulls, verifies and
activates it, and reports what it observed; the deployer waits for that report. Stopping a
version records it as desired ``inactive``. The version's directory still receives the local
credentials (the existing local secret delivery), never its definitions or catalog.

The Factory still never imports Harness code or opens runtime stores; the shared runtime
composes and verifies every agent itself. Handles keep their per-agent shape (a route prefix
on the tenant's origin), so every proxy, retention and resume path is unchanged."""

import contextlib
import json
import os
import secrets
import shutil
import signal
import subprocess
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from panasa_providers_postgres.publications import (
    PgPublicationStore,
    PublicationError,
    StalePublicationError,
)
from panasa_runtime_core.config.artifact_store import (
    ArtifactStore,
    ArtifactStoreError,
    bytes_digest,
    digest_of,
)

from panasa_factory_api.artifact_publisher import artifact_store_for
from panasa_factory_api.pgdb import PgBridge
from panasa_factory_api.settings import TEST_ACTIVATION_VALUE, FactorySettings
from panasa_factory_api.supervisor import (
    _KEEP_ENV,
    ENGINE_FACTORIES,
    READY_TIMEOUT_SECONDS,
    SPEC_FILE,
    RuntimeHandle,
    RuntimeSpec,
    RuntimeStartError,
    Supervisor,
    _free_port,
    ensure_tenant_key,
    ready_document,
    spec_fingerprint,
)

HOST_DIR: Final = "host"
CONTROL_TOKEN_FILE: Final = "control_token"  # noqa: S105 - a file name, not a secret
HOST_RECORD: Final = "host.json"
TRUST_FILE: Final = "trust.json"
ENDPOINTS_FILE: Final = "specialist_endpoints.json"
DELEGATION_KEY_FILE: Final = "delegation_key.pem"
MAX_REPLY_BYTES: Final = 256 * 1024
PUBLISHER: Final = "factory-deployer"
RECONCILE_SECONDS: Final = "0.5"  # local: the tenant runtime's pull interval
# The tenant runtime's start-up contract (``panasa_runtime_api.tenant_host``; pinned by a
# runtime test). Literal names: the Factory never imports runtime or Harness code.
ENV_MODE: Final = "PANASA_RUNTIME_MODE"
TENANT_HOST_MODE: Final = "tenant-host"
ENV_ROOT: Final = "PANASA_TENANT_RUNTIME_ROOT"
ENV_CONTROL_TOKEN_FILE: Final = "PANASA_TENANT_CONTROL_TOKEN_FILE"  # noqa: S105 - a name


@dataclass(frozen=True, slots=True)
class TenantHost:
    tenant_id: str
    port: int
    pid: int | None

    @property
    def origin(self) -> str:
        return f"http://127.0.0.1:{self.port}"


def _request(
    url: str, method: str, token: str | None = None, body: Any = None, timeout: float = 120
) -> tuple[int, Any]:
    if not url.startswith("http://127.0.0.1:"):
        raise ValueError("tenant runtimes are reached on loopback only")
    data = None if body is None else json.dumps(body).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(  # noqa: S310 - fixed loopback http (checked above)
        url, data=data, method=method, headers=headers
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(request, timeout=timeout) as response:
            raw = response.read(MAX_REPLY_BYTES + 1)
            status = int(response.status)
    except urllib.error.HTTPError as error:
        raw = error.read(MAX_REPLY_BYTES + 1)
        status = int(error.code)
    if len(raw) > MAX_REPLY_BYTES:
        raise ValueError("reply too large")
    return status, (json.loads(raw) if raw else None)


class TenantHostSupervisor(Supervisor):
    def __init__(self, settings: FactorySettings, db: PgBridge) -> None:
        super().__init__(settings, db)
        self._hosts: dict[str, subprocess.Popen[bytes]] = {}
        # file (local) or the tenant-scoped S3 publisher (D16F-R3-R1, AR-1123-1)
        self._artifact_store: ArtifactStore | None = artifact_store_for(settings)
        self._publications = PgPublicationStore(db.pools)

    # --- handles -------------------------------------------------------------------------

    def _handle(self, tenant_id: str, agent_id: str, version: int, port: int) -> RuntimeHandle:
        return RuntimeHandle(
            agent_id,
            version,
            port,
            self.data_dir(tenant_id, agent_id, version),
            path=f"/agents/{agent_id}/v{version}",
        )

    # --- tenant runtime provisioning (separate from agent deployment) ---------------------

    def _host_dir(self, tenant_id: str) -> Path:
        return self._settings.tenants_dir / tenant_id / HOST_DIR

    def _control_token(self, tenant_id: str) -> str:
        path = self._host_dir(tenant_id) / CONTROL_TOKEN_FILE
        if not path.exists():
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(secrets.token_urlsafe(48), encoding="utf-8")
            with contextlib.suppress(OSError):
                os.chmod(path, 0o600)
        return path.read_text(encoding="utf-8").strip()

    def host(self, tenant_id: str) -> TenantHost | None:
        """The tenant's recorded runtime, if it answers its control channel as THIS tenant
        with THIS tenant's control credential (never an unrelated process)."""
        try:
            record = json.loads((self._host_dir(tenant_id) / HOST_RECORD).read_text("utf-8"))
            host = TenantHost(tenant_id, int(record["port"]), record.get("pid"))
        except (OSError, ValueError, KeyError, TypeError):
            return None
        try:
            status, listed = _request(
                host.origin + "/control/agents", "GET", self._control_token(tenant_id), timeout=5
            )
        except (OSError, urllib.error.URLError, ValueError):
            return None
        if status != 200 or not isinstance(listed, dict) or listed.get("tenant_id") != tenant_id:
            return None
        return host

    def provisioned(self, tenant_id: str) -> bool:
        return self.host(tenant_id) is not None

    def prepare_tenants(self, tenants: list[str]) -> None:
        for tenant in tenants:
            with contextlib.suppress(RuntimeStartError):
                self.provision_tenant(tenant)

    def _host_env(self, tenant_id: str, port: int) -> dict[str, str]:
        env = {k: v for k, v in os.environ.items() if k.upper() in _KEEP_ENV}
        env.update(
            {
                "PYTHONDONTWRITEBYTECODE": "1",
                "RUNTIME_ENVIRONMENT": self._settings.environment,
                "PANASA_DEPLOYMENT_TARGET": "local",
                "PANASA_MODEL_MODE": "mock",
                ENV_MODE: TENANT_HOST_MODE,
                "TENANT_ID": tenant_id,
                ENV_ROOT: str(self._settings.runtimes_dir / tenant_id),
                ENV_CONTROL_TOKEN_FILE: str(self._host_dir(tenant_id) / CONTROL_TOKEN_FILE),
                "PANASA_ALLOW_PIN_ONLY": "true",
                # D16F F7-D2: the tenant host needs the mode explicitly (local supervision only)
                "PANASA_TENANT_ACTIVATION": "pin-only",
                "PANASA_ENGINE": self._settings.engine,
                "PANASA_RUNTIME_PORT": str(port),
                "PANASA_RECOVERY_INTERVAL_SECONDS": "2",
                "PANASA_EGRESS_GUARD_FILE": str(self._settings.data_dir / "egress_attempts.log"),
                # Every durable store and the knowledge index on PostgreSQL through the
                # tenant's OWN runtime role: one process never holds two tenants' credentials.
                "PANASA_STORE_BACKEND": "postgres",
                "PANASA_KB_BACKEND": "postgres",
                **self._settings.database.runtime_env(tenant_id),
            }
        )
        if self._settings.run_timeout_seconds:
            env["PANASA_RUN_TIMEOUT_SECONDS"] = self._settings.run_timeout_seconds
        if self._artifact_store is not None:  # D16F-F2-R3: the runtime pulls
            env["PANASA_TENANT_DELIVERY"] = "reconcile"
            env["PANASA_ARTIFACT_STORE"] = self._settings.artifact_store
            if self._settings.artifact_store == "file":
                env["PANASA_ARTIFACT_STORE_DIR"] = str(self._settings.artifact_store_dir)
            env["PANASA_TENANT_RECONCILE_SECONDS"] = RECONCILE_SECONDS
        if self._settings.orchestrator_test_activation:
            # H-6: deployment environment only; the host passes it to orchestrator
            # compositions only, which still refuse in production.
            env["PANASA_ORCHESTRATOR_TEST_ACTIVATION"] = TEST_ACTIVATION_VALUE
        return env

    def provision_tenant(self, tenant_id: str) -> TenantHost:
        """Start (or adopt) the tenant's shared runtime. Idempotent."""
        python = self._settings.runtime_python
        if python is None:
            raise RuntimeStartError("runtime_python_not_configured")
        if self._artifact_store is not None and not self._publications_activated(tenant_id):
            raise RuntimeStartError("publications_not_activated")  # gated migration 0027
        existing = self.host(tenant_id)
        if existing is not None:
            if self._delivery_of(existing) != self._expected_delivery:
                # never adopt a runtime fed another way (a pull runtime must not be pushed to,
                # and a control runtime would never pull): re-provision it explicitly
                raise RuntimeStartError("tenant_runtime_delivery_mismatch")
            return existing
        folder = self._host_dir(tenant_id)
        folder.mkdir(parents=True, exist_ok=True)
        (self._settings.runtimes_dir / tenant_id).mkdir(parents=True, exist_ok=True)
        self._control_token(tenant_id)
        port = _free_port()
        log = (folder / "runtime.log").open("ab")
        try:
            popen = subprocess.Popen(  # noqa: S603 - fixed argv, our own module
                [str(python), "-m", "panasa_runtime_api"],
                env=self._host_env(tenant_id, port),
                stdout=log,
                stderr=subprocess.STDOUT,
            )
        except OSError:
            log.close()
            raise RuntimeStartError("tenant_runtime_start_failed") from None
        (folder / HOST_RECORD).write_text(json.dumps({"port": port, "pid": popen.pid}), "utf-8")
        deadline = time.monotonic() + READY_TIMEOUT_SECONDS
        while time.monotonic() < deadline:
            if popen.poll() is not None:
                raise RuntimeStartError(f"tenant_runtime_exited_{popen.returncode}")
            host = self.host(tenant_id)
            if host is not None:
                self._hosts[tenant_id] = popen
                return host
            time.sleep(0.25)
        popen.kill()
        raise RuntimeStartError("tenant_runtime_not_ready")

    def deprovision_tenant(self, tenant_id: str) -> None:
        """Tenant deactivation: the shared runtime stops (every agent of the tenant stops
        serving). Durable data (state, checkpoints, audit) is kept."""
        popen = self._hosts.pop(tenant_id, None)
        if popen is not None and popen.poll() is None:
            popen.terminate()
            with contextlib.suppress(subprocess.TimeoutExpired):
                popen.wait(timeout=15)
            if popen.poll() is None:
                popen.kill()
        elif popen is None:
            host = self.host(tenant_id)  # a runtime of a previous Factory, proven ours
            if host is not None and host.pid is not None:
                with contextlib.suppress(OSError):
                    os.kill(host.pid, getattr(signal, "SIGKILL", signal.SIGTERM))
                deadline = time.monotonic() + 15
                while time.monotonic() < deadline and self.host(tenant_id) is not None:
                    time.sleep(0.2)
        with contextlib.suppress(OSError):
            (self._host_dir(tenant_id) / HOST_RECORD).unlink()
        with self._db.transaction(tenant_id) as db:
            db.execute(
                "UPDATE runtimes SET status = 'stopped' WHERE tenant_id = ? AND status = 'running'",
                (tenant_id,),
            )

    # --- agent deployment into the tenant runtime -----------------------------------------

    @property
    def _expected_delivery(self) -> str:
        return "reconcile" if self._artifact_store is not None else "control"

    def _delivery_of(self, host: TenantHost) -> str | None:
        try:
            status, resources = _request(
                host.origin + "/control/resources",
                "GET",
                self._control_token(host.tenant_id),
                timeout=5,
            )
        except (OSError, urllib.error.URLError, ValueError):
            return None
        if status != 200 or not isinstance(resources, dict):
            return None
        delivery = resources.get("delivery")
        return delivery if isinstance(delivery, str) else None

    def _publications_activated(self, tenant_id: str) -> bool:
        with self._db.connect(tenant_id) as db:
            row = db.execute("SELECT to_regclass('panasa.agent_publications')").fetchone()
        return row is not None and row[0] is not None

    def _write_inputs(self, data: Path, spec: RuntimeSpec) -> None:
        if self._artifact_store is None:
            super()._write_inputs(data, spec)
            return
        # artifact-store delivery: definitions and catalog are published, never written here;
        # the directory only receives the local credentials
        data.mkdir(parents=True, exist_ok=True)

    def _write_definitions(self, definitions: Path, artifacts: tuple[str, ...]) -> None:
        """The agent may be serving from these files: write each atomically, then remove
        files no longer part of the spec (never an empty directory in between)."""
        wanted: set[Path] = set()
        for document in artifacts:
            artifact = json.loads(document)
            target = definitions / artifact["tenant_id"] / artifact["agent_id"]
            target.mkdir(parents=True, exist_ok=True)
            final = target / f"{artifact['version']}.json"
            temporary = final.with_suffix(".json.tmp")
            temporary.write_text(document, encoding="utf-8")
            os.replace(temporary, final)
            wanted.add(final.resolve())
        if definitions.is_dir():
            for path in definitions.rglob("*.json"):
                if path.resolve() not in wanted:
                    path.unlink()

    def _agent_files(self, spec: RuntimeSpec, data: Path) -> None:
        """What per-agent supervision passes through the environment, as files in the
        agent's own directory (the host derives the environment from them)."""
        key_file, trust = ensure_tenant_key(self._settings, spec.tenant_id)
        for name in (TRUST_FILE, ENDPOINTS_FILE, DELEGATION_KEY_FILE):
            with contextlib.suppress(FileNotFoundError):
                (data / name).unlink()
        if spec.role == "orchestrator":
            shutil.copyfile(key_file, data / DELEGATION_KEY_FILE)
            (data / ENDPOINTS_FILE).write_text(
                json.dumps(dict(spec.specialist_endpoints)), encoding="utf-8"
            )
        elif spec.approved_orchestrators:
            shutil.copyfile(trust, data / TRUST_FILE)

    def start(self, spec: RuntimeSpec, *, adopt: bool = False) -> RuntimeHandle:
        del adopt  # an activation still serving the exact spec is always kept
        if spec.role == "orchestrator" and not self._settings.orchestrator_test_activation:
            raise RuntimeStartError("orchestration_not_available")  # H-6
        host = self.host(spec.tenant_id)
        if host is None:
            raise RuntimeStartError("tenant_runtime_not_provisioned")
        fingerprint = spec_fingerprint(spec, self._settings.engine)
        handle = self._handle(spec.tenant_id, spec.agent_id, spec.version, host.port)
        if self._row_port(spec) == host.port and self.serving(spec, fingerprint):
            return handle  # never re-published merely because something else was deployed
        self._approve_pins(spec)
        data = self._prepare(spec)
        self._agent_files(spec, data)
        if self._artifact_store is not None:
            self._publish(spec)
        else:
            self._push(host, spec)
        self._check_ready(handle, spec)
        (data / SPEC_FILE).write_text(fingerprint, encoding="utf-8")
        with self._db.transaction(spec.tenant_id) as db:
            db.execute(
                "INSERT INTO runtimes VALUES (?, ?, ?, ?, ?, 'running', ?) ON CONFLICT "
                "(tenant_id, agent_id, version) DO UPDATE SET port = excluded.port, data_dir = "
                "excluded.data_dir, status = excluded.status, pid = excluded.pid",
                (spec.tenant_id, spec.agent_id, spec.version, host.port, str(data), host.pid),
            )
        return handle

    def _push(self, host: TenantHost, spec: RuntimeSpec) -> None:
        """Control-channel delivery (F2)."""
        try:
            status, reply = _request(
                f"{host.origin}/control/agents/{spec.agent_id}/versions/{spec.version}",
                "PUT",
                self._control_token(spec.tenant_id),
                {
                    "definition_hash": spec.definition_hash,
                    "approved_orchestrators": list(spec.approved_orchestrators),
                },
            )
        except (OSError, urllib.error.URLError, ValueError):
            raise RuntimeStartError("tenant_runtime_unreachable") from None
        if status != 200:
            reasons = reply.get("detail", {}).get("reasons") if isinstance(reply, dict) else None
            first = reasons[0] if isinstance(reasons, list) and reasons else "activation_refused"
            raise RuntimeStartError(f"activation_refused:{first}"[:128])

    def _publish(self, spec: RuntimeSpec) -> None:
        """Artifact-store delivery (D16F-F2-R3): store the immutable inputs, record the version
        as desired ``active`` (optimistic concurrency), then wait for the tenant runtime's own
        report that it pulled, verified and is serving it."""
        store, tenant = self._artifact_store, spec.tenant_id
        if store is None:
            raise RuntimeStartError("artifact_store_not_configured")
        catalog = self._settings.catalog_file.read_bytes()
        try:
            for document in spec.artifacts:
                artifact = json.loads(document)
                if artifact.get("tenant_id") != tenant:
                    raise RuntimeStartError("artifact_tenant_mismatch")
                self._db.run(
                    store.put(
                        tenant,
                        "artifacts",
                        digest_of(str(artifact["definition_hash"])),
                        document.encode("utf-8"),
                    )
                )
            self._db.run(store.put(tenant, "catalogs", bytes_digest(catalog), catalog))
        except ArtifactStoreError as failed:
            raise RuntimeStartError(f"artifact_store:{failed.reason}") from None
        approved = sorted(spec.approved_orchestrators)
        try:
            row = self._db.run(self._publications.get(tenant, spec.agent_id, spec.version))
            if row is None:
                row = self._db.run(
                    self._publications.publish(
                        tenant,
                        spec.agent_id,
                        spec.version,
                        definition_hash=spec.definition_hash,
                        catalog_hash=f"sha256:{bytes_digest(catalog)}",
                        role=spec.role,
                        approved_orchestrators=approved,
                        actor=PUBLISHER,
                        reason="deploy",
                    )
                )
            elif row.definition_hash != spec.definition_hash:
                raise RuntimeStartError("publication_conflict")
            elif row.desired != "active" or list(row.approved_orchestrators) != approved:
                row = self._db.run(
                    self._publications.change(
                        tenant,
                        spec.agent_id,
                        spec.version,
                        expected_generation=row.generation,
                        desired="active",
                        approved_orchestrators=approved,
                        actor=PUBLISHER,
                        reason="deploy",
                    )
                )
        except StalePublicationError:
            raise RuntimeStartError("publication_stale") from None
        except PublicationError as failed:
            raise RuntimeStartError(f"publication:{failed.reason}") from None
        self._await_observed(spec, row.generation, "serving")

    def _await_observed(self, spec: RuntimeSpec, generation: int, state: str) -> None:
        deadline = time.monotonic() + READY_TIMEOUT_SECONDS
        while time.monotonic() < deadline:
            observed = self._db.run(
                self._publications.observed(spec.tenant_id, spec.agent_id, spec.version)
            )
            if observed is not None and observed.generation >= generation:
                if observed.state == state:
                    return
                if observed.state == "refused":
                    reason = observed.reason or "activation_refused"
                    raise RuntimeStartError(f"activation_refused:{reason}"[:128])
            time.sleep(0.2)
        raise RuntimeStartError("publication_not_observed")

    def _check_ready(self, handle: RuntimeHandle, spec: RuntimeSpec) -> None:
        try:
            ready = ready_document(handle.url)
        except (OSError, urllib.error.URLError, ValueError):
            raise RuntimeStartError("runtime_not_ready") from None
        if ready is None or (
            ready.get("agent_id"),
            ready.get("version"),
            ready.get("definition_hash"),
        ) != (spec.agent_id, spec.version, spec.definition_hash):
            raise RuntimeStartError("runtime_pin_mismatch")
        if ready.get("engine_factory") != ENGINE_FACTORIES[self._settings.engine]:
            raise RuntimeStartError("runtime_engine_mismatch")

    def stop(self, tenant_id: str, agent_id: str, version: int) -> None:
        """Deactivate ONE agent version in the tenant runtime (the others keep serving)."""
        if self._artifact_store is not None:
            self._unpublish(tenant_id, agent_id, version)
        host = None if self._artifact_store is not None else self.host(tenant_id)
        if host is not None:
            with contextlib.suppress(OSError, urllib.error.URLError, ValueError):
                _request(
                    f"{host.origin}/control/agents/{agent_id}/versions/{version}",
                    "DELETE",
                    self._control_token(tenant_id),
                )
        with self._db.transaction(tenant_id) as db:
            db.execute(
                "UPDATE runtimes SET status = 'stopped' WHERE tenant_id = ? AND agent_id = ? AND "
                "version = ?",
                (tenant_id, agent_id, version),
            )

    def _unpublish(self, tenant_id: str, agent_id: str, version: int) -> None:
        """Record the version as desired ``inactive`` (a stale read is retried once with the
        fresh generation); the runtime retires it on its next pass."""
        spec = RuntimeSpec(tenant_id, agent_id, version, "standard", (), "sha256:" + "0" * 64)
        for _ in range(2):
            row = self._db.run(self._publications.get(tenant_id, agent_id, version))
            if row is None or row.desired == "inactive":
                return
            try:
                row = self._db.run(
                    self._publications.change(
                        tenant_id,
                        agent_id,
                        version,
                        expected_generation=row.generation,
                        desired="inactive",
                        actor=PUBLISHER,
                        reason="retire",
                    )
                )
            except StalePublicationError:
                continue
            with contextlib.suppress(RuntimeStartError):
                self._await_observed(spec, row.generation, "inactive")
            return

    def instances(self, tenant_id: str) -> dict[tuple[str, int], str]:
        """``(agent, version) -> instance id`` of every activation (changes on recompose)."""
        host = self.host(tenant_id)
        if host is None:
            return {}
        _, listed = _request(
            host.origin + "/control/agents", "GET", self._control_token(tenant_id), timeout=5
        )
        return {
            (str(i["agent_id"]), int(i["version"])): str(i["instance_id"])
            for i in listed.get("items", [])
        }

    def kill(self, agent_id: str, version: int) -> None:
        """TEST SUPPORT: a hard crash of the shared runtime serving this agent version
        (every agent of that tenant goes down with it)."""
        del version
        for tenant, popen in list(self._hosts.items()):
            if (self._settings.runtimes_dir / tenant / agent_id).is_dir():
                self._hosts.pop(tenant, None)
                popen.kill()
                popen.wait(timeout=30)

    def stop_all(self) -> None:
        for tenant, popen in list(self._hosts.items()):
            if popen.poll() is None:
                popen.kill()
                popen.wait(timeout=30)
            self._hosts.pop(tenant, None)


__all__ = ["TenantHost", "TenantHostSupervisor"]
