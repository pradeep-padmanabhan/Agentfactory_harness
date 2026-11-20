"""Local, version-aware runtime supervision (NP-D5/NP-D6). One ``python -m
panasa_runtime_api`` process per (agent, version), on a loopback port, with its own data
directory. The Factory never imports Harness code and never opens runtime stores: it
writes the runtime's deployment inputs (pinned artifact, catalog, credentials, trust and
endpoint files) and talks to the process over loopback HTTP only.

Tenant delegation key (D11-A5: one customer key per tenant trust domain): a local Ed25519
key per tenant. Orchestrator runtimes get the private key file; specialists only the
PUBLIC key (trust file)."""

import contextlib
import hashlib
import json
import os
import secrets
import shutil
import signal
import socket
import subprocess
import time
import urllib.error
import urllib.request
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from panasa_runtime_core.contracts.operator_assertion import OperatorAction

from panasa_factory_api import operator_assertion, runtime_principal
from panasa_factory_api.operator_assertion import FileKeyRing
from panasa_factory_api.pgdb import PgBridge
from panasa_factory_api.settings import TEST_ACTIVATION_VALUE, FactorySettings

_KEEP_ENV: Final = (
    "PATH",
    "SYSTEMROOT",
    "SYSTEMDRIVE",
    "TEMP",
    "TMP",
    "USERPROFILE",
    "WINDIR",
    "HOME",
)
READY_TIMEOUT_SECONDS: Final = 90.0
ENGINE_FACTORIES: Final = {"local": "LocalTestEngineFactory", "langgraph": "LangGraphEngineFactory"}


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _token() -> str:
    return secrets.token_urlsafe(32)


def tenant_key_id(tenant_id: str) -> str:
    return f"local-delegation-{tenant_id}"  # the local runtime signer's key id


def ensure_tenant_key(settings: FactorySettings, tenant_id: str) -> tuple[Path, Path]:
    """(private key file, public trust file) for the tenant; created once."""
    folder = settings.tenants_dir / tenant_id
    folder.mkdir(parents=True, exist_ok=True)
    key_file, trust_file = folder / "delegation_key.pem", folder / "trust.json"
    if not key_file.exists():
        private = ed25519.Ed25519PrivateKey.generate()
        key_file.write_bytes(
            private.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        with contextlib.suppress(OSError):
            os.chmod(key_file, 0o600)
    if not trust_file.exists():
        private_key = serialization.load_pem_private_key(key_file.read_bytes(), password=None)
        if not isinstance(private_key, ed25519.Ed25519PrivateKey):
            raise ValueError("tenant delegation key is not Ed25519")
        public = private_key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        trust_file.write_text(
            json.dumps(
                {
                    "key_id": tenant_key_id(tenant_id),
                    "tenant_id": tenant_id,
                    "algorithm": "ED25519",
                    "public_key_pem": public.decode("ascii"),
                },
                sort_keys=True,
            ),
            encoding="utf-8",
        )
    return key_file, trust_file


@dataclass(frozen=True, slots=True)
class RuntimeSpec:
    """What one runtime needs (all deployment inputs; never anything from a caller)."""

    tenant_id: str
    agent_id: str
    version: int
    role: str
    artifacts: tuple[str, ...]
    """Artifact JSON documents to place in the runtime's definitions directory: its own
    first, then (orchestrator) the pinned specialists or (specialist) approved orchestrators."""
    definition_hash: str
    approved_orchestrators: tuple[str, ...] = ()
    specialist_endpoints: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True, slots=True)
class RuntimeHandle:
    agent_id: str
    version: int
    port: int
    data_dir: Path
    path: str = ""
    """D16F F2: the agent's route prefix on a shared tenant runtime (empty per agent)."""

    @property
    def origin(self) -> str:
        """The runtime process's bare origin (delegation endpoints are origins)."""
        return f"http://127.0.0.1:{self.port}"

    @property
    def url(self) -> str:
        return self.origin + self.path

    def agent_token(self) -> str:
        """The runtime's local service credential (resume after a HITL decision)."""
        return (self.data_dir / "developer_token").read_text(encoding="utf-8").strip()

    def principal_token(self, tenant_id: str, user_id: str, scopes: tuple[str, ...]) -> str:
        """D13-11: the VERIFIED Factory user, with only the runtime scopes on their account
        record, for one call to this runtime (60 s, single use)."""
        return runtime_principal.mint(
            self.data_dir / runtime_principal.KEY_FILE,
            tenant_id=tenant_id,
            agent_id=self.agent_id,
            user_id=user_id,
            scopes=scopes,
        )

    def operator_token(self) -> str:
        return (self.data_dir / "operator_token").read_text(encoding="utf-8").strip()


SPEC_FILE: Final = "spec.sha256"
TERMINAL_RUN_STATUSES: Final = frozenset({"completed", "failed", "cancelled"})
"""Every other run summary status (running, pending_review, or unknown) keeps a runtime."""


def spec_fingerprint(spec: "RuntimeSpec", engine: str) -> str:
    """Everything a runtime is started from: a runtime already serving the same
    fingerprint is never restarted (Step 4: no termination merely because something
    else was deployed)."""
    document = {
        "tenant": spec.tenant_id,
        "agent": spec.agent_id,
        "version": spec.version,
        "role": spec.role,
        "hash": spec.definition_hash,
        "artifacts": sorted(spec.artifacts),
        "approved": sorted(spec.approved_orchestrators),
        "endpoints": sorted(spec.specialist_endpoints),
        "engine": engine,
    }
    raw = json.dumps(document, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


@dataclass(frozen=True, slots=True)
class RuntimeWork:
    """What a runtime is still doing (from its operator API; ids and counts only)."""

    running: int
    pending_review: int
    pending_reviews: int

    @property
    def active(self) -> bool:
        return bool(self.running or self.pending_review or self.pending_reviews)


class RuntimeStartError(RuntimeError):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


class Supervisor:
    def __init__(self, settings: FactorySettings, db: PgBridge) -> None:
        self._settings = settings
        self._db = db
        self._procs: dict[tuple[str, int], subprocess.Popen[bytes]] = {}
        # D-1: this deployment's operator-assertion key ring (its own trust boundary)
        self._assertions = FileKeyRing(settings.data_dir / "operator_assertion")

    def operator_assertion(
        self,
        handle: "RuntimeHandle",
        tenant_id: str,
        subject: str,
        action: OperatorAction,
        resource: str,
        decision: str,
        run_id: str | None = None,
        tool_name: str | None = None,
    ) -> str:
        """A signed assertion for ONE decision by an authenticated, authorised human.
        Callers check the grant and separation of duties BEFORE calling this."""
        return self.operator_assertion_for(
            tenant_id,
            handle.agent_id,
            handle.version,
            subject,
            action,
            resource,
            decision,
            run_id,
            tool_name,
        )

    def operator_assertion_for(
        self,
        tenant_id: str,
        agent_id: str,
        version: int,
        subject: str,
        action: OperatorAction,
        resource: str,
        decision: str,
        run_id: str | None = None,
        tool_name: str | None = None,
    ) -> str:
        """The same, for an agent VERSION that need not be running (ACT-1: a reconciliation
        item binds to the version it ran under, which may be retired). Callers take the
        version, run and tool from the database, never from a request."""
        return operator_assertion.mint(
            self._assertions,
            tenant_id=tenant_id,
            agent_id=agent_id,
            version=version,
            subject=subject,
            action=action,
            resource=resource,
            decision=decision,
            run_id=run_id,
            tool_name=tool_name,
        )

    def operator_signing_key(self) -> tuple[str, str]:
        """``(issuer, current key id)``: what the next assertion will be signed with
        (checked against the K-2a registry before signing)."""
        return self._assertions.issuer, self._assertions.current_kid

    def rotate_operator_keys(self) -> str:
        """A new signing key; previous keys stay trusted until retired. Republished to
        every runtime this Factory manages."""
        kid = self._assertions.rotate()
        self._publish_operator_trust()
        return kid

    def retire_operator_key(self, kid: str) -> None:
        self._assertions.retire(kid)
        self._publish_operator_trust()

    def _publish_operator_trust(self) -> None:
        root = self._settings.runtimes_dir
        if not root.exists():
            return
        for data in root.glob("*/*/v*"):
            if data.is_dir():
                operator_assertion.write_trust(self._assertions, data)

    def data_dir(self, tenant_id: str, agent_id: str, version: int) -> Path:
        return self._settings.runtimes_dir / tenant_id / agent_id / f"v{version}"

    def _handle(self, tenant_id: str, agent_id: str, version: int, port: int) -> RuntimeHandle:
        """Every handle is built here (the shared tenant topology adds a route prefix)."""
        return RuntimeHandle(agent_id, version, port, self.data_dir(tenant_id, agent_id, version))

    def prepare_tenants(self, tenants: list[str]) -> None:
        """Per-agent supervision has no tenant runtime to provision."""
        del tenants

    def handle(self, tenant_id: str, agent_id: str, version: int) -> RuntimeHandle | None:
        with self._db.connect(tenant_id) as db:
            row = db.execute(
                "SELECT port, data_dir FROM runtimes WHERE tenant_id = ? AND agent_id = ? AND "
                "version = ? AND status = 'running'",
                (tenant_id, agent_id, version),
            ).fetchone()
        return None if row is None else self._handle(tenant_id, agent_id, version, int(row[0]))

    def running(self, tenant_id: str) -> list[RuntimeHandle]:
        with self._db.connect(tenant_id) as db:
            rows = db.execute(
                "SELECT agent_id, version, port, data_dir FROM runtimes WHERE tenant_id = ? AND "
                "status = 'running' ORDER BY agent_id, version",
                (tenant_id,),
            ).fetchall()
        return [self._handle(tenant_id, r[0], int(r[1]), int(r[2])) for r in rows]

    def _prepare(self, spec: RuntimeSpec) -> Path:
        data = self.data_dir(spec.tenant_id, spec.agent_id, spec.version)
        self._write_inputs(data, spec)
        runtime_principal.ensure_key(data)
        operator_assertion.write_trust(self._assertions, data)  # D-1: public keys only
        for name in ("developer_token", "operator_token"):
            if not (data / name).exists():
                (data / name).write_text(_token(), encoding="utf-8")
        return data

    def _write_inputs(self, data: Path, spec: RuntimeSpec) -> None:
        """The version's definitions and model catalog (D16F-F2-R3: an artifact-store
        deployer publishes them instead and the runtime pulls them)."""
        self._write_definitions(data / "definitions", spec.artifacts)
        shutil.copyfile(self._settings.catalog_file, data / "catalog.json")

    def _write_definitions(self, definitions: Path, artifacts: tuple[str, ...]) -> None:
        """Rewritten from the Factory's immutable versions (the runtime is stopped)."""
        if definitions.exists():
            shutil.rmtree(definitions)
        for document in artifacts:
            artifact = json.loads(document)
            target = definitions / artifact["tenant_id"] / artifact["agent_id"]
            target.mkdir(parents=True, exist_ok=True)
            (target / f"{artifact['version']}.json").write_text(document, encoding="utf-8")

    def _env(self, spec: RuntimeSpec, data: Path, port: int) -> dict[str, str]:
        env = {k: v for k, v in os.environ.items() if k.upper() in _KEEP_ENV}
        env.update(
            {
                "PYTHONDONTWRITEBYTECODE": "1",
                "RUNTIME_ENVIRONMENT": self._settings.environment,
                "PANASA_DEPLOYMENT_TARGET": "local",
                "PANASA_MODEL_MODE": "mock",
                "PANASA_LOCAL_DATA_DIR": str(data),
                "PANASA_MODEL_CATALOG_FILE": str(data / "catalog.json"),
                "TENANT_ID": spec.tenant_id,
                "AGENT_ID": spec.agent_id,
                "AGENT_DEFINITION_VERSION": str(spec.version),
                "AGENT_DEFINITION_HASH": spec.definition_hash,
                "PANASA_ALLOW_PIN_ONLY": "true",
                "PANASA_ENGINE": self._settings.engine,
                "PANASA_RUNTIME_PORT": str(port),
                "PANASA_RECOVERY_INTERVAL_SECONDS": "2",
                "PANASA_EGRESS_GUARD_FILE": str(self._settings.data_dir / "egress_attempts.log"),
                # D16-C: EVERY durable store (state, HITL, quota, memory, audit, delegation,
                # run trees, the G-O1 tree ledger) and the knowledge index on PostgreSQL,
                # through the tenant's OWN runtime role. The runtime receives only its own
                # tenant's runtime credential (a password file), never the Factory's.
                "PANASA_STORE_BACKEND": "postgres",
                "PANASA_KB_BACKEND": "postgres",
                **self._settings.database.runtime_env(spec.tenant_id),
            }
        )
        if self._settings.run_timeout_seconds:
            env["PANASA_RUN_TIMEOUT_SECONDS"] = self._settings.run_timeout_seconds
        _, trust = ensure_tenant_key(self._settings, spec.tenant_id)
        if spec.role == "orchestrator":
            key, _ = ensure_tenant_key(self._settings, spec.tenant_id)
            shutil.copyfile(key, data / "delegation_key.pem")
            endpoints = data / "specialist_endpoints.json"
            endpoints.write_text(json.dumps(dict(spec.specialist_endpoints)), encoding="utf-8")
            env["PANASA_SPECIALIST_ENDPOINTS"] = str(endpoints)
            env["PANASA_ORCHESTRATOR_TEST_ACTIVATION"] = TEST_ACTIVATION_VALUE
        elif spec.approved_orchestrators:
            env["PANASA_DELEGATION_TRUST_FILES"] = str(trust)
            env["PANASA_APPROVED_ORCHESTRATORS"] = ",".join(spec.approved_orchestrators)
        return env

    def start(self, spec: RuntimeSpec, *, adopt: bool = False) -> RuntimeHandle:
        """``adopt``: after a Factory restart, keep a runtime that is still serving the
        exact same pin and hash on its recorded port instead of starting a second one."""
        python = self._settings.runtime_python
        if python is None:
            raise RuntimeStartError("runtime_python_not_configured")
        if spec.role == "orchestrator" and not self._settings.orchestrator_test_activation:
            raise RuntimeStartError("orchestration_not_available")  # H-6
        existing = self._row_port(spec)
        fingerprint = spec_fingerprint(spec, self._settings.engine)
        if not adopt and existing is not None and self.serving(spec, fingerprint):
            # Already serving exactly this spec: never restarted merely because something
            # else (a new orchestrator version, another agent) was deployed.
            return RuntimeHandle(
                spec.agent_id,
                spec.version,
                existing,
                self.data_dir(spec.tenant_id, spec.agent_id, spec.version),
            )
        if adopt and existing is not None:
            adopted = RuntimeHandle(
                spec.agent_id,
                spec.version,
                existing,
                self.data_dir(spec.tenant_id, spec.agent_id, spec.version),
            )
            with contextlib.suppress(OSError, urllib.error.URLError, ValueError):
                ready = ready_document(adopted.url)
                if ready is not None and (
                    ready.get("agent_id"),
                    ready.get("version"),
                    ready.get("definition_hash"),
                ) == (spec.agent_id, spec.version, spec.definition_hash):
                    return adopted
        self.stop(spec.tenant_id, spec.agent_id, spec.version)
        self._approve_pins(spec)
        data = self._prepare(spec)
        port = existing or _free_port()
        log = (data / "runtime.log").open("ab")
        try:
            popen = subprocess.Popen(  # noqa: S603 - fixed argv, our own module
                [str(python), "-m", "panasa_runtime_api"],
                env=self._env(spec, data, port),
                stdout=log,
                stderr=subprocess.STDOUT,
            )
        except OSError:
            log.close()
            raise RuntimeStartError("runtime_start_failed") from None
        handle = RuntimeHandle(spec.agent_id, spec.version, port, data)
        try:
            self._wait_ready(popen, handle, spec)
        except RuntimeStartError:
            popen.kill()
            raise
        self._procs[(spec.agent_id, spec.version)] = popen
        (data / SPEC_FILE).write_text(fingerprint, encoding="utf-8")
        with self._db.transaction(spec.tenant_id) as db:
            db.execute(
                "INSERT INTO runtimes VALUES (?, ?, ?, ?, ?, 'running', ?) ON CONFLICT "
                "(tenant_id, agent_id, version) DO UPDATE SET port = excluded.port, data_dir = "
                "excluded.data_dir, status = excluded.status, pid = excluded.pid",
                (spec.tenant_id, spec.agent_id, spec.version, port, str(data), popen.pid),
            )
        return handle

    def _approve_pins(self, spec: RuntimeSpec) -> None:
        """The deployer approves the exact pinned versions this runtime may delegate to or
        accept from (runtimes can only READ approvals). Every artifact in the spec other
        than the runtime's own is an approved pin, with its exact definition hash."""
        rows = []
        for raw in spec.artifacts:
            artifact = json.loads(raw)
            key = (artifact["agent_id"], int(artifact["version"]))
            if key != (spec.agent_id, spec.version):
                rows.append((spec.tenant_id, *key, artifact["definition_hash"]))
        if not rows:
            return
        with self._db.transaction(spec.tenant_id) as db:
            for row in rows:
                db.execute(
                    "INSERT INTO approved_agents VALUES (?, ?, ?, ?, true) ON CONFLICT "
                    "(tenant_id, agent_id, version) DO UPDATE SET definition_hash = "
                    "excluded.definition_hash, approved = true",
                    row,
                )

    def serving(self, spec: RuntimeSpec, fingerprint: str | None = None) -> bool:
        """The recorded runtime for this pin answers as exactly this pin AND was started
        from the same spec."""
        port = self._row_port(spec)
        if port is None:
            return False
        data = self.data_dir(spec.tenant_id, spec.agent_id, spec.version)
        try:
            stored = (data / SPEC_FILE).read_text(encoding="utf-8").strip()
        except OSError:
            return False
        if stored != (fingerprint or spec_fingerprint(spec, self._settings.engine)):
            return False
        try:
            ready = ready_document(
                self._handle(spec.tenant_id, spec.agent_id, spec.version, port).url
            )
        except (OSError, urllib.error.URLError, ValueError):
            return False
        return ready is not None and (
            ready.get("agent_id"),
            ready.get("version"),
            ready.get("definition_hash"),
        ) == (spec.agent_id, spec.version, spec.definition_hash)

    def work(self, handle: RuntimeHandle) -> RuntimeWork | None:
        """Active runs and pending reviews of one runtime; ``None`` if it cannot be asked
        (callers treat that as busy/retained: fail safe)."""
        token = handle.operator_token()
        try:
            runs = _get_json(handle.url + "/operator/runs", token)
            reviews = _get_json(handle.url + "/operator/reviews", token)
        except (OSError, urllib.error.URLError, ValueError):
            return None
        statuses = [str(r.get("status")) for r in runs.get("items") or [] if isinstance(r, dict)]
        return RuntimeWork(
            running=sum(
                1 for st in statuses if st not in TERMINAL_RUN_STATUSES and st != "pending_review"
            ),
            pending_review=statuses.count("pending_review"),
            pending_reviews=sum(
                1
                for r in reviews.get("items") or []
                if isinstance(r, dict) and str(r.get("status", "")).lower() == "pending"
            ),
        )

    def _row_port(self, spec: RuntimeSpec) -> int | None:
        with self._db.connect(spec.tenant_id) as db:
            row = db.execute(
                "SELECT port FROM runtimes WHERE tenant_id = ? AND agent_id = ? AND version = ?",
                (spec.tenant_id, spec.agent_id, spec.version),
            ).fetchone()
        return None if row is None else int(row[0])

    def _wait_ready(
        self, popen: subprocess.Popen[bytes], handle: RuntimeHandle, spec: RuntimeSpec
    ) -> None:
        deadline = time.monotonic() + READY_TIMEOUT_SECONDS
        while time.monotonic() < deadline:
            if popen.poll() is not None:
                raise RuntimeStartError(f"runtime_exited_{popen.returncode}")
            with contextlib.suppress(OSError, urllib.error.URLError, ValueError):
                ready = ready_document(handle.url)
                if ready is not None:
                    if (
                        ready.get("agent_id") != spec.agent_id
                        or ready.get("version") != spec.version
                        or ready.get("definition_hash") != spec.definition_hash
                    ):
                        raise RuntimeStartError("runtime_pin_mismatch")
                    if ready.get("engine_factory") != ENGINE_FACTORIES[self._settings.engine]:
                        raise RuntimeStartError("runtime_engine_mismatch")
                    return
            time.sleep(0.25)
        raise RuntimeStartError("runtime_not_ready")

    def stop(self, tenant_id: str, agent_id: str, version: int) -> None:
        popen = self._procs.pop((agent_id, version), None)
        if popen is not None and popen.poll() is None:
            popen.terminate()
            with contextlib.suppress(subprocess.TimeoutExpired):
                popen.wait(timeout=15)
            if popen.poll() is None:
                popen.kill()
        elif popen is None:
            self._stop_recorded(tenant_id, agent_id, version)
        with self._db.transaction(tenant_id) as db:
            db.execute(
                "UPDATE runtimes SET status = 'stopped' WHERE tenant_id = ? AND agent_id = ? AND "
                "version = ?",
                (tenant_id, agent_id, version),
            )

    def _stop_recorded(self, tenant_id: str, agent_id: str, version: int) -> None:
        """A runtime started by a previous Factory process: stop it by its recorded pid,
        but only if it still answers as exactly this pin (never an unrelated process)."""
        with self._db.connect(tenant_id) as db:
            row = db.execute(
                "SELECT port, pid FROM runtimes WHERE tenant_id = ? AND agent_id = ? AND "
                "version = ? AND status = 'running'",
                (tenant_id, agent_id, version),
            ).fetchone()
        if row is None or row[1] is None:
            return
        with contextlib.suppress(OSError, urllib.error.URLError, ValueError):
            ready = ready_document(f"http://127.0.0.1:{int(row[0])}")
            if ready is not None and (ready.get("agent_id"), ready.get("version")) == (
                agent_id,
                version,
            ):
                with contextlib.suppress(OSError):
                    os.kill(int(row[1]), getattr(signal, "SIGKILL", signal.SIGTERM))
                deadline = time.monotonic() + 15
                while time.monotonic() < deadline:
                    try:
                        ready_document(f"http://127.0.0.1:{int(row[0])}")
                    except (OSError, urllib.error.URLError, ValueError):
                        break
                    time.sleep(0.2)

    def kill(self, agent_id: str, version: int) -> None:
        """TEST SUPPORT: a hard crash of one runtime (no shutdown)."""
        popen = self._procs.pop((agent_id, version), None)
        if popen is not None:
            popen.kill()
            popen.wait(timeout=30)

    def stop_all(self) -> None:
        for (agent_id, version), popen in list(self._procs.items()):
            if popen.poll() is None:
                popen.kill()
                popen.wait(timeout=30)
            self._procs.pop((agent_id, version), None)


def _get_json(url: str, token: str) -> dict[str, Any]:
    if not url.startswith("http://127.0.0.1:"):
        raise ValueError("runtimes are reached on loopback only")
    request = urllib.request.Request(  # noqa: S310 - fixed loopback http (checked above)
        url, headers={"Authorization": f"Bearer {token}"}
    )
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(request, timeout=10) as response:
        document = json.loads(response.read())
    if not isinstance(document, dict):
        raise ValueError("unexpected document")
    return document


def ready_document(url: str) -> dict[str, Any] | None:
    request = urllib.request.Request(url + "/ready", method="GET")  # noqa: S310 - loopback
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(request, timeout=5) as response:
        if response.status != 200:
            return None
        document = json.loads(response.read(64 * 1024))
    return document if isinstance(document, Mapping) and isinstance(document, dict) else None
