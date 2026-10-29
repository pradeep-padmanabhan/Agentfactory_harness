"""TEST SUPPORT: a LOCAL_MOCK cluster of REAL runtime processes (``python -m
panasa_runtime_api``), one per pinned agent version, each with its own data directory,
SQLite database, keys and audit log, talking only over loopback HTTP. It plays the local
deployer's role: definitions, catalog, credentials, public-key trust files and pinned
endpoint maps. Processes are hard-killed (``Popen.kill``) to simulate crashes.
"""

import base64
import contextlib
import hashlib
import hmac
import json
import os
import secrets
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from panasa_providers_local.auth_context import local_token
from panasa_providers_local.delegation import LocalDelegationSigner
from panasa_providers_local.http_delegation import write_trust_file
from panasa_providers_local.operator_assertion import TRUST_FILE
from panasa_providers_local.runner import example_catalog, example_definition
from panasa_runtime_core.config import AgentDefinition, DefinitionArtifact
from panasa_runtime_core.contracts import utc_now
from panasa_runtime_core.contracts.operator_assertion import (
    HEADER,
    OperatorAction,
    OperatorAssertionClaims,
    assemble,
    audience,
    encode_payload,
    signing_input,
)

from panasa_runtime_api.composition import (
    DELEGATION_KEY_FILE,
    ENV_APPROVED_ORCHESTRATORS,
    ENV_SPECIALIST_ENDPOINTS,
    ENV_TRUST_FILES,
    OPERATOR_TOKEN_FILE,
)

TENANT = "tenant-local"
ORCHESTRATOR = "orchestrator-local"
HIGH_SCOPE = "payments:approve"
ENGINE_FACTORIES = {"local": "LocalTestEngineFactory", "langgraph": "LangGraphEngineFactory"}
_KEEP = ("PATH", "SYSTEMROOT", "SYSTEMDRIVE", "TEMP", "TMP", "USERPROFILE", "WINDIR", "HOME")


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _store(data: Path, definition: AgentDefinition) -> DefinitionArtifact:
    artifact = DefinitionArtifact.build(definition, created_at=utc_now())
    target = data / "definitions" / artifact.tenant_id / artifact.agent_id
    target.mkdir(parents=True, exist_ok=True)
    (target / f"{artifact.version}.json").write_text(artifact.model_dump_json(), encoding="utf-8")
    data.joinpath("catalog.json").write_text(json.dumps(example_catalog()), encoding="utf-8")
    return artifact


def specialist_definition(agent_id: str, *, accept_risk: str = "MEDIUM") -> AgentDefinition:
    data = example_definition(TENANT, agent_id).model_dump(mode="json")
    data["identity"] = {
        "accept_delegation_from": [
            {
                "orchestrator_agent_id": ORCHESTRATOR,
                "max_risk": accept_risk,
                "accept_delegated_subjects": True,
            }
        ]
    }
    return AgentDefinition.model_validate(data)


def orchestrator_definition(
    specialists: list[DefinitionArtifact],
    *,
    grants: dict[str, dict[str, Any]] | None = None,
    **orchestration: Any,
) -> AgentDefinition:
    data = example_definition(TENANT, ORCHESTRATOR).model_dump(mode="json")
    data["role"] = "orchestrator"
    data["identity"] = {"high_risk_initiator_scopes": [HIGH_SCOPE]}
    data["capabilities"] = {
        "guardrails": data["capabilities"]["guardrails"],
        "orchestration": {
            "specialists": [
                {
                    "agent_id": a.agent_id,
                    "version": a.version,
                    "definition_hash": a.definition_hash,
                    "agent_name": a.agent_id,
                    "capability_description": f"handles {a.agent_id} requests",
                    "order": i,
                    **({"grant": grants[a.agent_id]} if grants and a.agent_id in grants else {}),
                }
                for i, a in enumerate(specialists)
            ],
            **orchestration,
        },
    }
    return AgentDefinition.model_validate(data)


class Proc:
    def __init__(self, agent_id: str, port: int, popen: subprocess.Popen[bytes]) -> None:
        self.agent_id = agent_id
        self.port = port
        self.popen = popen

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"


class Cluster:
    def __init__(self, root: Path, *, engine: str = "local", timeout: float = 5.0) -> None:
        self.root = root
        self.engine = engine
        self.timeout = timeout
        self.artifacts: dict[str, DefinitionArtifact] = {}
        self.ports: dict[str, int] = {}
        self.procs: dict[str, Proc] = {}
        self.extra_env: dict[str, dict[str, str]] = {}
        # D-1: the test cluster plays the Factory's authentication boundary (its own key;
        # runtimes receive only the public key)
        self.assertion_key = ed25519.Ed25519PrivateKey.generate()
        self.assertion_issuer = "panasa-factory:test-cluster"
        self.assertion_kid = "oa-test-cluster"

    def data(self, agent_id: str) -> Path:
        return self.root / agent_id

    @property
    def egress_file(self) -> Path:
        return self.root / "egress_attempts.log"

    def egress_attempts(self) -> list[str]:
        path = self.egress_file
        return path.read_text(encoding="utf-8").splitlines() if path.exists() else []

    # --- deployment (what the local deployer does) ---------------------------------------

    def deploy_standard(self, definition: AgentDefinition) -> DefinitionArtifact:
        artifact = _store(self.data(definition.agent_id), definition)
        self.artifacts[definition.agent_id] = artifact
        (self.data(definition.agent_id) / OPERATOR_TOKEN_FILE).write_text(
            f"operator-{definition.agent_id}", encoding="utf-8"
        )
        public = self.assertion_key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        (self.data(definition.agent_id) / TRUST_FILE).write_text(
            json.dumps(
                {"issuer": self.assertion_issuer, "keys": {self.assertion_kid: public.decode()}}
            ),
            encoding="utf-8",
        )
        self.ports.setdefault(definition.agent_id, free_port())
        return artifact

    def deploy_orchestra(
        self, specialists: list[AgentDefinition], **orchestrator: Any
    ) -> DefinitionArtifact:
        arts = [self.deploy_standard(s) for s in specialists]
        orch = orchestrator_definition(arts, **orchestrator)
        orch_art = self.deploy_standard(orch)
        signer = LocalDelegationSigner(self.data(ORCHESTRATOR) / DELEGATION_KEY_FILE, TENANT)
        trust = self.root / "trust" / f"{ORCHESTRATOR}.json"
        write_trust_file(signer, TENANT, trust)  # PUBLIC key only
        for s in specialists:
            _store(self.data(s.agent_id), orch)  # the specialist approves this exact pin
            _store(self.data(ORCHESTRATOR), s)  # the orchestrator approves each pin
            self.extra_env[s.agent_id] = {
                ENV_TRUST_FILES: str(trust),
                ENV_APPROVED_ORCHESTRATORS: f"{ORCHESTRATOR}@{orch_art.version}",
            }
        endpoints = {
            f"{a.agent_id}@{a.version}": f"http://127.0.0.1:{self.ports[a.agent_id]}" for a in arts
        }
        endpoints_file = self.root / "endpoints.json"
        endpoints_file.write_text(json.dumps(endpoints), encoding="utf-8")
        self.extra_env[ORCHESTRATOR] = {
            ENV_SPECIALIST_ENDPOINTS: str(endpoints_file),
            "PANASA_ORCHESTRATOR_TEST_ACTIVATION": "enabled-incomplete",
            "PANASA_LOCAL_DEVELOPER_SCOPES": HIGH_SCOPE,
        }
        return orch_art

    def env(self, agent_id: str, **extra: str) -> dict[str, str]:
        artifact = self.artifacts[agent_id]
        data = self.data(agent_id)
        env = {k: v for k, v in os.environ.items() if k.upper() in _KEEP}
        env.update(
            {
                "PYTHONDONTWRITEBYTECODE": "1",
                "RUNTIME_ENVIRONMENT": "development",
                "PANASA_DEPLOYMENT_TARGET": "local",
                "PANASA_MODEL_MODE": "mock",
                "PANASA_LOCAL_DATA_DIR": str(data),
                "PANASA_MODEL_CATALOG_FILE": str(data / "catalog.json"),
                "TENANT_ID": artifact.tenant_id,
                "AGENT_ID": artifact.agent_id,
                "AGENT_DEFINITION_VERSION": str(artifact.version),
                "AGENT_DEFINITION_HASH": artifact.definition_hash,
                "PANASA_ALLOW_PIN_ONLY": "true",
                "PANASA_ENGINE": self.engine,
                "PANASA_RUN_TIMEOUT_SECONDS": str(self.timeout),
                "PANASA_RECOVERY_INTERVAL_SECONDS": "1",
                "PANASA_RUNTIME_PORT": str(self.ports[agent_id]),
                "PANASA_EGRESS_GUARD_FILE": str(self.egress_file),
                "PANASA_TREE_LEDGER_FILE": str(self.root / "tree_spend.sqlite"),
            }
        )
        env.update(self.extra_env.get(agent_id, {}))
        env.update(extra)
        return {k: v for k, v in env.items() if v != ""}

    # --- processes --------------------------------------------------------------------

    def spawn(self, agent_id: str, **extra: str) -> subprocess.Popen[bytes]:
        log = (self.root / f"{agent_id}.log").open("ab")
        return subprocess.Popen(
            [sys.executable, "-m", "panasa_runtime_api"],
            env=self.env(agent_id, **extra),
            stdout=log,
            stderr=subprocess.STDOUT,
        )

    def start(self, agent_id: str, **extra: str) -> Proc:
        popen = self.spawn(agent_id, **extra)
        proc = Proc(agent_id, self.ports[agent_id], popen)
        deadline = time.monotonic() + 90
        while time.monotonic() < deadline:
            if popen.poll() is not None:
                raise RuntimeError(f"{agent_id} exited {popen.returncode}: {self.log(agent_id)}")
            with contextlib.suppress(OSError, urllib.error.URLError):
                status, ready = self.request(proc.url, "GET", "/ready")
                if status == 200:
                    expected = ENGINE_FACTORIES[self.engine]
                    if ready["engine_factory"] != expected:
                        popen.kill()
                        raise RuntimeError(f"{agent_id} runs {ready['engine_factory']}")
                    self.procs[agent_id] = proc
                    return proc
            time.sleep(0.2)
        popen.kill()
        raise RuntimeError(f"{agent_id} never became ready: {self.log(agent_id)}")

    def kill(self, agent_id: str) -> None:
        """A crash: no shutdown handlers, no flush (TerminateProcess / SIGKILL)."""
        proc = self.procs.pop(agent_id)
        proc.popen.kill()
        proc.popen.wait(timeout=30)

    def wait_exit(self, agent_id: str, timeout: float = 60) -> int:
        proc = self.procs.pop(agent_id)
        return proc.popen.wait(timeout=timeout)

    def stop_all(self) -> None:
        for agent_id in list(self.procs):
            with contextlib.suppress(Exception):
                self.kill(agent_id)

    def log(self, agent_id: str) -> str:
        path = self.root / f"{agent_id}.log"
        return path.read_text(encoding="utf-8", errors="replace")[-2000:] if path.exists() else ""

    # --- HTTP (urllib, loopback only) ------------------------------------------------

    @staticmethod
    def request(
        url: str,
        method: str,
        path: str,
        body: Any = None,
        token: str | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> tuple[int, Any]:
        data = None if body is None else json.dumps(body).encode()
        headers = {"Content-Type": "application/json", **(extra_headers or {})}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        request = urllib.request.Request(url + path, data=data, method=method, headers=headers)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(request, timeout=120) as response:
                raw = response.read()
                return response.status, (json.loads(raw) if raw else None)
        except urllib.error.HTTPError as error:
            raw = error.read()
            return error.code, (json.loads(raw) if raw else None)

    def token(self, agent_id: str) -> str:
        return local_token(self.data(agent_id) / "developer_token")

    def operator_token(self, agent_id: str) -> str:
        return (self.data(agent_id) / OPERATOR_TOKEN_FILE).read_text(encoding="utf-8")

    def chat(self, agent_id: str, message: str, session: str = "s-1") -> tuple[int, Any]:
        return self.request(
            self.procs[agent_id].url,
            "POST",
            "/chat",
            {"message": message, "session_id": session},
            self.token(agent_id),
        )

    def user_token(self, agent_id: str, user_id: str, scopes: tuple[str, ...] = ()) -> str:
        """A Factory principal token (D13-11 format) for a VERIFIED Factory user; the key
        file is what the Factory supervisor provisions in the runtime's data directory."""
        key_file = self.data(agent_id) / "factory_principal_key"
        if not key_file.exists():
            key_file.write_text(secrets.token_urlsafe(32), encoding="utf-8")
        now = int(time.time())
        claims = {
            "t": TENANT,
            "a": agent_id,
            "u": user_id,
            "s": sorted(scopes),
            "iat": now,
            "exp": now + 60,
            "n": secrets.token_urlsafe(16),
        }
        payload = _b64(json.dumps(claims, sort_keys=True, separators=(",", ":")).encode())
        key = key_file.read_text(encoding="utf-8").strip().encode()
        signature = hmac.new(key, f"fp1.{payload}".encode(), hashlib.sha256).digest()
        return f"fp1.{payload}.{_b64(signature)}"

    def user_chat(self, agent_id: str, message: str, user_id: str) -> tuple[int, Any]:
        url = self.procs[agent_id].url
        body = {"message": message, "session_id": "s-user"}
        return self.request(url, "POST", "/chat", body, self.user_token(agent_id, user_id))

    def resume(self, agent_id: str, review_id: str) -> tuple[int, Any]:
        url = self.procs[agent_id].url
        return self.request(
            url, "POST", f"/approvals/{review_id}/resume", None, self.token(agent_id)
        )

    def operator(self, agent_id: str, method: str, path: str, body: Any = None) -> tuple[int, Any]:
        url = self.procs[agent_id].url
        return self.request(url, method, path, body, self.operator_token(agent_id))

    def assertion(
        self,
        agent_id: str,
        subject: str,
        action: OperatorAction,
        resource: str,
        decision: str,
        *,
        run_id: str | None = None,
        tool_name: str | None = None,
        lifetime: int = 60,
    ) -> str:
        """A ``pa1`` assertion signed by the cluster's Factory key (D-1)."""
        now = int(time.time())
        claims = OperatorAssertionClaims(
            kid=self.assertion_kid,
            iss=self.assertion_issuer,
            aud=audience(TENANT, agent_id),
            t=TENANT,
            a=agent_id,
            v=self.artifacts[agent_id].version,
            sub=subject,
            act=action,
            res=resource,
            dec=decision,
            run=run_id,
            tool=tool_name,
            iat=now,
            exp=now + lifetime,
            n=secrets.token_urlsafe(24),
        )
        payload = encode_payload(claims)
        return assemble(payload, self.assertion_key.sign(signing_input(payload)))

    def decide(
        self,
        agent_id: str,
        review_id: str,
        decision: str = "approved",
        reviewer: str = "reviewer-1",
    ) -> int:
        """A VERIFIED reviewer decision BOUND to the stored review (run, version, operation).
        On the SQLite development store the runtime refuses (503); PostgreSQL records it."""
        status, _ = self.decide_detail(agent_id, review_id, decision, reviewer)
        return status

    def decide_detail(
        self,
        agent_id: str,
        review_id: str,
        decision: str = "approved",
        reviewer: str = "reviewer-1",
    ) -> tuple[int, Any]:
        _, listing = self.operator(agent_id, "GET", "/operator/reviews")
        [review] = [r for r in listing["items"] if r["review_id"] == review_id]
        _, ready = self.request(self.procs[agent_id].url, "GET", "/ready", None, None)
        body = {
            "decision": decision,
            "run_id": review["run_id"],
            "agent_version": ready["version"],
            "tool_name": review["tool_name"],
        }
        assertion = self.assertion(
            agent_id,
            reviewer,
            OperatorAction.HITL_DECIDE,
            review_id,
            decision,
            run_id=review["run_id"],
            tool_name=review["tool_name"],
        )
        return self.request(
            self.procs[agent_id].url,
            "POST",
            f"/operator/reviews/{review_id}/decision",
            body,
            self.operator_token(agent_id),
            {HEADER: assertion},
        )

    def resolve(
        self, agent_id: str, item_id: str, resolution: str, resolver: str = "reviewer-1"
    ) -> tuple[int, Any]:
        assertion = self.assertion(
            agent_id, resolver, OperatorAction.RECONCILIATION_RESOLVE, item_id, resolution
        )
        return self.request(
            self.procs[agent_id].url,
            "POST",
            f"/operator/reconciliations/{item_id}/resolution",
            {"resolution": resolution},
            self.operator_token(agent_id),
            {HEADER: assertion},
        )

    def decide_in_dev_store(self, agent_id: str, review_id: str) -> None:
        """TEST SETUP for the SQLite development store, which (by design, D-1) refuses every
        operator decision: record the human's approval directly in that store so a test of
        crash recovery can continue. Never possible over HTTP."""
        import asyncio

        from panasa_providers_local.db import LocalDatabase
        from panasa_providers_local.hitl import SqliteHITLProvider
        from panasa_runtime_core.contracts import ReviewStatus

        db = LocalDatabase(self.data(agent_id) / "local.sqlite")
        decided = asyncio.run(
            SqliteHITLProvider(db).decide(review_id, ReviewStatus.APPROVED, decided_by="reviewer-1")
        )
        assert decided

    def audit(self, agent_id: str) -> list[dict[str, Any]]:
        path = self.data(agent_id) / "audit.jsonl"
        if not path.exists():
            return []
        return [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines() if x]

    def invoked(self, agent_id: str) -> int:
        return sum(1 for e in self.audit(agent_id) if e["event_type"] == "agent.invoked")

    def types(self, agent_id: str, prefix: str) -> list[str]:
        return [e["event_type"] for e in self.audit(agent_id) if e["event_type"].startswith(prefix)]
