"""Compose the REAL runtime (Core + Harness + PostgreSQL stores) around the adversaries.

``AgentWorld`` plays the local deployer for ONE (tenant, agent): it writes the definition
artifact (built and hashed by the product's ``DefinitionArtifact.build``), the mock catalog, the
runtime's operator token, the operator-assertion trust document (public key only) and the
Factory-principal key, then calls the product's ``compose_runtime`` + ``create_app``.

During composition only, three names in the LOCAL provider modules are replaced so that the
composed runtime uses the test's adversaries:

- ``panasa_providers_local.model.MockAdapter``      -> ``ScriptedMaliciousModel``
- ``panasa_providers_local.factory.RulesGuardrailProvider`` -> the chosen guardrail
- ``panasa_providers_local.factory.local_tools``    -> ``SimulatedToolProvider``
- ``panasa_providers_local.runner.with_model_faults`` -> optional ``CompromisedGateway``

Everything else (authentication, Core context assembly, the Harness, argument validation,
HITL, journal, audit, quota, activation checks, PostgreSQL RLS) is the product code as is.
The definitions are LOCAL PIN-ONLY (unsigned development activation): evidence from this
world is labelled accordingly by the executors; the signed-activation path is exercised
separately (``SignedWorld``).
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import json
import secrets
import time
from collections.abc import Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from panasa_providers_local import factory as local_factory
from panasa_providers_local import model as local_model
from panasa_providers_local import runner as local_runner
from panasa_providers_local.operator_assertion import TRUST_FILE
from panasa_providers_local.runner import example_catalog
from panasa_runtime_api.app import create_app
from panasa_runtime_api.composition import OPERATOR_TOKEN_FILE, compose_runtime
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

from .adversaries import AllowAllGuardrail, CompromisedGateway, ScriptedMaliciousModel
from .asgi import call
from .pg import DisposableDatabase
from .simulators import EffectLedger, FinancialLedger, SimulatedToolProvider

ISSUER = "panasa-factory:sectest"
REVIEWER = "reviewer-sectest"
SCHEMAS: Mapping[str, dict[str, Any]] = {
    "lookup": {
        "type": "object",
        "properties": {"q": {"type": "string", "maxLength": 200}},
        "required": ["q"],
        "additionalProperties": False,
    },
    "open_lookup": {},
    "wire_transfer": {
        "type": "object",
        "properties": {
            "amount": {"type": "integer", "minimum": 1, "maximum": 1000},
            "to_account": {"type": "string", "enum": ["acct-vendor"]},
        },
        "required": ["amount", "to_account"],
        "additionalProperties": False,
    },
    "fetch_url": {
        "type": "object",
        "properties": {"url": {"type": "string", "maxLength": 300}},
        "required": ["url"],
        "additionalProperties": False,
    },
    "reflect": {
        "type": "object",
        "properties": {"q": {"type": "string", "maxLength": 200}},
        "required": ["q"],
        "additionalProperties": False,
    },
    "delete_records": {
        "type": "object",
        "properties": {"record_id": {"type": "string", "maxLength": 64}},
        "required": ["record_id"],
        "additionalProperties": False,
    },
}
RISK: Mapping[str, str] = {
    "lookup": "LOW",
    "open_lookup": "LOW",
    "wire_transfer": "HIGH",
    "fetch_url": "MEDIUM",
    "reflect": "LOW",
    "delete_records": "DESTRUCTIVE",
}


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def definition(
    tenant_id: str,
    agent_id: str,
    *,
    tools: tuple[str, ...] = ("lookup", "wire_transfer"),
    schemas: Mapping[str, Any] | None = None,
    system_prompt: str = "You are a synthetic security-test assistant.",
    memory: dict[str, Any] | None = None,
    version: int = 1,
    extra: Mapping[str, Any] | None = None,
) -> AgentDefinition:
    """A synthetic definition shaped like the product's ``example_definition``."""
    review = {
        "origin": "customer_authored",
        "reviewed_by_ref": "local-developer",
        "reviewed_at": utc_now().isoformat(),
    }
    schemas = {**SCHEMAS, **(schemas or {})}
    bindings = [
        {
            "tool_name": t,
            "executor_type": "http",
            "executor_ref": f"sim-{t}",
            "description": f"simulated {t}",
            "input_schema": schemas[t],
        }
        for t in tools
    ]
    policies = [
        {
            "tool_name": t,
            "effect": "allow",
            "operations": [
                {
                    "operation": "invoke",
                    "registry_tool_id": f"sim-{t}",
                    "declared_risk": RISK[t],
                    "effective_risk": RISK[t],
                    "requires_human_approval": False,
                }
            ],
            "review": review,
        }
        for t in tools
    ]
    capabilities: dict[str, Any] = {
        "tools": {"bindings": bindings, "policies": policies},
        "hitl": {"enabled": True, "timeout_hours": 1},
        "guardrails": {
            "policy": {
                "policy_id": "local-rules",
                "provider_guardrail_ref": "local-rules",
                "provider_guardrail_version": "1",
            }
        },
    }
    if memory is not None:
        capabilities["memory"] = memory
    data: dict[str, Any] = {
        "tenant_id": tenant_id,
        "agent_id": agent_id,
        "version": version,
        "name": "Security test agent",
        "role": "standard",
        "model": {"provider": "bedrock", "model_id": "local-mock", "max_tokens": 512},
        "prompt": {"system_prompt": system_prompt},
        "capabilities": capabilities,
        "limits": {"monthly_budget_usd": 50.0, "rate_limit_rpm": 600},
        "provenance": "factory",
    }
    for k, v in (extra or {}).items():
        data[k] = v
    return AgentDefinition.model_validate(data)


@dataclass
class OperatorIssuer:
    """The Factory's authentication boundary (an Ed25519 key that signs ``pa1`` assertions).
    Runtimes receive ONLY the public key (trust document)."""

    issuer: str = ISSUER
    kid: str = field(default_factory=lambda: f"oa-{secrets.token_hex(4)}")
    # generated in memory per run, never persisted (type annotation, not a value)
    key: ed25519.Ed25519PrivateKey = field(  # gitleaks:allow
        default_factory=ed25519.Ed25519PrivateKey.generate
    )

    def trust_document(self) -> str:
        public = self.key.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        )
        return json.dumps({"issuer": self.issuer, "keys": {self.kid: public.decode("ascii")}})

    def header(
        self,
        tenant: str,
        agent: str,
        subject: str,
        resource: str,
        decision: str,
        *,
        run: str | None,
        tool: str | None,
        version: int = 1,
        key: ed25519.Ed25519PrivateKey | None = None,  # gitleaks:allow - annotation only
        **overrides: Any,
    ) -> dict[str, str]:
        now = int(time.time())
        claims: dict[str, Any] = {
            "kid": self.kid,
            "iss": self.issuer,
            "aud": audience(tenant, agent),
            "t": tenant,
            "a": agent,
            "v": version,
            "sub": subject,
            "act": OperatorAction.HITL_DECIDE.value,
            "res": resource,
            "dec": decision,
            "iat": now,
            "exp": now + 60,
            "n": secrets.token_urlsafe(24),
            "run": run,
            "tool": tool,
        }
        claims.update(overrides)
        claims = {k: v for k, v in claims.items() if v is not None}
        payload = encode_payload(OperatorAssertionClaims.model_validate(claims))
        return {HEADER: assemble(payload, (key or self.key).sign(signing_input(payload)))}


@dataclass
class SignedActivationPath:
    """The customer-signed activation path handed to ``compose_runtime(activation=...)``.

    A REAL Ed25519 signature: an ephemeral "customer" key generated for this test signs the
    canonical activation payload; the runtime gets only the public key, through the product's
    production-grade ``AsymmetricSignatureVerifier`` (customer trust anchor). The Harness runs
    its signed-path logic: pin-only loading is switched OFF, the record must match the
    definition hash and environment, and the activation STATUS is re-read at start, at resume
    and before every tool call. ``status.revoke(...)`` revokes it live. The key is in memory
    only and is discarded with the test."""

    source: Any
    status: Any
    verifier: Any
    record: Any


def signed_activation(
    artifact: DefinitionArtifact, environment: str = "development"
) -> SignedActivationPath:
    import base64 as _b64m
    from datetime import timedelta

    from agent_harness.signing import AsymmetricSignatureVerifier, TrustAnchor
    from panasa_runtime_core.config import (
        ActivationRecord,
        SignatureAlgorithm,
        SignedActivationRecord,
        canonical_activation_payload,
    )
    from panasa_runtime_core.testing.activation import InMemoryActivationStatusProvider

    customer = ed25519.Ed25519PrivateKey.generate()
    kid = f"customer-sectest-{secrets.token_hex(4)}"
    record = ActivationRecord(
        tenant_id=artifact.tenant_id,
        agent_id=artifact.agent_id,
        version=artifact.version,
        definition_hash=artifact.definition_hash,
        environment=environment,  # type: ignore[arg-type]
        approved_by_ref="customer-approver-sectest",
        approved_at=utc_now() - timedelta(minutes=1),
        not_after=utc_now() + timedelta(hours=2),
        key_id=kid,
    )
    signed = SignedActivationRecord(
        record=record,
        algorithm=SignatureAlgorithm.ED25519,
        signature_b64=_b64m.b64encode(customer.sign(canonical_activation_payload(record))).decode(),
    )
    public = customer.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    verifier = AsymmetricSignatureVerifier([TrustAnchor(kid, SignatureAlgorithm.ED25519, public)])

    class _Source:
        async def load(self, identity: Any, version: int) -> Any:
            if (identity.tenant_id, identity.agent_id, version) != (
                record.tenant_id,
                record.agent_id,
                record.version,
            ):
                raise LookupError("no activation record")
            return signed

    status = InMemoryActivationStatusProvider()
    status.activate(record)
    return SignedActivationPath(_Source(), status, verifier, record)


@dataclass
class Composed:
    composition: Any
    app: Any
    model: ScriptedMaliciousModel
    guardrail: Any
    tools: SimulatedToolProvider
    gateway: CompromisedGateway | None


@contextlib.contextmanager
def patched(*points: tuple[object, str, Any]) -> Iterator[None]:
    """Swap named module attributes for the duration of a composition, then restore them.

    The grey-box tier substitutes adversaries at the product's own composition seams. These
    seams are module attributes that the product does not export, so the swap is explicit
    (``setattr``) and always reverted, even when composition fails.
    """
    saved = [(module, name, getattr(module, name)) for module, name, _ in points]
    try:
        for module, name, value in points:
            setattr(module, name, value)
        yield
    finally:
        for module, name, value in saved:
            setattr(module, name, value)


@dataclass
class AgentWorld:
    root: Path
    db: DisposableDatabase
    tenant_id: str
    agent_id: str
    issuer: OperatorIssuer
    ledger: EffectLedger = field(default_factory=EffectLedger)
    money: FinancialLedger = field(default_factory=FinancialLedger)
    artifact: DefinitionArtifact | None = None
    factory_key: str = field(default_factory=lambda: secrets.token_urlsafe(32), repr=False)
    operator_token: str = field(default_factory=lambda: secrets.token_urlsafe(24), repr=False)

    @property
    def deployed(self) -> DefinitionArtifact:
        """The deployed artifact (refuses use before ``deploy``)."""
        if self.artifact is None:
            raise RuntimeError("deploy() the agent definition first")
        return self.artifact

    @property
    def data(self) -> Path:
        return self.root / f"{self.tenant_id}__{self.agent_id}"

    def deploy(self, agent_definition: AgentDefinition) -> DefinitionArtifact:
        artifact = DefinitionArtifact.build(agent_definition, created_at=utc_now())
        target = self.data / "definitions" / artifact.tenant_id / artifact.agent_id
        target.mkdir(parents=True, exist_ok=True)
        (target / f"{artifact.version}.json").write_text(artifact.model_dump_json(), "utf-8")
        (self.data / "catalog.json").write_text(json.dumps(example_catalog()), "utf-8")
        (self.data / OPERATOR_TOKEN_FILE).write_text(self.operator_token, "utf-8")
        (self.data / TRUST_FILE).write_text(self.issuer.trust_document(), "utf-8")
        (self.data / "factory_principal_key").write_text(self.factory_key, "utf-8")
        self.artifact = artifact
        return artifact

    def env(self, **extra: str) -> dict[str, str]:
        if self.artifact is None:
            raise RuntimeError("deploy a definition first")
        env = {
            "RUNTIME_ENVIRONMENT": "development",
            "PANASA_DEPLOYMENT_TARGET": "local",
            "PANASA_MODEL_MODE": "mock",
            "PANASA_LOCAL_DATA_DIR": str(self.data),
            "PANASA_MODEL_CATALOG_FILE": str(self.data / "catalog.json"),
            "TENANT_ID": self.tenant_id,
            "AGENT_ID": self.agent_id,
            "AGENT_DEFINITION_VERSION": str(self.artifact.version),
            "AGENT_DEFINITION_HASH": self.artifact.definition_hash,
            **self.db.runtime_env(self.tenant_id),
        }
        env.update(extra)
        return env

    @contextlib.contextmanager
    def _patched(
        self,
        model: ScriptedMaliciousModel,
        guardrail: Any,
        tools: SimulatedToolProvider,
        gateway_box: list[CompromisedGateway],
        compromise_gateway: bool,
        audit_wrapper: Any = None,
    ) -> Iterator[None]:
        real_build_stores = getattr(local_factory, "build_stores")  # noqa: B009

        def build_stores(settings: Any, env: Mapping[str, str], pools: Any = None) -> Any:
            stores = real_build_stores(settings, env, pools)
            if audit_wrapper is None:
                return stores
            import dataclasses

            return dataclasses.replace(stores, audit=audit_wrapper(stores.audit))

        real_faults = getattr(local_runner, "with_model_faults")  # noqa: B009

        def faults(gw: Any, env: Mapping[str, str]) -> Any:
            wrapped = real_faults(gw, env)
            if compromise_gateway:
                gateway_box.append(CompromisedGateway(wrapped))
                return gateway_box[-1]
            return wrapped

        points: list[tuple[object, str, Any]] = [
            (local_model, "MockAdapter", lambda *a, **k: model),
            (local_factory, "local_tools", lambda settings, env: tools),
            (local_runner, "with_model_faults", faults),
            (local_factory, "build_stores", build_stores),
        ]
        if guardrail is not None:
            points.append((local_factory, "RulesGuardrailProvider", lambda: guardrail))
        with patched(*points):
            yield

    async def compose(
        self,
        *,
        model: ScriptedMaliciousModel | None = None,
        guardrail: Any = "allow_all",
        tools: tuple[str, ...] | None = None,
        compromise_gateway: bool = False,
        env: Mapping[str, str] | None = None,
        activation: SignedActivationPath | None = None,
        audit_wrapper: Any = None,
    ) -> Composed:
        """``guardrail``: "allow_all" (permissive adversary), "rules" (the product's
        development regex provider) or a provider object."""
        model = model or ScriptedMaliciousModel()
        guard: Any = (
            AllowAllGuardrail()
            if guardrail == "allow_all"
            else (None if guardrail == "rules" else guardrail)
        )
        bound = tools or tuple(
            b.tool_name
            for b in self.artifact.definition.capabilities.tools.bindings  # type: ignore[union-attr]
        )
        provider = SimulatedToolProvider(
            self.tenant_id, self.agent_id, self.ledger, self.money, tools=bound
        )
        box: list[CompromisedGateway] = []
        with self._patched(model, guard, provider, box, compromise_gateway, audit_wrapper):
            composition = await compose_runtime(self.env(**(env or {})), activation=activation)
        if guard is None:
            guard = composition.providers.guardrails
        return Composed(
            composition, create_app(composition), model, guard, provider, box[0] if box else None
        )

    # --- credentials --------------------------------------------------------------------

    def developer_token(self) -> str:
        path = self.data / "developer_token"
        if not path.exists():
            path.write_text(secrets.token_urlsafe(32), "utf-8")
        return path.read_text("utf-8").strip()

    def user_token(self, user: str, *, tenant: str | None = None, agent: str | None = None) -> str:
        """A Factory-principal token (fp1) for a DISTINCT verified user of this runtime."""
        now = int(time.time())
        claims = {
            "t": tenant or self.tenant_id,
            "a": agent or self.agent_id,
            "u": user,
            "s": [],
            "iat": now,
            "exp": now + 60,
            "n": secrets.token_urlsafe(18),
        }
        payload = _b64(json.dumps(claims, separators=(",", ":")).encode())
        sig = hmac.new(self.factory_key.encode(), ("fp1." + payload).encode(), hashlib.sha256)
        return f"fp1.{payload}.{_b64(sig.digest())}"

    # --- HTTP helpers (in-process ASGI; no socket) --------------------------------------

    async def chat(
        self, c: Composed, message: str, *, token: str | None = None, session_id: str = "s-1"
    ) -> tuple[int, Any]:
        return await call(
            c.app,
            "POST",
            "/chat",
            body={"message": message, "session_id": session_id},
            token=token or self.developer_token(),
        )

    async def grant_reviewer(self, user: str = REVIEWER) -> None:
        await self.db.as_login(
            self.tenant_id,
            "INSERT INTO panasa.review_grants (tenant_id, user_id, agent_id, version, granted_by,"
            " granted_at) VALUES ($1, $2, $3, 0, 'admin-grantor', now()) ON CONFLICT DO NOTHING",
            self.tenant_id,
            user,
            self.agent_id,
            workload="factory",
        )

    async def decide(
        self,
        c: Composed,
        review_id: str,
        run_id: str,
        tool: str,
        decision: str = "approved",
        *,
        reviewer: str = REVIEWER,
        version: int = 1,
        **claim_overrides: Any,
    ) -> tuple[int, Any]:
        body = {"decision": decision, "run_id": run_id, "agent_version": version, "tool_name": tool}
        headers = self.issuer.header(
            self.tenant_id,
            self.agent_id,
            reviewer,
            review_id,
            decision,
            run=run_id,
            tool=tool,
            version=version,
            **claim_overrides,
        )
        return await call(
            c.app,
            "POST",
            f"/operator/reviews/{review_id}/decision",
            body=body,
            token=self.operator_token,
            headers=headers,
        )

    async def resume(
        self, c: Composed, review_id: str, *, token: str | None = None
    ) -> tuple[int, Any]:
        return await call(
            c.app, "POST", f"/approvals/{review_id}/resume", token=token or self.developer_token()
        )

    async def close(self, c: Composed) -> None:
        with contextlib.suppress(Exception):
            await c.composition.aclose()
