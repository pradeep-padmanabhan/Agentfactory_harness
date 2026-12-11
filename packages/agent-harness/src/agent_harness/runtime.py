"""Harness start-up and the trusted runtime handle (DT-26; I-3, I-6, I-9).

``start_harness`` fails closed on any problem:

1. Deployment configuration comes only from the deployment environment (no defaulting to
   DEVELOPMENT/TEST; ``agent_harness.deployment``).
2. PRODUCTION requires the customer-anchored ``AsymmetricSignatureVerifier`` and an
   activation-record source; the definition is loaded only through Core
   ``load_runtime_definition`` (signed activation verified; refusals audited by Core).
3. The definition's approval lifetime must be covered by the key-retention policy.
4. Subject keys come from the customer secret store through ``SecretStoreKeyRing``; the
   Core ``HmacSubjectBinder`` refuses a ring whose retention is too short.

``HarnessRuntime`` builds ``StepContext``s only against capabilities resolved for the
deployment environment, and loads a paused run's ORIGINAL definition for resume
(P4-D8): a paused run never continues under another version, and fails safely when its
own activation or checkpoint lifetime has ended.

The execution loop itself is ``agent_harness.execution``.
"""

import contextlib
import uuid
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Final, NoReturn

from panasa_runtime_core.config import (
    ActivationRecordSource,
    ActivationStatusProvider,
    ActivationVerificationError,
    AgentDefinitionSource,
    DefinitionPin,
    RuntimeConfig,
    VerifiedDefinition,
    activation_digest,
    check_activation_status,
    load_runtime_definition,
    to_requirements,
    verify_activation,
)
from panasa_runtime_core.config.agent_definition import AgentRole, GuardrailException
from panasa_runtime_core.config.integrity import hashes_equal
from panasa_runtime_core.contracts import (
    AuditEvent,
    AuditEventType,
    AuditResult,
    AuditSink,
    Checkpoint,
    ExecutionState,
    SecurityContext,
)
from panasa_runtime_core.contracts.auth import AgentIdentity
from panasa_runtime_core.contracts.checkpoint_integrity import HmacCheckpointSealer
from panasa_runtime_core.contracts.common import utc_now
from panasa_runtime_core.contracts.delegation import derive_delegation_key
from panasa_runtime_core.contracts.subject import HmacSubjectBinder
from panasa_runtime_core.errors import (
    AuthorizationError,
    CheckpointError,
    ConfigurationError,
    DependencyUnavailableError,
    PolicyBlockedError,
)
from panasa_runtime_core.framework import StepContext
from panasa_runtime_core.registry import (
    CapabilityName,
    CapabilityRegistry,
    CapabilityRequirement,
    CapabilityRequirements,
    RequirementLevel,
    ResolvedCapabilities,
    RuntimeEnvironment,
)

from agent_harness.deployment import (
    DeploymentConfig,
    DeploymentTarget,
    ModelMode,
    load_deployment_config,
)
from agent_harness.errors import (
    ORCHESTRATION_NOT_AVAILABLE,
    ActivationRefusedError,
    HarnessStartupError,
    OrchestrationUnavailableError,
    SubjectKeyStoreError,
)
from agent_harness.invalidation import KeyInvalidationListener
from agent_harness.key_ring import KeyVersionState, SecretStoreKeyRing, SubjectKeySecretStore
from agent_harness.lifetimes import LifetimeGuard
from agent_harness.resume_refusal import (
    ResumeForbiddenError,
    ResumeRefusalReason,
    ResumeRefusedError,
)
from agent_harness.run_identity import ledger_run_ref
from agent_harness.signing import AsymmetricSignatureVerifier


@dataclass(frozen=True, slots=True)
class HarnessDependencies:
    """Customer adapters injected by the runtime image's composition root."""

    definition_source: AgentDefinitionSource
    activation_source: ActivationRecordSource | None
    verifier: AsymmetricSignatureVerifier | None
    key_store: SubjectKeySecretStore
    audit: AuditSink
    clock: Callable[[], datetime] = utc_now
    activation_status: ActivationStatusProvider | None = None
    """draft.9 (D9-6): strongly consistent customer activation status. REQUIRED in
    PRODUCTION; outside production the signed record is re-read instead when absent."""


class HarnessRuntime:
    """Trusted, process-local runtime handle. Immutable; never serialised or copied."""

    __slots__ = (
        "_binder",
        "_config",
        "_definition",
        "_deps",
        "_lifetimes",
        "_orchestration_test",
        "_ring",
        "_sealer",
    )
    _config: DeploymentConfig
    _definition: VerifiedDefinition
    _deps: HarnessDependencies
    _ring: SecretStoreKeyRing
    _binder: HmacSubjectBinder
    _sealer: HmacCheckpointSealer
    _lifetimes: LifetimeGuard
    _orchestration_test: bool

    def __init__(
        self,
        token: object,
        *,
        config: DeploymentConfig,
        definition: VerifiedDefinition,
        deps: HarnessDependencies,
        ring: SecretStoreKeyRing,
        binder: HmacSubjectBinder,
        lifetimes: LifetimeGuard,
        orchestration_test: bool = False,
        sealer: HmacCheckpointSealer | None = None,
    ) -> None:
        if token is not _CREATE_TOKEN:
            raise TypeError("HarnessRuntime is created by start_harness only")
        for name, value in (
            ("_config", config),
            ("_definition", definition),
            ("_deps", deps),
            ("_ring", ring),
            ("_binder", binder),
            ("_sealer", sealer if sealer is not None else HmacCheckpointSealer(ring)),
            ("_lifetimes", lifetimes),
            ("_orchestration_test", orchestration_test),
        ):
            object.__setattr__(self, name, value)

    def __setattr__(self, name: str, value: Any) -> NoReturn:
        raise AttributeError("HarnessRuntime is immutable")

    def __reduce__(self) -> NoReturn:
        raise TypeError("HarnessRuntime cannot be pickled")

    def __copy__(self) -> NoReturn:
        raise TypeError("HarnessRuntime cannot be copied")

    def __deepcopy__(self, memo: dict[int, Any]) -> NoReturn:
        raise TypeError("HarnessRuntime cannot be copied")

    def __repr__(self) -> str:
        return f"HarnessRuntime(environment={self.environment.value})"

    @property
    def checkpoint_sealer(self) -> HmacCheckpointSealer:
        """P2-R1 D-F03-1: seals and verifies checkpoint payloads with a key derived from the
        same protected ring as the subject binder (never stored in the database)."""
        return self._sealer

    # --- read-only views ----------------------------------------------------------------

    @property
    def environment(self) -> RuntimeEnvironment:
        return self._config.environment

    @property
    def definition(self) -> VerifiedDefinition:
        return self._definition

    @property
    def lifetimes(self) -> LifetimeGuard:
        return self._lifetimes

    @property
    def orchestration_test_mode(self) -> bool:
        """True only for a runtime from ``start_orchestrator_test_runtime`` (H-6 test path)."""
        return self._orchestration_test

    @property
    def audit(self) -> AuditSink:
        """The deployment's audit sink (never raises into the request path)."""
        return self._deps.audit

    def now(self) -> datetime:
        """The deployment clock (injected through ``HarnessDependencies``)."""
        return self._deps.clock()

    # --- capability resolution ----------------------------------------------------------

    @property
    def model_call_reservation_usd(self) -> float:
        return self._config.model_call_reservation_usd

    @property
    def model_context_max_chars(self) -> int:
        return self._config.model_context_max_chars

    @property
    def deployment_target(self) -> DeploymentTarget:
        return self._config.deployment_target

    @property
    def model_mode(self) -> ModelMode:
        return self._config.model_mode

    def _requirements(
        self, definition: VerifiedDefinition, *extra: CapabilityName
    ) -> CapabilityRequirements:
        """Core ``to_requirements`` plus execution rules: State is always REQUIRED (every
        engine step is checkpointed through it, even for agents without tools), and in
        PRODUCTION the Quota/cost provider is always REQUIRED (D43-2)."""
        base = to_requirements(definition.definition)
        required = {CapabilityName.STATE, *extra}
        if self.environment is RuntimeEnvironment.PRODUCTION:
            required.add(CapabilityName.QUOTA)
        return base.model_copy(
            update={
                "requirements": {
                    **dict(base.requirements),
                    **{c: CapabilityRequirement(level=RequirementLevel.REQUIRED) for c in required},
                }
            }
        )

    def resolve_capabilities(
        self, registry: CapabilityRegistry, definition: VerifiedDefinition | None = None
    ) -> ResolvedCapabilities:
        """Resolve for the DEPLOYMENT environment only. HIGH/DESTRUCTIVE tools make HITL and
        State REQUIRED (Core ``to_requirements``); production resolution fails closed if
        either provider is missing (I-10); production always requires Quota (D43-2)."""
        target = definition or self._definition
        return registry.resolve(self._requirements(target), self.environment)

    def resolve_resume_capabilities(self, registry: CapabilityRegistry) -> ResolvedCapabilities:
        """Capabilities for LOCATING a paused run: the active definition's requirements with
        State REQUIRED, so a paused run of an older version can always be read even when
        the active version does not use State itself (P4-D8)."""
        return registry.resolve(
            self._requirements(self._definition, CapabilityName.STATE), self.environment
        )

    # --- authoritative activation status (A43-1) -----------------------------------------

    async def verify_activation_now(self, definition: VerifiedDefinition) -> None:
        """Check the authoritative activation status for ``definition`` NOW.

        Used before every new run, every resume and every sensitive (approval-gated) tool
        action. draft.9 (D9-6): the customer ``ActivationStatusProvider`` is asked about the
        EXACT verified activation (tenant, agent, version, definition hash, environment and
        record digest); REVOKED, UNKNOWN, unreachable, a status for another activation or
        an expired record all refuse with ``ActivationRefusedError`` (audited). PRODUCTION
        requires the status provider. Outside production, without one, the signed record is
        re-read and re-verified (draft.8 behaviour). Pin-only definitions exist only outside
        production and have nothing to verify.
        """
        d = definition.definition
        activation = definition.activation
        if activation is None:
            if self.environment is RuntimeEnvironment.PRODUCTION:
                await self._refuse_activation(definition, ["activation_required"])
            return
        # D16F F7-D3: the record's signing key may have been revoked (or the runtime's
        # revocation information gone stale) AFTER start-up. Checked independently of the
        # status provider, at every enforcement point that calls this method.
        if self._deps.verifier is not None:
            # F7.1 (F71-D4): an activation revoked by id in the ledger is refused whatever the
            # activation table says (a restored table cannot resurrect it)
            reason = self._deps.verifier.revocation_denial(
                activation.record.key_id
            ) or self._deps.verifier.activation_revocation_denial(
                activation_digest(activation.record)
            )
            if reason is not None:
                await self._refuse_activation(definition, [reason])
                return
        status = self._deps.activation_status
        if status is not None:
            try:
                await check_activation_status(status, activation, self.now())
            except ActivationVerificationError as exc:
                await self._refuse_activation(definition, list(exc.reasons))
            except Exception:
                await self._refuse_activation(definition, ["activation_status_unavailable"])
            return
        if self.environment is RuntimeEnvironment.PRODUCTION:
            await self._refuse_activation(definition, ["activation_status_unavailable"])
            return
        source, verifier = self._deps.activation_source, self._deps.verifier
        if source is None or verifier is None:
            await self._refuse_activation(definition, ["activation_source_unavailable"])
            return
        try:
            signed = await source.load(
                AgentIdentity(tenant_id=d.tenant_id, agent_id=d.agent_id), d.version
            )
        except Exception:
            await self._refuse_activation(definition, ["activation_record_missing"])
            return
        pin = DefinitionPin(
            tenant_id=d.tenant_id,
            agent_id=d.agent_id,
            version=d.version,
            definition_hash=definition.definition_hash,
        )
        try:
            await verify_activation(
                signed, verifier, RuntimeConfig(pin=pin, environment=self.environment), self.now()
            )
        except ActivationVerificationError as exc:
            await self._refuse_activation(definition, list(exc.reasons))
        except Exception:
            await self._refuse_activation(definition, ["activation_status_unknown"])

    async def _refuse_activation(self, definition: VerifiedDefinition, reasons: list[str]) -> None:
        d = definition.definition
        with contextlib.suppress(Exception):
            await self._deps.audit.write(
                AuditEvent(
                    event_id=f"activation-refused-{uuid.uuid4().hex}",
                    timestamp=self.now(),
                    tenant_id=d.tenant_id,
                    agent_id=d.agent_id,
                    event_type=AuditEventType.ACTIVATION_REFUSED,
                    principal_id="agent-runtime",
                    action="agent.run",
                    resource=f"definition:{d.version}",
                    result=AuditResult.DENIED,
                    attributes={"reason_codes": ",".join(sorted(reasons))[:256]},
                )
            )
        raise ActivationRefusedError(reasons)

    # --- guardrail posture (D43-1, C8-7) ------------------------------------------------

    def guardrail_exception_in_use(
        self, definition: VerifiedDefinition
    ) -> GuardrailException | None:
        """The legacy guardrail exception a PRODUCTION run relies on, or None when a policy
        is configured (or outside production). Raises ``PolicyBlockedError`` when a
        production definition has no policy and no ACTIVE exception (expired exceptions
        block every new run and resume)."""
        return _guardrail_posture(definition, self.environment, self.now())

    # --- step contexts ------------------------------------------------------------------

    async def _fresh_ring(self) -> None:
        """New runs: authoritative generation check (RP-5); fail closed if unavailable."""
        try:
            await self._ring.ensure_authoritative()
        except SubjectKeyStoreError:
            raise DependencyUnavailableError() from None

    def key_invalidation_listener(self) -> "KeyInvalidationListener":
        """Feed customer invalidation messages (rotation/revocation) to this replica."""
        return KeyInvalidationListener(self._ring)

    def _check_capabilities(self, capabilities: ResolvedCapabilities) -> None:
        if not isinstance(capabilities, ResolvedCapabilities):
            raise TypeError("capabilities must come from the CapabilityRegistry")
        if capabilities.report.environment is not self.environment:
            raise AuthorizationError()  # never trust a resolution for another environment

    async def step_context(
        self, security_context: SecurityContext, capabilities: ResolvedCapabilities
    ) -> StepContext:
        """Context for a NEW run of the active definition. The activation is re-verified
        against the customer's activation source first (A43-1): revoked, expired, invalid
        or unknown status refuses the run."""
        self._check_capabilities(capabilities)
        if _is_orchestrator(self._definition) and not self._orchestration_test:
            # H-6 (default): orchestrators run only through the explicit test activation path.
            await _audit_orchestration_refused(self._deps, self._definition, "agent.run")
            raise OrchestrationUnavailableError()
        await self.verify_activation_now(self._definition)
        await self._fresh_ring()
        return StepContext(security_context, capabilities, self._definition, self._binder)

    async def resume_step_context(
        self,
        security_context: SecurityContext,
        capabilities: ResolvedCapabilities,
        execution: ExecutionState | Checkpoint,
    ) -> StepContext:
        """Context for resuming a paused run under ITS OWN definition (P4-D8, DT-28).

        Refused before any step, with a reason (``ResumeRefusedError``/``ResumeForbiddenError``),
        when the capabilities are for another environment, the checkpoint lifetime has
        ended, the original definition or its activation is no longer valid, or the subject
        key store is unavailable. The key ring is re-read from the customer secret store on
        EVERY resume (C4A-1 fresh check), so a revocation made on any replica is effective
        for resumes immediately. ``capabilities`` must be resolved for
        ``resume_definition(...)``."""
        reasons = ResumeRefusalReason
        try:
            self._check_capabilities(capabilities)
        except AuthorizationError:
            raise ResumeForbiddenError(reasons.CAPABILITY_ENVIRONMENT_MISMATCH) from None
        try:
            self._lifetimes.require_resumable(execution, self._deps.clock())
        except CheckpointError:
            raise ResumeRefusedError(reasons.CHECKPOINT_EXPIRED) from None
        definition = await self.resume_definition(execution)
        try:
            await self._ring.refresh()
        except SubjectKeyStoreError:
            raise ResumeRefusedError(reasons.SUBJECT_KEY_STORE_UNAVAILABLE) from None
        try:
            return StepContext(security_context, capabilities, definition, self._binder)
        except ActivationVerificationError:
            raise ResumeRefusedError(reasons.ACTIVATION_INVALID) from None
        except AuthorizationError:
            raise ResumeForbiddenError(reasons.IDENTITY_MISMATCH) from None

    async def resume_definition(self, execution: ExecutionState | Checkpoint) -> VerifiedDefinition:
        """The exact definition a paused run was started with (from checkpoint metadata,
        draft.7, or the payload's execution state), re-verified now."""
        active = self._definition
        if (execution.tenant_id, execution.agent_id) != (
            active.definition.tenant_id,
            active.definition.agent_id,
        ):
            raise ResumeForbiddenError(ResumeRefusalReason.IDENTITY_MISMATCH)
        if execution.agent_version == str(active.definition.version) and hashes_equal(
            execution.definition_hash, active.definition_hash
        ):
            try:
                await self.verify_activation_now(active)  # A43-1: status read now
            except ActivationRefusedError:
                raise ResumeRefusedError(ResumeRefusalReason.ACTIVATION_INVALID) from None
            if _is_orchestrator(active) and not self._orchestration_test:  # H-6
                raise ResumeRefusedError(ResumeRefusalReason.ORCHESTRATION_NOT_AVAILABLE)
            return active
        if not execution.agent_version.isdigit():
            raise ResumeRefusedError(ResumeRefusalReason.CHECKPOINT_MISMATCH)
        pin = DefinitionPin(
            tenant_id=execution.tenant_id,
            agent_id=execution.agent_id,
            version=int(execution.agent_version),
            definition_hash=execution.definition_hash,
        )
        try:
            original = await _load_definition(
                self._config.model_copy(
                    update={"runtime": RuntimeConfig(pin=pin, environment=self.environment)}
                ),
                self._deps,
            )
            self._lifetimes.check_definition(original)
            _guardrail_posture(original, self.environment, self.now(), startup=True)
        except HarnessStartupError as exc:
            # fail safely: never run under another version
            activation = any(r.startswith("activation:") for r in exc.reasons)
            raise ResumeRefusedError(
                ResumeRefusalReason.ACTIVATION_INVALID
                if activation
                else ResumeRefusalReason.DEFINITION_UNAVAILABLE
            ) from None
        except ActivationVerificationError:
            raise ResumeRefusedError(ResumeRefusalReason.ACTIVATION_INVALID) from None
        except (LookupError, ConfigurationError):
            raise ResumeRefusedError(ResumeRefusalReason.DEFINITION_UNAVAILABLE) from None
        if _is_orchestrator(original):
            # H-6: a paused run whose ORIGINAL definition is an orchestrator is refused (and
            # audited as run.resume_refused by the loop); never resumed as a single agent,
            # and never under another version (the test path pins the active version only).
            raise ResumeRefusedError(ResumeRefusalReason.ORCHESTRATION_NOT_AVAILABLE)
        return original

    def ledger_run_ref(self, tenant_id: str, agent_id: str, run_id: str) -> str:
        """H-5: the run's spend-ledger reference, bound to tenant, agent and run with a
        domain-separated HMAC under the CURRENT subject key. Called right after a fresh
        ``step_context`` (the ring was just refreshed). Unavailable key → fail closed."""
        version = self._ring.current_version()
        key = self._ring.key(version) if version else None
        if key is None:
            raise SubjectKeyStoreError("ledger_key_unavailable")
        return ledger_run_ref(key, version, tenant_id, agent_id, run_id)

    def current_key_version(self) -> int:
        """The current subject-key version (fixed per parent run for delegation keys)."""
        return self._ring.current_version()

    def delegation_key(self, key_version: int, parent_run_id: str, step: int, index: int) -> str:
        """draft.11 (D11-A3): the stable logical delegation id for (tenant, this agent,
        parent run, step, batch index), HMAC-derived under ``key_version`` with its own
        domain label. The same inputs always give the same key, so a retry never becomes a
        second delegation. Unavailable key -> fail closed."""
        key = self._ring.key(key_version)
        if key is None:
            raise SubjectKeyStoreError("delegation_key_unavailable")
        d = self._definition.definition
        return derive_delegation_key(key, d.tenant_id, d.agent_id, parent_run_id, step, index)

    def binding_key_state(self, stored_binding: str | None) -> KeyVersionState | None:
        """Why a resume binding may fail: distinguishes REVOKED (customer action) from
        EXPIRED (normal end of retention) and UNKNOWN. For audit reason codes only."""
        if stored_binding is None:
            return None
        parts = stored_binding.split(":")
        if len(parts) != 3 or not parts[1].startswith("v") or not parts[1][1:].isdigit():
            return KeyVersionState.UNKNOWN
        return self._ring.version_state(int(parts[1][1:]))

    async def ensure_key_ring_fresh(self) -> None:
        """P2-R1 D-F03-1: reload a stale key-ring snapshot (raises if the store is down)."""
        await self._ring.ensure_fresh()

    def key_version_state(self, version: int) -> KeyVersionState:
        """P2-R1 D-F03-1: the state of the ring version a checkpoint MAC names."""
        return self._ring.version_state(version)


_CREATE_TOKEN = object()


async def _audit_exception(
    deps: HarnessDependencies, definition: VerifiedDefinition, exception_id: str
) -> None:
    d = definition.definition
    with contextlib.suppress(Exception):
        await deps.audit.write(
            AuditEvent(
                event_id=f"guardrail-exception-{uuid.uuid4().hex}",
                timestamp=deps.clock(),
                tenant_id=d.tenant_id,
                agent_id=d.agent_id,
                event_type=AuditEventType.GUARDRAIL_EXCEPTION_USED,
                principal_id="agent-runtime",
                action="runtime.start",
                resource=f"definition:{d.version}",
                result=AuditResult.ALLOWED,
                attributes={"exception_id": exception_id},
            )
        )


def _is_orchestrator(definition: VerifiedDefinition) -> bool:
    d = definition.definition
    return d.role is AgentRole.ORCHESTRATOR or d.capabilities.orchestration is not None


async def _audit_orchestration_refused(
    deps: HarnessDependencies, definition: VerifiedDefinition, action: str
) -> None:
    d = definition.definition
    with contextlib.suppress(Exception):  # the refusal stands even if audit fails
        await deps.audit.write(
            AuditEvent(
                event_id=f"orchestration-refused-{uuid.uuid4().hex}",
                timestamp=deps.clock(),
                tenant_id=d.tenant_id,
                agent_id=d.agent_id,
                event_type=AuditEventType.ACTIVATION_REFUSED,
                principal_id="agent-runtime",
                action=action,
                resource=f"definition:{d.version}",
                result=AuditResult.DENIED,
                attributes={
                    "reason_code": ORCHESTRATION_NOT_AVAILABLE,
                    "definition_version": str(d.version),
                },
            )
        )


async def _load_definition(
    config: DeploymentConfig, deps: HarnessDependencies
) -> VerifiedDefinition:
    production = config.environment is RuntimeEnvironment.PRODUCTION
    verifier = deps.verifier
    if verifier is not None and not isinstance(verifier, AsymmetricSignatureVerifier):
        raise HarnessStartupError(["verifier_not_customer_anchored"])
    if production and (verifier is None or deps.activation_source is None):
        # Core refuses and audits this too; the Harness states the reason explicitly.
        try:
            await load_runtime_definition(
                config.runtime,
                source=deps.definition_source,
                activation_source=deps.activation_source,
                verifier=verifier,
                audit=deps.audit,
                now=deps.clock(),
            )
        except ActivationVerificationError as exc:
            raise HarnessStartupError([f"activation:{r}" for r in exc.reasons]) from None
        raise HarnessStartupError(["activation:required"])  # unreachable by Core contract
    try:
        return await load_runtime_definition(
            config.runtime,
            source=deps.definition_source,
            activation_source=deps.activation_source if verifier is not None else None,
            verifier=verifier,
            audit=deps.audit,
            now=deps.clock(),
            allow_pin_only_outside_production=config.allow_pin_only and not production,
        )
    except ActivationVerificationError as exc:
        raise HarnessStartupError([f"activation:{r}" for r in exc.reasons]) from None
    except LookupError:
        raise HarnessStartupError(["definition_unavailable"]) from None


def _guardrail_posture(
    definition: VerifiedDefinition,
    environment: RuntimeEnvironment,
    now: datetime,
    *,
    startup: bool = False,
) -> GuardrailException | None:
    """D43-1 / C8-7: PRODUCTION needs a guardrail policy; only a legacy-projected definition
    may run without one, under an approved, unexpired customer exception."""
    if environment is not RuntimeEnvironment.PRODUCTION:
        return None
    guardrails = definition.definition.capabilities.guardrails
    if guardrails is not None and guardrails.policy is not None:
        return None
    exception = guardrails.legacy_exception if guardrails is not None else None
    if exception is not None and exception.is_active(now):
        return exception
    if startup:
        raise HarnessStartupError(
            [
                "guardrail_exception_expired"
                if exception is not None
                else "guardrail_policy_required"
            ]
        )
    raise PolicyBlockedError()


async def start_harness(env: Mapping[str, str], deps: HarnessDependencies) -> HarnessRuntime:
    """Start the Harness foundation or raise ``HarnessStartupError`` (fail closed)."""
    return await _start(env, deps, delegation_issuer=False)


async def start_delegation_issuer_runtime(
    env: Mapping[str, str], deps: HarnessDependencies
) -> HarnessRuntime:
    """draft.11 delegation slice: the runtime handle of a PINNED orchestrator that may only
    ISSUE delegations (``agent_harness.delegation_issuer``). Every start-up check of
    ``start_harness`` applies (activation, lifetimes, guardrail posture, subject keys).
    H-6 is NOT lifted: ``step_context`` and ``resume_definition`` still refuse every
    orchestrator run, so this handle can never execute the orchestrator itself."""
    return await _start(env, deps, delegation_issuer=True)


ORCHESTRATOR_TEST_ACTIVATION_VARIABLE: Final = "PANASA_ORCHESTRATOR_TEST_ACTIVATION"
ORCHESTRATOR_TEST_ACTIVATION_VALUE: Final = "enabled-incomplete"


async def start_orchestrator_test_runtime(
    env: Mapping[str, str], deps: HarnessDependencies
) -> HarnessRuntime:
    """H-6 controlled TEST activation path for the (incomplete) orchestrator graph.

    H-6 remains the default: ``start_harness`` refuses every orchestrator. This path is the
    ONLY way an orchestrator runtime can execute, and only when ALL hold:

    - the deployment environment is TEST or DEVELOPMENT (never PRODUCTION);
    - ``PANASA_ORCHESTRATOR_TEST_ACTIVATION=enabled-incomplete`` is set explicitly;
    - the definition is a PINNED orchestrator;
    - every other start-up check passes (activation, lifetimes, guardrails, subject keys).

    Each activation is audited (``agent.activation_recorded``,
    ``reason_code=orchestrator_test_activation``)."""
    config = load_deployment_config(env)
    if config.environment is RuntimeEnvironment.PRODUCTION:
        raise HarnessStartupError(["orchestrator_test_activation_forbidden_in_production"])
    if env.get(ORCHESTRATOR_TEST_ACTIVATION_VARIABLE) != ORCHESTRATOR_TEST_ACTIVATION_VALUE:
        raise HarnessStartupError(["orchestrator_test_activation_not_enabled"])
    runtime = await _start(env, deps, delegation_issuer=True, orchestration_test=True)
    d = runtime.definition.definition
    with contextlib.suppress(Exception):
        await deps.audit.write(
            AuditEvent(
                event_id=f"orchestrator-test-activation-{uuid.uuid4().hex}",
                timestamp=deps.clock(),
                tenant_id=d.tenant_id,
                agent_id=d.agent_id,
                event_type=AuditEventType.ACTIVATION_RECORDED,
                principal_id="agent-runtime",
                action="runtime.start",
                resource=f"definition:{d.version}",
                result=AuditResult.ALLOWED,
                attributes={
                    "reason_code": "orchestrator_test_activation",
                    "definition_version": str(d.version),
                    "environment": config.environment.value,
                },
            )
        )
    return runtime


async def _start(
    env: Mapping[str, str],
    deps: HarnessDependencies,
    *,
    delegation_issuer: bool,
    orchestration_test: bool = False,
) -> HarnessRuntime:
    if not isinstance(deps, HarnessDependencies):
        raise TypeError("start_harness requires HarnessDependencies")
    config = load_deployment_config(env)
    if config.environment is RuntimeEnvironment.PRODUCTION and deps.activation_status is None:
        raise HarnessStartupError(["activation_status_required"])  # D9-6
    definition = await _load_definition(config, deps)
    if delegation_issuer:
        orchestration = definition.definition.capabilities.orchestration
        if orchestration is None or not orchestration.is_pinned:
            raise HarnessStartupError(["delegation_issuer_requires_pinned_orchestrator"])
    elif _is_orchestrator(definition):
        # H-6: no orchestration path yet -> refuse; NEVER fall back to single-agent execution.
        await _audit_orchestration_refused(deps, definition, "runtime.start")
        raise HarnessStartupError([ORCHESTRATION_NOT_AVAILABLE])
    if deps.activation_status is not None and definition.activation is not None:
        try:
            await check_activation_status(
                deps.activation_status, definition.activation, deps.clock()
            )
        except ActivationVerificationError as exc:
            raise HarnessStartupError([f"activation:{r}" for r in exc.reasons]) from None
    lifetimes = LifetimeGuard(config.retention)
    lifetimes.check_definition(definition)
    exception = _guardrail_posture(definition, config.environment, deps.clock(), startup=True)
    if exception is not None:
        await _audit_exception(deps, definition, exception.exception_id)
    ring = SecretStoreKeyRing(
        deps.key_store, retention=config.retention.minimum_retention, clock=deps.clock
    )
    try:
        await ring.refresh()
    except SubjectKeyStoreError as exc:
        raise HarnessStartupError([f"subject_key_store:{exc.reason}"]) from None
    try:
        binder = HmacSubjectBinder(ring, retention=config.retention)
    except (TypeError, ValueError):
        raise HarnessStartupError(["subject_key_ring_rejected"]) from None
    return HarnessRuntime(
        _CREATE_TOKEN,
        config=config,
        definition=definition,
        deps=deps,
        ring=ring,
        binder=binder,
        lifetimes=lifetimes,
        orchestration_test=orchestration_test,
    )
