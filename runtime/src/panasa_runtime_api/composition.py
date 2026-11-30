"""Runtime composition from the deployment environment only (I-9). LOCAL providers in this
milestone; the Harness and the local factory refuse local providers in production.

- standard agent: the real Harness (``LocalRunner`` → ``compose_harness``). If the
  deployer configured delegation trust (``PANASA_DELEGATION_TRUST_FILES``: the approved
  orchestrators' PUBLIC keys) it also serves ``POST /delegations`` through its own
  ``DelegationReceiver`` (independent verification, durable nonces and ledger).
- orchestrator: ONLY through the H-6 controlled test activation
  (``LocalOrchestrator.start_test``); without ``PANASA_ORCHESTRATOR_TEST_ACTIVATION`` it
  refuses to start, exactly like the Harness. Specialists are reached over loopback HTTP at
  deployer-provided endpoints bound to exact pins (``PANASA_SPECIALIST_ENDPOINTS``).
"""

import contextlib
import json
import os
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Final, Literal

from agent_harness.boundaries import GuardedToolProvider
from agent_harness.delegation_receiver import DelegationReceiver
from agent_harness.errors import HarnessStartupError
from agent_harness.execution import STANDARD_RECOVERY_MARGIN, HarnessExecutionLoop
from agent_harness.orchestration import RECOVERY_MARGIN, OrchestratorExecutionLoop
from agent_harness.resume_refusal import ResumeRefusedError
from agent_harness.runtime import HarnessRuntime
from agent_harness.tool_execution import LOOKUP_NOT_YET_AUTHORITATIVE, honoured_lookup
from panasa_providers_local.auth_context import (
    LocalOperatorAuthenticator,
    local_recovery_context,
    local_token,
)
from panasa_providers_local.delegation import LocalDelegationSigner
from panasa_providers_local.factory import LocalProviders
from panasa_providers_local.faults import faults, with_transport_faults
from panasa_providers_local.http_delegation import HttpDelegationTransport, trust_from_file
from panasa_providers_local.operator_assertion import FileOperatorAssertionVerifier
from panasa_providers_local.orchestrator import LocalOrchestrator
from panasa_providers_local.runner import LocalRunner, runner_environment
from panasa_providers_local.settings import load_local_settings
from panasa_providers_local.standard_recovery import (
    ENV_RECOVER_STANDARD_RUNS as ENV_RECOVER_STANDARD_RUNS,
)
from panasa_providers_local.standard_recovery import NOT_APPLICABLE, requested
from panasa_providers_local.stores import build_stores, store_backend, tenant_pools
from panasa_runtime_core.config import (
    DefinitionArtifact,
    FileDefinitionSource,
    exposed_operations,
)
from panasa_runtime_core.contracts import (
    AgentIdentity,
    Credentials,
    SecurityContext,
    ToolCall,
)
from panasa_runtime_core.contracts.lineage import SpecialistPin
from panasa_runtime_core.contracts.tool_idempotency import ToolIdempotency, ToolOperation
from panasa_runtime_core.errors import PanasaRuntimeError
from pydantic import SecretStr

ENV_TRUST_FILES: Final = "PANASA_DELEGATION_TRUST_FILES"
ENV_APPROVED_ORCHESTRATORS: Final = "PANASA_APPROVED_ORCHESTRATORS"
ENV_SPECIALIST_ENDPOINTS: Final = "PANASA_SPECIALIST_ENDPOINTS"
# ENV_RECOVER_STANDARD_RUNS (``PANASA_RECOVER_STANDARD_RUNS``, imported above). F3T-E1
# (2026-11-13): automatic recovery of crashed STANDARD runs (cases A and C), LOCAL ONLY and
# default OFF. Enabled, it is composed only in development/test on a positively disposable
# PostgreSQL database with gated migration 0024 activated; anything else (production, SQLite,
# a persistent database, an orchestrator role, an unrecognised value) is REFUSED at start-up:
# it never silently does nothing (``panasa_providers_local.standard_recovery``).
OPERATOR_TOKEN_FILE: Final = "operator_token"  # noqa: S105 - a file name, not a credential
KEYED_KIND: Final = "tool_outcome_unknown_keyed"
DELEGATION_KEY_FILE: Final = "delegation_key.pem"

Role = Literal["standard", "orchestrator"]


@dataclass
class RuntimeComposition:
    role: Role
    runtime: HarnessRuntime
    loop: HarnessExecutionLoop
    providers: LocalProviders
    tenant_id: str
    agent_id: str
    engine: str
    operator: LocalOperatorAuthenticator
    assertions: FileOperatorAssertionVerifier
    """D-1: verifies the human behind an operator decision (public keys only)."""
    receiver: DelegationReceiver | None = None
    waits: Any = None
    recovered: list[str] = field(default_factory=list)
    settled: list[str] = field(default_factory=list)
    """D16F F7.2: runs given a terminal state by the terminal-state sweep (ids only)."""
    sweep_errors: int = 0
    """D16F F7.2: per-run sweep failures (one run's store failure never stops a pass)."""
    owned_pools: Any = None
    """D16F-F2-R4: the ONE PostgreSQL pool set this composition opened and must close (every
    store, the tree-spend ledger and the recovery check use it). ``None`` when the stores are
    SQLite or the pools are BORROWED from a shared tenant runtime, which closes them itself."""
    _closed: bool = field(default=False, init=False, repr=False)

    async def aclose(self, *, grace_seconds: float = 10.0) -> None:
        """Release what this composition owns, once (idempotent, never raises). Callers drain
        in-flight requests first; a connection still busy after ``grace_seconds`` is
        terminated so shutdown never hangs on a stuck caller."""
        if self._closed:
            return
        self._closed = True
        if self.owned_pools is not None:
            with contextlib.suppress(Exception):
                await self.owned_pools.close(grace_seconds=grace_seconds)

    @property
    def orchestrator(self) -> OrchestratorExecutionLoop | None:
        return self.loop if isinstance(self.loop, OrchestratorExecutionLoop) else None

    async def authenticate(self, token: str) -> SecurityContext | None:
        """Agent API credential → SecurityContext, ONLY through the registered
        Authenticator capability (the Harness-side authentication step)."""
        return await self.providers.authenticator.authenticate(
            Credentials(token=SecretStr(token)),
            AgentIdentity(tenant_id=self.tenant_id, agent_id=self.agent_id),
        )

    def authenticate_operator(self, token: str) -> SecurityContext | None:
        return self.operator.authenticate(token)

    async def local_context(self) -> SecurityContext | None:
        token = local_token(self.providers.settings.data_dir / "developer_token")
        return await self.authenticate(token)

    async def sweep_pass(self) -> None:
        """B6 (2026-11-29): ONE background sweep pass with ONE authoritative instant.

        Recovery, reconciliation and terminal-state settlement all derive their lease cutoffs
        from the same ``now``, read once here. The terminal cutoff is never later than the
        recovery cutoff (its margin is the larger one), so every run the terminal stage sees
        in this pass was offered to recovery first in this pass, at the same instant.

        Recovery-before-terminal is enforced, not assumed:
        - a run the recovery stage could not DECIDE this pass for a transient reason (its
          recovery identity was unreadable, or a store failure) is excluded from this pass's
          terminal stage; the next pass offers it to recovery again;
        - if the recovery stage fails as a whole, the terminal stage does not run this pass.

        Ownership stays with the existing fencing: a recovery claim and a terminal settlement
        are both compare-and-set writes on the run's checkpoint sequence, so across runtime
        instances exactly one of them wins, and a settled (finalised) run is never recovered.
        Reconciliation never executes anything and runs whatever the recovery outcome."""
        now = self.runtime.now()
        deferred: set[str] = set()
        recovery_decided = True
        try:
            await self.recovery_sweep(now=now, deferred=deferred)
        except Exception:
            recovery_decided = False
            self.sweep_errors += 1
        try:
            await self.reconciliation_sweep(now=now)
        except Exception:
            self.sweep_errors += 1
        if recovery_decided:
            try:
                await self.terminal_sweep(now=now, exclude=frozenset(deferred))
            except Exception:
                self.sweep_errors += 1

    async def recovery_sweep(
        self, *, now: datetime | None = None, deferred: set[str] | None = None
    ) -> list[str]:
        """Continue orchestrator runs whose process crashed (draft.12 ``recover``): only
        RUNNING, unpaused runs whose last checkpoint is older than the lease; claimed
        once by compare-and-set; never re-executes a specialist (same delegation keys).
        draft.14: the sweep acts as the runtime's least-privilege RECOVERY principal
        (``run:recover`` only); the Harness continues each run as its checkpointed
        initiator, whoever that was (local developer or a verified Factory user)."""
        now = self.runtime.now() if now is None else now
        deferred = set() if deferred is None else deferred
        loop = self.orchestrator
        if loop is None:
            return await self._standard_recovery_sweep(now, deferred)
        cutoff = now - (timedelta(seconds=loop.settings.timeout_seconds) + RECOVERY_MARGIN)
        candidates = await self.providers.state.run_ids(self.tenant_id, self.agent_id, cutoff)
        context = local_recovery_context(self.tenant_id, self.agent_id)
        done: list[str] = []
        for run_id in candidates:
            try:
                await loop.recover(run_id, context, stale_before=cutoff)
            except (ResumeRefusedError, PanasaRuntimeError, LookupError):
                continue  # not recoverable (fresh, paused, terminal) or refused
            except OSError:  # F7.2: a store failure skips this run only, never the pass
                self.sweep_errors += 1
                deferred.add(run_id)  # B6: undecided; never settled in this pass
                continue
            done.append(run_id)
        self.recovered.extend(done)
        return done

    async def _standard_recovery_sweep(self, now: datetime, deferred: set[str]) -> list[str]:
        """F3T-E1: crashed STANDARD runs, only when composed (local, disposable, opt-in).
        The Harness continues cases A and C exactly once (compare-and-set after the lease)
        and leaves B and D to reconciliation; every refusal is audited by the Harness. The
        cleanup worker then prunes EXPIRED recovery identities in bounded, audited batches."""
        identities = self.providers.recovery_identities
        if identities is None:
            return []
        lease = timedelta(seconds=self.loop.settings.timeout_seconds) + STANDARD_RECOVERY_MARGIN
        cutoff = now - lease
        candidates = await self.providers.state.run_ids(self.tenant_id, self.agent_id, cutoff)
        context = local_recovery_context(self.tenant_id, self.agent_id)
        done: list[str] = []
        for run_id in candidates:
            # Only runs that still hold a recovery identity: a terminated run's identity was
            # retired (and a run that never had one can never be recovered automatically; it
            # stays with reconciliation, as before F-3T). This keeps the sweep from loading
            # and refusing every finished run ever made, on every pass.
            try:
                if await identities.read(context, run_id) is None:
                    continue
            except Exception:  # unreadable now: the next sweep tries again
                deferred.add(run_id)  # B6: undecided; never settled in this pass
                continue
            try:
                await self.loop.recover(run_id, context, stale_before=cutoff)
            except (ResumeRefusedError, PanasaRuntimeError, LookupError):
                continue  # not recoverable (paused, B/D, refused): audited by the Harness
            except OSError:  # F7.2: a store failure skips this run only, never the pass
                self.sweep_errors += 1
                deferred.add(run_id)  # B6: undecided; never settled in this pass
                continue
            done.append(run_id)
        with contextlib.suppress(Exception):  # cleanup never blocks recovery
            await identities.prune_all(context)
        self.recovered.extend(done)
        return done

    async def reconciliation_sweep(self, *, now: datetime | None = None) -> list[dict[str, Any]]:
        """D16-C recovery review: open a reconciliation item for every tool attempt that
        started and never finished (and whose owner lease expired), and every approved
        review whose claimed resume never reached its tool, once the lease has passed.
        Nothing is executed again: an unknown external outcome is for a human to resolve.
        Each item and its ``reconciliation.opened`` audit event commit together in the store;
        alerts are raised here.

        draft.16 (plan §5.6): for an open KEYED item whose approved capability declares a
        side-effect-free lookup, the adapter is asked by key and the honoured answer is
        RECORDED (audited) on the item. It never closes the item (N1), never sends the
        operation and never resumes or continues a run."""
        reconciliation = self.providers.stores.reconciliation
        if reconciliation is None:
            return []
        lease = timedelta(seconds=self.loop.settings.timeout_seconds) + RECOVERY_MARGIN
        now = self.runtime.now() if now is None else now  # B6: the pass's instant
        with contextlib.suppress(Exception):  # F7.2: evidence settlement never blocks detect
            await self._settle_from_evidence(reconciliation, now - lease)
        opened = await reconciliation.detect(now - lease, now)
        for item in opened:
            attributes: dict[str, str | int] = {
                "item_id": item.item_id,
                "kind": item.kind,
                "run_id": item.run_id,
                "tool_name": item.tool_name or "",
            }
            with contextlib.suppress(Exception):
                await self.providers.alerts.raise_alert(item.kind, attributes)
        with contextlib.suppress(Exception):
            await self._record_lookups(reconciliation)
        prune = getattr(reconciliation, "prune_operator_nonces", None)
        if prune is not None:
            with contextlib.suppress(Exception):  # retention only: never blocks a sweep
                await prune()
        return [item.summary() for item in opened]

    async def _settle_from_evidence(self, reconciliation: Any, started_before: Any) -> int:
        """D16F F7.2 (P0-2): before the fence, settle each stale ``started`` attempt whose
        run's SAVED execution evidence proves the exact attempt (operation id, attempt
        number, owner-token digest) and its definite outcome: the owner's finish write was
        lost (F7.1 finding 4), not the outcome. Anything else is left for ``detect`` (unknown
        + item). Nothing is executed. Returns the number settled."""
        stale = getattr(reconciliation, "stale_started", None)
        settle = getattr(reconciliation, "settle_from_evidence", None)
        if stale is None or settle is None:
            return 0
        from agent_harness.audit_integrity import correlated
        from panasa_runtime_core.contracts import (
            AuditEvent,
            AuditEventType,
            AuditResult,
            ToolOutcome,
        )
        from panasa_runtime_core.contracts.tool_idempotency import ToolFailureClass

        context = local_recovery_context(self.tenant_id, self.agent_id)
        settled = 0
        for row in await stale(started_before):
            try:
                evidence = await self.loop.attempt_evidence(row["run_id"], row["call_id"], context)
            except (PanasaRuntimeError, LookupError, OSError):
                self.sweep_errors += 1
                continue
            if (
                evidence is None
                or evidence.get("operation_id") != row["operation_id"]
                or evidence.get("attempt") != row["attempts"]
                or evidence.get("claim_digest") != row["claim_digest"]
            ):
                continue  # not proven: the fence opens an item (safe side)
            try:
                outcome = ToolOutcome(str(evidence.get("outcome")))
                raw_failure = evidence.get("failure_class")
                failure = None if raw_failure is None else ToolFailureClass(str(raw_failure))
            except ValueError:
                continue
            event = AuditEvent(
                event_id=f"tool-outcome-reconciled-{row['run_id']}-{row['call_id']}",
                timestamp=self.runtime.now(),
                tenant_id=self.tenant_id,
                agent_id=self.agent_id,
                event_type=AuditEventType.TOOL_OUTCOME_RECONCILED,
                principal_id=context.principal_id,
                action="tool.reconcile",
                resource=f"tool:{row['tool_name']}",
                result=AuditResult.SUCCESS,
                attributes={
                    "run_id": row["run_id"],
                    "tool_call_id": row["call_id"],
                    "operation_id": row["operation_id"],
                    "attempt": row["attempts"],
                    "outcome": outcome.value,
                    "settled_by": "checkpoint_evidence",
                },
            )
            try:
                if await settle(
                    row["run_id"],
                    row["call_id"],
                    operation_id=row["operation_id"],
                    attempt=row["attempts"],
                    claim_digest=row["claim_digest"],
                    outcome=outcome,
                    failure_class=failure,
                    event=correlated(event),
                ):
                    settled += 1
            except OSError:
                self.sweep_errors += 1
        return settled

    async def terminal_sweep(
        self, *, now: datetime | None = None, exclude: frozenset[str] = frozenset()
    ) -> list[str]:
        """D16F F7.2 (P0-2): every run of this runtime's version whose latest checkpoint is
        older than its lease and that was never finalised gets ONE terminal state with its
        mandatory final audit event (``HarnessExecutionLoop.settle_run``): an ended run whose
        response was never released becomes ``interrupted``; a ``RUNNING`` run nobody
        continued becomes ``failed`` (``run_abandoned``); a paused run whose review or
        specialist wait expired becomes ``failed`` (``review_expired`` /
        ``specialist_wait_expired``). Runs after the recovery sweep in
        each pass, so a recoverable run is recovered first. PostgreSQL only.

        B6 (2026-11-29): within ``sweep_pass`` the cutoff comes from the pass's single
        ``now`` (the instant the recovery stage used) and ``exclude`` holds the runs the
        recovery stage could not decide this pass; they are left for the next pass. Called on
        its own (``now`` omitted) it reads the clock itself, as before."""
        lister = getattr(self.providers.state, "run_states", None)
        if lister is None:
            return []
        margin = max(RECOVERY_MARGIN, STANDARD_RECOVERY_MARGIN)
        now = self.runtime.now() if now is None else now
        stale_before = now - (timedelta(seconds=self.loop.settings.timeout_seconds) + margin)
        rows = await lister(
            self.tenant_id,
            self.agent_id,
            saved_before=stale_before,
            agent_version=str(self.runtime.definition.definition.version),
            unfinalized_only=True,
            critical=True,
        )
        context = local_recovery_context(self.tenant_id, self.agent_id)
        done: list[str] = []
        for row in rows:
            if row["run_id"] in exclude:
                continue  # B6: recovery could not decide it this pass; never settled now
            # D16F F7 closure: paused runs are included; ``settle_run`` settles one only
            # when its pause has EXPIRED (review TIMED_OUT, or specialist wait expired)
            try:
                code = await self.loop.settle_run(row["run_id"], context, stale_before=stale_before)
            except (PanasaRuntimeError, LookupError, OSError):
                self.sweep_errors += 1
                continue
            if code is not None:
                done.append(row["run_id"])
        self.settled.extend(done)
        return done

    async def _record_lookups(self, reconciliation: Any) -> None:
        exposed = {
            op.model_visible_name: op
            for op in exposed_operations(self.runtime.definition.definition.capabilities.tools)
        }
        tools = GuardedToolProvider(self.providers.tools)
        context = local_recovery_context(self.tenant_id, self.agent_id)
        for item in await reconciliation.items():
            if (
                item.kind != KEYED_KIND
                or item.resolution is not None
                or item.call_id is None
                or item.operation_id is None
                or item.idempotency_key is None
                or item.lookup_status not in (None, "unknown")
                or (
                    item.lookup_status == "unknown"
                    and item.lookup_evidence != LOOKUP_NOT_YET_AUTHORITATIVE
                )
            ):
                continue
            op = exposed.get(item.tool_name or "")
            capability = None if op is None else op.idempotency_capability
            if capability is None or capability.lookup is None:
                continue
            identity = tools.operation_adapter_identity()
            if (
                not capability.lookup.side_effect_free
                or identity is None
                or identity.adapter_id != capability.adapter_id
                or identity.adapter_version not in capability.adapter_versions
            ):
                continue
            operation = ToolOperation(
                operation_id=item.operation_id,
                idempotency_key=item.idempotency_key,
                idempotency=ToolIdempotency.KEYED,
                attempt=1,
            )
            # Lookup is BY KEY: the journal never stores tool arguments (C-7).
            call = ToolCall(call_id=item.call_id, tool_name=item.tool_name or "", arguments={})
            try:
                result = await tools.lookup_operation(call, context, operation)
            except Exception:
                result = None
            since = (now := self.runtime.now()) - item.detected_at
            status, evidence = honoured_lookup(capability, result, since.total_seconds())
            await reconciliation.record_lookup(item.item_id, status, evidence, now)


async def _artifact(env: Mapping[str, str]) -> DefinitionArtifact | None:
    """The pinned artifact, read only to choose the composition path. The Harness
    verifies it independently either way (H-6 still refuses a mislabelled orchestrator)."""
    try:
        settings = load_local_settings(env)
        source = FileDefinitionSource(settings.definitions_dir)
        identity = AgentIdentity(tenant_id=env["TENANT_ID"], agent_id=env["AGENT_ID"])
        return await source.load(identity, int(env["AGENT_DEFINITION_VERSION"]))
    except Exception:
        return None


def _pins(text: str) -> list[tuple[str, int]]:
    out: list[tuple[str, int]] = []
    for item in filter(None, (part.strip() for part in text.split(","))):
        agent, _, version = item.partition("@")
        out.append((agent, int(version)))
    return out


def _read_endpoints(path: str) -> dict[str, str]:
    document = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(document, dict) or not all(
        isinstance(k, str) and isinstance(v, str) for k, v in document.items()
    ):
        raise ValueError("malformed specialist endpoints file")
    return document


async def compose_runtime(
    env: Mapping[str, str], *, pools: Any = None, activation: Any = None
) -> RuntimeComposition:
    """Raises ``HarnessStartupError`` (reason codes only) when the Harness refuses.

    ``activation`` (D16F F5-D2, AR-1123-7): the customer-signed activation path supplied by the
    shared tenant runtime (``aws_delivery.signed_activation``). With it, pin-only loading is
    off for this composition and the Harness verifies the signed activation at start-up and its
    status on every run. Orchestrators are refused in that mode: their activation stays the
    H-6 controlled test activation, which is separately gated.

    PostgreSQL (D16F-F2-R4/R5): the whole composition uses ONE tenant pool set. ``pools`` lends
    one owned by the caller (the shared tenant runtime's budgeted pool; never closed here);
    otherwise one is opened where the composition first needs it (after every start-up
    precondition, so refusals keep their reason codes), owned by the returned composition
    (``aclose``) and closed again if composing fails part-way."""
    try:
        recover_standard = requested(env)
    except ValueError as invalid:
        raise HarnessStartupError([str(invalid)]) from None
    merged = runner_environment(env)
    try:
        faults(merged)  # development/test-only fault injection, refused anywhere else
    except ValueError:
        raise HarnessStartupError(["fault_injection_refused"]) from None
    artifact = await _artifact(merged)
    if artifact is not None and artifact.definition.role == "orchestrator" and recover_standard:
        raise HarnessStartupError([NOT_APPLICABLE])
    if artifact is not None and artifact.definition.role == "orchestrator":
        if activation is not None:
            raise HarnessStartupError(["signed_activation_orchestrator_not_supported"])
        return await _orchestrator(merged, artifact, pools)
    return await _standard(merged, pools, activation)


async def _release(owned: Any) -> None:
    if owned is not None:  # partial initialisation: release before refusing
        with contextlib.suppress(Exception):
            await owned.close()


async def _standard(env: dict[str, str], pools: Any, activation: Any = None) -> RuntimeComposition:
    runner = await LocalRunner.start(
        env, pools=pools, activation=activation
    )  # owns its pool unless lent
    try:
        composition = await _standard_composition(env, runner)
    except BaseException:
        await runner.close()
        raise
    composition.owned_pools = runner.owned_pools  # ownership moves to the composition
    runner.owned_pools = None
    return composition


async def _standard_composition(env: dict[str, str], runner: LocalRunner) -> RuntimeComposition:
    providers = runner.providers
    composed = runner.composed
    receiver = None
    trust_files = env.get(ENV_TRUST_FILES, "")
    if trust_files:
        registry = providers.stores.agent_registry(
            FileDefinitionSource(providers.settings.definitions_dir)
        )
        if providers.stores.backend == "sqlite":
            # Local deployer behaviour. On PostgreSQL the runtime role can only READ
            # approvals; the Factory (deployer) approves pins with its own credential.
            for agent_id, version in _pins(env.get(ENV_APPROVED_ORCHESTRATORS, "")):
                await registry.approve(runner.tenant_id, agent_id, version)
        receiver = DelegationReceiver(
            runtime=composed.runtime,
            loop=composed.loop,
            trust=trust_from_file(
                [Path(p) for p in trust_files.split(os.pathsep) if p],
                composed.runtime.environment,
            ),
            nonces=providers.stores.nonces(),
            ledger=providers.stores.delegation_ledger(clock=composed.runtime.now),
            audit=providers.audit,
            issuers=registry,
        )
    return RuntimeComposition(
        role="standard",
        runtime=composed.runtime,
        loop=composed.loop,
        providers=providers,
        tenant_id=runner.tenant_id,
        agent_id=runner.agent_id,
        engine=env.get("PANASA_ENGINE", "local"),
        operator=LocalOperatorAuthenticator(
            providers.settings.data_dir / OPERATOR_TOKEN_FILE, runner.tenant_id, runner.agent_id
        ),
        assertions=FileOperatorAssertionVerifier(
            providers.settings.data_dir, runner.tenant_id, runner.agent_id
        ),
        receiver=receiver,
    )


async def _orchestrator(
    env: dict[str, str], artifact: DefinitionArtifact, pools: Any
) -> RuntimeComposition:
    settings = load_local_settings(env)
    tenant = env["TENANT_ID"]
    orchestration = artifact.definition.capabilities.orchestration
    refs = orchestration.specialists if orchestration is not None else ()
    endpoints_file = env.get(ENV_SPECIALIST_ENDPOINTS, "")
    urls = _read_endpoints(endpoints_file) if endpoints_file else {}
    endpoints = {
        SpecialistPin(agent_id=r.agent_id, version=r.version, definition_hash=r.definition_hash): (
            urls[f"{r.agent_id}@{r.version}"]
        )
        for r in refs
        if f"{r.agent_id}@{r.version}" in urls
    }
    owned = None  # opened where the original composition first built stores
    if pools is None and store_backend(env) == "postgres":
        owned = pools = tenant_pools(env)
    try:
        composition = await _orchestrator_composition(env, settings, tenant, refs, endpoints, pools)
    except BaseException:
        await _release(owned)
        raise
    composition.owned_pools = owned
    return composition


async def _orchestrator_composition(
    env: dict[str, str],
    settings: Any,
    tenant: str,
    refs: Any,
    endpoints: dict[SpecialistPin, str],
    pools: Any,
) -> RuntimeComposition:
    stores = build_stores(settings, env, pools)  # same pool set: no extra connections
    registry = stores.agent_registry(FileDefinitionSource(settings.definitions_dir))
    if stores.backend == "sqlite":  # on PostgreSQL the Factory (deployer) approves pins
        for ref in refs:
            try:
                await registry.approve(tenant, ref.agent_id, ref.version)
            except Exception:  # noqa: S112 - an unavailable pin stays unapproved (refused)
                continue
    orchestrator = await LocalOrchestrator.start_test(
        env,
        signer=LocalDelegationSigner(settings.data_dir / DELEGATION_KEY_FILE, tenant),
        transport=with_transport_faults(HttpDelegationTransport(endpoints), env),
        specialists=registry,
        pools=pools,
    )
    return RuntimeComposition(
        role="orchestrator",
        runtime=orchestrator.runtime,
        loop=orchestrator.loop,
        providers=orchestrator.providers,
        tenant_id=orchestrator.tenant_id,
        agent_id=orchestrator.agent_id,
        engine=env.get("PANASA_ENGINE", "local"),
        operator=LocalOperatorAuthenticator(
            settings.data_dir / OPERATOR_TOKEN_FILE, tenant, orchestrator.agent_id
        ),
        assertions=FileOperatorAssertionVerifier(settings.data_dir, tenant, orchestrator.agent_id),
        waits=orchestrator.waits,
    )


__all__ = [
    "DELEGATION_KEY_FILE",
    "ENV_APPROVED_ORCHESTRATORS",
    "ENV_SPECIALIST_ENDPOINTS",
    "ENV_TRUST_FILES",
    "OPERATOR_TOKEN_FILE",
    "RuntimeComposition",
    "compose_runtime",
]
