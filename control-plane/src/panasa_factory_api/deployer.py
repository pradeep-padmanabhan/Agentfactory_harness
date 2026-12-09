"""Local deployment and activation (NP-D5, B7). No Git/IaC/AWS.

- ``deploy`` CLAIMS atomically (``BEGIN IMMEDIATE``): it refuses a DEPRECATED agent, a
  deployment already in progress (race: exactly one claim wins), a current version that is
  not validated FOR ITS EXACT definition hash (stale validation), and an orchestrator unless
  the Factory runs with the H-6 controlled test activation.
- The background run reports the legacy stage keys (non-local ones SKIPPED) and ALWAYS ends
  ACTIVE or FAILED. The previous live version keeps serving until the new runtime's
  ``/ready`` matches the exact pin and hash (R22); superseded runtimes are retained
  (pinned orchestrators, paused runs; O9/OA-8).
- Deployment state is written only by this module from its own observations; no endpoint
  accepts deployment or tenant identifiers from a caller (FC-15).
"""

import asyncio
import contextlib
import json
import secrets
from collections.abc import Mapping
from typing import Any, Final

from panasa_factory_api.accounts import Principal
from panasa_factory_api.agents import AgentService, Pin, now_iso
from panasa_factory_api.audit import FactoryAudit
from panasa_factory_api.errors import conflict
from panasa_factory_api.offload import off
from panasa_factory_api.pgdb import PgBridge
from panasa_factory_api.settings import FactorySettings
from panasa_factory_api.supervisor import RuntimeSpec, RuntimeStartError, Supervisor

STAGES: Final = (
    "VALIDATING",
    "CHANGE_IMPACT",
    "GENERATING_IAC",
    "SECURITY_SCANNING",
    "EVALUATING",
    "TERRAFORM_VALIDATE",
    "TERRAFORM_PLAN",
    "POLICY_CHECK",
    "APPLYING",
    "DEPLOYING",
    "HEALTH_CHECK",
)
LOCAL_STAGES: Final = frozenset({"VALIDATING", "GENERATING_IAC", "DEPLOYING", "HEALTH_CHECK"})
TERMINAL: Final = frozenset({"ACTIVE", "FAILED", "BLOCKED"})


def _stage(name: str) -> dict[str, Any]:
    return {
        "stage": name,
        "status": "PENDING",
        "started_at": None,
        "completed_at": None,
        "output_summary": None,
        "blocking_issue": None,
    }


def failure_cause_of(error: BaseException) -> str:
    """F-3: the exception's fully qualified CLASS name (e.g. ``builtins.KeyError``), at most
    128 characters (the audit attribute limit). Never the message, arguments or traceback."""
    kind = type(error)
    return f"{kind.__module__}.{kind.__qualname__}"[:128]


def _decisions_enforced(db: Any, tenant: str) -> bool:
    """P2-R1 D-F25-1: the tenant is ``authority_enforced`` (written only by security
    administration) AND the gated decision contract (0019) is applied with its pinned
    checksum. Read in the claim's transaction; anything else refuses the deployment."""
    from panasa_providers_postgres.migrations import GATED

    state = db.execute(
        "SELECT state FROM panasa.decision_enforcement WHERE tenant_id = ?", (tenant,)
    ).fetchone()
    contract = db.execute(
        "SELECT name, sha256 FROM panasa.schema_migrations WHERE version = ?", (19,)
    ).fetchone()
    return (
        state is not None
        and state[0] == "authority_enforced"
        and contract is not None
        and (str(contract[0]), str(contract[1])) == GATED[19]
    )


class DeployFailedError(Exception):
    def __init__(self, stage: str, code: str) -> None:
        super().__init__(code)
        self.stage = stage
        self.code = code


class Deployer:
    def __init__(
        self,
        settings: FactorySettings,
        db: PgBridge,
        agents: AgentService,
        supervisor: Supervisor,
        audit: FactoryAudit,
    ) -> None:
        self._settings = settings
        self._db = db
        self._agents = agents
        self._supervisor = supervisor
        self._audit = audit
        self._tasks: dict[str, asyncio.Task[None]] = {}

    # --- records -------------------------------------------------------------------------

    def _save(self, tenant_id: str, record: Mapping[str, Any]) -> None:
        with self._db.transaction(tenant_id) as db:
            db.execute(
                "UPDATE deployments SET status = ?, record = ? WHERE tenant_id = ? AND "
                "deployment_id = ?",
                (record["status"], json.dumps(record), tenant_id, record["deployment_id"]),
            )

    def record(self, tenant_id: str, deployment_id: str) -> dict[str, Any] | None:
        with self._db.connect(tenant_id) as db:
            row = db.execute(
                "SELECT record FROM deployments WHERE tenant_id = ? AND deployment_id = ?",
                (tenant_id, deployment_id),
            ).fetchone()
        return None if row is None else dict(json.loads(row[0]))

    def records(self, tenant_id: str, agent_id: str) -> list[dict[str, Any]]:
        with self._db.connect(tenant_id) as db:
            rows = db.execute(
                "SELECT record FROM deployments WHERE tenant_id = ? AND agent_id = ? ORDER BY "
                "triggered_at DESC",
                (tenant_id, agent_id),
            ).fetchall()
        return [dict(json.loads(r[0])) for r in rows]

    # --- claim ---------------------------------------------------------------------------

    async def deploy(self, principal: Principal, agent_id: str) -> dict[str, Any]:
        """Claim (one atomic tenant transaction, on a worker thread), then run the pipeline
        in the background (worker thread). The event loop never waits on the database."""
        response, record = await off(self._claim, principal, agent_id)
        self._tasks[response["deployment_id"]] = asyncio.get_running_loop().create_task(
            asyncio.to_thread(self._run, principal, record)
        )
        return response

    def _claim(self, principal: Principal, agent_id: str) -> tuple[dict[str, Any], dict[str, Any]]:
        tenant = principal.tenant_id
        deployment_id = "DEP-" + secrets.token_hex(6).upper()
        with self._db.transaction(tenant) as db:
            agent = self._agents._agent_row(db, tenant, agent_id)
            if agent["status"] == "DEPRECATED":
                raise conflict("agent_deprecated")
            if agent["status"] == "DEPLOYING":
                raise conflict("deployment_in_progress")
            version = int(agent["current_version"])
            row = self._agents._version_row(db, tenant, agent_id, version)
            if row["validated_hash"] != row["definition_hash"]:
                raise conflict("validation_required")
            if (
                agent["agent_type"] == "orchestrator"
                and not self._settings.orchestrator_test_activation
            ):
                raise conflict("orchestration_not_available")  # H-6 stays the default
            if self._settings.environment == "production" and not _decisions_enforced(db, tenant):
                # P2-R1 D-F25-1: never activate a production agent version for a tenant whose
                # human decisions the runtime could still record itself
                raise conflict("decision_authority_not_enforced")
            triggered = now_iso()
            record = {
                "agent_id": agent_id,
                "deployment_id": deployment_id,
                "version": version,
                "triggered_by": principal.email,
                "triggered_at": triggered,
                "status": "PENDING",
                "current_stage": "VALIDATING",
                "stages": {name: _stage(name) for name in STAGES},
                "terraform_plan_summary": None,
                "terraform_apply_output": None,
                "iac_s3_key": None,
                "health_check_url": None,
                "health_check_passed": None,
                "failure_reason": None,
                "failed_stage": None,
                "approval_mode": "automatic",
                "approved_by": None,
                "approved_at": None,
                "branch": None,
                "pull_request_id": None,
                "definition_hash": row["definition_hash"],
                "updated_at": triggered,
            }
            db.execute(
                "UPDATE agents SET status = 'DEPLOYING', updated_at = ? WHERE tenant_id = ? AND "
                "agent_id = ?",
                (triggered, tenant, agent_id),
            )
            db.execute(
                "INSERT INTO deployments VALUES (?, ?, ?, ?, 'PENDING', ?, ?)",
                (deployment_id, tenant, agent_id, version, json.dumps(record), triggered),
            )
        self._audit.write(
            "agent.deploy.requested",
            tenant_id=tenant,
            actor=principal.user_id,
            result="success",
            agent_id=agent_id,
            version=version,
            deployment_id=deployment_id,
        )
        response = {
            "agent_id": agent_id,
            "version": version,
            "deployment_id": deployment_id,
            "status": "PENDING",
            "branch": None,
            "pull_request_id": None,
        }
        return response, record

    async def wait(self, deployment_id: str) -> None:
        task = self._tasks.get(deployment_id)
        if task is not None:
            await task

    # --- background run ------------------------------------------------------------------

    def _mark(
        self, tenant: str, record: dict[str, Any], stage: str, status: str, note: str
    ) -> None:
        now = now_iso()
        entry = record["stages"][stage]
        entry["status"] = status
        entry["started_at"] = entry["started_at"] or now
        entry["completed_at"] = now if status != "RUNNING" else None
        entry["output_summary"] = note
        record["current_stage"] = stage
        record["status"] = stage if status == "RUNNING" else record["status"]
        record["updated_at"] = now
        self._save(tenant, record)

    def _run(self, principal: Principal, record: dict[str, Any]) -> None:
        tenant = principal.tenant_id
        agent_id, version = record["agent_id"], int(record["version"])
        for name in STAGES:
            if name not in LOCAL_STAGES:
                record["stages"][name]["status"] = "SKIPPED"
                record["stages"][name]["output_summary"] = "not applicable locally"
        started = False
        failure_cause: str | None = None
        try:
            self._mark(tenant, record, "VALIDATING", "RUNNING", "re-checking pins and hash")
            spec = self._spec(tenant, agent_id, version, record["definition_hash"])
            self._mark(tenant, record, "VALIDATING", "PASSED", "validated hash and pins current")
            self._mark(tenant, record, "GENERATING_IAC", "PASSED", "artifact prepared; no IaC")
            self._mark(tenant, record, "DEPLOYING", "RUNNING", "starting the runtime")
            self._reconfigure_specialists(tenant, agent_id, version, spec)
            try:
                handle = self._supervisor.start(spec)
            except RuntimeStartError as error:
                raise DeployFailedError("DEPLOYING", error.code) from None
            started = True
            self._mark(tenant, record, "DEPLOYING", "PASSED", "runtime started on loopback")
            record["health_check_url"] = handle.url + "/ready"
            record["health_check_passed"] = True
            self._mark(tenant, record, "HEALTH_CHECK", "PASSED", "pin and definition hash match")
            self._activate(tenant, agent_id, version)
            record["status"] = "ACTIVE"
            record["updated_at"] = now_iso()
            self._save(tenant, record)
            outcome = "agent.deploy.succeeded"
        except DeployFailedError as failure:
            if started:
                self._supervisor.stop(tenant, agent_id, version)
            self._mark(tenant, record, failure.stage, "FAILED", failure.code)
            record["stages"][failure.stage]["blocking_issue"] = failure.code
            record.update(status="FAILED", failure_reason=failure.code, failed_stage=failure.stage)
            self._save(tenant, record)
            self._fail(tenant, agent_id, version)
            outcome = "agent.deploy.failed"
        except Exception as error:
            # F-3 (approved 2026-11-11): an unexpected failure was recorded only as
            # ``internal_error``, so its cause could never be diagnosed. Now the stage that was
            # running is marked FAILED (existing record fields; the API shape is unchanged) and
            # the exception's CLASS goes to the audit event. Never its message or traceback:
            # those can carry configuration or customer content.
            failure_cause = failure_cause_of(error)
            stage = str(record.get("current_stage") or "VALIDATING")
            if started:
                with contextlib.suppress(Exception):
                    self._supervisor.stop(tenant, agent_id, version)
            with contextlib.suppress(Exception):
                self._mark(tenant, record, stage, "FAILED", "internal_error")
                record["stages"][stage]["blocking_issue"] = "internal_error"
            record.update(status="FAILED", failure_reason="internal_error", failed_stage=stage)
            self._save(tenant, record)
            self._fail(tenant, agent_id, version)
            outcome = "agent.deploy.failed"
        self._audit.write(
            outcome,
            tenant_id=tenant,
            actor=principal.user_id,
            result="success" if record["status"] == "ACTIVE" else "failure",
            agent_id=agent_id,
            version=version,
            deployment_id=record["deployment_id"],
            reason_code=record.get("failure_reason"),
            **({"failure_cause": failure_cause} if failure_cause else {}),
        )

    def _spec(self, tenant: str, agent_id: str, version: int, definition_hash: str) -> RuntimeSpec:
        with self._db.connect(tenant) as db:
            agent = self._agents._agent_row(db, tenant, agent_id)
            row = self._agents._version_row(db, tenant, agent_id, version)
            if (
                row["validated_hash"] != definition_hash
                or row["definition_hash"] != definition_hash
            ):
                raise DeployFailedError("VALIDATING", "validation_stale")
            kb_problem = self._agents.kb_activation_problem(tenant, agent_id, row["artifact"])
            if kb_problem is not None:
                raise DeployFailedError("VALIDATING", kb_problem)
            artifacts = [json.dumps(row["artifact"])]
            endpoints: list[tuple[str, str]] = []
            if agent["agent_type"] == "orchestrator":
                for pin in self._agents.pins_in(db, tenant, agent_id, version):
                    artifacts.append(self._pinned_artifact(db, tenant, pin))
                    handle = self._supervisor.handle(tenant, pin.agent_id, pin.version)
                    if handle is None:
                        raise DeployFailedError("VALIDATING", "pinned_specialist_not_running")
                    # an ORIGIN: on a shared tenant runtime the delegation is routed by its
                    # exact audience pin (D16F F2); per agent it is the specialist's process
                    endpoints.append((f"{pin.agent_id}@{pin.version}", handle.origin))
            approved, orchestrator_artifacts = self._approved_orchestrators(
                db, tenant, agent_id, version
            )
        return RuntimeSpec(
            tenant_id=tenant,
            agent_id=agent_id,
            version=version,
            role=agent["agent_type"],
            artifacts=(*artifacts, *orchestrator_artifacts),
            definition_hash=definition_hash,
            approved_orchestrators=approved,
            specialist_endpoints=tuple(endpoints),
        )

    def _pinned_artifact(self, db: Any, tenant: str, pin: Pin) -> str:
        specialist = self._agents._agent_row(db, tenant, pin.agent_id)
        if specialist["status"] == "DEPRECATED":
            raise DeployFailedError("VALIDATING", "pinned_specialist_deprecated")
        row = self._agents._version_row(db, tenant, pin.agent_id, pin.version)
        if row["definition_hash"] != pin.definition_hash or row["deployment_result"] != "SUCCESS":
            raise DeployFailedError("VALIDATING", "pinned_specialist_not_deployed")
        return json.dumps(row["artifact"])

    def _approved_orchestrators(
        self, db: Any, tenant: str, specialist_id: str, version: int, extra: str | None = None
    ) -> tuple[tuple[str, ...], tuple[str, ...]]:
        """Orchestrator versions that pin this exact specialist version AND that are live,
        retained or being deployed now. Each must still be explicitly accepted."""
        rows = db.execute(
            "SELECT p.orchestrator_id, p.orchestrator_version, v.artifact, v.deployment_result, "
            "a.status FROM specialist_pins p JOIN agent_versions v ON v.agent_id = "
            "p.orchestrator_id AND v.version = p.orchestrator_version AND v.tenant_id = "
            "p.tenant_id JOIN agents a ON a.agent_id = p.orchestrator_id AND a.tenant_id = "
            "p.tenant_id WHERE p.tenant_id = ? AND p.specialist_id = ? AND "
            "p.specialist_version = ? ORDER BY p.orchestrator_id, p.orchestrator_version",
            (tenant, specialist_id, version),
        ).fetchall()
        approved: list[str] = []
        artifacts: list[str] = []
        for orchestrator_id, orchestrator_version, artifact, result, status in rows:
            key = f"{orchestrator_id}@{orchestrator_version}"
            if status == "DEPRECATED":
                continue
            if result == "SUCCESS" or key == extra or status == "DEPLOYING":
                approved.append(key)
                artifacts.append(artifact)
        return tuple(approved), tuple(artifacts)

    def _reconfigure_specialists(
        self, tenant: str, orchestrator_id: str, version: int, spec: RuntimeSpec
    ) -> None:
        """Before an orchestrator starts, each pinned specialist runtime is restarted with
        the orchestrator pins it explicitly accepts (its trust and issuer approvals)."""
        if spec.role != "orchestrator":
            return
        with self._db.connect(tenant) as db:
            pins = self._agents.pins_in(db, tenant, orchestrator_id, version)
            specs = []
            for pin in pins:
                row = self._agents._version_row(db, tenant, pin.agent_id, pin.version)
                approved, artifacts = self._approved_orchestrators(
                    db, tenant, pin.agent_id, pin.version, extra=f"{orchestrator_id}@{version}"
                )
                specs.append(
                    RuntimeSpec(
                        tenant_id=tenant,
                        agent_id=pin.agent_id,
                        version=pin.version,
                        role="standard",
                        artifacts=(json.dumps(row["artifact"]), *artifacts),
                        definition_hash=pin.definition_hash,
                        approved_orchestrators=approved,
                    )
                )
        for specialist in specs:
            if self._supervisor.serving(specialist):
                continue  # already trusts this orchestrator pin: never restarted
            handle = self._supervisor.handle(tenant, specialist.agent_id, specialist.version)
            if handle is not None:
                # A restart is needed to load the new approval. Paused runs and pending
                # reviews are durable and survive it; a run in the middle of a step would be
                # interrupted, so the deployment is refused (retry once it is idle).
                work = self._supervisor.work(handle)
                if work is None or work.running:
                    raise DeployFailedError("DEPLOYING", "specialist_busy")
            try:
                self._supervisor.start(specialist)
            except RuntimeStartError as error:
                raise DeployFailedError("DEPLOYING", f"specialist_{error.code}") from None

    def _activate(self, tenant: str, agent_id: str, version: int) -> None:
        with self._db.transaction(tenant) as db:
            agent = self._agents._agent_row(db, tenant, agent_id)
            previous = agent["live_version"]
            if previous is not None and int(previous) != version:
                db.execute(
                    "UPDATE agent_versions SET version_status = 'SUPERSEDED' WHERE tenant_id = ? "
                    "AND agent_id = ? AND version = ?",
                    (tenant, agent_id, int(previous)),
                )
            db.execute(
                "UPDATE agent_versions SET version_status = 'LIVE', deployment_result = 'SUCCESS' "
                "WHERE tenant_id = ? AND agent_id = ? AND version = ?",
                (tenant, agent_id, version),
            )
            status = "ACTIVE" if int(agent["current_version"]) == version else "DRAFT"
            db.execute(
                "UPDATE agents SET live_version = ?, status = ?, updated_at = ? WHERE "
                "tenant_id = ? AND agent_id = ?",
                (version, status, now_iso(), tenant, agent_id),
            )

    def _fail(self, tenant: str, agent_id: str, version: int) -> None:
        with self._db.transaction(tenant) as db:
            db.execute(
                "UPDATE agent_versions SET deployment_result = 'FAILED' WHERE tenant_id = ? AND "
                "agent_id = ? AND version = ? AND deployment_result IS NULL",
                (tenant, agent_id, version),
            )
            db.execute(
                "UPDATE agents SET status = CASE WHEN live_version IS NULL THEN 'FAILED' ELSE "
                "'ACTIVE' END, updated_at = ? WHERE tenant_id = ? AND agent_id = ? AND "
                "status = 'DEPLOYING'",
                (now_iso(), tenant, agent_id),
            )

    # --- reference-aware runtime retention (Step 4) ---------------------------------------

    def retention(self, tenant: str) -> list[dict[str, Any]]:
        """Every running runtime of the tenant and WHY it is kept. A runtime with no
        reason is reclaimable. Pins are never changed here (never a silent repin)."""
        with self._db.connect(tenant) as db:
            agents = {
                r[0]: (r[1], r[2], r[3])
                for r in db.execute(
                    "SELECT agent_id, live_version, current_version, status FROM agents "
                    "WHERE tenant_id = ?",
                    (tenant,),
                ).fetchall()
            }
            pins = db.execute(
                "SELECT orchestrator_id, orchestrator_version, specialist_id, "
                "specialist_version FROM specialist_pins WHERE tenant_id = ?",
                (tenant,),
            ).fetchall()
            waits = {
                (r[0], int(r[1]))
                for r in db.execute(
                    "SELECT agent_id, version FROM parent_waits WHERE tenant_id = ? AND "
                    "status = 'open'",
                    (tenant,),
                ).fetchall()
            }
        out = []
        for handle in self._supervisor.running(tenant):
            reasons: list[str] = []
            live, current, status = agents.get(handle.agent_id, (None, None, None))
            if live is not None and int(live) == handle.version:
                reasons.append("live_version")
            if status == "DEPLOYING" and current is not None and int(current) == handle.version:
                reasons.append("deployment_in_progress")
            for orch, orch_version, specialist, specialist_version in pins:
                if (specialist, int(specialist_version)) != (handle.agent_id, handle.version):
                    continue
                o_live, o_current, o_status = agents.get(orch, (None, None, None))
                if o_status != "DEPRECATED" and int(orch_version) in {
                    int(v) for v in (o_live, o_current) if v is not None
                }:
                    reasons.append(f"pinned_by:{orch}@v{orch_version}")
            if (handle.agent_id, handle.version) in waits:
                reasons.append("open_specialist_wait")
            work = self._supervisor.work(handle)
            if work is None:
                reasons.append("unreachable")  # fail safe: never reclaim what we cannot ask
            else:
                if work.running:
                    reasons.append("active_runs")
                if work.pending_review or work.pending_reviews:
                    reasons.append("pending_reviews")
            out.append(
                {
                    "agent_id": handle.agent_id,
                    "version": handle.version,
                    "retained": bool(reasons),
                    "reasons": sorted(set(reasons)),
                }
            )
        return out

    def reclaim(self, principal: Principal) -> dict[str, Any]:
        """Stop every running runtime with NO retention reason. Its durable data (state,
        checkpoints, audit) is kept; it can be started again by a deployment."""
        reclaimed = []
        for item in self.retention(principal.tenant_id):
            if item["retained"]:
                continue
            self._supervisor.stop(principal.tenant_id, item["agent_id"], item["version"])
            reclaimed.append({"agent_id": item["agent_id"], "version": item["version"]})
            self._audit.write(
                "runtime.reclaimed",
                tenant_id=principal.tenant_id,
                actor=principal.user_id,
                result="success",
                agent_id=item["agent_id"],
                version=item["version"],
            )
        return {"reclaimed": reclaimed}

    # --- Factory restart -----------------------------------------------------------------

    def restore(self) -> dict[str, int]:
        """Interrupted deployments end FAILED (never left polling); runtimes recorded as
        running are started again from the Factory's immutable versions. Per tenant: the
        Factory reaches each tenant only through that tenant's own credential."""
        interrupted = 0
        runtimes: list[tuple[str, str, int, str]] = []
        for tenant in self._settings.database.tenants():
            with self._db.connect(tenant) as db:
                rows = db.execute(
                    "SELECT tenant_id, deployment_id, agent_id, version, record FROM deployments "
                    "WHERE tenant_id = ? AND status NOT IN ('ACTIVE', 'FAILED', 'BLOCKED')",
                    (tenant,),
                ).fetchall()
            for _, _, agent_id, version, raw in rows:
                record = json.loads(raw)
                record.update(status="FAILED", failure_reason="factory_restarted")
                record["updated_at"] = now_iso()
                self._save(tenant, record)
                self._fail(tenant, agent_id, int(version))
                interrupted += 1
            with self._db.connect(tenant) as db:
                runtimes.extend(
                    (str(r[0]), str(r[1]), int(r[2]), str(r[3]))
                    for r in db.execute(
                        "SELECT r.tenant_id, r.agent_id, r.version, v.definition_hash FROM "
                        "runtimes r JOIN agent_versions v ON v.agent_id = r.agent_id AND "
                        "v.version = r.version AND v.tenant_id = r.tenant_id WHERE "
                        "r.tenant_id = ? AND r.status = 'running' ORDER BY r.agent_id",
                        (tenant,),
                    ).fetchall()
                )
        # D16F F2: a shared tenant runtime is provisioned (or adopted) before any agent is
        # published into it again; per-agent supervision has nothing to provision.
        self._supervisor.prepare_tenants(self._settings.database.tenants())
        restarted = 0
        # Specialists (standard) first, so orchestrator endpoints are live when they start.
        ordered = sorted(runtimes, key=lambda r: self._role(r[0], r[1]) == "orchestrator")
        for tenant, agent_id, version, definition_hash in ordered:
            try:
                spec = self._spec(tenant, agent_id, int(version), definition_hash)
                self._supervisor.start(spec, adopt=True)
                restarted += 1
            except (DeployFailedError, RuntimeStartError):
                continue
        return {"interrupted_deployments": interrupted, "restarted_runtimes": restarted}

    def _role(self, tenant: str, agent_id: str) -> str:
        return str(self._agents.agent(tenant, agent_id)["agent_type"])
