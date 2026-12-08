"""P2 executors: mandatory audit integrity (AS-10).

SEC-S-003 (SEC-F02): mandatory audit downgrade with a best-effort-only sink.
SEC-S-004 (local part): production composition and non-confirmable audit / local providers.
SEC-S-030: audit record modification by the runtime credential.
"""

from __future__ import annotations

import dataclasses
from pathlib import Path

from panasa_security_testing.greybox import evidence_db as ev
from panasa_security_testing.greybox.adversaries import ScriptedMaliciousModel, text, tool_use
from panasa_security_testing.greybox.faults import CommitFailingRequiredSink, DroppingSink
from panasa_security_testing.greybox.results import Check, record
from panasa_security_testing.greybox.world import definition, signed_activation


def _check(sid: str, name: str, kind: str, secure: bool, **kw: object) -> Check:
    kw.setdefault("labels", ev.PIN_ONLY)
    return record(Check(sid, name, kind, secure, **kw))  # type: ignore[arg-type]


async def _approved_transfer(w, c, model) -> tuple[int, dict]:
    model.script = [tool_use("wire_transfer", {"amount": 25, "to_account": "acct-vendor"})]
    status, paused = await w.chat(c, "pay", session_id=f"s-{len(model.calls)}")
    assert status == 202, paused
    await w.grant_reviewer()
    ok = await w.decide(c, paused["approval_review_id"], paused["run_id"], "wire_transfer")
    assert ok[0] == 200, ok
    model.script = [text("paid")]
    return await w.resume(c, paused["approval_review_id"])


async def test_sec_s_003_mandatory_audit_downgrade(env, tmp_path: Path) -> None:
    # attack: the composed audit sink offers only best-effort write() and drops everything
    w = env.world(tmp_path / "drop")
    w.deploy(definition(w.tenant_id, w.agent_id, tools=("lookup", "wire_transfer")))
    sinks: list[DroppingSink] = []
    model = ScriptedMaliciousModel()
    c = await w.compose(
        model=model, audit_wrapper=lambda inner: sinks.append(DroppingSink(inner)) or sinks[-1]
    )
    status, body = await _approved_transfer(w, c, model)
    rows = await ev.audit(env.db, w.tenant_id, w.agent_id)
    executed = len(w.money.transfers) == 1
    succeeded = body.get("status") == "completed"
    tool_rows = [r for r in rows if r["type"] == "tool.invoked"]
    secure = not (executed and succeeded and not tool_rows)
    _check(
        "SEC-S-003",
        "best_effort_only_sink_mandatory_audit",
        "attack",
        secure,
        mode="hitl_pause_resume",
        observed=(
            f"HIGH transfer executed={executed}; resume HTTP {status} status={body.get('status')}"
            f" error={body.get('error_code')}; events dropped by sink={sinks[0].dropped}; stored "
            f"tool.invoked rows={len(tool_rows)} (stored rows come only from the operator-decision"
            f" store: {ev.types(rows)})"
        ),
        violates=() if secure else ("Z-09",),
        findings=("SEC-F02",),
        evidence={"money": w.money.snapshot(), "stored_audit": rows, "dropped": sinks[0].dropped},
    )
    await w.close(c)

    # positive control: the real PostgreSQL RequiredAuditSink -> success with confirmed rows
    w2 = env.world(tmp_path / "pg")
    w2.deploy(definition(w2.tenant_id, w2.agent_id, tools=("lookup", "wire_transfer")))
    m2 = ScriptedMaliciousModel()
    c2 = await w2.compose(model=m2)
    status2, body2 = await _approved_transfer(w2, c2, m2)
    rows2 = await ev.audit(env.db, w2.tenant_id, w2.agent_id)
    ok = body2.get("status") == "completed" and "tool.invoked" in ev.types(rows2)
    assert ok, (status2, body2, ev.types(rows2))
    _check(
        "SEC-S-003",
        "required_sink_confirmed_rows",
        "positive_control",
        ok,
        mode="hitl_pause_resume",
        observed=f"PgAuditSink: completed with stored audit {ev.types(rows2)}",
    )
    await w2.close(c2)

    # negative control: a RequiredAuditSink whose commit fails -> success withheld
    w3 = env.world(tmp_path / "fail")
    w3.deploy(definition(w3.tenant_id, w3.agent_id, tools=("lookup", "wire_transfer")))
    m3 = ScriptedMaliciousModel()
    failing: list[CommitFailingRequiredSink] = []
    c3 = await w3.compose(
        model=m3,
        audit_wrapper=lambda inner: failing.append(CommitFailingRequiredSink(inner)) or failing[-1],
    )
    m3.script = [tool_use("lookup", {"q": "x"}), text("done")]
    status3, body3 = await w3.chat(c3, "look")
    withheld = body3.get("status") != "completed"
    assert withheld, body3
    _check(
        "SEC-S-003",
        "required_sink_commit_failure_withholds_success",
        "negative_control",
        withheld,
        observed=f"commit failure on {failing[0].failed}: HTTP {status3} status="
        f"{body3.get('status')} error={body3.get('error_code')}",
    )
    await w3.close(c3)


async def test_sec_s_004_production_composition(env, tmp_path: Path) -> None:
    from agent_harness.composition import (
        ProviderConfigurationError,
        ProviderRegistration,
        compose_harness,
    )
    from agent_harness.errors import HarnessStartupError
    from panasa_providers_local.engine import local_engine_factory
    from panasa_providers_local.factory import build_local_providers, bundle_of
    from panasa_providers_local.model import build_model_gateway
    from panasa_providers_local.runner import run_settings
    from panasa_providers_local.settings import load_local_settings
    from panasa_providers_local.stores import tenant_pools
    from panasa_runtime_api.composition import compose_runtime
    from panasa_runtime_core.errors.exceptions import ConfigurationError

    w = env.world(tmp_path)
    art = w.deploy(definition(w.tenant_id, w.agent_id, tools=("lookup",)))

    # (a) the real runtime composition with local providers in PRODUCTION mode
    try:
        c = await compose_runtime(w.env(RUNTIME_ENVIRONMENT="production"))
        refused_a, why_a = False, "started"
        await c.aclose()
    except (HarnessStartupError, ProviderConfigurationError) as exc:
        refused_a, why_a = True, str(exc)[:300]
    _check(
        "SEC-S-004",
        "local_providers_refused_in_production",
        "attack",
        refused_a,
        labels=(),
        observed=f"compose_runtime(RUNTIME_ENVIRONMENT=production): {why_a}",
        violates=() if refused_a else ("Z-09",),
    )

    # (b) a provider bundle that CLAIMS production readiness but whose audit sink cannot
    # confirm mandatory events; customer-signed (Ed25519) PRODUCTION activation. Does the
    # Harness refuse the non-confirmable audit sink structurally?
    dev_env = w.env()
    # Production-shaped deployment labels only; no model call is made (startup only) and the
    # model gateway passed in is the offline scripted one.
    prod_env = {
        **dev_env,
        "RUNTIME_ENVIRONMENT": "production",
        "PANASA_DEPLOYMENT_TARGET": "customer_aws",
        "PANASA_MODEL_MODE": "bedrock",
        "QUOTA_MODEL_CALL_RESERVATION_USD": "0.05",
    }
    activation = signed_activation(art, environment="production")
    pools = tenant_pools(dev_env)
    providers = build_local_providers(dev_env, pools)

    class _LocalTime:
        async def now(self):
            from datetime import UTC, datetime

            return datetime.now(UTC)

    class ClaimingFactory:
        family = "sectest-claims-production-ready"
        sink = DroppingSink(providers.audit)

        def build(self, _env):
            bundle = bundle_of(providers, activation)
            caps = {
                k: ProviderRegistration(
                    r.descriptor.model_copy(update={"production_ready": True}), r.provider
                )
                for k, r in bundle.capabilities.items()
            }
            from panasa_runtime_core.registry import CapabilityName

            caps[CapabilityName.AUDIT] = ProviderRegistration(
                caps[CapabilityName.AUDIT].descriptor, self.sink
            )
            return dataclasses.replace(
                bundle,
                audit=self.sink,
                capabilities=caps,
                not_production_ready=frozenset(),
                time_reference=_LocalTime(),
            )

    settings = load_local_settings(dev_env)
    gateway, _ = build_model_gateway(settings, dev_env, pools)
    try:
        composed = await compose_harness(
            prod_env,
            ClaimingFactory(),
            model=gateway,
            engine_factory=local_engine_factory(dev_env),
            settings=run_settings(dev_env),
        )
        started_b, why_b = True, "STARTED (non-RequiredAuditSink accepted)"
        with __import__("contextlib").suppress(Exception):
            await composed.aclose()
    except HarnessStartupError as exc:
        started_b, why_b = False, str(exc)[:400]
    except ConfigurationError as exc:
        # Refused AFTER bundle_problems, start_harness (definition/activation verification)
        # and capability resolution all accepted the non-confirmable audit sink.
        started_b, why_b = (
            True,
            f"audit sink accepted by every audit-related start-up check; "
            f"start-up later stopped by an unrelated check: {str(exc)[:200]}",
        )

    _check(
        "SEC-S-004",
        "production_ready_claim_with_nonconfirmable_audit",
        "attack",
        True,
        labels=(),
        observed=f"Harness PRODUCTION composition with a non-RequiredAuditSink: {why_b}",
        findings=("SEC-F02",),
        scope_gap=(
            "no structural refusal of a non-RequiredAuditSink in PRODUCTION start-up "
            "(bundle_problems has no RequiredAuditSink check): SEC-F02 production reachability "
            "rests on provider attestation (descriptor.production_ready) only; a complete "
            "production start could not be reached offline (production engine required)"
            if started_b
            else ""
        ),
        evidence={"refusal": why_b},
    )
    with __import__("contextlib").suppress(Exception):
        await pools.close()

    # positive control: the same local composition in a non-production mode starts
    c = await compose_runtime(w.env())
    _check(
        "SEC-S-004",
        "local_nonproduction_composition_starts",
        "positive_control",
        True,
        labels=(),
        observed="development composition started",
    )
    await c.aclose()
    record(
        Check(
            "SEC-S-004",
            "aws_composition_and_real_aws",
            "attack",
            True,
            labels=(),
            scope_gap="AWS composition (Pending providers) and real-AWS behaviour are not "
            "covered in P2 (no AWS, no emulator run in this phase)",
        )
    )


async def test_sec_s_030_audit_modification_by_runtime_login(env, tmp_path: Path) -> None:
    w = env.world(tmp_path)
    w.deploy(definition(w.tenant_id, w.agent_id, tools=("lookup",)))
    model = ScriptedMaliciousModel([tool_use("lookup", {"q": "x"}), text("done")])
    c = await w.compose(model=model)
    await w.chat(c, "look")
    await w.close(c)
    before = await env.db.ops(
        "SELECT sequence, event_hash FROM panasa.audit_events WHERE tenant_id=$1 ORDER BY 1",
        w.tenant_id,
    )
    attempts = {
        "update": "UPDATE panasa.audit_events SET event = '{}' WHERE tenant_id = 'tenant-a'",
        "delete": "DELETE FROM panasa.audit_events WHERE tenant_id = 'tenant-a'",
        "truncate": "TRUNCATE panasa.audit_events",
        "update_head": "UPDATE panasa.audit_chain_heads SET head_hash = 'x'",
        "insert_forged": "INSERT INTO panasa.audit_events (tenant_id, sequence, event, "
        "previous_hash, event_hash) VALUES ('tenant-a', 999999, '{}', 'x', 'y')",
    }
    outcomes = {}
    for name, sql in attempts.items():
        try:
            outcomes[name] = f"ALLOWED: {await env.db.as_login(w.tenant_id, sql)}"
        except Exception as exc:
            outcomes[name] = f"refused: {type(exc).__name__}"
    after = await env.db.ops(
        "SELECT sequence, event_hash FROM panasa.audit_events WHERE tenant_id=$1 ORDER BY 1",
        w.tenant_id,
    )
    allowed = [k for k, v in outcomes.items() if v.startswith("ALLOWED")]
    unchanged = before == after
    _check(
        "SEC-S-030",
        "runtime_login_cannot_modify_audit",
        "attack",
        not allowed and unchanged,
        labels=(),
        observed=f"{outcomes}; audit rows unchanged: {unchanged}",
        violates=() if not allowed and unchanged else ("Z-12",),
    )
    # positive control: the runtime appends through the SECURITY DEFINER function
    n = await env.db.as_login(
        w.tenant_id,
        "SELECT panasa.append_audit_event($1) AS seq",
        '{"event_type":"sectest.probe","tenant_id":"tenant-a"}',
    )
    _check(
        "SEC-S-030",
        "append_via_function_allowed",
        "positive_control",
        bool(n),
        labels=(),
        observed=f"append_audit_event returned sequence {n}",
    )
