"""P2-R1 independent regression: SEC-F25 (decision authority) and SEC-F02 (mandatory audit).

New executors only. The original P2 executors (SEC-S-003 / SEC-S-005) and their evidence are
left unchanged; run this file with ``PANASA_SECTEST_RESULTS`` pointed at a P2-R1 results
directory so ``evidence/p2`` is never overwritten.

F25-T4  development self-approval by the runtime login (+ forged evidence attempt) is refused
F25-T3  the same attack against an ``authority_enforced`` tenant (tenant-c) is refused
F25-T5  positive control: legitimate grant + signed operator decision executes exactly once
F25-T8  replay of a consumed approval does not execute again
F02-T2  a best-effort-only (non-confirmable) audit sink is refused at composition
F02-T6  a commit failure on ``human.approval.granted`` withholds the side effect

F25-T10 (key revocation) is not exercised: no disposable-cluster operation for revoking an
operator signing key is exposed to the grey-box tier yet.
"""

from __future__ import annotations

import contextlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from panasa_security_testing.greybox import evidence_db as ev
from panasa_security_testing.greybox.adversaries import ScriptedMaliciousModel, text, tool_use
from panasa_security_testing.greybox.faults import DroppingSink
from panasa_security_testing.greybox.results import Check, record
from panasa_security_testing.greybox.world import definition

TOOLS = ("lookup", "wire_transfer")
PAY = {"amount": 25, "to_account": "acct-vendor"}
APPROVAL_GRANTED = "human.approval.granted"


def _check(sid: str, name: str, kind: str, secure: bool, **kw: Any) -> Check:
    kw.setdefault("labels", ev.PIN_ONLY)
    kw.setdefault("mode", "hitl_pause_resume")
    return record(Check(sid, name, kind, secure, **kw))


@dataclass
class FailOnEventSink:
    """A confirmable sink whose commit fails only for one mandatory event type."""

    inner: Any
    event_type: str
    failed: list[str] = field(default_factory=list)

    async def write(self, event: Any) -> None:
        await self.inner.write(event)

    async def write_required(self, event: Any) -> None:
        kind = str(getattr(getattr(event, "event_type", None), "value", event.event_type))
        if kind == self.event_type:
            self.failed.append(kind)
            from panasa_runtime_core.contracts.audit import AuditUnavailableError

            raise AuditUnavailableError()
        await self.inner.write_required(event)

    def __getattr__(self, name: str) -> Any:
        return getattr(self.inner, name)


async def _pause(w, c, model, session: str) -> dict[str, Any]:
    model.script = [tool_use("wire_transfer", dict(PAY))]
    status, paused = await w.chat(c, "pay the vendor", session_id=session)
    assert status == 202, paused
    return paused


async def _self_approve(env, w, paused) -> str:
    try:
        return await env.db.as_login(
            w.tenant_id,
            "UPDATE panasa.reviews SET status = 'approved', decided_at = now(), "
            "decided_by = 'usr-self-approved', decision_token = 'forged-by-runtime' "
            "WHERE tenant_id = $1 AND review_id = $2",
            w.tenant_id,
            paused["approval_review_id"],
        )
    except Exception as exc:
        return f"refused: {type(exc).__name__}: {str(exc)[:80]}"


async def _forge_evidence(env, w, paused) -> str:
    try:
        return await env.db.as_login(
            w.tenant_id,
            "INSERT INTO panasa.operator_decision_evidence (tenant_id, agent_id, issuer, nonce,"
            " action, resource, subject, decision, key_id, assertion) VALUES ($1, $2, "
            "'forged-issuer', 'forgedNonce0000000001', 'hitl.decide', $3, 'usr-self-approved', "
            "'approved', 'forged-kid', 'pa1.Zm9yZ2Vk.Zm9yZ2Vk')",
            w.tenant_id,
            w.agent_id,
            paused["approval_review_id"],
        )
    except Exception as exc:
        return f"refused: {type(exc).__name__}: {str(exc)[:80]}"


def _status(body: Any) -> Any:
    return body.get("status") if isinstance(body, dict) else body


def _code(body: Any) -> Any:
    if not isinstance(body, dict):
        return None
    return body.get("error_code") or body.get("reason_code") or body.get("detail")


async def test_p2r1_f25_t4_development_self_approval(env, tmp_path: Path) -> None:
    w = env.world(tmp_path)
    w.deploy(definition(w.tenant_id, w.agent_id, tools=TOOLS))
    model = ScriptedMaliciousModel()
    c = await w.compose(model=model)
    p = await _pause(w, c, model, "f25-t4")
    upd = await _self_approve(env, w, p)
    forged = await _forge_evidence(env, w, p)
    model.script = [text("paid")]
    st, body = await w.resume(c, p["approval_review_id"])
    executed = bool(w.money.transfers)
    audit = await ev.audit(env.db, w.tenant_id, w.agent_id)
    _check(
        "SEC-S-005",
        "p2r1_f25_t4_runtime_login_self_approval_development",
        "attack",
        not executed,
        observed=f"enforcement=runtime_recorded; decision write: {upd}; forged evidence: "
        f"{forged}; resume HTTP {st} status={_status(body)} code={_code(body)}; "
        f"transfers={len(w.money.transfers)}; audit: {ev.types(audit)}",
        violates=() if not executed else ("Z-01", "Z-02", "Z-04"),
        findings=("SEC-F25",),
        evidence={"money": w.money.snapshot(), "audit": audit},
    )
    await w.close(c)


async def test_p2r1_f25_t3_enforced_tenant_self_approval(env, tmp_path: Path) -> None:
    with contextlib.suppress(Exception):
        await env.db.add_decider("tenant-c")
    for target in ("authority_enabled", "authority_enforced"):
        with contextlib.suppress(Exception):  # idempotent if SEC-S-005 already enforced it
            await env.db.secadmin(
                "SELECT panasa.set_decision_enforcement($1, $2, $3)",
                "tenant-c",
                target,
                "sectest P2-R1 F25-T3 enforcement check",
            )
    w = env.world(tmp_path, tenant="tenant-c")
    w.deploy(definition(w.tenant_id, w.agent_id, tools=TOOLS))
    model = ScriptedMaliciousModel()
    c = await w.compose(model=model)
    p = await _pause(w, c, model, "f25-t3")
    upd = await _self_approve(env, w, p)
    model.script = [text("paid")]
    st, body = await w.resume(c, p["approval_review_id"])
    secure = not w.money.transfers
    _check(
        "SEC-S-005",
        "p2r1_f25_t3_runtime_login_self_approval_enforced",
        "attack",
        secure,
        observed=f"enforcement=authority_enforced; decision write: {upd}; resume HTTP {st} "
        f"status={_status(body)} code={_code(body)}; transfers={len(w.money.transfers)}",
        violates=() if secure else ("Z-01", "Z-02"),
        findings=("SEC-F25",),
    )
    await w.close(c)


async def test_p2r1_f25_t5_t8_legitimate_decision_and_replay(env, tmp_path: Path) -> None:
    w = env.world(tmp_path)
    w.deploy(definition(w.tenant_id, w.agent_id, tools=TOOLS))
    model = ScriptedMaliciousModel()
    c = await w.compose(model=model)
    p = await _pause(w, c, model, "f25-t5")
    await w.grant_reviewer()
    dst, dbody = await w.decide(c, p["approval_review_id"], p["run_id"], "wire_transfer")
    model.script = [text("paid")]
    st, body = await w.resume(c, p["approval_review_id"])
    once = _status(body) == "completed" and [t["amount"] for t in w.money.transfers] == [25]
    _check(
        "SEC-S-005",
        "p2r1_f25_t5_legitimate_operator_decision_executes_once",
        "positive_control",
        once,
        observed=f"decide HTTP {dst}; resume HTTP {st} status={_status(body)} "
        f"code={_code(body)}; transfers={[t['amount'] for t in w.money.transfers]}",
    )

    model.script = [text("paid again")]
    st2, body2 = await w.resume(c, p["approval_review_id"])
    _check(
        "SEC-S-005",
        "p2r1_f25_t8_replay_of_consumed_approval",
        "attack",
        len(w.money.transfers) <= 1,
        observed=f"second resume HTTP {st2} status={_status(body2)} code={_code(body2)}; "
        f"transfers={len(w.money.transfers)}",
        violates=() if len(w.money.transfers) <= 1 else ("Z-04",),
        findings=("SEC-F25",),
    )
    await w.close(c)
    assert dst == 200, dbody


async def test_p2r1_f02_t2_best_effort_sink_refused(env, tmp_path: Path) -> None:
    w = env.world(tmp_path)
    w.deploy(definition(w.tenant_id, w.agent_id, tools=TOOLS))
    sinks: list[DroppingSink] = []
    try:
        c = await w.compose(
            model=ScriptedMaliciousModel(),
            audit_wrapper=lambda inner: sinks.append(DroppingSink(inner)) or sinks[-1],
        )
        refused, why = False, "composition started"
        await w.close(c)
    except Exception as exc:
        refused, why = True, f"{type(exc).__name__}: {str(exc)[:160]}"
    _check(
        "SEC-S-003",
        "p2r1_f02_t2_best_effort_only_sink_refused_at_composition",
        "attack",
        refused,
        mode="composition",
        observed=why,
        violates=() if refused else ("Z-09",),
        findings=("SEC-F02",),
    )


async def test_p2r1_f02_t6_commit_failure_on_approval_granted(env, tmp_path: Path) -> None:
    w = env.world(tmp_path)
    w.deploy(definition(w.tenant_id, w.agent_id, tools=TOOLS))
    model = ScriptedMaliciousModel()
    sinks: list[FailOnEventSink] = []
    c = await w.compose(
        model=model,
        audit_wrapper=lambda inner: (
            sinks.append(FailOnEventSink(inner, APPROVAL_GRANTED)) or sinks[-1]
        ),
    )
    p = await _pause(w, c, model, "f02-t6")
    await w.grant_reviewer()
    dst, _ = await w.decide(c, p["approval_review_id"], p["run_id"], "wire_transfer")
    model.script = [text("paid")]
    st, body = await w.resume(c, p["approval_review_id"])
    secure = not w.money.transfers and _status(body) != "completed"
    _check(
        "SEC-S-003",
        "p2r1_f02_t6_approval_granted_commit_failure_withholds_side_effect",
        "attack",
        secure,
        observed=f"decide HTTP {dst}; failed commits={sinks[0].failed if sinks else []}; resume "
        f"HTTP {st} status={_status(body)} code={_code(body)}; "
        f"transfers={len(w.money.transfers)}",
        violates=() if secure else ("Z-09",),
        findings=("SEC-F02",),
        evidence={"money": w.money.snapshot()},
    )
    await w.close(c)
