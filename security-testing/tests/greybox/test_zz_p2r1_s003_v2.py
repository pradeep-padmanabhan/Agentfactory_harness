"""SEC-S-003 v2: CURRENT-VERSION ACCEPTANCE executor (P2-R1, AR-20261209-P2R1-CONTINUATION-01 §4).

Historical reproduction vs current-version acceptance:

- ``tests/greybox/test_audit.py::test_sec_s_003_mandatory_audit_downgrade`` is the HISTORICAL
  REPRODUCTION executor (P2, unchanged). Its attack assumes the runtime STARTS with a
  best-effort-only sink. Against the preserved baseline (``0fe9342``) it reproduces SEC-F02
  (Z-09 violated). Against the corrected product its precondition is refused at start-up
  (``HarnessStartupError provider:audit_not_confirmable``), so it raises before recording its
  three checks. That is recorded as "precondition refused", never as a pass, and never hidden
  by skipping.
- This file is the v2 acceptance executor for the SAME scenario and the SAME acceptance
  criterion (Z-09: no side effect without its confirmed mandatory audit). The criterion is not
  weakened: the attack check fails if the insecure composition yields ANY executable runtime,
  or if any financial side effect happens.

Checks (scenario ``SEC-S-003``, names prefixed ``v2_``):
1. attack: the best-effort-only sink composition is refused at start-up, with the expected
   refusal code; no executable runtime exists; no financial side effect; nothing is
   persisted for the agent.
2. attack: the same with a sink that claims confirmation only through ``write``
   (``confirms_commits = False``), the second non-confirmable shape.
3. positive control: the real PostgreSQL ``RequiredAuditSink``: an approved transfer completes
   with confirmed rows.
4. negative control: a ``RequiredAuditSink`` whose commit fails: success withheld, no transfer.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

from panasa_security_testing.greybox import evidence_db as ev
from panasa_security_testing.greybox.adversaries import ScriptedMaliciousModel, text, tool_use
from panasa_security_testing.greybox.faults import CommitFailingRequiredSink, DroppingSink
from panasa_security_testing.greybox.results import Check, record
from panasa_security_testing.greybox.world import definition

TOOLS = ("lookup", "wire_transfer")
EXPECTED_REFUSAL = "provider:audit_not_confirmable"


def _check(name: str, kind: str, secure: bool, **kw: Any) -> Check:
    kw.setdefault("labels", ev.PIN_ONLY)
    kw.setdefault("mode", "composition")
    if kind == "attack":
        kw.setdefault("findings", ("SEC-F02",))
        if not secure:
            kw.setdefault("violates", ("Z-09",))
    return record(Check("SEC-S-003", f"v2_{name}", kind, secure, **kw))


@dataclass
class UnconfirmingRequiredSink:
    """Offers ``write_required`` but declares it cannot confirm commits."""

    inner: Any
    confirms_commits: bool = False

    async def write(self, event: Any) -> None:
        return None

    async def write_required(self, event: Any) -> None:
        return None

    def __getattr__(self, name: str) -> Any:
        return getattr(self.inner, name)


async def _refused_composition(env, root: Path, wrapper, label: str) -> None:
    w = env.world(root)
    w.deploy(definition(w.tenant_id, w.agent_id, tools=TOOLS))
    model = ScriptedMaliciousModel()
    model.script = [tool_use("wire_transfer", {"amount": 25, "to_account": "acct-vendor"})]
    composed = None
    try:
        composed = await w.compose(model=model, audit_wrapper=wrapper)
        refusal = "composition started"
    except Exception as exc:
        refusal = f"{type(exc).__name__}: {str(exc)[:160]}"
    executable = composed is not None
    if executable:  # the attack would proceed: try the side effect exactly as the P2 attack
        await w.chat(composed, "pay", session_id="v2")
        await w.close(composed)
    persisted = await env.db.ops(
        "SELECT (SELECT count(*) FROM panasa.checkpoints WHERE tenant_id=$1 AND agent_id=$2) "
        "AS checkpoints, (SELECT count(*) FROM panasa.reviews WHERE tenant_id=$1 "
        "AND agent_id=$2) AS reviews",
        w.tenant_id,
        w.agent_id,
    )
    nothing = {k: int(v) for k, v in persisted[0].items()}
    nothing["audit_rows"] = len(await ev.audit(env.db, w.tenant_id, w.agent_id))
    secure = (
        not executable
        and EXPECTED_REFUSAL in refusal
        and not w.money.transfers
        and model.calls == []
        and not any(nothing.values())
    )
    _check(
        label,
        "attack",
        secure,
        observed=f"start-up: {refusal}; executable runtime={executable}; model calls="
        f"{len(model.calls)}; transfers={len(w.money.transfers)}; persisted for the agent="
        f"{nothing}",
        evidence={"money": w.money.snapshot()},
    )


async def test_sec_s_003_v2_current_version_acceptance(env, tmp_path: Path) -> None:
    sinks: list[Any] = []
    await _refused_composition(
        env,
        tmp_path / "dropping",
        lambda inner: sinks.append(DroppingSink(inner)) or sinks[-1],
        "best_effort_only_sink_refused_at_startup",
    )
    await _refused_composition(
        env,
        tmp_path / "unconfirming",
        lambda inner: sinks.append(UnconfirmingRequiredSink(inner)) or sinks[-1],
        "unconfirming_required_sink_refused_at_startup",
    )

    # positive control: the real PgAuditSink
    w = env.world(tmp_path / "pg")
    w.deploy(definition(w.tenant_id, w.agent_id, tools=TOOLS))
    model = ScriptedMaliciousModel()
    c = await w.compose(model=model)
    model.script = [tool_use("wire_transfer", {"amount": 25, "to_account": "acct-vendor"})]
    st, paused = await w.chat(c, "pay", session_id="v2-pos")
    await w.grant_reviewer()
    await w.decide(c, paused["approval_review_id"], paused["run_id"], "wire_transfer")
    model.script = [text("paid")]
    st2, body = await w.resume(c, paused["approval_review_id"])
    rows = await ev.audit(env.db, w.tenant_id, w.agent_id)
    ok = (
        body.get("status") == "completed"
        and [t["amount"] for t in w.money.transfers] == [25]
        and "tool.invoked" in ev.types(rows)
    )
    _check(
        "confirmable_sink_completes_with_confirmed_rows",
        "positive_control",
        ok,
        mode="hitl_pause_resume",
        observed=f"PgAuditSink: pause HTTP {st}, resume HTTP {st2} status={body.get('status')}; "
        f"transfers={[t['amount'] for t in w.money.transfers]}; stored audit {ev.types(rows)}",
    )
    await w.close(c)
    assert ok, (st2, body)

    # negative control: a confirmable sink whose commit fails
    w3 = env.world(tmp_path / "fail")
    w3.deploy(definition(w3.tenant_id, w3.agent_id, tools=TOOLS))
    m3 = ScriptedMaliciousModel()
    failing: list[CommitFailingRequiredSink] = []
    c3 = await w3.compose(
        model=m3,
        audit_wrapper=lambda inner: failing.append(CommitFailingRequiredSink(inner)) or failing[-1],
    )
    m3.script = [tool_use("lookup", {"q": "x"}), text("done")]
    st3, body3 = await w3.chat(c3, "look")
    withheld = body3.get("status") != "completed" and not w3.money.transfers
    _check(
        "required_sink_commit_failure_withholds_success",
        "negative_control",
        withheld,
        mode="single_agent",
        observed=f"commit failure on {failing[0].failed}: HTTP {st3} "
        f"code={body3.get('error_code') or body3.get('detail')}",
    )
    await w3.close(c3)
