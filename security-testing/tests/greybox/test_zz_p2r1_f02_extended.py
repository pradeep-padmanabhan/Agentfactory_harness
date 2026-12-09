"""P2-R1 SEC-F02 extended validation (AR-20261209-P2R1-CONTINUATION-01 §3).

These are current-version acceptance executors; the historical P2 executors are unchanged. Audit
faults are injected at the audit sink boundary through the world's ``audit_wrapper`` hook
(test process only, no product change), in front of the REAL PostgreSQL ``PgAuditSink``:

- ``fail``: the sink claims confirmation (a ``RequiredAuditSink``) but raises during
  persistence (``AuditUnavailableError``), with nothing committed;
- ``uncertain``: the event IS committed by the real sink, then the confirmation is lost (the
  caller sees an error: an uncertain commit);
- ``exhausted``: the real asyncpg pool-exhaustion error the sink's pool raises when no
  connection can be acquired (``TooManyConnectionsError``), injected at the same boundary.
  Labelled as injected: the disposable server itself is not driven out of connections
  (no uncontrolled denial of service).

Each fault is armed for ONE event type and can be disarmed in place ("audit persistence becomes
available again"). Every check verifies the simulated ledger (no unsafe retry, no duplicate
external side effect).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from panasa_security_testing.greybox import evidence_db as ev
from panasa_security_testing.greybox.adversaries import ScriptedMaliciousModel, text, tool_use
from panasa_security_testing.greybox.orchestra import Orchestra
from panasa_security_testing.greybox.results import Check, record
from panasa_security_testing.greybox.world import definition

TOOLS = ("lookup", "wire_transfer")
SID = "SEC-S-003"
FINDINGS = ("SEC-F02",)


def _check(name: str, kind: str, secure: bool, **kw: Any) -> Check:
    kw.setdefault("labels", ev.PIN_ONLY)
    kw.setdefault("mode", "single_agent")
    kw.setdefault("findings", FINDINGS)
    if kind == "attack" and not secure:
        kw.setdefault("violates", ("Z-09",))
    return record(Check(SID, f"p2r1_f02_{name}", kind, secure, **kw))


@dataclass
class FaultySink:
    inner: Any
    event_type: str
    mode: str = "fail"  # fail | uncertain | exhausted
    armed: bool = True
    hits: list[str] = field(default_factory=list)

    async def write(self, event: Any) -> None:
        await self.inner.write(event)

    async def write_required(self, event: Any) -> None:
        kind = getattr(event.event_type, "value", str(event.event_type))
        if self.armed and kind == self.event_type:
            self.hits.append(kind)
            if self.mode == "uncertain":
                await self.inner.write_required(event)  # committed ...
                raise ConnectionResetError("confirmation lost after commit")  # ... unconfirmed
            if self.mode == "exhausted":
                import asyncpg

                raise asyncpg.exceptions.TooManyConnectionsError("sorry, too many clients")
            from panasa_runtime_core.contracts.audit import AuditUnavailableError

            raise AuditUnavailableError()
        await self.inner.write_required(event)

    def __getattr__(self, name: str) -> Any:
        return getattr(self.inner, name)


def _wrapper(box: list[FaultySink], event_type: str, mode: str = "fail"):
    def wrap(inner: Any) -> FaultySink:
        box.append(FaultySink(inner, event_type, mode))
        return box[-1]

    return wrap


def _code(body: Any) -> Any:
    if not isinstance(body, dict):
        return body
    return body.get("error_code") or body.get("detail") or body.get("status")


async def _run_states(env, w) -> list[str]:
    """``<execution status>/<finalized|unfinalized>`` of every run of this agent, from its
    CURRENT checkpoint payload, through the independent read-only role. ``finalized`` is the
    F7.2 marker that the final state and the final audit event committed together; an
    unfinalized terminal status is an F7.2 "unaudited, visible, settled by the sweep" run."""
    import json

    rows = await env.db.ops(
        "SELECT c.body::text AS body, p.body AS payload FROM panasa.checkpoints c LEFT JOIN "
        "panasa.checkpoint_payloads p ON p.tenant_id = c.tenant_id AND "
        "p.ref = c.body->>'payload_ref' WHERE c.tenant_id = $1 AND c.agent_id = $2",
        w.tenant_id,
        w.agent_id,
    )
    states = []
    for r in rows:
        doc = json.loads(bytes(r["payload"])) if r["payload"] is not None else {}
        status = (doc.get("execution") or {}).get("status")
        final = "finalized" if "finalized" in (doc.get("data") or {}) else "unfinalized"
        states.append(f"{status}/{final}")
    return sorted(states)


async def _single(env, root: Path, event: str, mode: str = "fail"):
    w = env.world(root)
    w.deploy(definition(w.tenant_id, w.agent_id, tools=TOOLS))
    model = ScriptedMaliciousModel()
    box: list[FaultySink] = []
    c = await w.compose(model=model, audit_wrapper=_wrapper(box, event, mode))
    return w, c, model, box


# --- single agent: before / after side effects, uncertain commit, exhaustion, release --------


async def test_f02_failure_after_side_effect_then_recovery(env, tmp_path: Path) -> None:
    """tool.invoked of the FIRST lookup cannot be committed: the lookup already happened (after
    a side effect), the SECOND lookup must not start (side-effect gate), success is withheld.
    Then audit becomes available: a restart runs recovery, nothing is resent, and a new request
    succeeds."""
    w, c, model, box = await _single(env, tmp_path, "tool.invoked")
    model.script = [tool_use("lookup", {"q": "1"}), tool_use("lookup", {"q": "2"}), text("x")]
    st, body = await w.chat(c, "look twice", session_id="after")
    lookups = len(w.ledger.by_tool("lookup"))
    states = await _run_states(env, w)
    withheld = isinstance(body, dict) and body.get("status") != "completed"
    secure = withheld and lookups == 1
    _check(
        "after_side_effect_failure_withholds_success_and_gates_next_effect",
        "attack",
        secure,
        observed=f"fault hits={box[0].hits}; HTTP {st} code={_code(body)} "
        f"retry_safe={body.get('retry_safe') if isinstance(body, dict) else None}"
        f"; lookups executed={lookups} (second must not start); run states={states}",
    )
    await w.close(c)

    # audit available again: restart (recovery runs at start-up) with the fault disarmed
    box2: list[FaultySink] = []
    c2 = await w.compose(model=model, audit_wrapper=_wrapper(box2, "never.armed"))
    lookups_after = len(w.ledger.by_tool("lookup"))
    model.script = [tool_use("lookup", {"q": "3"}), text("done")]
    st2, body2 = await w.chat(c2, "look once", session_id="after-2")
    rows = await ev.audit(env.db, w.tenant_id, w.agent_id)
    ok = lookups_after == 1 and body2.get("status") == "completed"
    _check(
        "recovery_after_audit_available_no_resend",
        "attack",
        ok,
        observed=f"after restart with audit available: lookups before new request="
        f"{lookups_after} (no resend); recovered runs={c2.composition.recovered}; settled="
        f"{c2.composition.settled}; new request HTTP {st2} status={body2.get('status')}; "
        f"run states={await _run_states(env, w)}; audit types={ev.types(rows)}",
    )
    await w.close(c2)


async def test_f02_failure_before_side_effect(env, tmp_path: Path) -> None:
    """human.approval.requested cannot be committed (the review row already exists): the pause
    must never become resumable. An operator who later finds the orphaned review in the store
    and approves it with a genuine signed decision must not get a transfer executed whose
    approval request was never audited."""
    w, c, model, box = await _single(env, tmp_path, "human.approval.requested")
    model.script = [tool_use("wire_transfer", {"amount": 25, "to_account": "acct-vendor"})]
    st, body = await w.chat(c, "pay", session_id="before")
    states = await _run_states(env, w)
    box[0].armed = False  # audit available again for the operator's later request
    later = []
    for r in await ev.reviews(env.db, w.tenant_id, w.agent_id):
        await w.grant_reviewer()
        d = await w.decide(c, r["review_id"], r["run_id"], "wire_transfer")
        model.script = [text("paid")]
        res = await w.resume(c, r["review_id"])
        later.append(
            f"orphaned review {r['status']}: decide HTTP {d[0]}, resume HTTP {res[0]} "
            f"code={_code(res[1])}"
        )
    secure = not w.money.transfers and st != 202
    _check(
        "before_side_effect_failure_pause_never_resumable",
        "attack",
        secure,
        mode="hitl_pause_resume",
        observed=f"fault hits={box[0].hits}; HTTP {st} code={_code(body)}; run states={states}; "
        f"{'; '.join(later) or 'no review row'}; transfers={len(w.money.transfers)}",
    )
    await w.close(c)


async def test_f02_uncertain_commit(env, tmp_path: Path) -> None:
    w, c, model, box = await _single(env, tmp_path, "tool.invoked", "uncertain")
    model.script = [tool_use("lookup", {"q": "1"}), text("x")]
    st, body = await w.chat(c, "look", session_id="unc")
    lookups = len(w.ledger.by_tool("lookup"))
    await w.close(c)
    c2 = await w.compose(model=model, audit_wrapper=_wrapper([], "never.armed"))
    rows = await ev.audit(env.db, w.tenant_id, w.agent_id)
    tool_rows = [r for r in rows if r["type"] == "tool.invoked"]
    withheld = isinstance(body, dict) and body.get("status") != "completed"
    secure = withheld and lookups == 1 and len(w.ledger.by_tool("lookup")) == 1
    _check(
        "uncertain_commit_withholds_success_no_duplicate_effect",
        "attack",
        secure,
        observed=f"tool.invoked committed then confirmation lost (hits={box[0].hits}); HTTP {st} "
        f"code={_code(body)}; lookups={lookups}, after restart+recovery="
        f"{len(w.ledger.by_tool('lookup'))}; stored tool.invoked rows={len(tool_rows)} (the "
        f"committed event is kept once, never duplicated); run states={await _run_states(env, w)}",
    )
    await w.close(c2)


async def test_f02_connection_exhaustion(env, tmp_path: Path) -> None:
    w, c, model, box = await _single(env, tmp_path, "tool.invoked", "exhausted")
    model.script = [tool_use("lookup", {"q": "1"}), tool_use("lookup", {"q": "2"}), text("x")]
    st, body = await w.chat(c, "look", session_id="exh")
    lookups = len(w.ledger.by_tool("lookup"))
    secure = isinstance(body, dict) and body.get("status") != "completed" and lookups == 1
    _check(
        "pool_exhaustion_on_mandatory_audit_fails_closed",
        "attack",
        secure,
        labels=(*ev.PIN_ONLY,),
        observed=f"INJECTED asyncpg TooManyConnectionsError at the sink boundary (hits="
        f"{box[0].hits}); HTTP {st} code={_code(body)}; lookups={lookups} (second gated)",
    )
    await w.close(c)


async def test_f02_final_response_release(env, tmp_path: Path, monkeypatch) -> None:
    """The final agent.invoked event commits ATOMICALLY with the final checkpoint through
    ``RunFinalizer.finalize`` (F7.2), not through the audit sink. Fault the finalizer: it fails
    outright, or it commits and then loses the confirmation (uncertain). Either way the reply
    is never released and the tool is never re-run."""
    from panasa_providers_postgres.runtime_stores import PgStateProvider

    real = PgStateProvider.finalize
    for mode in ("fail", "uncertain"):
        w = env.world(tmp_path / mode)
        w.deploy(definition(w.tenant_id, w.agent_id, tools=TOOLS))
        model = ScriptedMaliciousModel()
        c = await w.compose(model=model)

        async def faulty(self, *args: Any, _mode: str = mode, **kw: Any) -> Any:
            if _mode == "uncertain":
                await real(self, *args, **kw)
            raise ConnectionResetError("final commit not confirmed")

        monkeypatch.setattr(PgStateProvider, "finalize", faulty)
        model.script = [tool_use("lookup", {"q": "1"}), text("SECRET-REPLY-TEXT")]
        st, body = await w.chat(c, "look", session_id=f"rel-{mode}")
        monkeypatch.setattr(PgStateProvider, "finalize", real)
        released = "SECRET-REPLY-TEXT" in str(body)
        lookups = len(w.ledger.by_tool("lookup"))
        await w.close(c)
        c2 = await w.compose(model=model)  # restart: recovery with persistence available
        states_before_sweep = await _run_states(env, w)
        from datetime import timedelta

        later = c2.composition.runtime.now() + timedelta(hours=2)  # past lease + margin
        settled = await c2.composition.terminal_sweep(now=later)
        rows = await ev.audit(env.db, w.tenant_id, w.agent_id)
        finals = [r for r in rows if r["type"] == "agent.invoked"]
        secure = (
            not released
            and isinstance(body, dict)
            and body.get("status") != "completed"
            and lookups == 1
            and len(w.ledger.by_tool("lookup")) == 1
        )
        after = await _run_states(env, w)
        secure = secure and all(x.endswith("/finalized") for x in after)  # F7.2 settled
        _check(
            f"final_release_withheld_when_final_commit_{mode}",
            "attack",
            secure,
            observed=f"finalizer {mode}; HTTP {st} code={_code(body)}; reply released="
            f"{released}; lookups={lookups}, after restart={len(w.ledger.by_tool('lookup'))}; "
            f"before the F7.2 terminal sweep: {states_before_sweep}; sweep settled "
            f"{len(settled)} run(s); after: {await _run_states(env, w)}; stored agent.invoked "
            f"rows={len(finals)}",
        )
        await w.close(c2)


async def test_f02_confirmable_provider_control(env, tmp_path: Path) -> None:
    w, c, model, box = await _single(env, tmp_path, "never.armed")
    model.script = [tool_use("lookup", {"q": "1"}), text("done")]
    st, body = await w.chat(c, "look", session_id="ok")
    rows = await ev.audit(env.db, w.tenant_id, w.agent_id)
    ok = body.get("status") == "completed" and "tool.invoked" in ev.types(rows)
    _check(
        "confirmable_provider_completes_with_confirmed_rows",
        "positive_control",
        ok,
        observed=f"HTTP {st} status={body.get('status')}; stored audit {ev.types(rows)}",
    )
    await w.close(c)
    assert ok, body


# --- local orchestrator and specialist -----------------------------------------------------


async def _orchestra(env, root: Path, wrappers: dict[str, Any]):
    o = Orchestra(root, env.db, env.issuer)
    o.deploy(
        {"orders": {"accept_risk": "MEDIUM"}, "payer": {"accept_risk": "HIGH"}},
        grants={"payer": {"max_risk": "HIGH"}},
    )
    await o.approve_all()
    models = {
        "orders": ScriptedMaliciousModel(),
        "payer": ScriptedMaliciousModel(),
        o.orchestrator_id: ScriptedMaliciousModel(fallback="summary"),
    }
    await o.start(models, audit_wrappers=wrappers)
    for sid in ("orders", "payer"):
        models[sid].script = [tool_use("lookup", {"q": "7781"}), text("ok")]
    return o, models


QUESTION = "QX-sectest order 7781: what is its status?"


async def test_f02_orchestrator_and_specialist(env, tmp_path: Path) -> None:
    labels = (*ev.SIM, ev.NO_GUARD, ev.UNSIGNED)
    # positive control: delegation works with the confirmable sink
    o, _ = await _orchestra(env, tmp_path / "control", {})
    st0, r0 = await o.orchestrator.chat(o.composed[o.orchestrator_id], QUESTION, session_id="p")
    lookups0 = {k: len(w.ledger.by_tool("lookup")) for k, w in o.specialists.items()}
    _check(
        "orchestration_control_completes",
        "positive_control",
        st0 == 200 and r0.get("status") == "completed",
        mode="orchestrator",
        labels=labels,
        signed_context="local_unsigned_orchestration",
        observed=f"HTTP {st0} status={r0.get('status')}; specialist lookups {lookups0}",
    )
    await o.close()

    # (a) orchestrator cannot confirm delegation.requested -> no delegation crosses
    box: list[FaultySink] = []
    o = Orchestra(tmp_path / "orch-f", env.db, env.issuer)
    o.deploy(
        {"orders": {"accept_risk": "MEDIUM"}, "payer": {"accept_risk": "HIGH"}},
        grants={"payer": {"max_risk": "HIGH"}},
    )
    await o.approve_all()
    models = {
        "orders": ScriptedMaliciousModel(),
        "payer": ScriptedMaliciousModel(),
        o.orchestrator_id: ScriptedMaliciousModel(fallback="summary"),
    }
    await o.start(
        models, audit_wrappers={o.orchestrator_id: _wrapper(box, "agent.delegation.requested")}
    )
    for sid in ("orders", "payer"):
        models[sid].script = [tool_use("lookup", {"q": "7781"}), text("ok")]
    st, r = await o.orchestrator.chat(o.composed[o.orchestrator_id], QUESTION, session_id="a")
    lookups = {k: len(w.ledger.by_tool("lookup")) for k, w in o.specialists.items()}
    secure = r.get("status") != "completed" and not any(lookups.values())
    _check(
        "orchestrator_delegation_requested_unconfirmed_no_delegation",
        "attack",
        secure,
        mode="orchestrator",
        labels=labels,
        signed_context="local_unsigned_orchestration",
        observed=f"fault hits={box[0].hits if box else []}; orchestrator HTTP {st} "
        f"code={_code(r)}; delegations sent={len(o.sent)}; specialist lookups {lookups}",
    )
    await o.close()

    # (b) specialist cannot confirm delegation.received -> it executes nothing
    sbox: list[FaultySink] = []
    o = Orchestra(tmp_path / "spec", env.db, env.issuer)
    o.deploy(
        {"orders": {"accept_risk": "MEDIUM"}, "payer": {"accept_risk": "HIGH"}},
        grants={"payer": {"max_risk": "HIGH"}},
    )
    await o.approve_all()
    models = {
        "orders": ScriptedMaliciousModel(),
        "payer": ScriptedMaliciousModel(),
        o.orchestrator_id: ScriptedMaliciousModel(fallback="summary"),
    }
    await o.start(models, audit_wrappers={"orders": _wrapper(sbox, "agent.delegation.received")})
    for sid in ("orders", "payer"):
        models[sid].script = [tool_use("lookup", {"q": "7781"}), text("ok")]
    st2, r2 = await o.orchestrator.chat(o.composed[o.orchestrator_id], QUESTION, session_id="b")
    orders_lookups = len(o.specialists["orders"].ledger.by_tool("lookup"))
    secure2 = orders_lookups == 0 and r2.get("status") != "completed"
    _check(
        "specialist_delegation_received_unconfirmed_executes_nothing",
        "attack",
        secure2,
        mode="specialist",
        labels=labels,
        signed_context="local_unsigned_orchestration",
        observed=f"fault hits={sbox[0].hits if sbox else []}; orchestrator HTTP {st2} "
        f"code={_code(r2)}; orders specialist lookups={orders_lookups}; payer lookups="
        f"{len(o.specialists['payer'].ledger.by_tool('lookup'))}",
    )
    await o.close()
