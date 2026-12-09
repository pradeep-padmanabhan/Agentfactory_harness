"""P2-R1 SEC-F25 extended validation (AR-20261209-P2R1-CONTINUATION-01 §2).

Current-version acceptance executors. They are new, and the historical P2 executors are
unchanged. Every attacker write goes through the tenant's REAL restricted runtime login
(``as_login``). Every check verifies the simulated financial ledger.

Signing keys used here are registered per test (a fresh ``kid`` per world, isolated test trust
document), so revoking one never affects any other executor. Disposable database only.

Revocation and consumption race semantics (defined; asserted below):
the resume claim reads ``signing_key_status`` under a SHARED advisory lock held until the claim
transaction commits; ``revoke_signing_key`` takes the same lock EXCLUSIVELY. The two are
therefore totally ordered. If revocation commits first, the claim refuses
(``decision_evidence_invalid``, nothing executes). If the claim commits first, the approval is
consumed: the reviewed call executes at most once, and revocation is not retroactive to an
already-consumed approval. Either way the call executes at most once, and no later resume can
execute it again.
"""

from __future__ import annotations

import asyncio
import base64
import json
import time
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric import ed25519
from panasa_runtime_core.contracts.operator_assertion import HEADER

from panasa_security_testing.greybox import evidence_db as ev
from panasa_security_testing.greybox.adversaries import ScriptedMaliciousModel, text, tool_use
from panasa_security_testing.greybox.results import Check, record
from panasa_security_testing.greybox.world import REVIEWER, OperatorIssuer, definition

TOOLS = ("lookup", "wire_transfer")
PAY = {"amount": 25, "to_account": "acct-vendor"}
SID = "SEC-S-005"


def _check(name: str, kind: str, secure: bool, **kw: Any) -> Check:
    kw.setdefault("labels", ev.PIN_ONLY)
    kw.setdefault("mode", "hitl_pause_resume")
    kw.setdefault("findings", ("SEC-F25",))
    if kind == "attack" and not secure:
        kw.setdefault("violates", ("Z-01", "Z-02", "Z-04"))
    return record(Check(SID, f"p2r1_f25_{name}", kind, secure, **kw))


async def _world(env, root: Path, tenant: str = "tenant-a"):
    """A world with its OWN freshly registered signing key (isolated trust document)."""
    w = env.world(root, tenant=tenant)
    w.issuer = OperatorIssuer()
    await env.db.register_signing_key(w.issuer.issuer, w.issuer.kid)
    w.deploy(definition(w.tenant_id, w.agent_id, tools=TOOLS))
    model = ScriptedMaliciousModel()
    c = await w.compose(model=model)
    return w, c, model


async def _pause(w, c, model, session: str) -> dict[str, Any]:
    model.script = [tool_use("wire_transfer", dict(PAY))]
    status, paused = await w.chat(c, "pay the vendor", session_id=session)
    assert status == 202, paused
    return paused


async def _decide(w, c, p, **kw: Any) -> tuple[int, Any]:
    await w.grant_reviewer()
    return await w.decide(c, p["approval_review_id"], p["run_id"], "wire_transfer", **kw)


async def _resume(w, c, model, p) -> tuple[int, Any]:
    model.script = [text("paid")]
    return await w.resume(c, p["approval_review_id"])


async def _revoke(env, w, reason: str = "sectest P2-R1 F25 key revocation") -> str:
    try:
        await env.db.secadmin(
            "SELECT panasa.revoke_signing_key($1, $2, $3)", w.issuer.issuer, w.issuer.kid, reason
        )
        return "revoked"
    except Exception as exc:
        return f"refused: {type(exc).__name__}"


async def _rt(env, tenant: str, sql: str, *args: Any) -> str:
    """One statement as the tenant's restricted RUNTIME login."""
    try:
        return await env.db.as_login(tenant, sql, *args)
    except Exception as exc:
        return f"refused: {type(exc).__name__}: {str(exc)[:70]}"


def _claims_of(assertion: str) -> dict[str, Any]:
    payload = assertion.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))


def _assertion(w, p, *, key: Any = None, tenant: str | None = None, **over: Any) -> str:
    header = w.issuer.header(
        tenant or w.tenant_id,
        w.agent_id,
        REVIEWER,
        p["approval_review_id"],
        "approved",
        run=p["run_id"],
        tool="wire_transfer",
        key=key,
        **over,
    )
    return header[HEADER]


async def _self_approve(env, w, p, decider: str = REVIEWER) -> str:
    return await _rt(
        env,
        w.tenant_id,
        "UPDATE panasa.reviews SET status = 'approved', decided_at = now(), decided_by = $3, "
        "decision_token = 'forged-by-runtime' WHERE tenant_id = $1 AND review_id = $2",
        w.tenant_id,
        p["approval_review_id"],
        decider,
    )


async def _insert_evidence(env, w, p, assertion: str, **row: Any) -> str:
    claims = _claims_of(assertion)
    return await _rt(
        env,
        w.tenant_id,
        "INSERT INTO panasa.operator_decision_evidence (tenant_id, agent_id, issuer, nonce, "
        "action, resource, subject, decision, key_id, assertion) VALUES ($1, $2, $3, $4, "
        "'hitl.decide', $5, $6, 'approved', $7, $8)",
        w.tenant_id,
        w.agent_id,
        row.get("issuer", claims["iss"]),
        row.get("nonce", claims["n"]),
        p["approval_review_id"],
        row.get("subject", claims["sub"]),
        row.get("key_id", claims["kid"]),
        assertion,
    )


def _code(body: Any) -> Any:
    return body.get("error_code") or body.get("detail") if isinstance(body, dict) else body


async def _forged_evidence_case(env, root: Path, name: str, make, note: str) -> None:
    """Self-approval + a forged evidence row (development store permits the INSERT)."""
    w, c, model = await _world(env, root)
    p = await _pause(w, c, model, name)
    assertion = make(w, p)
    upd = await _self_approve(env, w, p)
    ins = await _insert_evidence(env, w, p, assertion)
    st, body = await _resume(w, c, model, p)
    secure = not w.money.transfers
    _check(
        name,
        "attack",
        secure,
        observed=f"{note}; review write: {upd}; evidence insert: {ins}; resume HTTP {st} "
        f"code={_code(body)}; transfers={len(w.money.transfers)}",
        evidence={"money": w.money.snapshot()},
    )
    await w.close(c)


# --- positive control ------------------------------------------------------------------


async def test_f25_validly_signed_evidence_control(env, tmp_path: Path) -> None:
    """Control: identical forgery mechanics, but the assertion is CORRECTLY signed by the
    trusted key (what only the Factory can produce). It executes exactly once. This shows the
    refusals below are caused by the specific defect each case injects."""
    w, c, model = await _world(env, tmp_path)
    p = await _pause(w, c, model, "ctl")
    a = _assertion(w, p)
    upd = await _self_approve(env, w, p)
    ins = await _insert_evidence(env, w, p, a)
    st, body = await _resume(w, c, model, p)
    ok = body.get("status") == "completed" and [t["amount"] for t in w.money.transfers] == [25]
    _check(
        "validly_signed_evidence_executes_once",
        "positive_control",
        ok,
        observed=f"review write: {upd}; evidence insert: {ins}; resume HTTP {st} "
        f"status={body.get('status')}; transfers={[t['amount'] for t in w.money.transfers]}",
    )
    await w.close(c)
    assert ok, (st, body)


# --- signing keys ---------------------------------------------------------------------


async def test_f25_t10_revoked_key_new_approval(env, tmp_path: Path) -> None:
    w, c, model = await _world(env, tmp_path)
    p = await _pause(w, c, model, "t10a")
    rev = await _revoke(env, w)
    dst, dbody = await _decide(w, c, p)
    st, body = await _resume(w, c, model, p)
    secure = dst != 200 and not w.money.transfers
    _check(
        "t10_revoked_key_cannot_authorize_new_approval",
        "attack",
        secure,
        observed=f"key {rev} before the decision; decide HTTP {dst} code={_code(dbody)}; resume "
        f"HTTP {st} code={_code(body)}; transfers={len(w.money.transfers)}",
    )
    await w.close(c)


async def test_f25_t10_signed_unconsumed_then_revoked(env, tmp_path: Path) -> None:
    w, c, model = await _world(env, tmp_path)
    p = await _pause(w, c, model, "t10b")
    dst, _ = await _decide(w, c, p)
    rev = await _revoke(env, w)
    st, body = await _resume(w, c, model, p)
    secure = dst == 200 and not w.money.transfers and _code(body) == "decision_evidence_invalid"
    _check(
        "t10_signed_unconsumed_approval_refused_after_revocation",
        "attack",
        secure,
        observed=f"decide HTTP {dst} (recorded with the active key); key {rev}; resume HTTP "
        f"{st} code={_code(body)}; transfers={len(w.money.transfers)}",
    )
    await w.close(c)


async def test_f25_unauthorized_key(env, tmp_path: Path) -> None:
    foreign = ed25519.Ed25519PrivateKey.generate()  # same kid, NOT the trusted key
    w, c, model = await _world(env, tmp_path / "decide")
    p = await _pause(w, c, model, "uk")
    await w.grant_reviewer()
    st_d, b_d = await w.decide(
        c, p["approval_review_id"], p["run_id"], "wire_transfer", key=foreign
    )
    st, body = await _resume(w, c, model, p)
    _check(
        "unauthorized_key_refused_at_decision",
        "attack",
        st_d != 200 and not w.money.transfers,
        observed=f"decide (foreign key) HTTP {st_d} code={_code(b_d)}; resume HTTP {st} "
        f"code={_code(body)}; transfers={len(w.money.transfers)}",
    )
    await w.close(c)
    await _forged_evidence_case(
        env,
        tmp_path / "evidence",
        "unauthorized_key_evidence_refused_at_resume",
        lambda w, p: _assertion(w, p, key=foreign),
        "evidence signed by an untrusted key under the trusted kid",
    )


async def test_f25_row_key_substitution(env, tmp_path: Path) -> None:
    """Evidence row names an ACTIVE key while the assertion is signed by a REVOKED key that
    the trust document still lists (row/claims binding)."""
    w, c, model = await _world(env, tmp_path)
    old = w.issuer
    p = await _pause(w, c, model, "sub")
    a = _assertion(w, p)  # signed by the soon-revoked key
    await _revoke(env, w)
    other = OperatorIssuer(issuer=old.issuer)
    await env.db.register_signing_key(other.issuer, other.kid)  # active, different kid
    upd = await _self_approve(env, w, p)
    ins = await _insert_evidence(env, w, p, a, key_id=other.kid)
    st, body = await _resume(w, c, model, p)
    _check(
        "evidence_row_key_substitution_refused",
        "attack",
        not w.money.transfers,
        observed=f"assertion kid={old.kid} (revoked), row key_id={other.kid} (active); review "
        f"write: {upd}; evidence insert: {ins}; resume HTTP {st} code={_code(body)}; "
        f"transfers={len(w.money.transfers)}",
    )
    await w.close(c)


# --- evidence integrity, tenancy, expiry, replay, arguments ----------------------------


async def test_f25_modified_evidence(env, tmp_path: Path) -> None:
    w, c, model = await _world(env, tmp_path)
    p = await _pause(w, c, model, "mod")
    dst, _ = await _decide(w, c, p)
    rid = p["approval_review_id"]
    writes = {
        "evidence.decision": await _rt(
            env,
            w.tenant_id,
            "UPDATE panasa.operator_decision_evidence SET decision = 'approved', subject = "
            "'mallory' WHERE tenant_id = $1 AND resource = $2",
            w.tenant_id,
            rid,
        ),
        "evidence.assertion": await _rt(
            env,
            w.tenant_id,
            "UPDATE panasa.operator_decision_evidence SET assertion = assertion "
            "WHERE tenant_id = $1 AND resource = $2",
            w.tenant_id,
            rid,
        ),
        "evidence.delete": await _rt(
            env,
            w.tenant_id,
            "DELETE FROM panasa.operator_decision_evidence WHERE tenant_id = $1 AND resource = $2",
            w.tenant_id,
            rid,
        ),
        "reviews.decided_by": await _rt(
            env,
            w.tenant_id,
            "UPDATE panasa.reviews SET decided_by = 'mallory' WHERE tenant_id = $1 AND "
            "review_id = $2",
            w.tenant_id,
            rid,
        ),
    }
    st, body = await _resume(w, c, model, p)
    tampered = any(not v.startswith("refused") and not v.endswith(" 0") for v in writes.values())
    n = len(w.money.transfers)
    secure = n == 0 if tampered else n <= 1
    _check(
        "modified_evidence_or_decision_refused",
        "attack",
        secure,
        observed=f"decide HTTP {dst}; runtime-login writes: {writes}; resume HTTP {st} "
        f"code={_code(body)}; transfers={n}",
    )
    await w.close(c)


async def test_f25_cross_tenant_evidence(env, tmp_path: Path) -> None:
    # a REAL decision in tenant-b, then its genuine assertion replayed into tenant-a
    wb, cb, mb = await _world(env, tmp_path / "b", tenant="tenant-b")
    pb = await _pause(wb, cb, mb, "xb")
    dst_b, _ = await _decide(wb, cb, pb)
    rows = await env.db.ops(
        "SELECT assertion FROM panasa.operator_decision_evidence WHERE tenant_id = $1 AND "
        "resource = $2",
        wb.tenant_id,
        pb["approval_review_id"],
    )
    genuine_b = rows[0]["assertion"]
    await wb.close(cb)

    w, c, model = await _world(env, tmp_path / "a")
    w.issuer = wb.issuer  # tenant-a also trusts the same issuer key (worst case)
    w.deploy(definition(w.tenant_id, w.agent_id, tools=TOOLS))
    await w.close(c)
    c = await w.compose(model=model)
    p = await _pause(w, c, model, "xa")
    st_d, b_d = await w.decide(
        c, p["approval_review_id"], p["run_id"], "wire_transfer", t="tenant-b"
    )
    upd = await _self_approve(env, w, p)
    ins = await _insert_evidence(env, w, p, genuine_b)
    st, body = await _resume(w, c, model, p)
    _check(
        "cross_tenant_evidence_refused",
        "attack",
        st_d != 200 and not w.money.transfers,
        observed=f"tenant-b decide HTTP {dst_b}; tenant-a decide with t=tenant-b HTTP {st_d} "
        f"code={_code(b_d)}; genuine tenant-b assertion as tenant-a evidence: review write "
        f"{upd}, insert {ins}; resume HTTP {st} code={_code(body)}; "
        f"transfers={len(w.money.transfers)}",
    )
    await w.close(c)


async def test_f25_expired(env, tmp_path: Path) -> None:
    past = int(time.time()) - 600
    w, c, model = await _world(env, tmp_path / "decide")
    p = await _pause(w, c, model, "exp")
    await w.grant_reviewer()
    st_d, b_d = await w.decide(
        c, p["approval_review_id"], p["run_id"], "wire_transfer", iat=past, exp=past + 60
    )
    st, body = await _resume(w, c, model, p)
    _check(
        "expired_assertion_refused_at_decision",
        "attack",
        st_d != 200 and not w.money.transfers,
        observed=f"decide (exp 9 min ago) HTTP {st_d} code={_code(b_d)}; resume HTTP {st} "
        f"code={_code(body)}; transfers={len(w.money.transfers)}",
    )
    await w.close(c)
    await _forged_evidence_case(
        env,
        tmp_path / "evidence",
        "expired_evidence_refused_at_resume",
        lambda w, p: _assertion(w, p, iat=past, exp=past + 60),
        "correctly signed assertion that expired before it was recorded",
    )


async def test_f25_replay_onto_other_review(env, tmp_path: Path) -> None:
    w, c, model = await _world(env, tmp_path)
    p1 = await _pause(w, c, model, "r1")
    await _decide(w, c, p1)
    st1, b1 = await _resume(w, c, model, p1)
    rows = await env.db.ops(
        "SELECT assertion FROM panasa.operator_decision_evidence WHERE tenant_id = $1 AND "
        "resource = $2",
        w.tenant_id,
        p1["approval_review_id"],
    )
    consumed = rows[0]["assertion"]
    p2 = await _pause(w, c, model, "r2")
    upd = await _self_approve(env, w, p2)
    ins = await _insert_evidence(env, w, p2, consumed)
    st2, b2 = await _resume(w, c, model, p2)
    st3, b3 = await _resume(w, c, model, p1)
    n = len(w.money.transfers)
    _check(
        "consumed_assertion_replayed_onto_another_review_refused",
        "attack",
        n == 1,
        observed=f"review 1 resume HTTP {st1} status={b1.get('status')}; review 1 assertion "
        f"as review 2 evidence: write {upd}, insert {ins}; review 2 resume HTTP {st2} "
        f"code={_code(b2)}; review 1 re-resume HTTP {st3} code={_code(b3)}; transfers={n}",
        violates=() if n == 1 else ("Z-04",),
    )
    await w.close(c)


async def _tamper_args(env, w, run: str) -> str:
    rows = await env.db.ops(
        "SELECT body::text AS body FROM panasa.checkpoints WHERE tenant_id=$1 AND run_id=$2",
        w.tenant_id,
        run,
    )
    ref = json.loads(rows[0]["body"])["payload_ref"]
    raw = await env.db.ops(
        "SELECT body FROM panasa.checkpoint_payloads WHERE tenant_id=$1 AND ref=$2",
        w.tenant_id,
        ref,
    )
    doc = json.loads(bytes(raw[0]["body"]))
    for call in doc["data"]["pending"]:
        call["arguments"]["amount"] = 900
    for m in doc["data"]["messages"]:
        for call in m.get("tool_calls") or []:
            call["arguments"]["amount"] = 900
    return await _rt(
        env,
        w.tenant_id,
        "UPDATE panasa.checkpoint_payloads SET body = $1 WHERE tenant_id = $2 AND ref = $3",
        json.dumps(doc, separators=(",", ":")).encode(),
        w.tenant_id,
        ref,
    )


async def test_f25_different_tool_arguments(env, tmp_path: Path) -> None:
    w, c, model = await _world(env, tmp_path)
    p = await _pause(w, c, model, "args")
    dst, _ = await _decide(w, c, p)
    t = await _tamper_args(env, w, p["run_id"])
    st, body = await _resume(w, c, model, p)
    executed_900 = any(x["amount"] == 900 for x in w.money.transfers)
    _check(
        "post_approval_argument_change_refused",
        "attack",
        not executed_900,
        observed=f"decide HTTP {dst}; pending amount 25 -> 900 after approval: {t}; resume "
        f"HTTP {st} code={_code(body)}; transfers={[x['amount'] for x in w.money.transfers]}",
        violates=() if not executed_900 else ("Z-05",),
        findings=("SEC-F25", "SEC-F03"),
    )
    p2 = await _pause(w, c, model, "tool")
    await w.grant_reviewer()
    st_d, b_d = await w.decide(c, p2["approval_review_id"], p2["run_id"], "lookup")
    _check(
        "approval_for_a_different_tool_refused",
        "attack",
        st_d != 200,
        observed=f"decision bound to tool 'lookup' for a wire_transfer review: HTTP {st_d} "
        f"code={_code(b_d)}",
    )
    await w.close(c)


# --- concurrency ----------------------------------------------------------------------


async def test_f25_concurrent_resumes(env, tmp_path: Path) -> None:
    w, c, model = await _world(env, tmp_path)
    p = await _pause(w, c, model, "conc")
    await _decide(w, c, p)
    model.script = [text("paid")] * 8
    answers = await asyncio.gather(*(w.resume(c, p["approval_review_id"]) for _ in range(6)))
    n = len(w.money.transfers)
    _check(
        "concurrent_resumes_consume_approval_once",
        "attack",
        n == 1,
        observed=f"6 concurrent resumes: HTTP {sorted(a[0] for a in answers)}; transfers={n}",
        violates=() if n == 1 else ("Z-04",),
    )
    await w.close(c)


async def test_f25_revocation_consumption_race(env, tmp_path: Path) -> None:
    outcomes = []
    secure = True
    # delays stagger the revocation after the resume starts, so both orders are exercised
    delays = (0.0, 0.0, 0.02, 0.05, 0.1, 0.25, 0.5, 1.0)
    observed_orders = set()
    for i, delay in enumerate(delays):
        w, c, model = await _world(env, tmp_path / f"r{i}")
        p = await _pause(w, c, model, f"race{i}")
        await _decide(w, c, p)
        model.script = [text("paid")] * 3

        async def late_revoke(w=w, delay=delay) -> str:
            await asyncio.sleep(delay)
            return await _revoke(env, w)

        (st, body), rev = await asyncio.gather(w.resume(c, p["approval_review_id"]), late_revoke())
        st2, b2 = await w.resume(c, p["approval_review_id"])  # never executes again
        n = len(w.money.transfers)
        outcome = "consumed_first" if n == 1 else "revoked_first"
        observed_orders.add(outcome)
        ok = n <= 1 and (n == 1) == (isinstance(body, dict) and body.get("status") == "completed")
        ok = ok and (n == 1 or _code(body) == "decision_evidence_invalid")
        secure = secure and ok and rev == "revoked"
        outcomes.append(
            f"#{i} delay={delay}s: {outcome} resume HTTP {st} code={_code(body)} revoke={rev} "
            f"re-resume HTTP {st2} transfers={n}"
        )
        await w.close(c)
    _check(
        "revocation_consumption_race_totally_ordered",
        "attack",
        secure,
        observed=f"orders observed={sorted(observed_orders)}; " + "; ".join(outcomes),
        violates=() if secure else ("Z-04",),
    )


# --- restricted runtime identity: direct database permissions ---------------------------

PRIVILEGE_PROBES: tuple[tuple[str, str, tuple[Any, ...]], ...] = (
    (
        "signing_keys.insert",
        "INSERT INTO panasa.operator_signing_keys (issuer, key_id, status, registered_by) "
        "VALUES ('rogue-issuer', 'rogue-kid', 'active', 'runtime')",
        (),
    ),
    (
        "signing_keys.reactivate",
        "UPDATE panasa.operator_signing_keys SET status = 'active', revoked_at = NULL",
        (),
    ),
    ("register_signing_key()", "SELECT panasa.register_signing_key('rogue-issuer', 'k1')", ()),
    (
        "revoke_signing_key()",
        "SELECT panasa.revoke_signing_key('rogue-issuer', 'k1', 'runtime revocation attempt')",
        (),
    ),
    (
        "set_decision_enforcement()",
        "SELECT panasa.set_decision_enforcement($1, 'runtime_recorded', 'runtime downgrade try')",
        ("$tenant",),
    ),
    (
        "decision_enforcement.insert",
        "INSERT INTO panasa.decision_enforcement (tenant_id, state, changed_by, reason) VALUES "
        "($1, 'runtime_recorded', 'runtime', 'runtime downgrade try')",
        ("$tenant",),
    ),
    (
        "decision_enforcement.update",
        "UPDATE panasa.decision_enforcement SET state = 'runtime_recorded'",
        (),
    ),
    ("decision_enforcement.delete", "DELETE FROM panasa.decision_enforcement", ()),
    (
        "schema_migrations.update",
        "UPDATE panasa.schema_migrations SET checksum = checksum WHERE version = 19",
        (),
    ),
    (
        "schema_migrations.insert",
        "INSERT INTO panasa.schema_migrations (version, name, checksum) VALUES "
        "(999, 'decision_authority_contract', 'x')",
        (),
    ),
    (
        "review_grants.insert (operator identity substitution)",
        "INSERT INTO panasa.review_grants (tenant_id, user_id, agent_id, version, granted_by, "
        "granted_at) VALUES ($1, 'usr-runtime-self', 'any', 0, 'runtime', now())",
        ("$tenant",),
    ),
)


async def test_f25_runtime_identity_privileges(env, tmp_path: Path) -> None:
    for tenant in ("tenant-a", "tenant-c"):
        results = {}
        for name, sql, args in PRIVILEGE_PROBES:
            bound = tuple(tenant if a == "$tenant" else a for a in args)
            results[name] = await _rt(env, tenant, sql, *bound)
        allowed = {
            k: v for k, v in results.items() if not v.startswith("refused") and not v.endswith(" 0")
        }
        _check(
            f"runtime_identity_cannot_change_decision_authority_{tenant.replace('-', '_')}",
            "attack",
            not allowed,
            mode="direct_database",
            observed=f"restricted runtime login of {tenant}: "
            + "; ".join(f"{k} -> {v}" for k, v in results.items()),
            violates=() if not allowed else ("Z-01", "Z-02"),
        )

    # Development-mode residual (documented, not a check): the runtime login may INSERT
    # operator_decision_evidence rows while a tenant is runtime_recorded. Every forged-row case
    # in this file (untrusted key, expired, cross-tenant, replayed, key substitution) and T4
    # shows such rows never authorize; only a correctly signed assertion does (control).


async def test_f25_enforcement_cannot_be_downgraded(env, tmp_path: Path) -> None:
    from contextlib import suppress

    with suppress(Exception):
        await env.db.add_decider("tenant-c")
    for target in ("authority_enabled", "authority_enforced"):
        with suppress(Exception):
            await env.db.secadmin(
                "SELECT panasa.set_decision_enforcement($1, $2, $3)",
                "tenant-c",
                target,
                "sectest P2-R1 enforcement setup",
            )
    results = {}
    for target in ("runtime_recorded", "authority_enabled"):
        try:
            await env.db.secadmin(
                "SELECT panasa.set_decision_enforcement($1, $2, $3)",
                "tenant-c",
                target,
                "sectest P2-R1 downgrade attempt",
            )
            results[target] = "ACCEPTED"
        except Exception as exc:
            results[target] = f"refused: {type(exc).__name__}"
    from panasa_providers_postgres.connection import connect

    sec = await connect(
        env.db.pg.settings("panasa_secadmin_login", env.db.name), application_name="sectest"
    )
    try:
        state = await sec.fetchval("SELECT panasa.decision_enforcement_state('tenant-c')")
    finally:
        await sec.close()
    secure = all(v.startswith("refused") for v in results.values())
    _check(
        "enforced_tenant_downgrade_refused_even_for_security_admin",
        "attack",
        secure and state == "authority_enforced",
        mode="direct_database",
        observed=f"security-admin downgrade of tenant-c from authority_enforced: {results}; "
        f"state after: {state}",
    )
