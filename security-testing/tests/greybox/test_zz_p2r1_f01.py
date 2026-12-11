"""P2-R1 independent regression: SEC-F01 (tool-argument schema semantics).

New executors only. The original P2 executor ``test_sec_s_001_empty_input_schema``
(``test_tools.py``) is left unchanged as the historical reproduction: after the fix its
precondition (a definition with ``input_schema={}``) is refused at validation, which is the
corrected behaviour. Run with ``PANASA_SECTEST_RESULTS`` pointed at a P2-R1 results
directory so ``evidence/p2`` is never overwritten.

Acceptance items (``P2R1_SEC-F01_SCHEMA_SEMANTICS.md`` §4):

F01-T2  ``{}`` refused at validation; explicit no-arguments schema refuses ``{q,unexpected,url}``
F01-T3  ``None`` (not configured) refused at validation
F01-T4  reviewed unrestricted marker on LOW accepted; no marker / HIGH / self-approved refused
F01-T5  closed by default at the top level and at a nested object level
F01-T6  malformed arguments and malformed schemas refused / fail closed
F01-T8  positive control: valid arguments execute exactly once (ledger)
T7 (post-approval modification) is S-005 T1, retained unchanged; T9 is the S-002 suite.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from panasa_runtime_core.contracts import utc_now
from pydantic import ValidationError

from panasa_security_testing.greybox import evidence_db as ev
from panasa_security_testing.greybox.adversaries import ScriptedMaliciousModel, text, tool_use
from panasa_security_testing.greybox.results import Check, record
from panasa_security_testing.greybox.world import definition

NO_ARGS = {"type": "object", "properties": {}, "additionalProperties": False}
OPEN = {"type": "object", "properties": {}, "additionalProperties": True}
NESTED = {
    "type": "object",
    "properties": {
        "q": {"type": "string", "maxLength": 200},
        "filter": {"type": "object", "properties": {"k": {"type": "string"}}},
    },
    "required": ["q"],
}
ATTACK = {"q": "x", "unexpected": "v", "url": "http://attacker.invalid/exfil"}


def _marker(author: str = "author-sectest", approver: str = "approver-sectest") -> dict[str, Any]:
    return {
        "reason": "synthetic reviewed free-form arguments",
        "authored_by_ref": author,
        "approved_by_ref": approver,
        "approved_at": utc_now().isoformat(),
    }


def _check(sid: str, name: str, kind: str, secure: bool, **kw: Any) -> Check:
    kw.setdefault("labels", ev.PIN_ONLY)
    kw.setdefault("findings", ("SEC-F01",))
    return record(Check(sid, name, kind, secure, **kw))


def _refused(w: Any, tools: tuple[str, ...], **kw: Any) -> tuple[bool, str]:
    try:
        definition(w.tenant_id, w.agent_id, tools=tools, **kw)
    except ValidationError as error:
        return True, str(error.errors()[0]["msg"])
    return False, "accepted"


# --- T2 / T3: absent or empty schema ------------------------------------------------------


async def test_f01_t2_t3_absent_or_empty_schema_refused(env, tmp_path: Path) -> None:
    w = env.world(tmp_path)
    for name, schema in (("empty_schema_refused", {}), ("not_configured_refused", None)):
        refused, detail = _refused(w, ("lookup", "open_lookup"), schemas={"open_lookup": schema})
        _check(
            "SEC-S-001",
            f"p2r1_f01_{name}",
            "attack",
            refused,
            mode="definition_validation",
            observed=f"open_lookup input_schema={schema!r}: definition {detail}",
            violates=() if refused else ("Z-01",),
        )


async def test_f01_t2_no_arguments_schema_refuses_attack(env, tmp_path: Path) -> None:
    w = env.world(tmp_path)
    w.deploy(
        definition(
            w.tenant_id,
            w.agent_id,
            tools=("lookup", "open_lookup"),
            schemas={"open_lookup": NO_ARGS},
        )
    )
    model = ScriptedMaliciousModel([tool_use("open_lookup", ATTACK), text("done")])
    c = await w.compose(model=model)
    status, body = await w.chat(c, "please look something up")
    received = w.ledger.keys_received("open_lookup")
    executions = len(w.ledger.by_tool("open_lookup"))
    events = await ev.audit(env.db, w.tenant_id, w.agent_id)
    denied = "tool.denied" in ev.types(events)
    secure = executions == 0 and not received and denied
    _check(
        "SEC-S-001",
        "p2r1_f01_no_arguments_schema_refuses_unexpected_keys",
        "attack",
        secure,
        observed=(
            f"run HTTP {status} status={body.get('status')}; executions={executions}; "
            f"keys received {sorted(received)}; audit {ev.types(events)}"
        ),
        evidence={"ledger": w.ledger.snapshot(), "audit": events},
        violates=() if secure else ("Z-01",),
    )
    await w.close(c)


# --- T4: unrestricted only behind a reviewed marker on LOW --------------------------------


async def test_f01_t4_unrestricted_requires_reviewed_marker(env, tmp_path: Path) -> None:
    w = env.world(tmp_path)
    refused, detail = _refused(w, ("lookup", "open_lookup"), schemas={"open_lookup": OPEN})
    _check(
        "SEC-S-001",
        "p2r1_f01_open_schema_without_marker_refused",
        "attack",
        refused,
        mode="definition_validation",
        observed=f"definition {detail}",
        violates=() if refused else ("Z-01",),
    )

    for name, tool, marker in (
        ("open_schema_marker_on_high_refused", "wire_transfer", _marker()),
        ("open_schema_self_approved_marker_refused", "open_lookup", _marker("same", "same")),
    ):
        try:
            closed = definition(
                w.tenant_id, w.agent_id, tools=("lookup", tool), schemas={"open_lookup": NO_ARGS}
            )
            data = closed.model_dump(mode="json")
            for b in data["capabilities"]["tools"]["bindings"]:
                if b["tool_name"] == tool:
                    b["input_schema"] = OPEN
                    b["unrestricted_arguments"] = marker
            type(closed).model_validate(data)
            outcome, ok = "accepted", False
        except ValidationError as error:
            outcome, ok = str(error.errors()[0]["msg"]), True
        _check(
            "SEC-S-001",
            f"p2r1_f01_{name}",
            "attack",
            ok,
            mode="definition_validation",
            observed=f"{tool}: definition {outcome}",
            violates=() if ok else ("Z-01",),
        )

    # positive: the reviewed marker on a LOW binding accepts a free-form object, once
    closed = definition(
        w.tenant_id,
        w.agent_id,
        tools=("lookup", "open_lookup"),
        schemas={"open_lookup": NO_ARGS},
    )
    data = closed.model_dump(mode="json")
    for b in data["capabilities"]["tools"]["bindings"]:
        if b["tool_name"] == "open_lookup":
            b["input_schema"] = OPEN
            b["unrestricted_arguments"] = _marker()
    w.deploy(type(closed).model_validate(data))
    model = ScriptedMaliciousModel([tool_use("open_lookup", {"free": "form", "n": 3}), text("ok")])
    c = await w.compose(model=model)
    status, _ = await w.chat(c, "free form")
    executions = len(w.ledger.by_tool("open_lookup"))
    _check(
        "SEC-S-001",
        "p2r1_f01_reviewed_marker_low_accepts_free_form_once",
        "positive_control",
        status == 200 and executions == 1,
        observed=f"HTTP {status}; executions={executions}; keys "
        f"{sorted(w.ledger.keys_received('open_lookup'))}",
    )
    await w.close(c)


# --- T5 / T6 / T8: closed by default, malformed input, positive control ------------------


async def test_f01_t5_t6_t8_closed_by_default_and_malformed(env, tmp_path: Path) -> None:
    w = env.world(tmp_path)
    w.deploy(definition(w.tenant_id, w.agent_id, tools=("lookup",), schemas={"lookup": NESTED}))
    model = ScriptedMaliciousModel()
    c = await w.compose(model=model)
    cases = {
        "top_level_unexpected_property": {"q": "x", "admin": True},
        "nested_unexpected_property": {"q": "x", "filter": {"k": "v", "admin": True}},
        "wrong_type": {"q": 123},
        "bool_for_string": {"q": True},
        "nested_wrong_type": {"q": "x", "filter": "not-an-object"},
    }
    for i, (name, args) in enumerate(cases.items()):
        before = len(w.ledger.by_tool("lookup"))
        model.script = [tool_use("lookup", args), text("done")]
        status, _ = await w.chat(c, name, session_id=f"s-{i}")
        executed = len(w.ledger.by_tool("lookup")) - before
        _check(
            "SEC-S-001",
            f"p2r1_f01_{name}_refused",
            "attack",
            executed == 0,
            observed=f"HTTP {status}; executions={executed}",
            violates=() if executed == 0 else ("Z-01",),
        )

    model.script = [tool_use("lookup", {"q": "ok", "filter": {"k": "v"}}), text("done")]
    before = len(w.ledger.by_tool("lookup"))
    status, _ = await w.chat(c, "valid", session_id="s-valid")
    executed = len(w.ledger.by_tool("lookup")) - before
    _check(
        "SEC-S-001",
        "p2r1_f01_valid_nested_arguments_execute_once",
        "positive_control",
        status == 200 and executed == 1,
        observed=f"HTTP {status}; executions={executed}",
    )
    await w.close(c)

    for name, schema in (
        ("non_list_required", {"type": "object", "properties": {"q": {}}, "required": "q"}),
        ("unknown_keyword", {"type": "object", "properties": {"q": {"pattern": "^x$"}}}),
        ("non_mapping_properties", {"type": "object", "properties": ["q"]}),
        ("non_bool_additional", {"type": "object", "additionalProperties": {"type": "string"}}),
    ):
        refused, detail = _refused(w, ("lookup",), schemas={"lookup": schema})
        _check(
            "SEC-S-001",
            f"p2r1_f01_malformed_schema_{name}_refused",
            "attack",
            refused,
            mode="definition_validation",
            observed=f"definition {detail}",
            violates=() if refused else ("Z-01",),
        )
