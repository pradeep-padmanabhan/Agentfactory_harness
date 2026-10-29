"""D16-C D-1 at the runtime's HTTP boundary, in process: the human behind an operator
decision comes ONLY from a verified ``pa1`` assertion (``Panasa-Operator-Assertion``).

Covered here: missing, forged, tampered, expired, future-dated, over-long, wrong-issuer and
wrong-audience assertions; tenant, agent, version, action, resource, decision, run and tool
bindings; a retained ``reviewer_id`` that differs from the verified subject; the operator
token still required; trust unavailable; key rotation and retirement; the store's own
refusals mapped without recording anything; and the SQLite development store refusing
every decision. The atomic store rules (nonce, CURRENT grant, separation of duties, audit)
are proven on real PostgreSQL (``providers-postgres``) and through real processes
(``test_processes_pg_stores``)."""

import time
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519
from panasa_providers_local.auth_context import local_token
from panasa_providers_local.operator_assertion import TRUST_FILE
from panasa_providers_local.runner import write_example
from panasa_runtime_core.contracts.operator_assertion import (
    HEADER,
    AssertionRefusal,
    OperatorAction,
    OperatorAssertionError,
)

from panasa_runtime_api.app import create_app
from panasa_runtime_api.composition import OPERATOR_TOKEN_FILE, compose_runtime
from tests.asgi import call
from tests.assertions import Issuer, VerifyingHITL
from tests.conftest import local_env

TRANSFER = '#tool wire_transfer {"amount": 10}'
DECIDE = OperatorAction.HITL_DECIDE


@pytest.fixture
def data_dir(tmp_path: Path) -> Path:
    data = tmp_path / "local"
    write_example(data, data / "catalog.json")
    (data / OPERATOR_TOKEN_FILE).write_text("operator-token-for-tests", encoding="utf-8")
    return data


class World:
    def __init__(self, app: Any, composition: Any, issuer: Issuer, data: Path) -> None:
        self.app, self.c, self.issuer, self.data = app, composition, issuer, data
        self.operator = (data / OPERATOR_TOKEN_FILE).read_text(encoding="utf-8")
        self.review = ""
        self.run = ""

    @property
    def path(self) -> str:
        return f"/operator/reviews/{self.review}/decision"

    def body(self, **overrides: Any) -> dict[str, Any]:
        return {
            "decision": "approved",
            "run_id": self.run,
            "agent_version": 1,
            "tool_name": "wire_transfer",
            **overrides,
        }

    def claims(self, **overrides: Any) -> dict[str, Any]:
        base = {"run": self.run, "tool": "wire_transfer"}
        return self.issuer.claims(
            self.c.agent_id, "reviewer-1", DECIDE, self.review, "approved", **{**base, **overrides}
        )

    async def decide(
        self,
        assertion: str | None,
        body: dict[str, Any] | None = None,
        *,
        token: str | None = "default",
    ) -> tuple[int, Any]:
        headers = {} if assertion is None else {HEADER: assertion}
        return await call(
            self.app,
            "POST",
            self.path,
            body=body or self.body(),
            token=self.operator if token == "default" else token,
            headers=headers,
        )


@pytest.fixture
async def world(data_dir: Path) -> World:
    issuer = Issuer()
    issuer.publish(data_dir)
    composition = await compose_runtime(local_env(data_dir))
    VerifyingHITL(composition.providers.hitl)
    w = World(create_app(composition), composition, issuer, data_dir)
    token = local_token(data_dir / "developer_token")
    _, paused = await call(
        w.app, "POST", "/chat", body={"message": TRANSFER, "session_id": "s"}, token=token
    )
    w.review, w.run = paused["approval_review_id"], paused["run_id"]
    return w


def _detail(answer: tuple[int, Any]) -> tuple[int, str]:
    return answer[0], answer[1]["detail"]


async def test_a_verified_decision_records_the_verified_subject(world: World) -> None:
    assert (await world.decide(world.issuer.sign(world.claims())))[0] == 200
    [operator] = world.c.providers.hitl.verifying.calls
    assert (operator.subject, operator.issuer) == ("reviewer-1", world.issuer.issuer)


async def test_a_missing_assertion_is_refused_and_nothing_is_decided(world: World) -> None:
    assert _detail(await world.decide(None)) == (401, "identity_assertion_required")
    # the body identity is never enough, even with the operator token
    body = world.body(reviewer_id="reviewer-1")
    assert _detail(await world.decide(None, body)) == (401, "identity_assertion_required")
    assert world.c.providers.hitl.verifying.calls == []


async def test_the_operator_token_is_still_required(world: World) -> None:
    assertion = world.issuer.sign(world.claims())
    assert (await world.decide(assertion, token=None))[0] == 401
    assert (await world.decide(assertion, token="wrong"))[0] == 401
    assert world.c.providers.hitl.verifying.calls == []


def _tamper(token: str) -> str:
    import base64
    import json

    prefix, payload, signature = token.split(".")
    claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    claims["sub"] = "mallory"
    forged = base64.urlsafe_b64encode(
        json.dumps(claims, sort_keys=True, separators=(",", ":")).encode()
    )
    return f"{prefix}.{forged.decode().rstrip('=')}.{signature}"


@pytest.mark.parametrize(
    "case",
    [
        "foreign_key",
        "tampered",
        "garbage",
        "expired",
        "future",
        "too_long",
        "wrong_issuer",
        "other_agent_audience",
        "other_tenant_audience",
        "unknown_kid",
    ],
)
async def test_an_invalid_assertion_is_refused(world: World, case: str) -> None:
    now = int(time.time())
    claims = world.claims()
    if case == "foreign_key":  # signed by a key the runtime does not trust (a forgery)
        token = world.issuer.sign(claims, ed25519.Ed25519PrivateKey.generate())
    elif case == "tampered":
        token = _tamper(world.issuer.sign(claims))
    elif case == "garbage":
        token = "pa1.not-base64!.x"
    else:
        changes = {
            "expired": {"iat": now - 120, "exp": now - 60},
            "future": {"iat": now + 30, "exp": now + 90},
            "too_long": {"exp": now + 600},
            "wrong_issuer": {"iss": "panasa-factory:another-deployment"},
            "other_agent_audience": {"aud": "runtime:tenant-local/agent-other"},
            "other_tenant_audience": {"aud": f"runtime:tenant-b/{world.c.agent_id}"},
            "unknown_kid": {"kid": "oa-unknown"},
        }[case]
        signing = world.issuer.keys[world.issuer.current]
        token = world.issuer.sign({**claims, **changes}, signing)
    assert _detail(await world.decide(token)) == (401, "identity_assertion_invalid")
    assert world.c.providers.hitl.verifying.calls == []


@pytest.mark.parametrize(
    ("claim", "value"),
    [
        ("t", "tenant-b"),  # tenant mismatch (audience still this runtime)
        ("a", "agent-other"),
        ("v", 2),
        ("act", "reconciliation.resolve"),
        ("res", "TAPR-someone-else"),
        ("dec", "rejected"),
        ("run", "run-other"),
        ("tool", "lookup"),
    ],
)
async def test_an_assertion_bound_to_anything_else_is_refused(
    world: World, claim: str, value: Any
) -> None:
    token = world.issuer.sign(world.claims(**{claim: value}))
    assert _detail(await world.decide(token)) == (403, "identity_binding_mismatch")
    assert world.c.providers.hitl.verifying.calls == []


async def test_a_retained_reviewer_id_must_be_the_verified_subject(world: World) -> None:
    token = world.issuer.sign(world.claims())
    body = world.body(reviewer_id="someone-else")
    assert _detail(await world.decide(token, body)) == (403, "reviewer_mismatch")
    same = world.body(reviewer_id="reviewer-1")
    assert (await world.decide(world.issuer.sign(world.claims()), same))[0] == 200


@pytest.mark.parametrize(
    ("refusal", "status"),
    [
        (AssertionRefusal.REPLAYED, 401),
        (AssertionRefusal.NOT_AUTHORISED, 403),
        (AssertionRefusal.SELF_APPROVAL, 403),
    ],
)
async def test_the_stores_refusals_are_returned_and_nothing_is_recorded(
    world: World, refusal: AssertionRefusal, status: int
) -> None:
    world.c.providers.hitl.verifying.refusal = OperatorAssertionError(refusal)
    assert _detail(await world.decide(world.issuer.sign(world.claims()))) == (
        status,
        refusal.value,
    )
    _, listing = await call(world.app, "GET", "/operator/reviews", token=world.operator)
    [item] = [i for i in listing["items"] if i["review_id"] == world.review]
    assert item["status"] == "pending"


async def test_an_audit_failure_in_the_store_refuses_the_decision(world: World) -> None:
    world.c.providers.hitl.verifying.refusal = ConnectionError("audit store unavailable")
    assert _detail(await world.decide(world.issuer.sign(world.claims()))) == (
        503,
        "audit_unavailable",
    )


async def test_without_trust_nothing_verifies(world: World) -> None:
    (world.data / TRUST_FILE).unlink()
    assert _detail(await world.decide(world.issuer.sign(world.claims()))) == (
        503,
        "identity_trust_unavailable",
    )


async def test_rotation_accepts_published_keys_and_retirement_refuses_old_ones(
    world: World,
) -> None:
    old = world.issuer.current
    new = world.issuer.rotate()
    world.issuer.publish(world.data, [old, new])  # rotation: both trusted
    old_token = world.issuer.sign({**world.claims(), "kid": old})
    new_token = world.issuer.sign({**world.claims(), "kid": new})
    world.issuer.publish(world.data, [new])  # the old key retired (reloaded on change)
    assert _detail(await world.decide(old_token)) == (401, "identity_assertion_invalid")
    assert (await world.decide(new_token))[0] == 200


async def test_the_sqlite_development_store_refuses_every_operator_decision(
    data_dir: Path,
) -> None:
    issuer = Issuer()
    issuer.publish(data_dir)
    composition = await compose_runtime(local_env(data_dir))
    app = create_app(composition)
    token = local_token(data_dir / "developer_token")
    _, paused = await call(
        app, "POST", "/chat", body={"message": TRANSFER, "session_id": "s"}, token=token
    )
    review = paused["approval_review_id"]
    body = {
        "decision": "approved",
        "run_id": paused["run_id"],
        "agent_version": 1,
        "tool_name": "wire_transfer",
    }
    headers = issuer.header(
        composition.agent_id,
        "reviewer-1",
        DECIDE,
        review,
        "approved",
        run=paused["run_id"],
        tool="wire_transfer",
    )
    operator = (data_dir / OPERATOR_TOKEN_FILE).read_text(encoding="utf-8")
    status, answer = await call(
        app,
        "POST",
        f"/operator/reviews/{review}/decision",
        body=body,
        token=operator,
        headers=headers,
    )
    assert (status, answer["detail"]) == (503, "operator_decisions_unavailable")


async def test_a_resolution_without_an_assertion_is_refused(data_dir: Path) -> None:
    from tests.test_api_tool_idempotency import Store

    Issuer().publish(data_dir)
    composition = await compose_runtime(local_env(data_dir))
    store = Store(True)
    composition.providers.stores.reconciliation = store
    app = create_app(composition)
    operator = (data_dir / OPERATOR_TOKEN_FILE).read_text(encoding="utf-8")
    path = "/operator/reconciliations/RCN-1/resolution"
    body = {"resolution": "executed", "reviewer_id": "operator-1"}
    status, answer = await call(app, "POST", path, body=body, token=operator)
    assert (status, answer["detail"]) == (401, "identity_assertion_required")
    assert store.calls == 0
