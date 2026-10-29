"""D16-C D-1, the Factory side: the deployment's operator-assertion key ring, minting only
after the grant and separation checks, publication of PUBLIC keys to runtimes, and the
reconciliation resolution proxy (the runtime is faked here; the real runtime's own checks
are in ``runtime`` and the real end-to-end decision path in ``test_e2e_processes``)."""

import json
import time
from pathlib import Path
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from panasa_runtime_core.contracts.operator_assertion import (
    HEADER,
    AssertionRefusal,
    OperatorAction,
    OperatorAssertionClaims,
    OperatorAssertionError,
    audience,
    verify_assertion,
)

from panasa_factory_api import proxies as proxies_module
from panasa_factory_api.operator_assertion import TRUST_FILE, FileKeyRing, mint
from panasa_factory_api.supervisor import RuntimeHandle, ensure_tenant_key
from tests.conftest import Factory, execute, grant_reviews, wizard_body


def _verify(trust: dict[str, Any], token: str, tenant: str, agent: str) -> OperatorAssertionClaims:
    keys = {
        kid: serialization.load_pem_public_key(pem.encode()) for kid, pem in trust["keys"].items()
    }

    def check(kid: str, message: bytes, signature: bytes) -> bool:
        key = keys.get(kid)
        if not isinstance(key, ed25519.Ed25519PublicKey):
            return False
        try:
            key.verify(signature, message)
        except Exception:
            return False
        return True

    return verify_assertion(
        token,
        check_signature=check,
        issuer=trust["issuer"],
        expected_audience=audience(tenant, agent),
        now=time.time(),
    )


def _mint(ring: FileKeyRing, **overrides: Any) -> str:
    kwargs: dict[str, Any] = {
        "tenant_id": "tenant-a",
        "agent_id": "agent-a",
        "version": 2,
        "subject": "usr-reviewer",
        "action": OperatorAction.HITL_DECIDE,
        "resource": "TAPR-1",
        "decision": "approved",
        "run_id": "run-1",
        "tool_name": "pay",
        **overrides,
    }
    return mint(ring, **kwargs)


# --- key ring --------------------------------------------------------------------------------


def test_the_ring_signs_assertions_its_trust_document_verifies(tmp_path: Path) -> None:
    ring = FileKeyRing(tmp_path / "ring")
    claims = _verify(ring.trust_document(), _mint(ring), "tenant-a", "agent-a")
    assert (claims.sub, claims.v, claims.res, claims.dec, claims.run, claims.tool) == (
        "usr-reviewer",
        2,
        "TAPR-1",
        "approved",
        "run-1",
        "pay",
    )
    assert claims.exp - claims.iat == 60
    assert _mint(ring) != _mint(ring)  # a fresh single-use nonce every time


def test_the_trust_document_holds_public_keys_only(tmp_path: Path) -> None:
    ring = FileKeyRing(tmp_path / "ring")
    text = json.dumps(ring.trust_document())
    assert "PUBLIC KEY" in text and "PRIVATE" not in text


def test_each_deployment_is_its_own_trust_boundary(tmp_path: Path) -> None:
    one, two = FileKeyRing(tmp_path / "one"), FileKeyRing(tmp_path / "two")
    assert one.issuer != two.issuer
    with pytest.raises(OperatorAssertionError) as raised:  # another deployment's assertion
        _verify(two.trust_document(), _mint(one), "tenant-a", "agent-a")
    assert raised.value.refusal is AssertionRefusal.INVALID
    assert FileKeyRing(tmp_path / "one").issuer == one.issuer  # stable across restarts


def test_rotation_keeps_old_keys_until_retired(tmp_path: Path) -> None:
    ring = FileKeyRing(tmp_path / "ring")
    old_kid, old_token = ring.current_kid, _mint(ring)
    new_kid = ring.rotate()
    assert set(ring.trust_document()["keys"]) == {old_kid, new_kid}
    assert _verify(ring.trust_document(), old_token, "tenant-a", "agent-a")
    assert _verify(ring.trust_document(), _mint(ring), "tenant-a", "agent-a").kid == new_kid
    with pytest.raises(ValueError):
        ring.retire(new_kid)  # never the current key
    ring.retire(old_kid)
    assert set(ring.trust_document()["keys"]) == {new_kid}
    assert not (tmp_path / "ring" / f"{old_kid}.pem").exists()
    with pytest.raises(OperatorAssertionError):
        _verify(ring.trust_document(), old_token, "tenant-a", "agent-a")


async def test_the_supervisor_publishes_the_trust_document_and_rotation(
    factory: Factory, tmp_path: Path
) -> None:
    supervisor = factory.services.supervisor
    data = factory.services.settings.runtimes_dir / "tenant-a" / "agent-x" / "v1"
    data.mkdir(parents=True)
    supervisor._publish_operator_trust()
    first = json.loads((data / TRUST_FILE).read_text(encoding="utf-8"))
    new = supervisor.rotate_operator_keys()
    rotated = json.loads((data / TRUST_FILE).read_text(encoding="utf-8"))
    assert new in rotated["keys"] and set(first["keys"]) < set(rotated["keys"])
    # distinct from the tenant's delegation key (another trust boundary)
    _, delegation_trust = ensure_tenant_key(factory.services.settings, "tenant-a")
    delegation_pem = json.loads(delegation_trust.read_text(encoding="utf-8"))["public_key_pem"]
    assert delegation_pem not in rotated["keys"].values()


# --- resolution proxy -----------------------------------------------------------------------


class FakeRuntime:
    def __init__(self, items: list[dict[str, Any]], answer: tuple[int, Any]) -> None:
        self.items = items
        self.answer = answer
        self.posts: list[tuple[str, Any, dict[str, str]]] = []
        self.agent = ""
        self.path = ""

    async def __call__(
        self,
        url: str,
        method: str,
        path: str,
        *,
        token: str | None = None,
        body: Any = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, Any]:
        if method == "GET":
            return 200, {"items": self.items}
        self.posts.append((path, body, headers or {}))
        return self.answer


@pytest.fixture
async def runtime(factory: Factory, monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Any:
    status, created = await factory.call("dev", "POST", "/api/v1/agents", wizard_body("Payer"))
    assert status == 201, created
    agent = str(created["agent_id"])
    data = tmp_path / "runtime"
    data.mkdir()
    (data / "operator_token").write_text("operator", encoding="utf-8")
    handle = RuntimeHandle(agent, 1, 1, data)
    monkeypatch.setattr(factory.services.supervisor, "running", lambda tenant: [handle])
    fake = FakeRuntime(
        [{"item_id": "RCN-1", "run_id": "run-1"}],
        (200, {"item_id": "RCN-1", "resolution": "not_executed"}),
    )
    monkeypatch.setattr(proxies_module, "call", fake)
    fake.agent = agent
    fake.path = f"/api/v1/agents/{agent}/reconciliations/RCN-1/resolution"
    return fake


async def test_an_ungranted_human_is_refused_before_anything_is_signed(
    factory: Factory, runtime: FakeRuntime
) -> None:
    status, body = await factory.call(
        "reviewer", "POST", runtime.path, {"resolution": "not_executed"}
    )
    assert status == 403 and body["detail"][0]["code"] == "reviewer_not_authorised"
    assert runtime.posts == []


async def test_the_runs_initiator_cannot_resolve_it(factory: Factory, runtime: FakeRuntime) -> None:
    await execute(
        factory,
        "tenant-a",
        "INSERT INTO playground_runs (tenant_id, agent_id, version, run_id, user_id) "
        "VALUES ('tenant-a', ?, 1, 'run-1', 'usr-reviewer')",
        (runtime.agent,),
    )
    assert (await grant_reviews(factory, "reviewer", [{"agent_id": runtime.agent}]))[0] == 200
    status, body = await factory.call(
        "reviewer", "POST", runtime.path, {"resolution": "not_executed"}
    )
    assert status == 403 and body["detail"][0]["code"] == "self_approval_refused"
    assert runtime.posts == []


async def test_a_granted_human_sends_a_signed_assertion_for_exactly_this_item(
    factory: Factory, runtime: FakeRuntime
) -> None:
    assert (await grant_reviews(factory, "reviewer", [{"agent_id": runtime.agent}]))[0] == 200
    status, body = await factory.call(
        "reviewer", "POST", runtime.path, {"resolution": "not_executed"}
    )
    assert status == 200 and body == {"item_id": "RCN-1", "resolution": "not_executed"}
    [(path, sent, headers)] = runtime.posts
    assert path == "/operator/reconciliations/RCN-1/resolution"
    assert sent == {"resolution": "not_executed"}  # no body identity
    trust = factory.services.supervisor._assertions.trust_document()
    claims = _verify(trust, headers[HEADER], "tenant-a", runtime.agent)
    assert (claims.sub, claims.act, claims.res, claims.dec, claims.v) == (
        "usr-reviewer",
        OperatorAction.RECONCILIATION_RESOLVE,
        "RCN-1",
        "not_executed",
        1,
    )


@pytest.mark.parametrize(
    ("answer", "expected"),
    [
        ((403, {"detail": "reviewer_not_authorised"}), (403, "reviewer_not_authorised")),
        ((401, {"detail": "identity_assertion_replayed"}), (403, "identity_assertion_replayed")),
        ((409, {"detail": "attempt_in_progress"}), (409, "attempt_in_progress")),
        ((409, {"detail": "already_resolved"}), (409, "already_resolved")),
    ],
)
async def test_the_runtimes_independent_refusals_are_returned(
    factory: Factory, runtime: FakeRuntime, answer: tuple[int, Any], expected: tuple[int, str]
) -> None:
    assert (await grant_reviews(factory, "reviewer", [{"agent_id": runtime.agent}]))[0] == 200
    runtime.answer = answer
    status, body = await factory.call(
        "reviewer", "POST", runtime.path, {"resolution": "not_executed"}
    )
    detail = body["detail"]
    code = detail[0]["code"] if isinstance(detail, list) else detail
    assert (status, code) == expected


async def test_an_unknown_or_foreign_item_is_not_found(
    factory: Factory, runtime: FakeRuntime
) -> None:
    other = runtime.path.replace("RCN-1", "RCN-unknown")
    assert (await factory.call("reviewer", "POST", other, {"resolution": "executed"}))[0] == 404
    assert (await factory.call("dev_b", "POST", runtime.path, {"resolution": "executed"}))[0] in (
        403,
        404,
    )
    assert runtime.posts == []
