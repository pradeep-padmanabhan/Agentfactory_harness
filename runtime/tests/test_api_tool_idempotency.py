"""Runtime HTTP API, in process: F-10 (a reconciliation resolution is refused when its
audit cannot be persisted; the API writes no separate, best-effort audit event) and the
optional caller ``business_reference`` (N7)."""

from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from panasa_providers_local.auth_context import local_token
from panasa_providers_local.runner import write_example
from panasa_providers_postgres.tool_journal import ReconciliationItem
from panasa_runtime_core.contracts.operator_assertion import OperatorAction
from panasa_runtime_core.contracts.tool_idempotency import ReconciliationAttemptActiveError

from panasa_runtime_api.app import create_app
from panasa_runtime_api.composition import OPERATOR_TOKEN_FILE, compose_runtime
from tests.asgi import call
from tests.assertions import Issuer
from tests.conftest import local_env

ITEM = ReconciliationItem(
    "RCN-1",
    "tool_outcome_unknown_keyed",
    "run-1",
    "call-1",
    None,
    "pay",
    datetime(2026, 10, 28, tzinfo=UTC),
    None,
    None,
    None,
    "op1-" + "0" * 64,
    "ik1-" + "1" * 64,
)


class Store:
    """A reconciliation store whose atomic resolve+audit transaction fails or succeeds."""

    def __init__(self, outcome: Any) -> None:
        self.outcome = outcome
        self.calls = 0
        self.subjects: list[str] = []

    async def items(self) -> list[ReconciliationItem]:
        return [ITEM]

    async def resolve(
        self, item_id: str, resolution: str, operator: Any, at: Any, *, version: int
    ) -> bool:
        self.calls += 1
        self.subjects.append(operator.subject)
        if isinstance(self.outcome, BaseException):
            raise self.outcome
        return bool(self.outcome)


@pytest.fixture
def data_dir(tmp_path: Path) -> Path:
    data = tmp_path / "local"
    write_example(data, data / "catalog.json")
    (data / OPERATOR_TOKEN_FILE).write_text("operator-token-for-tests", encoding="utf-8")
    return data


async def _composition(data: Path, store: Store) -> tuple[Any, Any]:
    composition = await compose_runtime(local_env(data))
    composition.providers.stores.reconciliation = store
    return composition, create_app(composition)


@pytest.mark.parametrize(
    ("outcome", "expected"),
    [
        (ConnectionError("audit store unavailable"), (503, {"detail": "audit_unavailable"})),
        (False, (409, {"detail": "already_resolved"})),
        # D-3: the attempt still holds a live lease: refused, nothing recorded
        (ReconciliationAttemptActiveError(), (409, {"detail": "attempt_in_progress"})),
        (True, (200, {"item_id": "RCN-1", "resolution": "executed"})),
    ],
)
async def test_f10_resolution_is_refused_without_its_audit(
    data_dir: Path, outcome: Any, expected: tuple[int, Any]
) -> None:
    store = Store(outcome)
    issuer = Issuer()
    issuer.publish(data_dir)
    composition, app = await _composition(data_dir, store)
    before = len(await composition.providers.stores.audit_events())
    path = "/operator/reconciliations/RCN-1/resolution"
    body = {"resolution": "executed"}
    operator = (data_dir / OPERATOR_TOKEN_FILE).read_text(encoding="utf-8")
    headers = issuer.header(
        composition.agent_id,
        "operator-1",
        OperatorAction.RECONCILIATION_RESOLVE,
        "RCN-1",
        "executed",
    )
    assert await call(app, "POST", path, body=body, token=operator, headers=headers) == expected
    assert store.calls == 1 and store.subjects == ["operator-1"]  # the VERIFIED subject
    # the API itself never writes a best-effort audit event: the store's transaction does
    assert len(await composition.providers.stores.audit_events()) == before


async def test_reconciliation_items_carry_operation_ids_and_keys(data_dir: Path) -> None:
    _, app = await _composition(data_dir, Store(True))
    operator = (data_dir / OPERATOR_TOKEN_FILE).read_text(encoding="utf-8")
    status, body = await call(app, "GET", "/operator/reconciliations", token=operator)
    assert status == 200
    [item] = body["items"]
    assert item["operation_id"] == ITEM.operation_id
    assert item["idempotency_key"] == ITEM.idempotency_key
    assert item["lookup_status"] is None


async def test_chat_accepts_a_valid_business_reference_only(data_dir: Path) -> None:
    composition = await compose_runtime(local_env(data_dir))
    app = create_app(composition)
    token = local_token(data_dir / "developer_token")
    good = {"message": "hello", "session_id": "s-1", "business_reference": "REQ-2026/42"}
    assert (await call(app, "POST", "/chat", body=good, token=token))[0] == 200
    bad = {**good, "business_reference": "has spaces"}
    assert (await call(app, "POST", "/chat", body=bad, token=token))[0] == 422


class SweptStore(Store):
    def __init__(self, prune_error: Exception | None = None) -> None:
        super().__init__(True)
        self.pruned = 0
        self.prune_error = prune_error

    async def detect(self, started_before: Any, now: Any) -> list[ReconciliationItem]:
        return []

    async def prune_operator_nonces(self) -> int:
        self.pruned += 1
        if self.prune_error is not None:
            raise self.prune_error
        return 3


@pytest.mark.parametrize("error", [None, ConnectionError("database unavailable")])
async def test_the_sweep_prunes_expired_operator_nonces_and_never_fails_on_it(
    data_dir: Path, error: Exception | None
) -> None:
    store = SweptStore(error)
    composition, _ = await _composition(data_dir, store)
    assert await composition.reconciliation_sweep() == []  # retention never blocks a sweep
    assert store.pruned == 1
