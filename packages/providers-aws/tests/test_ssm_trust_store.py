"""K-2 SSM ``ParameterStore`` (``ssm_trust_store``) against emulated SSM: the semantics the
decision-authority publisher and fetcher rely on (``trust_distribution``), the read-only
workload mode and the single pinned parameter."""

import json
from typing import Any

import pytest

from panasa_providers_aws import _sdk
from panasa_providers_aws.ssm_trust_store import SsmParameterStore, TrustStoreError

NAME = "/panasa/acme-prod/operator-assertion-trust"


def doc(version: int) -> str:
    return json.dumps({"format": "panasa.operator-assertion-trust.v2", "version": version})


@pytest.fixture
def ssm(settings: Any) -> Any:
    client = _sdk.client("ssm", settings)
    client.put_parameter(Name=NAME, Value='{"placeholder":true}', Type="String")  # Terraform
    return client


def test_the_publisher_overwrites_and_reads_the_full_history(ssm: Any) -> None:
    publisher = SsmParameterStore(ssm, NAME, mode="publisher")
    versions = [publisher.put(NAME, doc(v)) for v in range(1, 61)]  # beyond one history page
    assert versions == list(range(2, 62))
    assert publisher.get(NAME) == doc(60)
    history = publisher.history(NAME)
    assert history[0] == '{"placeholder":true}' and history[-1] == doc(60)
    assert len(history) == 61


def test_a_restored_old_value_is_still_visible_in_history(ssm: Any) -> None:
    """What lets the publisher always publish above every version it ever published."""
    publisher = SsmParameterStore(ssm, NAME, mode="publisher")
    publisher.put(NAME, doc(1))
    publisher.put(NAME, doc(2))
    publisher.put(NAME, doc(1))  # an operator restores an old value
    assert publisher.get(NAME) == doc(1)
    assert doc(2) in publisher.history(NAME)


def test_workloads_can_only_read(ssm: Any) -> None:
    workload = SsmParameterStore(ssm, NAME, mode="workload")
    assert workload.get(NAME) == '{"placeholder":true}'
    for call in (lambda: workload.put(NAME, doc(9)), lambda: workload.history(NAME)):
        with pytest.raises(TrustStoreError, match="read_only"):
            call()
    assert workload.get(NAME) == '{"placeholder":true}'


@pytest.mark.parametrize(
    "name",
    [
        "/panasa/acme-prod/other-parameter",
        "/panasa/acme-prod/operator-assertion-trust/extra",
        "/other/acme-prod/operator-assertion-trust",
        "operator-assertion-trust",
    ],
)
def test_only_the_one_trust_parameter_is_reachable(ssm: Any, name: str) -> None:
    with pytest.raises(TrustStoreError, match="parameter_name_not_allowed"):
        SsmParameterStore(ssm, name, mode="publisher")
    store = SsmParameterStore(ssm, NAME, mode="publisher")
    with pytest.raises(TrustStoreError, match="parameter_name_not_allowed"):
        store.get(name)


def test_store_failures_are_reason_codes(settings: Any) -> None:
    store = SsmParameterStore(_sdk.client("ssm", settings), NAME, mode="workload")
    with pytest.raises(TrustStoreError) as missing:
        store.get(NAME)  # the parameter does not exist: the fetcher fails closed on this
    assert missing.value.reason == "ParameterNotFound"


def test_an_oversized_value_is_refused_before_writing(ssm: Any) -> None:
    publisher = SsmParameterStore(ssm, NAME, mode="publisher")
    with pytest.raises(TrustStoreError, match="value_too_large"):
        publisher.put(NAME, "x" * 5000)
    assert publisher.get(NAME) == '{"placeholder":true}'
