"""D16-C D3 (0022) customer-signed activation revocations, without a database: what a verified
revocation withdraws, that anything the authority cannot verify itself is ignored, and that
revocation and activation signatures can never be exchanged (domain separation)."""

import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from panasa_runtime_core.registry.descriptors import RuntimeEnvironment
from panasa_runtime_core.testing.builders import make_artifact

from panasa_decision_authority.activation_revocation import (
    REVOCATION_DOMAIN,
    SignedActivationRevocation,
    canonical_revocation_payload,
)
from panasa_decision_authority.activation_trust import (
    ActivationTrust,
    authorised,
    effective_revocations,
    revocation_defects,
)
from tests.world import Customer

TENANT, AGENT, VERSION = "tenant-r", "agent-a", 4
DEFINITION = make_artifact(tenant_id=TENANT, agent_id=AGENT, version=VERSION).definition_hash
RAN_AT = datetime(2026, 3, 1, tzinfo=UTC)
APPROVED = "2026-01-01T00:00:00+00:00"


@pytest.fixture
def customer() -> Customer:
    return Customer()


@pytest.fixture
def trust(customer: Customer, tmp_path: Path) -> ActivationTrust:
    path = tmp_path / "trust.json"
    path.write_text(json.dumps(customer.trust_document()), encoding="utf-8")
    return ActivationTrust.from_file(path)


def _check(trust: ActivationTrust, records: list[str], revocations: list[str], **kw: Any) -> bool:
    arguments: dict[str, Any] = {
        "tenant": TENANT,
        "agent": AGENT,
        "version": VERSION,
        "definition_hash": DEFINITION,
        "environment": RuntimeEnvironment.DEVELOPMENT,
        "ran_at": RAN_AT,
        **kw,
    }
    return authorised(trust, records, stored_revocations=revocations, **arguments)


def test_a_revocation_withdraws_work_from_its_effective_time(
    customer: Customer, trust: ActivationTrust
) -> None:
    record = customer.signed(TENANT, AGENT, VERSION, DEFINITION, approved_at=APPROVED)
    assert _check(trust, [record], [])
    after = customer.revocation(record, effective_from="2026-06-01T00:00:00+00:00")
    assert _check(trust, [record], [after])  # the work ran before: still authorised
    assert not _check(trust, [record], [after], ran_at=datetime(2026, 7, 1, tzinfo=UTC))
    total = customer.revocation(record, effective_from=APPROVED)  # withdrawn entirely
    assert not _check(trust, [record], [total])
    assert not _check(trust, [record], [after, total])  # the earliest effective time wins


def test_the_clock_skew_is_judged_towards_the_revocation(
    customer: Customer, trust: ActivationTrust
) -> None:
    record = customer.signed(TENANT, AGENT, VERSION, DEFINITION, approved_at=APPROVED)
    just_after = customer.revocation(record, effective_from="2026-03-01T00:04:00+00:00")
    well_after = customer.revocation(record, effective_from="2026-03-01T00:06:00+00:00")
    assert not _check(trust, [record], [just_after])  # within 5 minutes of the work
    assert _check(trust, [record], [well_after])


def test_a_revocation_withdraws_only_the_activation_it_names(
    customer: Customer, trust: ActivationTrust
) -> None:
    first = customer.signed(TENANT, AGENT, VERSION, DEFINITION, approved_at=APPROVED)
    second = customer.signed(
        TENANT, AGENT, VERSION, DEFINITION, approved_at="2026-02-01T00:00:00+00:00"
    )
    revoked_first = customer.revocation(first, effective_from=APPROVED)
    assert not _check(trust, [first], [revoked_first])
    assert _check(trust, [first, second], [revoked_first])  # a separate, new activation


def _tampered(signed: str) -> str:
    document = json.loads(signed)
    document["revocation"]["reason_code"] = "someone_else"
    return json.dumps(document)


@pytest.mark.parametrize(
    "variant, expected",
    [
        ("forged_signature", ["signature_untrusted_or_invalid"]),
        ("revoked_customer_key", ["signature_untrusted_or_invalid"]),
        ("other_tenant", ["identity_mismatch"]),
        ("other_environment", ["environment_mismatch"]),
        ("unparsable", ["revocation_unparsable"]),
        ("activation_signature_reused", ["signature_untrusted_or_invalid"]),
    ],
)
def test_a_revocation_the_authority_cannot_verify_is_ignored(
    customer: Customer, trust: ActivationTrust, variant: str, expected: list[str]
) -> None:
    record = customer.signed(TENANT, AGENT, VERSION, DEFINITION, approved_at=APPROVED)
    valid = customer.revocation(record, effective_from=APPROVED)
    if variant == "forged_signature":
        raw = _tampered(valid)
    elif variant == "revoked_customer_key":
        raw = customer.revocation(
            record,
            effective_from=APPROVED,
            key=customer.revoked_key,
            kid=customer.revoked_kid,
        )
    elif variant == "other_tenant":
        raw = customer.revocation(record, effective_from=APPROVED, tenant="tenant-other")
    elif variant == "other_environment":
        raw = customer.revocation(record, effective_from=APPROVED, environment="production")
    elif variant == "unparsable":
        raw = "{not json"
    else:  # the activation record's own signature attached to a revocation
        document = json.loads(valid)
        document["signature_b64"] = json.loads(record)["signature_b64"]
        raw = json.dumps(document)
    defects = revocation_defects(
        trust,
        raw,
        tenant=TENANT,
        agent=AGENT,
        version=VERSION,
        environment=RuntimeEnvironment.DEVELOPMENT,
    )
    assert defects == expected
    assert _check(trust, [record], [raw])  # ignored: it can never widen or narrow anything


def test_revocations_are_domain_separated_from_activation_records(customer: Customer) -> None:
    record = customer.signed(TENANT, AGENT, VERSION, DEFINITION)
    signed = SignedActivationRevocation.model_validate_json(customer.revocation(record))
    payload = canonical_revocation_payload(signed.revocation)
    assert payload.startswith(REVOCATION_DOMAIN)
    json.loads(payload[len(REVOCATION_DOMAIN) :])  # the rest is the canonical JSON


def test_without_trust_no_revocation_counts(customer: Customer) -> None:
    record = customer.signed(TENANT, AGENT, VERSION, DEFINITION)
    revocation = customer.revocation(record)
    assert (
        effective_revocations(
            None,
            [revocation],
            tenant=TENANT,
            agent=AGENT,
            version=VERSION,
            environment=RuntimeEnvironment.DEVELOPMENT,
        )
        == {}
    )


def test_duplicate_replayed_or_out_of_order_records_cannot_restore_a_revoked_activation(
    customer: Customer, trust: ActivationTrust
) -> None:
    """A revocation names the ACTIVATION (its canonical record digest), not a stored row: the
    same activation stored again, re-serialised, or arriving after its revocation stays
    revoked. Only a NEW activation (another digest) authorises again."""
    record = customer.signed(TENANT, AGENT, VERSION, DEFINITION, approved_at=APPROVED)
    revoked = customer.revocation(record, effective_from=APPROVED)
    reserialised = json.dumps(json.loads(record), indent=2, sort_keys=False)
    assert not _check(trust, [record, record], [revoked])  # duplicates
    assert not _check(trust, [record, reserialised], [revoked])  # replayed, other bytes
    assert not _check(trust, [reserialised], [revoked, revoked])  # duplicate revocations
    # out of order: the revocation is stored before (or without) its record; order is irrelevant
    assert not _check(trust, [record], [revoked]) and not _check(trust, [record], [revoked])
    renewed = customer.signed(
        TENANT, AGENT, VERSION, DEFINITION, approved_at="2026-02-15T00:00:00+00:00"
    )
    assert _check(trust, [record, renewed], [revoked])  # a deliberate new approval
