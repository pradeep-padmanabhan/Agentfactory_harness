"""R4-3: trusted signed activation enforced at the production start-up boundary (DT-26, core part).

Regression for the draft.4 review probe ``pin_only_load_without_activation_possible``.
"""

from datetime import timedelta
from typing import Any

import pytest

from panasa_runtime_core.config import (
    ActivationRecord,
    ActivationVerificationError,
    DefinitionPin,
    InMemoryDefinitionSource,
    RuntimeConfig,
    SignedActivationRecord,
    load_pinned_definition,
    load_runtime_definition,
    require_verified_activation,
)
from panasa_runtime_core.contracts import AuditEvent, AuditEventType
from panasa_runtime_core.contracts.auth import AgentIdentity
from panasa_runtime_core.registry import RuntimeEnvironment
from tests.contract.activation_fakes import TEST_KEY_ID, TestSignatureVerifier, sign
from tests.factories import NOW
from tests.unit.config.conftest import make_artifact

PROD, DEV = RuntimeEnvironment.PRODUCTION, RuntimeEnvironment.DEVELOPMENT
ARTIFACT = make_artifact(version=2)
PIN = DefinitionPin(
    tenant_id=ARTIFACT.tenant_id,
    agent_id=ARTIFACT.agent_id,
    version=ARTIFACT.version,
    definition_hash=ARTIFACT.definition_hash,
)


class RecordingAudit:
    def __init__(self, *, fail: bool = False) -> None:
        self.events: list[AuditEvent] = []
        self.fail = fail

    async def write(self, event: AuditEvent) -> None:
        if self.fail:
            raise OSError("audit store unavailable")
        self.events.append(event)


class RecordSource:
    def __init__(self, signed: SignedActivationRecord | None) -> None:
        self.signed = signed

    async def load(self, identity: AgentIdentity, version: int) -> SignedActivationRecord:
        if self.signed is None:
            raise LookupError("no activation record")
        return self.signed


def _record(environment: RuntimeEnvironment = PROD, **overrides: Any) -> ActivationRecord:
    data: dict[str, Any] = {
        "tenant_id": PIN.tenant_id,
        "agent_id": PIN.agent_id,
        "version": PIN.version,
        "definition_hash": PIN.definition_hash,
        "environment": environment,
        "approved_by_ref": "customer-approval-1",
        "approved_at": NOW - timedelta(hours=1),
        "key_id": TEST_KEY_ID,
    }
    data.update(overrides)
    return ActivationRecord.model_validate(data)


def _source() -> InMemoryDefinitionSource:
    source = InMemoryDefinitionSource()
    source.put(ARTIFACT)
    return source


async def _start(environment: RuntimeEnvironment = PROD, **kw: Any) -> Any:
    audit = kw.pop("audit", RecordingAudit())
    result = await load_runtime_definition(
        RuntimeConfig(pin=PIN, environment=environment),
        source=_source(),
        activation_source=kw.pop("activation_source", RecordSource(sign(_record(environment)))),
        verifier=kw.pop("verifier", TestSignatureVerifier(production_grade=True)),
        audit=audit,
        now=NOW,
        **kw,
    )
    return result, audit


async def test_production_signed_start_succeeds() -> None:
    verified, audit = await _start()
    assert verified.activation is not None
    assert verified.definition.version == PIN.version
    assert audit.events == []
    require_verified_activation(verified, PROD)  # passes without raising


@pytest.mark.parametrize(
    ("kwargs", "reason"),
    [
        ({"verifier": None}, "verifier_missing"),
        ({"activation_source": None}, "activation_record_source_missing"),
        ({"activation_source": RecordSource(None)}, "activation_record_missing"),
        ({"verifier": TestSignatureVerifier()}, "verifier_not_production_grade"),
        (
            {"activation_source": RecordSource(sign(_record(), secret=b"\x05" * 32))},
            "invalid_signature",
        ),
        (
            {"activation_source": RecordSource(sign(_record(DEV)))},
            "environment_mismatch",
        ),
    ],
)
async def test_production_refusals_are_audited(kwargs: dict[str, Any], reason: str) -> None:
    audit = RecordingAudit()
    with pytest.raises(ActivationVerificationError) as info:
        await _start(audit=audit, **kwargs)
    assert reason in info.value.reasons
    (event,) = audit.events
    assert event.event_type is AuditEventType.ACTIVATION_REFUSED
    assert reason in str(event.attributes["reason_codes"])
    assert "customer-approval-1" not in event.model_dump_json()


async def test_production_never_allows_pin_only_even_if_requested() -> None:
    with pytest.raises(ActivationVerificationError):
        await _start(verifier=None, activation_source=None, allow_pin_only_outside_production=True)


async def test_audit_failure_never_turns_refusal_into_success() -> None:
    with pytest.raises(ActivationVerificationError):
        await _start(verifier=None, audit=RecordingAudit(fail=True))


async def test_review_probe_pin_only_definition_rejected_by_guard() -> None:
    verified = await load_pinned_definition(_source(), PIN)
    assert verified.activation is None
    with pytest.raises(ActivationVerificationError) as info:
        require_verified_activation(verified, PROD)
    assert info.value.reasons == ("activation_required",)
    require_verified_activation(verified, DEV)  # allowed outside production


async def test_development_pin_only_requires_explicit_opt_in() -> None:
    with pytest.raises(ActivationVerificationError):
        await _start(DEV, verifier=None, activation_source=None)
    verified, _ = await _start(
        DEV, verifier=None, activation_source=None, allow_pin_only_outside_production=True
    )
    assert verified.activation is None


async def test_development_signed_path_still_verified() -> None:
    verified, _ = await _start(DEV, verifier=TestSignatureVerifier())
    assert verified.activation is not None
