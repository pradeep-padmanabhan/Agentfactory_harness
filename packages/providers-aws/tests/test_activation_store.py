"""DynamoDB activation status / record source / writer on emulated AWS (moto).

Consistency and IAM are only *emulated* here; the same suite runs against a dedicated AWS
test account with ``PANASA_AWS_LIVE_TESTS=1`` (see ``test_live_account.py``)."""

import asyncio
from datetime import timedelta
from typing import Any

import pytest
from panasa_runtime_core.config import (
    ActivationState,
    ActivationVerificationError,
    DefinitionPin,
    KnownActivationStatus,
    RuntimeConfig,
    UnknownActivationStatus,
    activation_digest,
    check_activation_status,
    verify_activation,
)
from panasa_runtime_core.contracts import utc_now
from panasa_runtime_core.contracts.auth import AgentIdentity
from panasa_runtime_core.registry import RuntimeEnvironment
from panasa_runtime_core.testing import kits

from panasa_providers_aws.activation_store import (
    ActivationIntegrityError,
    ActivationStoreUnavailableError,
    ActivationWriteConflictError,
    DynamoDbActivationStatus,
    activation_sort_key,
    partition_key,
    version_sort_key,
)
from tests.conftest import ARTIFACT, KEY_1, KEY_2, TABLE, ActivationWorld, make_artifact, record_for

IDENTITY = AgentIdentity(tenant_id=ARTIFACT.tenant_id, agent_id=ARTIFACT.agent_id)
PK = partition_key(ARTIFACT.tenant_id, ARTIFACT.agent_id)


async def _verified(world: ActivationWorld, signed: Any) -> Any:
    pin = DefinitionPin(
        tenant_id=ARTIFACT.tenant_id,
        agent_id=ARTIFACT.agent_id,
        version=ARTIFACT.version,
        definition_hash=ARTIFACT.definition_hash,
    )
    return await verify_activation(
        signed,
        world.verifier(),
        RuntimeConfig(pin=pin, environment=RuntimeEnvironment.PRODUCTION),
        utc_now(),
    )


def _raw(world: ActivationWorld, sk: str) -> dict[str, Any]:
    return world.dynamodb.get_item(TableName=TABLE, Key={"PK": {"S": PK}, "SK": {"S": sk}})["Item"]


def _put_raw(world: ActivationWorld, item: dict[str, Any]) -> None:
    world.dynamodb.put_item(TableName=TABLE, Item=item)


# --- lifecycle ---------------------------------------------------------------------------


async def test_signed_activation_reads_active_for_the_exact_activation(
    world: ActivationWorld,
) -> None:
    signed, write = await world.activate()
    assert write.activation_id == activation_digest(signed.record) and write.generation == 1
    reader = world.reader()
    status = await reader.status(IDENTITY, ARTIFACT.version)
    assert isinstance(status, KnownActivationStatus) and status.state is ActivationState.ACTIVE
    assert status.activation_digest == write.activation_id
    assert await reader.load(IDENTITY, ARTIFACT.version) == signed
    verified = await _verified(world, signed)
    assert (
        await check_activation_status(reader, verified, utc_now())
    ).state is ActivationState.ACTIVE


async def test_item_layout_uses_the_approved_composite_key(world: ActivationWorld) -> None:
    _, write = await world.activate()
    assert f"TENANT#{ARTIFACT.tenant_id}#AGENT#{ARTIFACT.agent_id}" == PK
    item = _raw(world, f"ACTIVATION#{write.activation_id}")
    assert item["state"]["S"] == "ACTIVE" and item["activation_hash"]["S"] == write.activation_id
    pointer = _raw(world, version_sort_key(ARTIFACT.version))
    assert pointer["current_activation_id"]["S"] == write.activation_id
    assert _raw(world, "GENERATION")["generation"]["N"] == "1"


async def test_revocation_is_irreversible_and_refused_everywhere(world: ActivationWorld) -> None:
    signed, write = await world.activate()
    verified = await _verified(world, signed)
    reader = world.reader()
    revoked = await world.writer().revoke(
        IDENTITY, write.activation_id, reason_code="customer_revoked"
    )
    assert revoked.generation == 2
    status = await reader.status(IDENTITY, ARTIFACT.version)
    assert isinstance(status, KnownActivationStatus) and status.state is ActivationState.REVOKED
    with pytest.raises(ActivationVerificationError) as info:
        await check_activation_status(reader, verified, utc_now())
    assert info.value.reasons == ("activation_revoked",)
    with pytest.raises(LookupError):
        await reader.load(IDENTITY, ARTIFACT.version)  # start-up refused
    with pytest.raises(ActivationWriteConflictError):
        await world.writer().activate(signed)  # the same activation can never return
    with pytest.raises(ActivationWriteConflictError):
        await world.writer().revoke(IDENTITY, write.activation_id, reason_code="again")


async def test_new_approval_supersedes_and_the_old_activation_is_refused(
    world: ActivationWorld,
) -> None:
    old_signed, old = await world.activate()
    old_verified = await _verified(world, old_signed)
    new_signed, new = await world.activate(record_for(approved_by_ref="customer-approval-2"))
    assert new.superseded_activation_id == old.activation_id and new.generation == 2
    assert _raw(world, f"ACTIVATION#{old.activation_id}")["state"]["S"] == "REVOKED"
    with pytest.raises(ActivationVerificationError) as info:
        await check_activation_status(world.reader(), old_verified, utc_now())
    assert "activation_status_mismatch" in info.value.reasons  # not the exact activation
    assert await world.reader().load(IDENTITY, ARTIFACT.version) == new_signed


async def test_unknown_version_is_typed_unknown(world: ActivationWorld) -> None:
    status = await world.reader().status(IDENTITY, 42)
    assert isinstance(status, UnknownActivationStatus)
    await kits.check_activation_status_unknown_is_typed(world.reader(), IDENTITY, 42)


async def test_core_revocation_kit_passes_on_the_real_adapter(world: ActivationWorld) -> None:
    _, write = await world.activate()

    async def revoke() -> None:
        await world.writer().revoke(IDENTITY, write.activation_id, reason_code="kit")

    await kits.check_activation_status_reflects_revocation(
        world.reader(), IDENTITY, ARTIFACT.version, revoke
    )


async def test_expired_activation_refuses_even_while_active(world: ActivationWorld) -> None:
    signed, _ = await world.activate(record_for(not_after=utc_now() + timedelta(minutes=1)))
    verified = await _verified(world, signed)
    with pytest.raises(ActivationVerificationError) as info:
        await check_activation_status(world.reader(), verified, utc_now() + timedelta(minutes=2))
    assert "expired" in info.value.reasons


# --- isolation ---------------------------------------------------------------------------


async def test_cross_tenant_and_cross_agent_reads_see_nothing(world: ActivationWorld) -> None:
    await world.activate()
    reader = world.reader()
    for identity in (
        AgentIdentity(tenant_id="tenant-b", agent_id=ARTIFACT.agent_id),
        AgentIdentity(tenant_id=ARTIFACT.tenant_id, agent_id="agent-b"),
    ):
        assert isinstance(await reader.status(identity, ARTIFACT.version), UnknownActivationStatus)


async def test_an_item_copied_into_another_partition_is_rejected(world: ActivationWorld) -> None:
    _, write = await world.activate()
    other_pk = partition_key("tenant-b", ARTIFACT.agent_id)
    for sk in (f"ACTIVATION#{write.activation_id}", version_sort_key(ARTIFACT.version)):
        item = _raw(world, sk)
        item["PK"] = {"S": other_pk}
        _put_raw(world, item)
    with pytest.raises(ActivationIntegrityError, match="identity_mismatch"):
        await world.reader().status(
            AgentIdentity(tenant_id="tenant-b", agent_id=ARTIFACT.agent_id), ARTIFACT.version
        )


def test_identifiers_cannot_forge_partition_keys() -> None:
    with pytest.raises(ValueError):
        partition_key("tenant-a#AGENT#x", "agent-a")


# --- concurrency -------------------------------------------------------------------------


class GatedWriter:
    """Holds every transaction until all writers have read the current generation, so the
    race is deterministic: exactly one conditional transaction may win."""

    def __init__(self, world: ActivationWorld, parties: int) -> None:
        self.world = world
        self.parties = parties
        self.arrived = 0
        self.release = asyncio.Event()
        # moto is not transaction-isolated across threads: a failed TransactWriteItems
        # restores a deep copy of the whole table taken before it started, which can undo
        # a concurrently committed winner (an emulator artifact; real DynamoDB transactions
        # are serializable). The race under test — every writer reads the same generation
        # before any commits — is unchanged; only the emulated commit step is serialized.
        self.commit = asyncio.Lock()

    def make(self) -> Any:
        writer = self.world.writer()
        original = writer._transact

        async def gated(items: list[dict[str, Any]]) -> None:
            self.arrived += 1
            if self.arrived == self.parties:
                self.release.set()
            await self.release.wait()
            async with self.commit:
                await original(items)

        writer._transact = gated  # type: ignore[method-assign]
        return writer


async def test_concurrent_activations_of_a_version_have_exactly_one_winner(
    world: ActivationWorld,
) -> None:
    gate = GatedWriter(world, 3)
    signer = world.signer()
    signed = [await signer.sign(record_for(approved_by_ref=f"approval-{i}")) for i in range(3)]
    results = await asyncio.gather(
        *(gate.make().activate(s) for s in signed), return_exceptions=True
    )
    winners = [r for r in results if not isinstance(r, BaseException)]
    assert len(winners) == 1
    assert all(isinstance(r, ActivationWriteConflictError) for r in results if r not in winners)
    status = await world.reader().status(IDENTITY, ARTIFACT.version)
    assert isinstance(status, KnownActivationStatus)
    assert status.activation_digest == winners[0].activation_id
    assert _raw(world, "GENERATION")["generation"]["N"] == "1"


async def test_concurrent_revocations_have_exactly_one_winner(world: ActivationWorld) -> None:
    _, write = await world.activate()
    gate = GatedWriter(world, 2)
    results = await asyncio.gather(
        *(gate.make().revoke(IDENTITY, write.activation_id, reason_code=f"r{i}") for i in range(2)),
        return_exceptions=True,
    )
    assert sum(not isinstance(r, BaseException) for r in results) == 1
    assert _raw(world, "GENERATION")["generation"]["N"] == "2"


async def test_concurrent_activation_and_revocation_never_leave_a_revoked_record_active(
    world: ActivationWorld,
) -> None:
    _, first = await world.activate()
    gate = GatedWriter(world, 2)
    signed = await world.signer().sign(record_for(approved_by_ref="approval-2"))
    results = await asyncio.gather(
        gate.make().activate(signed),
        gate.make().revoke(IDENTITY, first.activation_id, reason_code="customer"),
        return_exceptions=True,
    )
    assert sum(not isinstance(r, BaseException) for r in results) == 1
    # Whichever transaction won, the first activation is revoked (revoked or superseded)
    # and the reader sees one consistent, non-ACTIVE view of it.
    assert _raw(world, f"ACTIVATION#{first.activation_id}")["state"]["S"] == "REVOKED"
    await world.reader().status(IDENTITY, ARTIFACT.version)  # consistent either way


async def test_revocation_is_visible_on_every_replica_immediately(world: ActivationWorld) -> None:
    signed, write = await world.activate()
    verified = await _verified(world, signed)
    replicas = [world.reader() for _ in range(3)]
    for replica in replicas:
        await check_activation_status(replica, verified, utc_now())
    await world.writer().revoke(IDENTITY, write.activation_id, reason_code="customer_revoked")
    for replica in replicas:
        with pytest.raises(ActivationVerificationError):
            await check_activation_status(replica, verified, utc_now())


# --- missing, mismatched and tampered data ------------------------------------------------


async def test_dangling_pointer_fails_closed(world: ActivationWorld) -> None:
    _, write = await world.activate()
    world.dynamodb.delete_item(
        TableName=TABLE,
        Key={"PK": {"S": PK}, "SK": {"S": activation_sort_key(write.activation_id)}},
    )
    with pytest.raises(ActivationIntegrityError, match="dangling"):
        await world.reader().status(IDENTITY, ARTIFACT.version)


@pytest.mark.parametrize(
    ("attribute", "value", "reason"),
    [
        ("definition_hash", {"S": "sha256:" + "0" * 64}, "definition_hash_mismatch"),
        ("environment", {"S": "development"}, "environment_mismatch"),
        ("activation_hash", {"S": "0" * 64}, "activation_hash_mismatch"),
        ("version", {"N": "7"}, "version_mismatch"),
        ("tenant_id", {"S": "tenant-b"}, "identity_mismatch"),
        ("generation_activated", {"N": "5"}, "pointer_generation_mismatch"),
        ("state", {"S": "SUSPENDED"}, "invalid_state"),
    ],
)
async def test_tampered_fields_are_rejected(
    world: ActivationWorld, attribute: str, value: dict[str, str], reason: str
) -> None:
    _, write = await world.activate()
    item = _raw(world, f"ACTIVATION#{write.activation_id}")
    item[attribute] = value
    _put_raw(world, item)
    with pytest.raises(ActivationIntegrityError, match=reason):
        await world.reader().status(IDENTITY, ARTIFACT.version)


async def test_tampered_record_payload_is_rejected(world: ActivationWorld) -> None:
    signed, write = await world.activate()
    tampered = signed.model_copy(
        update={"record": signed.record.model_copy(update={"approved_by_ref": "forged"})}
    )
    item = _raw(world, f"ACTIVATION#{write.activation_id}")
    item["signed_record"] = {"S": tampered.model_dump_json()}
    _put_raw(world, item)
    with pytest.raises(ActivationIntegrityError, match="activation_hash_mismatch"):
        await world.reader().status(IDENTITY, ARTIFACT.version)


async def test_a_revoked_item_flipped_back_to_active_is_rejected(world: ActivationWorld) -> None:
    _, write = await world.activate()
    reader = world.reader()
    await world.writer().revoke(IDENTITY, write.activation_id, reason_code="customer")
    await reader.status(IDENTITY, ARTIFACT.version)  # this replica has seen REVOKED
    item = _raw(world, f"ACTIVATION#{write.activation_id}")
    item["state"] = {"S": "ACTIVE"}  # direct tampering, bypassing the writer
    _put_raw(world, item)
    with pytest.raises(ActivationIntegrityError, match="revocation_reverted"):
        await reader.status(IDENTITY, ARTIFACT.version)
    item.pop("generation_revoked")
    _put_raw(world, item)
    with pytest.raises(ActivationIntegrityError, match=r"generation_regressed|revocation_reverted"):
        await reader.status(IDENTITY, ARTIFACT.version)


async def test_stale_generation_is_rejected(world: ActivationWorld) -> None:
    await world.activate()
    reader = world.reader()
    _, second = await world.activate(record_for(approved_by_ref="approval-2"))
    await reader.status(IDENTITY, ARTIFACT.version)  # observes generation 2
    first_id = next(
        i["SK"]["S"].removeprefix("ACTIVATION#")
        for i in world.dynamodb.scan(TableName=TABLE)["Items"]
        if i["SK"]["S"].startswith("ACTIVATION#")
        and i["SK"]["S"] != f"ACTIVATION#{second.activation_id}"
    )
    pointer = _raw(world, version_sort_key(ARTIFACT.version))
    pointer["current_activation_id"] = {"S": first_id}
    pointer["generation"] = {"N": "1"}
    item = _raw(world, f"ACTIVATION#{first_id}")
    item["state"] = {"S": "ACTIVE"}
    item.pop("generation_revoked", None)
    _put_raw(world, pointer)
    _put_raw(world, item)  # an older snapshot (e.g. a stale replica or restore)
    with pytest.raises(ActivationIntegrityError, match="generation_regressed"):
        await reader.status(IDENTITY, ARTIFACT.version)


# --- throttling and outages --------------------------------------------------------------


class FailingClient:
    def __init__(self, error: BaseException) -> None:
        self.error = error

    def get_item(self, **kwargs: Any) -> Any:
        raise self.error


class _ClientError(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.response = {"Error": {"Code": code}}


@pytest.mark.parametrize(
    ("error", "reason"),
    [
        (_ClientError("ProvisionedThroughputExceededException"), "throttled"),
        (_ClientError("ThrottlingException"), "throttled"),
        (_ClientError("RequestLimitExceeded"), "throttled"),
        (_ClientError("AccessDeniedException"), "AccessDeniedException"),
        (ConnectionError("endpoint unreachable"), "unreachable"),
        (TimeoutError("read timeout"), "unreachable"),
    ],
)
async def test_throttling_and_outages_fail_closed(
    world: ActivationWorld, error: BaseException, reason: str
) -> None:
    signed, _ = await world.activate()
    verified = await _verified(world, signed)
    reader = DynamoDbActivationStatus(FailingClient(error), TABLE, world.verifier())
    with pytest.raises(ActivationStoreUnavailableError) as info:
        await reader.status(IDENTITY, ARTIFACT.version)
    assert info.value.reason == reason
    with pytest.raises(ActivationVerificationError) as refused:
        await check_activation_status(reader, verified, utc_now())
    assert refused.value.reasons == ("activation_status_unavailable",)
    with pytest.raises(OSError):  # start-up maps it to a refused activation
        await reader.load(IDENTITY, ARTIFACT.version)


async def test_missing_table_is_an_outage(world: ActivationWorld) -> None:
    reader = DynamoDbActivationStatus(world.dynamodb, "no-such-table", world.verifier())
    with pytest.raises(ActivationStoreUnavailableError):
        await reader.status(IDENTITY, ARTIFACT.version)


# --- keys --------------------------------------------------------------------------------


async def test_rotation_overlap_both_keys_verify(world: ActivationWorld) -> None:
    other = make_artifact(version=2)
    _, first = await world.activate(record_for(key_id=KEY_1))
    _, second = await world.activate(record_for(other, key_id=KEY_2))
    reader = world.reader()
    assert (await reader.status(IDENTITY, ARTIFACT.version)).state is ActivationState.ACTIVE  # type: ignore[union-attr]
    assert (await reader.status(IDENTITY, 2)).state is ActivationState.ACTIVE  # type: ignore[union-attr]
    assert first.activation_id != second.activation_id


async def test_a_compromised_key_is_rejected_for_stored_and_new_activations(
    world: ActivationWorld,
) -> None:
    await world.activate(record_for(key_id=KEY_1))
    world.revoked_key_ids.append(KEY_1)  # customer marks the key compromised
    with pytest.raises(ActivationIntegrityError, match="untrusted_key"):
        await world.reader().status(IDENTITY, ARTIFACT.version)
    signed = await world.signer().sign(record_for(key_id=KEY_1, approved_by_ref="approval-9"))
    with pytest.raises(ActivationIntegrityError, match="untrusted_key"):
        await world.writer().activate(signed)  # never stored


async def test_wrong_key_and_tampered_signatures_are_rejected(world: ActivationWorld) -> None:
    signer = world.signer()
    record = record_for(key_id=KEY_1)
    signer._keys[KEY_1] = world.kms_keys[KEY_2]  # signs with the wrong customer key
    wrong = await signer.sign(record)
    with pytest.raises(ActivationIntegrityError, match="invalid_signature"):
        await world.writer().activate(wrong)
    good, write = await world.activate(record_for(approved_by_ref="approval-3"))
    item = _raw(world, f"ACTIVATION#{write.activation_id}")
    item["signed_record"] = {
        "S": good.model_copy(update={"signature_b64": wrong.signature_b64}).model_dump_json()
    }
    _put_raw(world, item)
    with pytest.raises(ActivationIntegrityError, match="invalid_signature"):
        await world.reader().status(IDENTITY, ARTIFACT.version)


# --- audit -------------------------------------------------------------------------------


async def test_audit_events_carry_ids_and_codes_only(world: ActivationWorld) -> None:
    signed, write = await world.activate()
    await world.writer().revoke(IDENTITY, write.activation_id, reason_code="customer_revoked")
    types = [e.event_type.value for e in world.audit.events]
    assert types == [
        "agent.activation_signed",
        "agent.activation_recorded",
        "agent.activation_revoked",
    ]
    for event in world.audit.events:
        text = event.model_dump_json()
        assert signed.signature_b64 not in text
        assert "customer-approval-1" not in text  # approval reference stays in the store
        assert set(event.attributes) <= {
            "activation_id",
            "version",
            "generation",
            "key_id",
            "reason_code",
            "superseded_activation_id",
        }
