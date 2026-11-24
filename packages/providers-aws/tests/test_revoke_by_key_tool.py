"""D16F F7-D3 (AR-1124-5): the customer-side emergency revocation tool
(``deploy/local/trust/revoke_by_key.py``) on the emulated account (moto, or the AWS Emulator).

It revokes every ACTIVE activation signed with a compromised key, only for the approval-writer
identity, writes evidence, and after a restore revokes what the backup would re-activate."""

import importlib.util
import json
import sys
from pathlib import Path
from typing import Any

import pytest
from panasa_runtime_core.contracts.auth import AgentIdentity

from panasa_providers_aws import _sdk
from panasa_providers_aws.activation_store import DynamoDbActivationWriter
from tests.conftest import KEY_1, KEY_2, TABLE, ActivationWorld, make_artifact, record_for

WRITER_ROLE = "arn:aws:iam::111111111111:role/customer-approval-writer"
WRITER_SESSION = "arn:aws:sts::111111111111:assumed-role/customer-approval-writer/revoke-1"


def _tool() -> Any:
    path = Path(__file__).resolve().parents[3] / "deploy/local/trust/revoke_by_key.py"
    spec = importlib.util.spec_from_file_location("panasa_revoke_by_key", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


TOOL = _tool()


async def _three_activations(world: ActivationWorld) -> list[str]:
    """Two agents signed with KEY_1, one with KEY_2."""
    ids = []
    for agent, key in (("agent-a", KEY_1), ("agent-b", KEY_1), ("agent-c", KEY_2)):
        artifact = make_artifact(agent_id=agent)
        _, written = await world.activate(record_for(artifact, key_id=key))
        ids.append(written.activation_id)
    return ids


async def test_lists_then_revokes_every_activation_signed_with_the_key(
    world: ActivationWorld,
) -> None:
    ids = await _three_activations(world)
    tenant = make_artifact().tenant_id
    found = await TOOL.find_active_by_key(world.dynamodb, TABLE, tenant, KEY_1)
    assert [f.activation_id for f in found] == sorted(ids[:2], key=lambda i: ids.index(i))
    assert {f.agent_id for f in found} == {"agent-a", "agent-b"}

    audit = TOOL.EvidenceAudit()
    writer = DynamoDbActivationWriter(
        world.dynamodb, TABLE, world.verifier(), audit, principal_id="customer-revocation-tool"
    )
    dry = await TOOL.revoke_all(writer, tenant, found, reason_code="key_compromised", execute=False)
    assert [r["action"] for r in dry] == ["would_revoke", "would_revoke"] and not audit.events
    assert len(await TOOL.find_active_by_key(world.dynamodb, TABLE, tenant, KEY_1)) == 2

    done = await TOOL.revoke_all(writer, tenant, found, reason_code="key_compromised", execute=True)
    assert [r["result"] for r in done] == ["revoked", "revoked"]
    assert len(audit.events) == 2  # audit evidence for every write
    assert await TOOL.find_active_by_key(world.dynamodb, TABLE, tenant, KEY_1) == []
    # the other key's activation is untouched; the runtime now sees REVOKED for the others
    assert [
        f.agent_id for f in await TOOL.find_active_by_key(world.dynamodb, TABLE, tenant, KEY_2)
    ] == ["agent-c"]
    reader = world.reader()
    status = await reader.status(AgentIdentity(tenant_id=tenant, agent_id="agent-a"), 1)
    assert status.state.value == "revoked"


async def test_a_second_run_finds_nothing_and_revocation_is_irreversible(
    world: ActivationWorld,
) -> None:
    await _three_activations(world)
    tenant = make_artifact().tenant_id
    writer = world.writer()
    found = await TOOL.find_active_by_key(world.dynamodb, TABLE, tenant, KEY_1)
    await TOOL.revoke_all(writer, tenant, found, reason_code="key_compromised", execute=True)
    again = await TOOL.revoke_all(
        writer, tenant, found, reason_code="key_compromised", execute=True
    )
    assert all(r["result"] != "revoked" for r in again)  # already revoked: refused, never undone


async def test_a_restored_table_cannot_reactivate_revoked_records(
    world: ActivationWorld,
) -> None:
    """Simulates a point-in-time restore taken before the revocation: the restored table holds
    the records ACTIVE. The tool finds and revokes them there before any redirect."""
    ids = await _three_activations(world)
    tenant = make_artifact().tenant_id
    restored = "customer-activations-restored"
    from tests.conftest import create_activation_table

    create_activation_table(world.dynamodb, restored)
    for item in world.dynamodb.scan(TableName=TABLE, ConsistentRead=True)["Items"]:
        world.dynamodb.put_item(TableName=restored, Item=item)  # the backup (all ACTIVE)
    found = await TOOL.find_active_by_key(world.dynamodb, TABLE, tenant, KEY_1)
    await TOOL.revoke_all(
        world.writer(), tenant, found, reason_code="key_compromised", execute=True
    )

    back = await TOOL.restored_reactivations(
        world.dynamodb, TABLE, world.dynamodb, restored, tenant
    )
    assert {f.activation_id for f in back} == set(ids[:2])
    restored_writer = DynamoDbActivationWriter(
        world.dynamodb, restored, world.verifier(), TOOL.EvidenceAudit(), principal_id="tool"
    )
    done = await TOOL.revoke_all(
        restored_writer, tenant, back, reason_code="restore_reconciled", execute=True
    )
    assert [r["result"] for r in done] == ["revoked", "revoked"]
    assert (
        await TOOL.restored_reactivations(world.dynamodb, TABLE, world.dynamodb, restored, tenant)
        == []
    )


@pytest.mark.parametrize(
    ("caller", "ok"),
    [
        (WRITER_SESSION, True),
        ("arn:aws:sts::111111111111:assumed-role/panasa-factory/x", False),
        ("arn:aws:sts::222222222222:assumed-role/customer-approval-writer/x", False),
        ("arn:aws:iam::111111111111:user/customer-approval-writer", False),
        ("arn:aws:sts::111111111111:assumed-role/customer-approval-writer-2/x", False),
    ],
)
def test_only_the_approval_writer_identity_may_run_it(caller: str, ok: bool) -> None:
    if ok:
        TOOL.check_identity(caller, WRITER_ROLE)
        return
    with pytest.raises(TOOL.ToolRefusedError, match="caller_not_the_approval_writer"):
        TOOL.check_identity(caller, WRITER_ROLE)


@pytest.mark.parametrize(
    "name", ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_PROFILE"]
)
def test_ambient_credentials_are_refused(name: str) -> None:
    with pytest.raises(TOOL.ToolRefusedError, match="ambient_credentials_present"):
        TOOL.check_environment({name: "x"})


async def test_an_invalid_reason_code_writes_nothing(world: ActivationWorld) -> None:
    await _three_activations(world)
    tenant = make_artifact().tenant_id
    found = await TOOL.find_active_by_key(world.dynamodb, TABLE, tenant, KEY_1)
    with pytest.raises(TOOL.ToolRefusedError, match="reason_code_invalid"):
        await TOOL.revoke_all(world.writer(), tenant, found, reason_code="Bad Code!", execute=True)
    assert len(await TOOL.find_active_by_key(world.dynamodb, TABLE, tenant, KEY_1)) == 2


def test_the_evidence_file_records_the_run(tmp_path: Path) -> None:
    path = TOOL.write_evidence(
        tmp_path,
        {"command": "by-key", "records": [{"result": "revoked"}], "caller_arn": WRITER_SESSION},
    )
    data = json.loads(path.read_text("utf-8"))
    assert data["caller_arn"] == WRITER_SESSION and data["records"][0]["result"] == "revoked"


def test_the_cli_refuses_before_any_aws_call_with_ambient_credentials(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "x")
    called: list[str] = []
    monkeypatch.setattr(_sdk, "f6_acceptance_client_for_profile", lambda *a: called.append("x"))
    code = TOOL.main(
        [
            "by-key", "--profile", "p", "--region", "eu-west-2", "--tenant", "t",
            "--anchors-file", "a.json", "--expected-writer-role", WRITER_ROLE,
            "--evidence-dir", "e", "--table", "x", "--key-id", "k",
        ]
    )  # fmt: skip
    assert code == 2 and called == []
    assert "ambient_credentials_present" in capsys.readouterr().err
