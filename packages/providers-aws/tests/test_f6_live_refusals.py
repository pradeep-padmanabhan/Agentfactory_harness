"""D16F F6 (F6-D3, AR-1124-1) and F7 W5: the real-AWS acceptance suite and its cleanup tool are
REFUSED unless every condition of ``f6_live_config`` holds. Runs in the local gate; never
contacts AWS (no credentials, no network)."""

import json
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from tests import f6_live_cleanup
from tests.f6_live_config import (
    ALLOWED_REGIONS,
    APPROVAL_NOTICE,
    AcceptanceRefusedError,
    check_object_scope,
    check_table_scope,
    is_production_name,
    key_prefix,
    load_live_config,
    new_run_id,
    role_identity_matches,
)
from tests.f6_live_evidence import (
    RunLedger,
    denial_evidence,
    manifest_name,
    plan_is_parseable,
    protected_destructive_changes,
    startup_refused_signed,
)

ACCOUNT = "111111111111"
VALID: dict[str, Any] = {
    "environment": "nonprod",
    "account_id": ACCOUNT,
    "region": "eu-west-2",
    "approval_ref": "CHG-0001",
    "bucket": "panasa-nonprod-artifacts-111111111111",
    "tenants": {"a": "acceptance-a", "b": "acceptance-b"},
    "tenant_kms_keys": {
        "a": "arn:aws:kms:eu-west-2:111111111111:key/a",
        "b": "arn:aws:kms:eu-west-2:111111111111:key/b",
    },
    "activation_table": "panasa-nonprod-activations",
    "runner_in_vpc": False,
    "profiles": {
        "publisher": "p",
        "runtime_a": "ra",
        "runtime_b": "rb",
        "approval_writer": "w",
        "outsider": "o",
    },
    "expected_roles": {
        "publisher": f"arn:aws:iam::{ACCOUNT}:role/acc-publisher",
        "runtime_a": f"arn:aws:iam::{ACCOUNT}:role/acc-runtime-a",
        "runtime_b": f"arn:aws:iam::{ACCOUNT}:role/acc-runtime-b",
        "approval_writer": f"arn:aws:iam::{ACCOUNT}:role/acc-approval-writer",
        "outsider": f"arn:aws:iam::{ACCOUNT}:role/acc-outsider",
    },
}
NOW = datetime(2026, 11, 24, 12, 0, tzinfo=UTC)
APPROVAL: dict[str, Any] = {
    "approval_ref": "CHG-0001",
    "account_id": ACCOUNT,
    "region": "eu-west-2",
    "approver": "change-board",
    "scope": "f6-acceptance",
    "expires_at": "2026-11-25T12:00:00Z",
}
SECRET = f"arn:aws:secretsmanager:eu-west-2:{ACCOUNT}:secret:panasa-nonprod-acc-a-anchors"


def _env(tmp: Path, config: Any = None, approval: Any = None, **extra: str) -> dict[str, str]:
    path = tmp / "f6.json"
    path.write_text(json.dumps(VALID if config is None else config), encoding="utf-8")
    approval_path = tmp / "approval.json"
    approval_path.write_text(
        json.dumps(APPROVAL if approval is None else approval), encoding="utf-8"
    )
    evidence = tmp / "evidence"
    evidence.mkdir(exist_ok=True)
    env = {
        "PANASA_LIVE_ACCEPTANCE": "f6",
        "PANASA_F6_LIVE_CONFIG": str(path),
        "PANASA_F6_APPROVAL_FILE": str(approval_path),
        "PANASA_F6_EVIDENCE_DIR": str(evidence),
    }
    env.update(extra)
    return env


def _reason(env: dict[str, str], now: datetime = NOW) -> str:
    with pytest.raises(AcceptanceRefusedError) as refused:
        load_live_config(env, now=now)
    return refused.value.reason


def test_a_complete_configuration_is_accepted(tmp_path: Path) -> None:
    config = load_live_config(_env(tmp_path), now=NOW)
    assert config.account_id == "111111111111" and config.profile("outsider") == "o"
    assert config.evidence_dir == tmp_path / "evidence"
    assert config.approval is not None and config.approval["approval_ref"] == "CHG-0001"
    assert config.revocation_poll_seconds == 60


def test_only_an_explicit_opt_in_enables_the_suite(tmp_path: Path) -> None:
    env = _env(tmp_path)
    for value in (None, "", "yes", "f5", "F6"):
        changed = dict(env)
        if value is None:
            del changed["PANASA_LIVE_ACCEPTANCE"]
        else:
            changed["PANASA_LIVE_ACCEPTANCE"] = value
        assert _reason(changed) == "not_enabled"


@pytest.mark.parametrize(
    "name", ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_PROFILE"]
)
def test_ambient_credentials_are_refused(tmp_path: Path, name: str) -> None:
    assert _reason(_env(tmp_path, **{name: "x"})) == "ambient_credentials_present"


def test_a_missing_unreadable_or_malformed_configuration_is_refused(tmp_path: Path) -> None:
    assert _reason({"PANASA_LIVE_ACCEPTANCE": "f6"}) == "config_missing"
    env = {"PANASA_LIVE_ACCEPTANCE": "f6", "PANASA_F6_LIVE_CONFIG": str(tmp_path / "none.json")}
    assert _reason(env) == "config_unreadable"
    bad = tmp_path / "bad.json"
    bad.write_text("{not json", encoding="utf-8")
    assert _reason({**env, "PANASA_F6_LIVE_CONFIG": str(bad)}) == "config_malformed"
    assert _reason(_env(tmp_path, config=["a list"])) == "config_malformed"


ROLES = VALID["expected_roles"]


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ({"environment": "production"}, "environment_not_nonproduction"),
        ({"environment": "prod"}, "environment_not_nonproduction"),
        ({"account_id": "12345"}, "account_id_invalid"),
        ({"approval_ref": ""}, "approval_ref_missing"),
        ({"profiles": {"publisher": "p"}}, "profiles_incomplete"),
        (
            {"profiles": {**VALID["profiles"], "outsider": "p"}},  # outsider = publisher
            "profiles_shared",
        ),
        ({"bucket": ""}, "missing:bucket"),
        ({"activation_table": ""}, "missing:activation_table"),
        # F7 W5: region allow-list (code, not configuration)
        ({"region": "us-east-1"}, "region_not_allowed"),
        ({"region": "eu-west-1"}, "region_not_allowed"),
        ({"region": ["eu-west-2"]}, "region_not_allowed"),
        # F7 W5: expected role identity
        ({"expected_roles": None}, "expected_roles_incomplete"),
        ({"expected_roles": {"publisher": ROLES["publisher"]}}, "expected_roles_incomplete"),
        (
            {"expected_roles": {**ROLES, "outsider": ROLES["publisher"]}},
            "expected_roles_shared",
        ),
        (
            {"expected_roles": {**ROLES, "outsider": "arn:aws:iam::222222222222:role/x"}},
            "expected_role_invalid",
        ),
        (
            {"expected_roles": {**ROLES, "outsider": f"arn:aws:iam::{ACCOUNT}:user/x"}},
            "expected_role_invalid",
        ),
        (
            {"expected_roles": {**ROLES, "outsider": f"arn:aws:iam::{ACCOUNT}:role/p/x"}},
            "expected_role_invalid",
        ),
        ({"expected_roles": {**ROLES, "outsider": 7}}, "expected_role_invalid"),
        # F7 W5: resource scope
        ({"bucket": "panasa-nonprod-artifacts-222222222222"}, "bucket_out_of_scope"),
        ({"bucket": "customer-artifacts-111111111111"}, "bucket_out_of_scope"),
        ({"bucket": "panasa-staging-artifacts-111111111111"}, "bucket_out_of_scope"),
        ({"bucket": "panasa-nonprod-prod-111111111111"}, "production_name_refused"),
        ({"bucket": "panasa-dev-production-111111111111"}, "production_name_refused"),
        ({"activation_table": "panasa-dev-activations"}, "activation_table_out_of_scope"),
        ({"activation_table": "panasa-nonprod-prod-act"}, "production_name_refused"),
        ({"tenants": {"a": "acceptance-a", "b": "tenant-b"}}, "tenant_out_of_scope"),
        ({"tenants": {"a": "acceptance-a", "b": "acceptance-prod"}}, "production_name_refused"),
        (
            {"expected_roles": {**ROLES, "outsider": f"arn:aws:iam::{ACCOUNT}:role/prod-x"}},
            "production_name_refused",
        ),
        # F7 W5: optional criteria configuration
        ({"revocation_secrets": {"a": "not-an-arn"}}, "revocation_secret_invalid"),
        ({"revocation_secrets": {"z": SECRET}}, "revocation_secret_invalid"),
        (
            {"revocation_secrets": {"a": SECRET.replace(ACCOUNT, "222222222222")}},
            "revocation_secret_invalid",
        ),
        (
            {"revocation_secrets": {"a": SECRET.replace("eu-west-2", "us-east-1")}},
            "revocation_secret_invalid",
        ),
        ({"revocation_secrets": {"a": SECRET + "-production"}}, "production_name_refused"),
        ({"revocation_poll_seconds": 29}, "revocation_poll_seconds_invalid"),
        ({"revocation_poll_seconds": 901}, "revocation_poll_seconds_invalid"),
        ({"revocation_poll_seconds": "60"}, "revocation_poll_seconds_invalid"),
        ({"revocation_poll_seconds": True}, "revocation_poll_seconds_invalid"),
        (
            {"revocation_check": {"phase": "baseline", "tenant": "a"}},  # no secret, no runtime
            "revocation_check_invalid",
        ),
        (
            {
                "revocation_secrets": {"a": SECRET},
                "tenant_runtime": {"chat_url": "https://x"},
                "revocation_check": {"phase": "later", "tenant": "a"},
            },
            "revocation_check_invalid",
        ),
        (
            {
                "revocation_secrets": {"a": SECRET},
                "revocation_check": {"phase": "revoked", "tenant": "a"},
            },  # no tenant_runtime to chat with
            "revocation_check_invalid",
        ),
        ({"ecs_override_probe": {"log_group": "/panasa/acc"}}, "ecs_override_probe_invalid"),
        (
            {"ecs_override_probe": {"log_group": "g", "log_stream_prefix": "p", "reader": "x"}},
            "ecs_override_probe_invalid",
        ),
        (
            {"ecs_override_probe": {"log_group": "/panasa/prod", "log_stream_prefix": "p"}},
            "production_name_refused",
        ),
        ({"terraform_plan_json": 3}, "terraform_plan_json_invalid"),
    ],
)
def test_unsafe_or_incomplete_configurations_are_refused(
    tmp_path: Path, change: dict[str, Any], reason: str
) -> None:
    assert _reason(_env(tmp_path, config={**VALID, **change})) == reason


def test_the_region_allow_list_is_a_code_constant() -> None:
    assert frozenset({"eu-west-2"}) == ALLOWED_REGIONS


def test_complete_optional_criteria_configuration_is_accepted(tmp_path: Path) -> None:
    config = {
        **VALID,
        "revocation_secrets": {"a": SECRET},
        "revocation_poll_seconds": 30,
        "tenant_runtime": {"chat_url": "https://x", "token_file": "t", "phase": "before"},
        "revocation_check": {"phase": "revoked", "tenant": "a"},
        "ecs_override_probe": {"log_group": "/panasa/nonprod/probe", "log_stream_prefix": "p"},
        "terraform_plan_json": "plan.json",
    }
    assert load_live_config(_env(tmp_path, config=config), now=NOW).revocation_poll_seconds == 30


def test_the_evidence_directory_is_required(tmp_path: Path) -> None:
    env = _env(tmp_path)
    assert _reason({**env, "PANASA_F6_EVIDENCE_DIR": ""}) == "evidence_dir_missing"
    del env["PANASA_F6_EVIDENCE_DIR"]
    assert _reason(env) == "evidence_dir_missing"
    assert _reason({**env, "PANASA_F6_EVIDENCE_DIR": str(tmp_path / "nope")}) == (
        "evidence_dir_missing"
    )


def test_the_approval_file_is_required_readable_and_well_formed(tmp_path: Path) -> None:
    env = _env(tmp_path)
    missing = dict(env)
    del missing["PANASA_F6_APPROVAL_FILE"]
    assert _reason(missing) == "approval_file_missing"
    assert _reason({**env, "PANASA_F6_APPROVAL_FILE": ""}) == "approval_file_missing"
    unreadable = {**env, "PANASA_F6_APPROVAL_FILE": str(tmp_path / "none.json")}
    assert _reason(unreadable) == "approval_file_unreadable"
    bad = tmp_path / "bad-approval.json"
    bad.write_text("{not json", encoding="utf-8")
    assert _reason({**env, "PANASA_F6_APPROVAL_FILE": str(bad)}) == "approval_file_malformed"


@pytest.mark.parametrize(
    ("change", "reason"),
    [
        ({"approver": ""}, "approval_file_malformed"),
        ({"expires_at": None}, "approval_file_malformed"),
        ({"expires_at": "tomorrow"}, "approval_file_malformed"),
        ({"expires_at": "2026-11-25T12:00:00"}, "approval_file_malformed"),  # no zone
        ({"expires_at": "2026-11-25T13:00:00+01:00"}, "approval_file_malformed"),  # not UTC
        ({"scope": "f6"}, "approval_file_scope_invalid"),
        ({"scope": "f6-acceptance-and-more"}, "approval_file_scope_invalid"),
        ({"approval_ref": "CHG-0002"}, "approval_file_mismatch"),
        ({"account_id": "222222222222"}, "approval_file_mismatch"),
        ({"region": "eu-west-1"}, "approval_file_mismatch"),
        ({"expires_at": "2026-11-24T12:00:00Z"}, "approval_file_expired"),  # == now
        ({"expires_at": "2026-11-01T00:00:00+00:00"}, "approval_file_expired"),
    ],
)
def test_the_approval_file_must_match_and_be_unexpired(
    tmp_path: Path, change: dict[str, Any], reason: str
) -> None:
    assert _reason(_env(tmp_path, approval={**APPROVAL, **change})) == reason


def test_the_approval_file_is_not_a_list(tmp_path: Path) -> None:
    assert _reason(_env(tmp_path, approval=["x"])) == "approval_file_malformed"


def test_approval_expiry_uses_the_injected_clock(tmp_path: Path) -> None:
    env = _env(tmp_path)
    load_live_config(env, now=NOW + timedelta(hours=23))
    assert _reason(env, now=NOW + timedelta(hours=24)) == "approval_file_expired"


def test_the_approval_notice_says_it_is_not_proof() -> None:
    assert "NOT proof of authorisation" in APPROVAL_NOTICE
    from tests import f6_live_config, test_f6_security_live

    for module in (f6_live_config, test_f6_security_live, f6_live_cleanup):
        assert module.__doc__ is not None and "NOT proof of authorisation" in module.__doc__


@pytest.mark.parametrize(
    ("sts_arn", "expected"),
    [
        (f"arn:aws:sts::{ACCOUNT}:assumed-role/acc-publisher/session-1", True),
        (f"arn:aws:sts::{ACCOUNT}:assumed-role/acc-publisher-2/session-1", False),
        (f"arn:aws:sts::{ACCOUNT}:assumed-role/acc-outsider/session-1", False),
        ("arn:aws:sts::222222222222:assumed-role/acc-publisher/session-1", False),
        (f"arn:aws:iam::{ACCOUNT}:user/acc-publisher", False),
        (f"arn:aws:iam::{ACCOUNT}:root", False),
        (f"arn:aws:sts::{ACCOUNT}:assumed-role/acc-publisher/", False),
        (f"arn:aws:sts::{ACCOUNT}:assumed-role/acc-publisher/a/b", False),
        (f"arn:aws:sts::{ACCOUNT}:federated-user/acc-publisher", False),
    ],
)
def test_role_identity_must_be_exactly_the_expected_assumed_role(
    sts_arn: str, expected: bool
) -> None:
    assert role_identity_matches(sts_arn, ROLES["publisher"], ACCOUNT) is expected


def test_role_identity_refuses_an_invalid_expected_role() -> None:
    arn = f"arn:aws:sts::{ACCOUNT}:assumed-role/x/s"
    assert not role_identity_matches(arn, f"arn:aws:iam::{ACCOUNT}:user/x", ACCOUNT)


@pytest.mark.parametrize(
    ("name", "production"),
    [("panasa-nonprod-x", False), ("panasa-dev-x", False), ("panasa-prod-x", True),
     ("nonprod-production", True), ("NONPROD", False), ("Prod", True), ("nonprodprod", True)],
)  # fmt: skip
def test_production_names_are_recognised(name: str, production: bool) -> None:
    assert is_production_name(name) is production


def test_mutating_object_calls_re_check_scope() -> None:
    run_id = new_run_id(NOW)
    good = f"{key_prefix('acceptance-a', run_id)}sep.json"
    check_object_scope(VALID, VALID["bucket"], "acceptance-a", good, run_id)
    cases = [
        ("panasa-nonprod-other-111111111111", "acceptance-a", good, run_id, "bucket_out_of_scope"),
        (VALID["bucket"], "tenant-x", good, run_id, "tenant_out_of_scope"),
        (VALID["bucket"], "acceptance-c", good, run_id, "tenant_out_of_scope"),
        (VALID["bucket"], "acceptance-b", good, run_id, "key_out_of_scope"),
        (VALID["bucket"], "acceptance-a", "tenants/acceptance-a/artifacts/x.json", run_id,
         "key_out_of_scope"),
        (VALID["bucket"], "acceptance-a", key_prefix("acceptance-a", run_id), run_id,
         "key_out_of_scope"),
        (VALID["bucket"], "acceptance-a", f"{key_prefix('acceptance-a', run_id)}../x", run_id,
         "key_out_of_scope"),
        (VALID["bucket"], "acceptance-a", good.replace(run_id, "1"), "1", "key_out_of_scope"),
    ]  # fmt: skip
    for bucket, tenant, key, run, reason in cases:
        with pytest.raises(AcceptanceRefusedError) as refused:
            check_object_scope(VALID, bucket, tenant, key, run)
        assert refused.value.reason == reason


def test_mutating_table_calls_re_check_scope() -> None:
    check_table_scope(VALID, VALID["activation_table"], "acceptance-a")
    for table, tenant, reason in [
        ("other-nonprod-table", "acceptance-a", "activation_table_out_of_scope"),
        (VALID["activation_table"], "tenant-a", "tenant_out_of_scope"),
        (VALID["activation_table"], "acceptance-z", "tenant_out_of_scope"),
    ]:
        with pytest.raises(AcceptanceRefusedError) as refused:
            check_table_scope(VALID, table, tenant)
        assert refused.value.reason == reason


def test_each_run_gets_a_fresh_run_id() -> None:
    first, second = new_run_id(NOW), new_run_id(NOW)
    assert first != second and first.startswith(str(int(NOW.timestamp())))


class _ClientError(Exception):
    def __init__(self, response: dict[str, Any]) -> None:
        super().__init__("denied")
        self.response = response


def test_denial_evidence_captures_the_audit_identifiers() -> None:
    exc = _ClientError(
        {
            "Error": {"Code": "AccessDenied", "Message": "secret-ish detail"},
            "ResponseMetadata": {
                "RequestId": "REQ1",
                "HostId": "HOST1",
                "HTTPStatusCode": 403,
                "HTTPHeaders": {"x-amz-id-2": "HOST1"},
            },
        }
    )
    entry = denial_evidence(
        exc, service="s3", api="GetObject", principal_arn="arn:x", denied=True, now=NOW
    )
    assert entry == {
        "service": "s3", "api": "GetObject", "principal_arn": "arn:x", "denied": True,
        "outcome": "denied", "error_code": "AccessDenied", "http_status": 403,
        "request_id": "REQ1", "timestamp": NOW.isoformat(), "x_amz_id_2": "HOST1",
    }  # fmt: skip
    assert "secret-ish detail" not in json.dumps(entry)


def test_denial_evidence_for_other_services_success_and_transport_errors() -> None:
    exc = _ClientError(
        {
            "Error": {"Code": "AccessDeniedException"},
            "ResponseMetadata": {"HTTPStatusCode": 400,
                                 "HTTPHeaders": {"x-amzn-requestid": "R2"}},
        }
    )  # fmt: skip
    kms = denial_evidence(exc, service="kms", api="Decrypt", principal_arn="a", denied=True)
    assert kms["request_id"] == "R2" and "x_amz_id_2" not in kms
    ok = denial_evidence(None, service="s3", api="PutObject", principal_arn="a", denied=False)
    assert ok["outcome"] == "succeeded" and ok["error_code"] is None
    transport = denial_evidence(
        TimeoutError("host 10.0.0.1"), service="s3", api="GetObject", principal_arn="a",
        denied=False,
    )  # fmt: skip
    assert transport["outcome"] == "other_error" and transport["error_type"] == "TimeoutError"
    assert "10.0.0.1" not in json.dumps(transport)


def test_the_ledger_writes_evidence_and_a_complete_manifest(tmp_path: Path) -> None:
    run_id = new_run_id(NOW)
    ledger = RunLedger(tmp_path, run_id, {"account_id": ACCOUNT})
    ledger.record_evidence({"service": "s3", "denied": True})
    ledger.record_created("object", bucket="b", key="k", version_id="v",
                          retain_until="2026-11-25T12:00:00+00:00")  # fmt: skip
    ledger.mark_object("k", "v", deleted_by_break_glass=True)
    evidence = json.loads((tmp_path / "f6_live_evidence.json").read_text(encoding="utf-8"))
    manifest = json.loads((tmp_path / manifest_name(run_id)).read_text(encoding="utf-8"))
    assert evidence["denials"] == [{"service": "s3", "denied": True}]
    assert manifest["run_id"] == run_id and manifest["account_id"] == ACCOUNT
    assert manifest["created"][0]["deleted_by_break_glass"] is True
    with pytest.raises(ValueError, match="unknown manifest kind"):
        ledger.record_created("bucket_policy")


def test_criterion_10_requires_the_signed_activation_refusal_in_the_log() -> None:
    assert startup_refused_signed(
        ['{"event": "startup_refused", "reasons": ["tenant_host_signed_activation_required"]}']
    )
    assert startup_refused_signed(["refused: tenant_host_signed_activation_required:image_profile"])
    assert not startup_refused_signed([])
    assert not startup_refused_signed(["serving on :8080", "tenant_host_root_missing"])
    assert not startup_refused_signed(["x_tenant_host_signed_activation_required"])


def _change(kind: str, address: str, actions: list[str]) -> dict[str, Any]:
    return {"type": kind, "address": address, "change": {"actions": actions}}


def test_criterion_11_refuses_destroying_activation_anchors_revocations_or_table() -> None:
    anchors = "aws_secretsmanager_secret.tenant_activation_anchors"
    table = "aws_dynamodb_table.activations"
    safe = {
        "resource_changes": [
            _change("aws_secretsmanager_secret", anchors, ["no-op"]),
            _change("aws_dynamodb_table", table, ["update"]),
            _change("aws_secretsmanager_secret", "aws_secretsmanager_secret.login", ["delete"]),
            _change("aws_ecs_service", "aws_ecs_service.tenant", ["delete", "create"]),
        ]
    }
    assert protected_destructive_changes(safe) == []
    unsafe = {
        "resource_changes": [
            _change("aws_secretsmanager_secret", anchors, ["delete", "create"]),
            _change("aws_dynamodb_table", table, ["delete"]),
            _change(
                "aws_secretsmanager_secret",
                "module.t.aws_secretsmanager_secret.revocations",
                ["create", "delete"],
            ),
        ]
    }
    assert protected_destructive_changes(unsafe) == [
        anchors,
        table,
        "module.t.aws_secretsmanager_secret.revocations",
    ]
    assert plan_is_parseable({"resource_changes": []}) and plan_is_parseable({})
    assert not plan_is_parseable([]) and not plan_is_parseable({"resource_changes": {}})


# ── Cleanup tool (pure planning + its gate; never calls AWS) ──────────────────────────────


def _manifest(run_id: str, **entries: Any) -> dict[str, Any]:
    key = f"{key_prefix('acceptance-a', run_id)}sep.json"
    created = [
        {"kind": "object", "bucket": VALID["bucket"], "key": key, "version_id": "v1",
         "retain_until": "2026-11-25T12:00:00+00:00"},
        {"kind": "activation_record", "table": VALID["activation_table"], "pk": "x"},
        {"kind": "secret_version", "secret_arn": SECRET, "version_id": "s1"},
    ]  # fmt: skip
    return {"account_id": ACCOUNT, "region": "eu-west-2", "bucket": VALID["bucket"],
            "run_id": run_id, "created": created, **entries}  # fmt: skip


def test_cleanup_waits_for_retention_and_never_deletes_activation_records() -> None:
    run_id = new_run_id(NOW)
    plan = f6_live_cleanup.plan_cleanup(_manifest(run_id), VALID, NOW)
    assert [step["action"] for step in plan] == ["wait_for_retention", "retain", "retain"]
    later = f6_live_cleanup.plan_cleanup(_manifest(run_id), VALID, NOW + timedelta(days=1))
    assert [step["action"] for step in later] == ["delete", "retain", "retain"]
    early = f6_live_cleanup.plan_cleanup(_manifest(run_id), VALID, NOW, break_glass=True)
    assert early[0]["action"] == "break_glass_delete"
    assert all(step["action"] == "retain" for step in early if step["kind"] != "object")


def test_cleanup_skips_objects_already_deleted_by_break_glass() -> None:
    manifest = _manifest(new_run_id(NOW))
    manifest["created"][0]["deleted_by_break_glass"] = True
    plan = f6_live_cleanup.plan_cleanup(manifest, VALID, NOW + timedelta(days=2))
    assert plan[0]["action"] == "already_deleted"


@pytest.mark.parametrize(
    ("mutate", "reason"),
    [
        (lambda m: m.update(account_id="222222222222"), "manifest_mismatch"),
        (lambda m: m.update(bucket="panasa-nonprod-other-111111111111"), "manifest_mismatch"),
        (lambda m: m.update(region="eu-west-1"), "manifest_mismatch"),
        (lambda m: m["created"][0].update(key="tenants/acceptance-a/artifacts/x.json"),
         "manifest_out_of_scope"),
        (lambda m: m["created"][0].update(key="tenants/tenant-x/artifacts/x.json"),
         "manifest_out_of_scope"),
        (lambda m: m["created"][0].update(bucket="panasa-nonprod-other-111111111111"),
         "manifest_out_of_scope"),
        (lambda m: m["created"][0].update(retain_until="soon"), "manifest_malformed"),
        (lambda m: m["created"][0].update(version_id=None), "manifest_malformed"),
        (lambda m: m["created"].append({"kind": "bucket"}), "manifest_malformed"),
        (lambda m: m["created"].append("x"), "manifest_malformed"),
    ],
)  # fmt: skip
def test_cleanup_refuses_a_manifest_outside_the_configuration(mutate: Any, reason: str) -> None:
    manifest = _manifest(new_run_id(NOW))
    mutate(manifest)
    with pytest.raises(AcceptanceRefusedError) as refused:
        f6_live_cleanup.plan_cleanup(manifest, VALID, NOW + timedelta(days=2))
    assert refused.value.reason == reason


def test_cleanup_manifest_loading_refusals(tmp_path: Path) -> None:
    def reason(path: str) -> str:
        with pytest.raises(AcceptanceRefusedError) as refused:
            f6_live_cleanup.load_manifest(path)
        return refused.value.reason

    assert reason("") == "manifest_missing"
    assert reason(str(tmp_path / "none.json")) == "manifest_unreadable"
    bad = tmp_path / "bad.json"
    bad.write_text("{", encoding="utf-8")
    assert reason(str(bad)) == "manifest_malformed"
    bad.write_text(json.dumps({"run_id": "x", "created": []}), encoding="utf-8")
    assert reason(str(bad)) == "manifest_malformed"
    bad.write_text(json.dumps({"run_id": new_run_id(NOW)}), encoding="utf-8")
    assert reason(str(bad)) == "manifest_malformed"


def test_cleanup_applies_the_same_gate(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(json.dumps(_manifest(new_run_id(NOW))), encoding="utf-8")
    args = ["--manifest", str(manifest_path)]
    env = _env(tmp_path)
    assert f6_live_cleanup.main(args, env={**env, "PANASA_LIVE_ACCEPTANCE": ""}) == 2
    assert "refused: not_enabled" in capsys.readouterr().err
    no_approval = {k: v for k, v in env.items() if k != "PANASA_F6_APPROVAL_FILE"}
    assert f6_live_cleanup.main(args, env=no_approval) == 2
    assert "refused: approval_file_missing" in capsys.readouterr().err
    out_of_scope = _env(tmp_path, config={**VALID, "bucket": "customer-bucket-111111111111"})
    assert f6_live_cleanup.main(args, env=out_of_scope) == 2
    assert "refused: bucket_out_of_scope" in capsys.readouterr().err
    shared = ["--break-glass-profile", "p", *args]  # the publisher's own profile
    # the cleanup reads the REAL clock: an approval that is still valid today, so the refusal
    # comes from the profile check (the fixed 2026-11-25 fixture expiry passed; F7.2 fix)
    valid_now = _env(tmp_path, approval={**APPROVAL, "expires_at": "2099-01-01T00:00:00Z"})
    assert f6_live_cleanup.main(shared, env=valid_now) == 2
    assert "refused: break_glass_profile_invalid" in capsys.readouterr().err


def test_cleanup_is_a_dry_run_by_default(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The real approval is valid now; the manifest object is still under retention, so the
    dry run plans to wait and calls nothing (no ``--execute``)."""
    approval = {**APPROVAL, "expires_at": "2099-01-01T00:00:00Z"}
    run_id = new_run_id()
    manifest = _manifest(run_id)
    manifest["created"][0]["retain_until"] = "2099-01-01T00:00:00+00:00"
    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    env = _env(tmp_path, approval=approval)
    assert f6_live_cleanup.main(["--manifest", str(manifest_path)], env=env) == 0
    out = capsys.readouterr().out
    assert '"dry_run": true' in out and "wait_for_retention" in out
    assert "NOT proof of authorisation" in out
    assert not list((tmp_path / "evidence").glob("f6_live_cleanup-*.json"))


def test_without_the_opt_in_the_live_suite_is_skipped_with_its_reason() -> None:
    """Collected and run in a clean environment: every live test is skipped, none calls AWS."""
    root = Path(__file__).resolve().parents[1]
    clean = {k: v for k, v in __import__("os").environ.items() if not k.startswith("AWS_")}
    clean.pop("PANASA_LIVE_ACCEPTANCE", None)
    result = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-rs",
         "tests/test_f6_security_live.py"],
        cwd=root, env=clean, capture_output=True, text=True, check=False,
    )  # fmt: skip
    assert result.returncode == 0, result.stdout[-2000:]
    assert (
        "11 skipped" in result.stdout and "F6 live acceptance refused: not_enabled" in result.stdout
    )


def test_the_acceptance_client_requires_a_named_profile_and_an_allowed_service() -> None:
    from panasa_providers_aws import _sdk

    with pytest.raises(ValueError, match="profile"):
        _sdk.f6_acceptance_client_for_profile("s3", "", "eu-west-2")
    with pytest.raises(ValueError, match="not allowed"):
        _sdk.f6_acceptance_client_for_profile("iam", "p", "eu-west-2")
    for writer in ("cloudtrail", "logs-write", "ecs", "ssm"):
        with pytest.raises(ValueError, match="not allowed"):
            _sdk.f6_acceptance_client_for_profile(writer, "p", "eu-west-2")
