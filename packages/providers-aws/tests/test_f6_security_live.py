"""D16F F6 ACCEPTANCE TESTS against REAL AWS (F6-D3, AR-1124-1; safeguards and criteria 9-11
from F7 W5): the security controls of the artifact store, the per-tenant KMS keys, the
activation table, trust revocation, the signed-activation invariant and Terraform protection.

REFUSED (skipped with the reason) unless ``tests/f6_live_config.py``'s gate passes: an explicit
``PANASA_LIVE_ACCEPTANCE=f6``, a configuration naming ONE non-production account in an allowed
region, resources in acceptance scope, one credential profile and one expected role per
principal, an evidence directory and an unexpired approval record that matches the
configuration. They never run in the local gate and have NOT been run. Only a report from
these tests, run by or with the customer after separate approval, can provide real-AWS
evidence for the R3/F5/F6/F7 controls; the local, moto and emulator results cannot.

**The approval file is tracking only and is NOT proof of authorisation**; the authorisation
lives in the customer's change system under ``approval_ref``. The report says so.

Before any other call, each profile's STS identity must be the assumed-role form of exactly its
expected role in the named account (``role_identity_mismatch`` stops the run). Every mutating
call re-checks the resource scope first; every created S3 key sits under
``tenants/<tenant>/artifacts/f6-acceptance-<run_id>-``, with a run id generated per run.

Acceptance criteria (one test each; the report lists PASS/FAIL/SKIPPED by name):

1. IAM publisher/runtime separation: the publisher writes only with the tenant key and
   write-once; a runtime can never write; the publisher can read its own artifact (F5 IAM fix).
2. Cross-tenant S3 denial: tenant A's runtime cannot read tenant B's prefix.
3. KMS key-policy restrictions: tenant A's runtime cannot decrypt with tenant B's key or with
   the wrong encryption context; the publisher cannot write tenant B's key under tenant A's
   prefix.
4. Object Lock GOVERNANCE: no overwrite, no early delete, no retention shortening, no bypass
   without break-glass (and, if a break-glass profile is configured, the bypass works for it).
5. VPC endpoint restriction: from OUTSIDE the VPC, the publisher and the runtimes are refused.
6. Preflight permissions (F5 IAM fix): publisher and runtimes can read the bucket's lock,
   versioning and encryption settings.
7. Activation table: a runtime reads only its own tenant's partition and can never write; only
   the approval system writes.
8. Revocation and restart (optional, ``tenant_runtime`` configured): revoking the activation
   stops new runs at once; after a forced restart the runtime still refuses.
9. Trust revocation propagation (optional, ``revocation_check``; F7 W2): two phases. Phase
   ``baseline``: chat works. Then, out of band, the CUSTOMER publishes a signed
   trust-revocation document revoking the signing key to the tenant's ``revocation_secrets``
   secret (this suite never signs anything and never holds a private key). Phase ``revoked``:
   chat returns 503 within ``revocation_poll_seconds`` plus a margin, without a restart.
10. ECS environment-override behaviour (optional, ``ecs_override_probe``; F7 W3): a probe task,
    launched by the customer with ``ECS_CONTAINER_METADATA_URI_V4`` and ``AWS_EXECUTION_ENV``
    overridden or blank and ``PANASA_TENANT_ACTIVATION=pin-only``, refused start-up with a
    reason starting ``tenant_host_signed_activation_required`` (the AWS release image refuses
    pin-only through its image profile). Read from CloudWatch Logs, read-only.
11. Terraform replacement/decommission dry run (optional, ``terraform_plan_json``; F7 W4): the
    customer's ``terraform show -json`` plan, parsed locally, neither deletes nor replaces the
    activation-anchor or revocation secrets nor the activation table.

Outputs in ``PANASA_F6_EVIDENCE_DIR``: ``f6_live_report.json`` (names, ARNs and
PASS/FAIL/SKIPPED only), ``f6_live_evidence.json`` (each expected denial: service, API,
principal ARN, error code, HTTP status, request id, ``x-amz-id-2`` for S3, timestamp) and
``f6_live_manifest-<run_id>.json`` (everything created, for ``f6_live_cleanup.py``). Never
object bodies or credentials."""

import base64
import json
import os
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from panasa_providers_aws import _sdk
from tests.f6_live_config import (
    APPROVAL_NOTICE,
    PRINCIPALS,
    AcceptanceRefusedError,
    LiveConfig,
    check_object_scope,
    check_table_scope,
    key_prefix,
    load_live_config,
    new_run_id,
    role_identity_matches,
)
from tests.f6_live_evidence import (
    RunLedger,
    denial_evidence,
    plan_is_parseable,
    protected_destructive_changes,
    startup_refused_signed,
)

try:
    LIVE: LiveConfig | None = load_live_config(os.environ)
    REFUSED = ""
except AcceptanceRefusedError as refused:
    LIVE, REFUSED = None, refused.reason

pytestmark = pytest.mark.skipif(LIVE is None, reason=f"F6 live acceptance refused: {REFUSED}")
RESULTS: dict[str, str] = {}
DETAILS: dict[str, Any] = {}
RUN_ID = new_run_id()
PRINCIPAL_ARNS: dict[str, str] = {}
REVOCATION_MARGIN_SECONDS = 30
DENIED = {"AccessDenied", "AccessDeniedException", "403", "Forbidden", "PreconditionFailed",
          "InvalidRequest", "KMS.AccessDeniedException"}  # fmt: skip
LEDGER: RunLedger | None = None
if LIVE is not None and LIVE.evidence_dir is not None:
    LEDGER = RunLedger(
        LIVE.evidence_dir,
        RUN_ID,
        {
            "approval_ref": LIVE.data["approval_ref"],
            "approval_notice": APPROVAL_NOTICE,
            "account_id": LIVE.account_id,
            "region": LIVE.region,
            "bucket": LIVE.data["bucket"],
        },
    )


def _cfg() -> dict[str, Any]:
    assert LIVE is not None
    return LIVE.data


def _ledger() -> RunLedger:
    assert LEDGER is not None
    return LEDGER


def _client(service: str, principal: str) -> Any:
    assert LIVE is not None
    return _sdk.f6_acceptance_client_for_profile(service, LIVE.profile(principal), _cfg()["region"])


def _denied(service: str, api: str, principal: str, call: Callable[[], Any]) -> bool:
    """True if the call is refused with a denial code; records the evidence either way."""
    try:
        call()
    except AcceptanceRefusedError:
        raise  # a scope refusal is never a denial by AWS
    except Exception as exc:
        denied = _sdk.error_code(exc) in DENIED
        error: BaseException | None = exc
    else:
        denied, error = False, None
    _ledger().record_evidence(
        denial_evidence(
            error, service=service, api=api,
            principal_arn=PRINCIPAL_ARNS.get(principal, principal), denied=denied,
        )
    )  # fmt: skip
    return denied


def _tenant(tenant: str) -> str:
    return str(_cfg()["tenants"][tenant])


def _key(tenant: str, name: str) -> str:
    return f"{key_prefix(_tenant(tenant), RUN_ID)}{name}.json"


def _scope_object(tenant: str, key: str) -> None:
    check_object_scope(_cfg(), _cfg()["bucket"], _tenant(tenant), key, RUN_ID)


def _put(principal: str, tenant: str, name: str, kms: str, **extra: Any) -> Any:
    key = _key(tenant, name)
    _scope_object(tenant, key)  # every mutating helper re-checks scope first
    retain_until = datetime.now(UTC) + timedelta(days=1)
    response = _client("s3", principal).put_object(
        Bucket=_cfg()["bucket"],
        ExpectedBucketOwner=_cfg()["account_id"],
        Key=key,
        Body=b'{"acceptance": true}',
        IfNoneMatch="*",
        ServerSideEncryption="aws:kms",
        SSEKMSKeyId=_cfg()["tenant_kms_keys"][kms],
        SSEKMSEncryptionContext=extra.pop("context", None) or _context(_tenant(tenant)),
        ObjectLockMode="GOVERNANCE",
        ObjectLockRetainUntilDate=retain_until,
        **extra,
    )
    _ledger().record_created(  # also when an expected denial unexpectedly succeeded
        "object", bucket=_cfg()["bucket"], key=key, version_id=response.get("VersionId"),
        retain_until=retain_until.isoformat(), principal=principal,
    )  # fmt: skip
    return response


def _context(tenant: str) -> str:
    return base64.b64encode(json.dumps({"panasa-tenant": tenant}).encode()).decode()


def _in_vpc(required: bool) -> None:
    if bool(_cfg().get("runner_in_vpc")) != required:
        where = "inside" if required else "outside"
        RESULTS[os.environ.get("PYTEST_CURRENT_TEST", "?").split(" ")[0]] = "SKIPPED"
        pytest.skip(f"needs a runner {where} the VPC (see f6_live_config)")


@pytest.fixture(scope="module", autouse=True)
def identities() -> Iterator[None]:
    """Every principal's STS identity must be exactly its expected role, in the named account,
    before anything else."""
    assert LIVE is not None
    for principal in PRINCIPALS:
        identity = _client("sts", principal).get_caller_identity()
        if identity["Account"] != LIVE.account_id:
            pytest.exit(f"profile for {principal} is not in the named account", returncode=3)
        if not role_identity_matches(
            str(identity["Arn"]), LIVE.expected_role(principal), LIVE.account_id
        ):
            pytest.exit(f"role_identity_mismatch: {principal}", returncode=3)
        PRINCIPAL_ARNS[principal] = str(identity["Arn"])
    yield
    assert LIVE.evidence_dir is not None
    out = LIVE.evidence_dir / "f6_live_report.json"
    out.write_text(
        json.dumps(
            {
                "generated_at": datetime.now(UTC).isoformat(),
                "run_id": RUN_ID,
                "approval_ref": _cfg()["approval_ref"],
                "approval_notice": APPROVAL_NOTICE,
                "account_id": LIVE.account_id,
                "region": LIVE.region,
                "principals": PRINCIPAL_ARNS,
                "results": RESULTS,
                "details": DETAILS,
            },
            indent=2,
        ),
        encoding="utf-8",
    )


def _record(name: str, passed: bool) -> None:
    RESULTS[name] = "PASS" if passed else "FAIL"
    assert passed, name


def _owner() -> dict[str, str]:
    return {"Bucket": _cfg()["bucket"], "ExpectedBucketOwner": _cfg()["account_id"]}


def test_1_publisher_runtime_separation() -> None:
    _in_vpc(True)
    _put("publisher", "a", "sep", "a")
    readable = _client("s3", "publisher").get_object(**_owner(), Key=_key("a", "sep"))
    _record(
        "1_publisher_runtime_separation",
        readable["Body"].read() == b'{"acceptance": true}'
        and _denied("s3", "PutObject", "runtime_a",
                    lambda: _put("runtime_a", "a", "by-runtime", "a")),
    )  # fmt: skip


def test_2_cross_tenant_s3_denial() -> None:
    _in_vpc(True)
    _put("publisher", "b", "cross", "b")
    s3 = _client("s3", "runtime_a")
    _record(
        "2_cross_tenant_s3_denial",
        _denied("s3", "GetObject", "runtime_a",
                lambda: s3.get_object(**_owner(), Key=_key("b", "cross"))),
    )  # fmt: skip


def test_3_kms_key_policy_restrictions() -> None:
    _in_vpc(True)
    kms = _client("kms", "runtime_a")
    wrong_context = _denied(
        "kms", "GenerateDataKey", "runtime_a",
        lambda: kms.generate_data_key(
            KeyId=_cfg()["tenant_kms_keys"]["a"],
            KeySpec="AES_256",
            EncryptionContext={"panasa-tenant": _tenant("b")},
        ),
    )  # fmt: skip
    other_key = _denied(
        "kms", "Decrypt", "runtime_a",
        lambda: kms.decrypt(KeyId=_cfg()["tenant_kms_keys"]["b"], CiphertextBlob=b"\x00" * 32),
    )  # fmt: skip
    wrong_key_prefix = _denied(
        "s3", "PutObject", "publisher", lambda: _put("publisher", "a", "wrong-key", "b")
    )
    _record("3_kms_key_policy_restrictions", wrong_context and other_key and wrong_key_prefix)


def test_4_object_lock_governance() -> None:
    _in_vpc(True)
    _put("publisher", "a", "lock", "a")
    s3 = _client("s3", "publisher")
    key = _key("a", "lock")
    head = s3.head_object(**_owner(), Key=key)
    version = head["VersionId"]

    def unconditional_put() -> Any:
        _scope_object("a", key)
        return s3.put_object(**_owner(), Key=key, Body=b"x")

    def delete(client: Any, **extra: Any) -> Any:
        _scope_object("a", key)
        return client.delete_object(**_owner(), Key=key, VersionId=version, **extra)

    def shorten_retention() -> Any:
        _scope_object("a", key)
        return s3.put_object_retention(
            **_owner(), Key=key, VersionId=version,
            Retention={"Mode": "GOVERNANCE", "RetainUntilDate": datetime.now(UTC)},
        )  # fmt: skip

    overwrite = _denied("s3", "PutObject", "publisher", lambda: _put("publisher", "a", "lock", "a"))
    unconditional = _denied("s3", "PutObject", "publisher", unconditional_put)
    early_delete = _denied("s3", "DeleteObject", "publisher", lambda: delete(s3))
    bypass = _denied(
        "s3", "DeleteObject", "publisher", lambda: delete(s3, BypassGovernanceRetention=True)
    )
    shorten = _denied("s3", "PutObjectRetention", "publisher", shorten_retention)
    passed = overwrite and unconditional and early_delete and bypass and shorten
    breakglass = _cfg().get("break_glass_profile")
    if breakglass:  # the bypass exists, but only for break-glass
        admin = _sdk.f6_acceptance_client_for_profile("s3", breakglass, _cfg()["region"])
        delete(admin, BypassGovernanceRetention=True)
        _ledger().mark_object(key, version, deleted_by_break_glass=True,
                              deleted_at=datetime.now(UTC).isoformat())  # fmt: skip
    _record("4_object_lock_governance", passed)


def test_5_vpc_endpoint_restriction() -> None:
    _in_vpc(False)
    _record(
        "5_vpc_endpoint_restriction",
        _denied("s3", "PutObject", "publisher", lambda: _put("publisher", "a", "outside", "a"))
        and _denied(
            "s3", "GetObject", "runtime_a",
            lambda: _client("s3", "runtime_a").get_object(**_owner(), Key=_key("a", "outside")),
        ),
    )  # fmt: skip


def test_6_preflight_permissions() -> None:
    _in_vpc(True)
    ok = True
    for principal in ("publisher", "runtime_a", "runtime_b"):
        s3 = _client("s3", principal)
        try:
            s3.get_object_lock_configuration(**_owner())
            s3.get_bucket_versioning(**_owner())
            s3.get_bucket_encryption(**_owner())
        except Exception:
            ok = False
    _record("6_preflight_permissions", ok)


def test_7_activation_table_access() -> None:
    table = _cfg()["activation_table"]
    a, b = _tenant("a"), _tenant("b")

    def get(principal: str, tenant: str) -> Any:
        return _client("dynamodb", principal).get_item(
            TableName=table,
            Key={"PK": {"S": f"TENANT#{tenant}#AGENT#acceptance"}, "SK": {"S": "GENERATION"}},
            ConsistentRead=True,
        )

    def put(principal: str) -> Any:
        check_table_scope(_cfg(), table, a)  # every mutating helper re-checks scope first
        pk = f"TENANT#{a}#AGENT#f6-acceptance-{RUN_ID}"
        response = _client("dynamodb", principal).put_item(
            TableName=table, Item={"PK": {"S": pk}, "SK": {"S": "PROBE"}}
        )
        _ledger().record_created(  # an expected denial unexpectedly succeeded
            "activation_record", table=table, pk=pk, sk="PROBE", principal=principal
        )
        return response

    own = True
    try:
        get("runtime_a", a)
    except Exception:
        own = False
    _record(
        "7_activation_table_access",
        own
        and _denied("dynamodb", "GetItem", "runtime_a", lambda: get("runtime_a", b))
        and _denied("dynamodb", "PutItem", "runtime_a", lambda: put("runtime_a"))
        and _denied("dynamodb", "PutItem", "publisher", lambda: put("publisher"))
        and _denied("dynamodb", "PutItem", "outsider", lambda: put("outsider")),
    )


def _chat(runtime: dict[str, Any]) -> int:
    url = str(runtime["chat_url"])
    assert url.startswith("https://")
    token = Path(runtime["token_file"]).read_text(encoding="utf-8").strip()
    request = urllib.request.Request(
        url,
        data=json.dumps({"message": "acceptance", "session_id": f"acc-{RUN_ID}"}).encode(),
        headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return int(response.status)
    except urllib.error.HTTPError as exc:
        return int(exc.code)


def test_8_revocation_and_restart() -> None:
    """Two phases, because revocation is the CUSTOMER's act (their approval system holds the
    signing key and the only write permission) and the restart is an operator action:

    * phase ``before`` (``tenant_runtime.phase = "before"``): the agent serves (200);
    * then, outside this suite: the approval system revokes the activation
      (``DynamoDbActivationWriter.revoke``) and the operator forces a new deployment of the
      tenant service;
    * phase ``after``: the agent is refused (503) by the restarted runtime."""
    runtime = _cfg().get("tenant_runtime")
    if not runtime:
        RESULTS["8_revocation_and_restart"] = "SKIPPED"
        pytest.skip("tenant_runtime not configured (end-to-end check is optional)")
    phase = runtime.get("phase")
    status = _chat(runtime)
    if phase == "before":
        _record("8a_serving_before_revocation", status == 200)
    elif phase == "after":
        _record("8b_refused_after_revocation_and_restart", status == 503)
    else:
        pytest.fail("tenant_runtime.phase must be 'before' or 'after'")


def test_9_trust_revocation_propagation() -> None:
    """Two phases (like criterion 8). The revocation itself is the CUSTOMER's act: they publish
    a signed trust-revocation document to ``revocation_secrets[tenant]``. This suite never signs
    anything, never holds a private key and never writes the secret.

    * phase ``baseline``: the agent serves (200);
    * then, out of band: the customer publishes the revocation of the signing key;
    * phase ``revoked`` (start it right after publishing): the RUNNING runtime refuses (503)
      within ``revocation_poll_seconds`` plus a margin, without a restart."""
    assert LIVE is not None
    check = _cfg().get("revocation_check")
    if not check:
        RESULTS["9_trust_revocation_propagation"] = "SKIPPED"
        pytest.skip("revocation_check not configured (optional)")
    runtime = _cfg()["tenant_runtime"]
    if check["phase"] == "baseline":
        _record("9a_serving_before_trust_revocation", _chat(runtime) == 200)
        return
    if check.get("secret_version_id"):  # created by the customer; recorded, never deleted
        _ledger().record_created(
            "secret_version",
            secret_arn=_cfg()["revocation_secrets"][check["tenant"]],
            version_id=str(check["secret_version_id"]),
            created_by="customer",
        )
    deadline = LIVE.revocation_poll_seconds + REVOCATION_MARGIN_SECONDS
    started = time.monotonic()
    refused_after: float | None = None
    while time.monotonic() - started <= deadline:
        if _chat(runtime) == 503:
            refused_after = time.monotonic() - started
            break
        time.sleep(5)
    DETAILS["9_refused_after_seconds"] = refused_after
    DETAILS["9_deadline_seconds"] = deadline
    _record("9b_refused_after_trust_revocation", refused_after is not None)


def test_10_ecs_environment_override() -> None:
    probe = _cfg().get("ecs_override_probe")
    if not probe:
        RESULTS["10_ecs_environment_override"] = "SKIPPED"
        pytest.skip("ecs_override_probe not configured (optional)")
    logs = _client("logs", str(probe.get("reader", "publisher")))
    messages: list[str] = []
    request: dict[str, Any] = {
        "logGroupName": probe["log_group"],
        "logStreamNamePrefix": probe["log_stream_prefix"],
        "limit": 1000,
    }
    for _ in range(10):  # read-only: FilterLogEvents
        page = logs.filter_log_events(**request)
        messages.extend(str(event.get("message", "")) for event in page.get("events", []))
        if not page.get("nextToken"):
            break
        request["nextToken"] = page["nextToken"]
    _record("10_ecs_environment_override", startup_refused_signed(messages))


def test_11_terraform_replacement_dry_run() -> None:
    path = _cfg().get("terraform_plan_json")
    if not path:
        RESULTS["11_terraform_replacement_dry_run"] = "SKIPPED"
        pytest.skip("terraform_plan_json not configured (optional)")
    try:
        plan = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        plan = None
    destructive = protected_destructive_changes(plan) if plan_is_parseable(plan) else ["<plan>"]
    DETAILS["11_protected_destructive_changes"] = destructive
    _record("11_terraform_replacement_dry_run", plan_is_parseable(plan) and not destructive)
