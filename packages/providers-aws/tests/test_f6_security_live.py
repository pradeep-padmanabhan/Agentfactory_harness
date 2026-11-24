"""D16F F6 ACCEPTANCE TESTS against REAL AWS (F6-D3, AR-1124-1): the security controls of the
artifact store, the per-tenant KMS keys and the activation table.

REFUSED (skipped with the reason) unless ``tests/f6_live_config.py``'s gate passes: an explicit
``PANASA_LIVE_ACCEPTANCE=f6``, a configuration naming ONE non-production account and the
separate approval, and one credential profile per principal. They never run in the local gate
and have NOT been run. Only a report from these tests, run by or with the customer after
separate approval, can provide real-AWS evidence for the R3/F5/F6 controls; the local, moto and
emulator results cannot.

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

The report (``f6_live_report.json`` next to the configuration) holds names, ARNs and
PASS/FAIL/SKIPPED only, never object bodies or credentials."""

import json
import os
import urllib.request
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from panasa_providers_aws import _sdk
from tests.f6_live_config import AcceptanceRefusedError, LiveConfig, load_live_config

try:
    LIVE: LiveConfig | None = load_live_config(os.environ)
    REFUSED = ""
except AcceptanceRefusedError as refused:
    LIVE, REFUSED = None, refused.reason

pytestmark = pytest.mark.skipif(LIVE is None, reason=f"F6 live acceptance refused: {REFUSED}")
RESULTS: dict[str, str] = {}
RUN = int(datetime.now(UTC).timestamp())
DENIED = {"AccessDenied", "AccessDeniedException", "403", "Forbidden", "PreconditionFailed",
          "InvalidRequest", "KMS.AccessDeniedException"}  # fmt: skip


def _cfg() -> dict[str, Any]:
    assert LIVE is not None
    return LIVE.data


def _client(service: str, principal: str) -> Any:
    assert LIVE is not None
    return _sdk.f6_acceptance_client_for_profile(service, LIVE.profile(principal), _cfg()["region"])


def _denied(call: Any) -> bool:
    try:
        call()
    except Exception as exc:
        return _sdk.error_code(exc) in DENIED
    return False


def _key(tenant: str, name: str) -> str:
    return f"tenants/{_cfg()['tenants'][tenant]}/artifacts/acceptance-{RUN}-{name}.json"


def _put(principal: str, tenant: str, name: str, kms: str, **extra: Any) -> Any:
    return _client("s3", principal).put_object(
        Bucket=_cfg()["bucket"],
        ExpectedBucketOwner=_cfg()["account_id"],
        Key=_key(tenant, name),
        Body=b'{"acceptance": true}',
        IfNoneMatch="*",
        ServerSideEncryption="aws:kms",
        SSEKMSKeyId=_cfg()["tenant_kms_keys"][kms],
        SSEKMSEncryptionContext=extra.pop("context", None) or _context(_cfg()["tenants"][tenant]),
        ObjectLockMode="GOVERNANCE",
        ObjectLockRetainUntilDate=datetime.now(UTC) + timedelta(days=1),
        **extra,
    )


def _context(tenant: str) -> str:
    import base64

    return base64.b64encode(json.dumps({"panasa-tenant": tenant}).encode()).decode()


def _in_vpc(required: bool) -> None:
    if bool(_cfg().get("runner_in_vpc")) != required:
        where = "inside" if required else "outside"
        RESULTS[os.environ.get("PYTEST_CURRENT_TEST", "?").split(" ")[0]] = "SKIPPED"
        pytest.skip(f"needs a runner {where} the VPC (see f6_live_config)")


@pytest.fixture(scope="module", autouse=True)
def identities() -> Iterator[None]:
    """Every principal's STS identity must be in the named account before anything else."""
    assert LIVE is not None
    for principal in ("publisher", "runtime_a", "runtime_b", "approval_writer", "outsider"):
        account = _client("sts", principal).get_caller_identity()["Account"]
        if account != LIVE.account_id:
            pytest.exit(f"profile for {principal} is not in the named account", returncode=3)
    yield
    out = Path(os.environ["PANASA_F6_LIVE_CONFIG"]).with_name("f6_live_report.json")
    out.write_text(
        json.dumps(
            {
                "generated_at": datetime.now(UTC).isoformat(),
                "approval_ref": _cfg()["approval_ref"],
                "account_id": LIVE.account_id,
                "results": RESULTS,
            },
            indent=2,
        ),
        encoding="utf-8",
    )


def _record(name: str, passed: bool) -> None:
    RESULTS[name] = "PASS" if passed else "FAIL"
    assert passed, name


def test_1_publisher_runtime_separation() -> None:
    _in_vpc(True)
    _put("publisher", "a", "sep", "a")
    readable = _client("s3", "publisher").get_object(
        Bucket=_cfg()["bucket"], ExpectedBucketOwner=_cfg()["account_id"], Key=_key("a", "sep")
    )
    _record(
        "1_publisher_runtime_separation",
        readable["Body"].read() == b'{"acceptance": true}'
        and _denied(lambda: _put("runtime_a", "a", "by-runtime", "a")),
    )


def test_2_cross_tenant_s3_denial() -> None:
    _in_vpc(True)
    _put("publisher", "b", "cross", "b")
    s3 = _client("s3", "runtime_a")
    _record(
        "2_cross_tenant_s3_denial",
        _denied(
            lambda: s3.get_object(
                Bucket=_cfg()["bucket"],
                ExpectedBucketOwner=_cfg()["account_id"],
                Key=_key("b", "cross"),
            )
        ),
    )


def test_3_kms_key_policy_restrictions() -> None:
    _in_vpc(True)
    kms = _client("kms", "runtime_a")
    wrong_context = _denied(
        lambda: kms.generate_data_key(
            KeyId=_cfg()["tenant_kms_keys"]["a"],
            KeySpec="AES_256",
            EncryptionContext={"panasa-tenant": _cfg()["tenants"]["b"]},
        )
    )
    other_key = _denied(
        lambda: kms.decrypt(KeyId=_cfg()["tenant_kms_keys"]["b"], CiphertextBlob=b"\x00" * 32)
    )
    wrong_key_prefix = _denied(lambda: _put("publisher", "a", "wrong-key", "b"))
    _record("3_kms_key_policy_restrictions", wrong_context and other_key and wrong_key_prefix)


def test_4_object_lock_governance() -> None:
    _in_vpc(True)
    _put("publisher", "a", "lock", "a")
    s3 = _client("s3", "publisher")
    key = _key("a", "lock")
    head = s3.head_object(
        Bucket=_cfg()["bucket"], ExpectedBucketOwner=_cfg()["account_id"], Key=key
    )
    version = head["VersionId"]
    overwrite = _denied(lambda: _put("publisher", "a", "lock", "a"))
    unconditional = _denied(
        lambda: s3.put_object(
            Bucket=_cfg()["bucket"], ExpectedBucketOwner=_cfg()["account_id"], Key=key, Body=b"x"
        )
    )
    early_delete = _denied(
        lambda: s3.delete_object(
            Bucket=_cfg()["bucket"], ExpectedBucketOwner=_cfg()["account_id"], Key=key,
            VersionId=version,
        )
    )  # fmt: skip
    bypass = _denied(
        lambda: s3.delete_object(
            Bucket=_cfg()["bucket"], ExpectedBucketOwner=_cfg()["account_id"], Key=key,
            VersionId=version, BypassGovernanceRetention=True,
        )
    )  # fmt: skip
    shorten = _denied(
        lambda: s3.put_object_retention(
            Bucket=_cfg()["bucket"], ExpectedBucketOwner=_cfg()["account_id"], Key=key,
            VersionId=version,
            Retention={"Mode": "GOVERNANCE", "RetainUntilDate": datetime.now(UTC)},
        )
    )  # fmt: skip
    passed = overwrite and unconditional and early_delete and bypass and shorten
    breakglass = _cfg().get("break_glass_profile")
    if breakglass:  # the bypass exists, but only for break-glass
        admin = _sdk.f6_acceptance_client_for_profile("s3", breakglass, _cfg()["region"])
        admin.delete_object(
            Bucket=_cfg()["bucket"], ExpectedBucketOwner=_cfg()["account_id"], Key=key,
            VersionId=version, BypassGovernanceRetention=True,
        )  # fmt: skip
    _record("4_object_lock_governance", passed)


def test_5_vpc_endpoint_restriction() -> None:
    _in_vpc(False)
    _record(
        "5_vpc_endpoint_restriction",
        _denied(lambda: _put("publisher", "a", "outside", "a"))
        and _denied(
            lambda: _client("s3", "runtime_a").get_object(
                Bucket=_cfg()["bucket"],
                ExpectedBucketOwner=_cfg()["account_id"],
                Key=_key("a", "outside"),
            )
        ),
    )


def test_6_preflight_permissions() -> None:
    _in_vpc(True)
    ok = True
    for principal in ("publisher", "runtime_a", "runtime_b"):
        s3 = _client("s3", principal)
        owner = {"Bucket": _cfg()["bucket"], "ExpectedBucketOwner": _cfg()["account_id"]}
        try:
            s3.get_object_lock_configuration(**owner)
            s3.get_bucket_versioning(**owner)
            s3.get_bucket_encryption(**owner)
        except Exception:
            ok = False
    _record("6_preflight_permissions", ok)


def test_7_activation_table_access() -> None:
    table = _cfg()["activation_table"]
    a, b = _cfg()["tenants"]["a"], _cfg()["tenants"]["b"]

    def get(principal: str, tenant: str) -> Any:
        return _client("dynamodb", principal).get_item(
            TableName=table,
            Key={"PK": {"S": f"TENANT#{tenant}#AGENT#acceptance"}, "SK": {"S": "GENERATION"}},
            ConsistentRead=True,
        )

    def put(principal: str) -> Any:
        return _client("dynamodb", principal).put_item(
            TableName=table,
            Item={"PK": {"S": f"TENANT#{a}#AGENT#acceptance-{RUN}"}, "SK": {"S": "PROBE"}},
        )

    own = True
    try:
        get("runtime_a", a)
    except Exception:
        own = False
    _record(
        "7_activation_table_access",
        own
        and _denied(lambda: get("runtime_a", b))
        and _denied(lambda: put("runtime_a"))
        and _denied(lambda: put("publisher"))
        and _denied(lambda: put("outsider")),
    )


def _chat(runtime: dict[str, Any]) -> int:
    url = str(runtime["chat_url"])
    assert url.startswith("https://")
    token = Path(runtime["token_file"]).read_text(encoding="utf-8").strip()
    request = urllib.request.Request(
        url,
        data=json.dumps({"message": "acceptance", "session_id": f"acc-{RUN}"}).encode(),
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
