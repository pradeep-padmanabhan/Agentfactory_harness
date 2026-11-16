"""AWS Emulator API compatibility probes (D16-C, 2026-11-15). Run ONLY with
``AWS_TEST_BACKEND=emulator`` (skipped otherwise: the default gate never needs the emulator).

Each probe checks BEHAVIOUR, not just that an API returned success (signatures are verified
locally with ``cryptography``; refusals must actually refuse; deliveries must arrive), and
records one row of the compatibility matrix:

    service, api, supported, behaviour_matches, result, limitation, real_aws_required

written to ``$PANASA_AWS_EMULATOR_MATRIX`` (JSON) at the end of the session. A probe FAILS only
when the emulator misbehaves in a way our code would silently depend on; documented gaps
(unimplemented operations, unevaluated policies) are recorded and pass. Nothing here is
evidence of real AWS security: ``real_aws_required`` is true for every security property."""

import base64
import hashlib
import io
import json
import os
import time
import zipfile
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, utils

from panasa_providers_aws import _sdk
from tests.aws_emulator import selected_backend

pytestmark = [
    pytest.mark.emulation,
    pytest.mark.skipif(
        selected_backend() != "emulator", reason="API probes need AWS_TEST_BACKEND=emulator"
    ),
]
MATRIX: list[dict[str, Any]] = []


@pytest.fixture(scope="session", autouse=True)
def write_matrix() -> Iterator[None]:
    yield
    target = os.environ.get("PANASA_AWS_EMULATOR_MATRIX")
    if target and MATRIX:
        Path(target).write_text(json.dumps(MATRIX, indent=2, sort_keys=True), encoding="utf-8")


def row(
    service: str,
    api: str,
    *,
    supported: bool,
    behaviour: bool | None,
    result: str,
    limitation: str = "",
    real_aws: bool = True,
) -> None:
    MATRIX.append(
        {
            "service": service,
            "api": api,
            "supported": supported,
            "behaviour_matches": behaviour,
            "result": result,
            "limitation": limitation,
            "real_aws_required": real_aws,
        }
    )


def code(exc: BaseException) -> str:
    return _sdk.error_code(exc) or type(exc).__name__


def attempt(call: Callable[[], Any]) -> tuple[Any, str | None]:
    try:
        return call(), None
    except Exception as exc:
        return None, code(exc)


# --- KMS (K-1) --------------------------------------------------------------------------------


def test_kms_p256_digest_signing_verifies_locally(settings: Any) -> None:
    kms = _sdk.client("kms", settings)
    arn = kms.create_key(KeySpec="ECC_NIST_P256", KeyUsage="SIGN_VERIFY")["KeyMetadata"]["Arn"]
    message = b"panasa activation record"
    digest = hashlib.sha256(message).digest()
    sig = kms.sign(
        KeyId=arn, Message=digest, MessageType="DIGEST", SigningAlgorithm="ECDSA_SHA_256"
    )["Signature"]
    public = serialization.load_der_public_key(kms.get_public_key(KeyId=arn)["PublicKey"])
    assert isinstance(public, ec.EllipticCurvePublicKey)
    public.verify(sig, digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))  # single-hash
    with pytest.raises(InvalidSignature):
        public.verify(
            sig, hashlib.sha256(b"other").digest(), ec.ECDSA(utils.Prehashed(hashes.SHA256()))
        )
    ok = kms.verify(
        KeyId=arn,
        Message=digest,
        MessageType="DIGEST",
        Signature=sig,
        SigningAlgorithm="ECDSA_SHA_256",
    )["SignatureValid"]
    _, tampered = attempt(
        lambda: kms.verify(
            KeyId=arn,
            Message=hashlib.sha256(b"x").digest(),
            MessageType="DIGEST",
            Signature=sig,
            SigningAlgorithm="ECDSA_SHA_256",
        )
    )
    assert ok is True and tampered == "KMSInvalidSignatureException"
    row(
        "KMS",
        "CreateKey/Sign/GetPublicKey/Verify (ECC_NIST_P256, DIGEST)",
        supported=True,
        behaviour=True,
        result="signature verifies locally (single-hash); Verify rejects tampering",
        limitation="emulated keys; no HSM, key policy or CloudTrail semantics",
    )


def test_kms_ed25519_raw_signing_verifies_locally(settings: Any) -> None:
    kms = _sdk.client("kms", settings)
    created, err = attempt(
        lambda: kms.create_key(KeySpec="ECC_NIST_EDWARDS25519", KeyUsage="SIGN_VERIFY")
    )
    if err:
        row(
            "KMS",
            "CreateKey ECC_NIST_EDWARDS25519",
            supported=False,
            behaviour=None,
            result=f"refused: {err}",
            limitation="Ed25519 (pa1) not testable on the emulator",
        )
        return
    arn = created["KeyMetadata"]["Arn"]
    message = b"pa1 operator assertion"
    sig = kms.sign(
        KeyId=arn, Message=message, MessageType="RAW", SigningAlgorithm="ED25519_SHA_512"
    )["Signature"]
    public = serialization.load_der_public_key(kms.get_public_key(KeyId=arn)["PublicKey"])
    assert isinstance(public, ed25519.Ed25519PublicKey)
    public.verify(sig, message)
    assert len(sig) == 64
    row(
        "KMS",
        "Sign ED25519_SHA_512 (RAW)",
        supported=True,
        behaviour=True,
        result="raw 64-byte Ed25519 signature verifies locally",
    )


def test_kms_disabled_key_and_key_policy(settings: Any) -> None:
    kms = _sdk.client("kms", settings)
    arn = kms.create_key(KeySpec="ECC_NIST_P256", KeyUsage="SIGN_VERIFY")["KeyMetadata"]["Arn"]
    kms.disable_key(KeyId=arn)
    _, disabled = attempt(
        lambda: kms.sign(
            KeyId=arn, Message=b"x" * 32, MessageType="DIGEST", SigningAlgorithm="ECDSA_SHA_256"
        )
    )
    assert disabled == "DisabledException"
    row("KMS", "DisableKey then Sign", supported=True, behaviour=True, result="DisabledException")
    deny_all = json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Deny", "Principal": "*", "Action": "kms:*", "Resource": "*"}],
        }
    )
    other = kms.create_key(
        KeySpec="ECC_NIST_P256",
        KeyUsage="SIGN_VERIFY",
        Policy=deny_all,
        BypassPolicyLockoutSafetyCheck=True,
    )
    _, err = attempt(
        lambda: kms.sign(
            KeyId=other["KeyMetadata"]["Arn"],
            Message=b"x" * 32,
            MessageType="DIGEST",
            SigningAlgorithm="ECDSA_SHA_256",
        )
    )
    row(
        "KMS",
        "Key policy evaluation (deny-all policy then Sign)",
        supported=err is not None,
        behaviour=err is not None,
        result=f"Sign {'refused: ' + err if err else 'SUCCEEDED'}",
        limitation="" if err else "key policies are not evaluated (documented emulator limit)",
    )


# --- SSM (K-2) ---------------------------------------------------------------------------------


def test_ssm_parameter_versions_and_history(settings: Any) -> None:
    ssm = _sdk.client("ssm", settings)
    name = "/panasa/acme-dev/operator-assertion-trust"
    ssm.put_parameter(Name=name, Value="v1", Type="String")
    _, dup = attempt(lambda: ssm.put_parameter(Name=name, Value="v2", Type="String"))
    v2 = ssm.put_parameter(Name=name, Value="v2", Type="String", Overwrite=True)["Version"]
    history = ssm.get_parameter_history(Name=name)["Parameters"]
    _, err = attempt(lambda: ssm.get_parameter(Name="/panasa/acme-dev/absent"))
    ok = (
        dup == "ParameterAlreadyExists"
        and v2 == 2
        and [h["Value"] for h in history] == ["v1", "v2"]
        and err == "ParameterNotFound"
    )
    assert ok, (dup, v2, history, err)
    row(
        "SSM",
        "PutParameter/GetParameter/GetParameterHistory",
        supported=True,
        behaviour=True,
        result="overwrite needed; versions and full history; ParameterNotFound",
        limitation="IAM deny of PutParameter for workloads not evaluated",
    )


# --- S3 and Object Lock (F3a) ------------------------------------------------------------------


def _bucket(s3: Any, name: str, lock: bool) -> None:
    s3.create_bucket(
        Bucket=name,
        ObjectLockEnabledForBucket=lock,
        CreateBucketConfiguration={"LocationConstraint": s3.meta.region_name},
    )


def test_s3_write_once_checksum_and_sse_kms(settings: Any) -> None:
    s3, kms = _sdk.client("s3", settings), _sdk.client("kms", settings)
    key_arn = kms.create_key()["KeyMetadata"]["Arn"]
    _bucket(s3, "probe-basic", lock=False)
    body = b'{"a":1}'
    good = base64.b64encode(hashlib.sha256(body).digest()).decode()
    s3.put_object(
        Bucket="probe-basic",
        Key="k",
        Body=body,
        IfNoneMatch="*",
        ChecksumAlgorithm="SHA256",
        ChecksumSHA256=good,
        ServerSideEncryption="aws:kms",
        SSEKMSKeyId=key_arn,
    )
    _, again = attempt(
        lambda: s3.put_object(Bucket="probe-basic", Key="k", Body=b"x", IfNoneMatch="*")
    )
    _, bad_sum = attempt(
        lambda: s3.put_object(
            Bucket="probe-basic",
            Key="k2",
            Body=body,
            ChecksumAlgorithm="SHA256",
            ChecksumSHA256=base64.b64encode(b"0" * 32).decode(),
        )
    )
    got = s3.get_object(Bucket="probe-basic", Key="k", ChecksumMode="ENABLED")
    read_ok = got["Body"].read() == body and got.get("ChecksumSHA256") == good
    sse_ok = got.get("ServerSideEncryption") == "aws:kms" and got.get("SSEKMSKeyId") == key_arn
    row(
        "S3",
        "PutObject If-None-Match",
        supported=again is not None,
        behaviour=again == "PreconditionFailed",
        result=f"second write: {again}",
    )
    row(
        "S3",
        "PutObject ChecksumSHA256 validation",
        supported=True,
        behaviour=bad_sum is not None,
        result=f"wrong checksum: {bad_sum or 'ACCEPTED'}",
    )
    row(
        "S3",
        "GetObject ChecksumMode / SSE-KMS metadata",
        supported=True,
        behaviour=read_ok and sse_ok,
        result=f"read_ok={read_ok} sse_kms={sse_ok}",
        limitation="encryption is metadata only; no KMS key-policy enforcement",
    )
    assert again == "PreconditionFailed" and read_ok


def test_s3_object_lock_compliance_retention(settings: Any) -> None:
    s3 = _sdk.client("s3", settings)
    _bucket(s3, "probe-lock", lock=True)
    s3.put_object_lock_configuration(
        Bucket="probe-lock",
        ObjectLockConfiguration={
            "ObjectLockEnabled": "Enabled",
            "Rule": {"DefaultRetention": {"Mode": "COMPLIANCE", "Days": 1}},
        },
    )
    versioning = s3.get_bucket_versioning(Bucket="probe-lock").get("Status")
    retain = datetime.now(UTC) + timedelta(days=2)
    put = s3.put_object(
        Bucket="probe-lock",
        Key="r",
        Body=b"{}",
        ChecksumAlgorithm="SHA256",
        ObjectLockMode="COMPLIANCE",
        ObjectLockRetainUntilDate=retain,
    )
    version = put["VersionId"]
    retention = s3.get_object_retention(Bucket="probe-lock", Key="r")["Retention"]
    _, deleted = attempt(lambda: s3.delete_object(Bucket="probe-lock", Key="r", VersionId=version))
    _, shortened = attempt(
        lambda: s3.put_object_retention(
            Bucket="probe-lock",
            Key="r",
            VersionId=version,
            BypassGovernanceRetention=True,
            Retention={
                "Mode": "COMPLIANCE",
                "RetainUntilDate": datetime.now(UTC) + timedelta(hours=1),
            },
        )
    )
    marker, _ = attempt(lambda: s3.delete_object(Bucket="probe-lock", Key="r"))
    versions = s3.list_object_versions(Bucket="probe-lock", Prefix="r")
    lock_ok = retention["Mode"] == "COMPLIANCE" and deleted is not None and shortened is not None
    row(
        "S3",
        "Object Lock COMPLIANCE: retention, version delete, retention shortening",
        supported=True,
        behaviour=lock_ok,
        result=(
            f"versioning={versioning} mode={retention['Mode']} delete={deleted} shorten={shortened}"
        ),
        limitation="not proof of real compliance-mode guarantees",
    )
    row(
        "S3",
        "Delete without version id (delete marker) / ListObjectVersions",
        supported=True,
        behaviour=bool(versions.get("DeleteMarkers")) and len(versions.get("Versions", [])) == 1,
        result=(
            f"marker={'ok' if marker else 'refused'} versions={len(versions.get('Versions', []))}"
        ),
    )
    assert lock_ok


def test_s3_bucket_owner_and_policy_are_not_enforced(settings: Any) -> None:
    s3 = _sdk.client("s3", settings)
    _bucket(s3, "probe-owner", lock=False)
    s3.put_object(Bucket="probe-owner", Key="o", Body=b"{}")
    _, wrong_owner = attempt(
        lambda: s3.head_object(Bucket="probe-owner", Key="o", ExpectedBucketOwner="111111111111")
    )
    s3.put_bucket_policy(
        Bucket="probe-owner",
        Policy=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Deny",
                        "Principal": "*",
                        "Action": "s3:GetObject",
                        "Resource": "arn:aws:s3:::probe-owner/*",
                    }
                ],
            }
        ),
    )
    _, denied = attempt(lambda: s3.get_object(Bucket="probe-owner", Key="o"))
    row(
        "S3",
        "ExpectedBucketOwner (wrong owner)",
        supported=wrong_owner is not None,
        behaviour=wrong_owner is not None,
        result=f"{wrong_owner or 'NOT enforced'}",
        limitation="" if wrong_owner else "one account only: cross-account custody untestable",
    )
    row(
        "S3",
        "Bucket policy deny evaluation",
        supported=denied is not None,
        behaviour=denied is not None,
        result=f"GetObject {denied or 'ALLOWED despite deny'}",
        limitation="" if denied else "resource policies not evaluated (documented emulator limit)",
    )


# --- DynamoDB (activation status store) ---------------------------------------------------------


def test_dynamodb_conditional_transactional_and_ttl(settings: Any) -> None:
    ddb = _sdk.client("dynamodb", settings)
    ddb.create_table(
        TableName="probe-t",
        BillingMode="PAY_PER_REQUEST",
        KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
        AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
    )
    created = ddb.describe_table(TableName="probe-t")["Table"]["TableStatus"]
    ddb.get_waiter("table_exists").wait(TableName="probe-t", WaiterConfig={"Delay": 1})
    row(
        "DynamoDB",
        "CreateTable status lifecycle",
        supported=True,
        behaviour=True,
        result=f"initial status={created}; ACTIVE after waiter",
        limitation="asynchronous like real DynamoDB (moto is immediate): callers must wait",
        real_aws=False,
    )
    item = {
        "TableName": "probe-t",
        "Item": {"pk": {"S": "a"}},
        "ConditionExpression": "attribute_not_exists(pk)",
    }
    ddb.put_item(**item)
    _, cond = attempt(lambda: ddb.put_item(**item))
    _, txn = attempt(
        lambda: ddb.transact_write_items(
            TransactItems=[
                {"Put": {"TableName": "probe-t", "Item": {"pk": {"S": "b"}}}},
                {"Put": {**item}},
            ]
        )
    )
    b_absent = "Item" not in ddb.get_item(
        TableName="probe-t", Key={"pk": {"S": "b"}}, ConsistentRead=True
    )
    _, ttl_err = attempt(
        lambda: ddb.update_time_to_live(
            TableName="probe-t", TimeToLiveSpecification={"Enabled": True, "AttributeName": "exp"}
        )
    )
    ok = (
        cond == "ConditionalCheckFailedException"
        and txn == "TransactionCanceledException"
        and b_absent
    )
    row(
        "DynamoDB",
        "Conditional PutItem / TransactWriteItems atomicity / consistent GetItem",
        supported=True,
        behaviour=ok,
        result=f"cond={cond} txn={txn} rolled_back={b_absent}",
    )
    row(
        "DynamoDB",
        "UpdateTimeToLive",
        supported=ttl_err is None,
        behaviour=None,
        result=f"{ttl_err or 'accepted'}",
        limitation="TTL expiry timing not reproducible locally; application expiry-at-read is "
        "what Panasa relies on",
    )
    assert ok


# --- services the new runtime does NOT use (probe only) ----------------------------------------


def test_lambda_invoke_probe(settings: Any) -> None:
    lam = _sdk.client("lambda", settings)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("handler.py", "def handler(event, context):\n    return {'echo': event}\n")
    _, err = attempt(
        lambda: lam.create_function(
            FunctionName="probe-fn",
            Runtime="python3.12",
            Handler="handler.handler",
            Role="arn:aws:iam::000000000000:role/probe",
            Code={"ZipFile": buf.getvalue()},
        )
    )
    result = "create refused: " + str(err) if err else ""
    behaviour: bool | None = None
    if not err:
        # As on real AWS, a new function is Pending until it becomes Active.
        _, wait_err = attempt(
            lambda: lam.get_waiter("function_active_v2").wait(
                FunctionName="probe-fn", WaiterConfig={"Delay": 1, "MaxAttempts": 60}
            )
        )
        if wait_err:
            result = f"never became Active: {wait_err}; "
        out, ierr = attempt(lambda: lam.invoke(FunctionName="probe-fn", Payload=b'{"x":1}'))
        if ierr:
            result += f"invoke refused: {ierr}"
        else:
            payload = out["Payload"].read()
            behaviour = b'"echo"' in payload
            result = f"invoke status={out.get('StatusCode')} payload_ok={behaviour}"
    row(
        "Lambda",
        "CreateFunction/Invoke",
        supported=err is None,
        behaviour=behaviour,
        result=result,
        limitation="not used by the new runtime (legacy FastAPI only)",
    )


def test_step_functions_probe(settings: Any) -> None:
    sfn = _sdk.client("stepfunctions", settings)
    definition = json.dumps(
        {"StartAt": "P", "States": {"P": {"Type": "Pass", "Result": {"ok": 1}, "End": True}}}
    )
    created, err = attempt(
        lambda: sfn.create_state_machine(
            name="probe-sm", definition=definition, roleArn="arn:aws:iam::000000000000:role/probe"
        )
    )
    behaviour: bool | None = None
    result = f"create refused: {err}" if err else ""
    if not err:
        run = sfn.start_execution(stateMachineArn=created["stateMachineArn"], input="{}")
        status = "RUNNING"
        for _ in range(30):  # executions are asynchronous: poll with a delay
            desc = sfn.describe_execution(executionArn=run["executionArn"])
            status = desc["status"]
            if status != "RUNNING":
                break
            time.sleep(1)
        behaviour = status == "SUCCEEDED" and json.loads(desc.get("output", "{}")) == {"ok": 1}
        result = f"execution status={status}"
    row(
        "Step Functions",
        "CreateStateMachine/StartExecution/DescribeExecution",
        supported=err is None,
        behaviour=behaviour,
        result=result,
        limitation="not used by the new runtime (legacy FastAPI only)",
    )


def test_secrets_manager_probe(settings: Any) -> None:
    sm = _sdk.client("secretsmanager", settings)
    _, err = attempt(lambda: sm.create_secret(Name="panasa/probe", SecretString="s3cr3t-value"))
    value, gerr = attempt(lambda: sm.get_secret_value(SecretId="panasa/probe"))
    behaviour = value is not None and value.get("SecretString") == "s3cr3t-value"
    row(
        "Secrets Manager",
        "CreateSecret/GetSecretValue",
        supported=err is None,
        behaviour=behaviour if err is None else None,
        result=f"{err or gerr or 'round trip ok'}",
        limitation="not used by the new runtime (legacy FastAPI only); resource policies "
        "not evaluated",
    )


def test_sns_to_sqs_delivery_probe(settings: Any) -> None:
    sns, sqs = _sdk.client("sns", settings), _sdk.client("sqs", settings)
    topic = sns.create_topic(Name="probe-alerts")["TopicArn"]
    queue = sqs.create_queue(QueueName="probe-alerts-q")["QueueUrl"]
    arn = sqs.get_queue_attributes(QueueUrl=queue, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]
    sqs.set_queue_attributes(
        QueueUrl=queue,
        Attributes={
            "Policy": json.dumps(
                {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Principal": "*",
                            "Action": "sqs:SendMessage",
                            "Resource": arn,
                        }
                    ],
                }
            )
        },
    )
    sns.subscribe(TopicArn=topic, Protocol="sqs", Endpoint=arn)
    sns.publish(TopicArn=topic, Message='{"status":"failed"}')
    received: list[Any] = []
    for _ in range(5):
        received += sqs.receive_message(QueueUrl=queue, WaitTimeSeconds=2).get("Messages", [])
        if received:
            break
    behaviour = (
        bool(received) and json.loads(received[0]["Body"]).get("Message") == '{"status":"failed"}'
    )
    row(
        "SNS/SQS",
        "Publish -> SQS subscription delivery (verifier alerts)",
        supported=True,
        behaviour=behaviour,
        result=f"delivered={bool(received)}",
        limitation="delivery policy semantics not evaluated",
    )
    assert behaviour


def test_sts_identity_is_the_emulator_account(settings: Any) -> None:
    account = _sdk.client("sts", settings).get_caller_identity()["Account"]
    row(
        "STS",
        "GetCallerIdentity",
        supported=True,
        behaviour=account == "000000000000",
        result=f"account={account}",
        real_aws=False,
    )
    assert account == "000000000000"
