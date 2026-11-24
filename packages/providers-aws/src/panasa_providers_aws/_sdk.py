"""The ONLY module of the Panasa code base that imports the AWS SDK.

Imports are lazy: importing ``panasa_providers_aws`` does not load ``boto3``. Clients run
with the ECS task role (no static keys in production; see ``settings``). SDK calls are
blocking and are executed off the event loop with ``asyncio.to_thread``.

Clients use short timeouts and a small retry budget: a status read that cannot complete
quickly must fail closed rather than stall a run.
"""

import asyncio
from collections.abc import Callable
from typing import TYPE_CHECKING, Any, Final

if TYPE_CHECKING:  # D16F-C7: the slim install (no Harness) must import this module
    from panasa_providers_aws.settings import AwsProviderSettings

CONNECT_TIMEOUT_SECONDS: Final = 2
READ_TIMEOUT_SECONDS: Final = 2
MAX_ATTEMPTS: Final = 2

THROTTLING_CODES: Final = frozenset(
    {
        "ThrottlingException",
        "Throttling",
        "ProvisionedThroughputExceededException",
        "RequestLimitExceeded",
        "TooManyRequestsException",
    }
)


def client(service: str, settings: "AwsProviderSettings") -> Any:
    """A boto3 client for ``service`` in the configured region. The endpoint override is
    honoured only outside production (validated in ``settings``)."""
    import boto3  # the single AWS SDK import
    from botocore.config import Config

    session = boto3.session.Session(region_name=settings.region)
    return session.client(
        service,
        endpoint_url=settings.endpoint_url,
        config=Config(
            connect_timeout=CONNECT_TIMEOUT_SECONDS,
            read_timeout=READ_TIMEOUT_SECONDS,
            retries={"max_attempts": MAX_ATTEMPTS, "mode": "standard"},
        ),
    )


def error_code(exc: BaseException) -> str | None:
    """The AWS error code of an SDK ``ClientError`` (``None`` for transport errors)."""
    response = getattr(exc, "response", None)
    if isinstance(response, dict):
        code = response.get("Error", {}).get("Code")
        return code if isinstance(code, str) else None
    return None


def cancellation_codes(exc: BaseException) -> list[str]:
    """Per-item reasons of a cancelled DynamoDB transaction."""
    response = getattr(exc, "response", None)
    if not isinstance(response, dict):
        return []
    return [str(r.get("Code", "")) for r in response.get("CancellationReasons", []) or []]


async def call[T](fn: Callable[..., T], /, *args: Any, **kwargs: Any) -> T:
    """Run a blocking SDK call without blocking the event loop."""
    return await asyncio.to_thread(fn, *args, **kwargs)


def kms_client_for_profile(profile: str | None, region: str) -> Any:
    """PV-K1 only (``pv_k1``, run by the customer against its target account): a KMS client
    for a named credential profile, so the signer and an unauthorised principal can be
    exercised separately. Never used by a runtime or the Factory."""
    import boto3  # the single AWS SDK import
    from botocore.config import Config

    session = boto3.session.Session(profile_name=profile, region_name=region)
    return session.client(
        "kms",
        config=Config(
            connect_timeout=CONNECT_TIMEOUT_SECONDS,
            read_timeout=READ_TIMEOUT_SECONDS,
            retries={"max_attempts": MAX_ATTEMPTS, "mode": "standard"},
        ),
    )


F3A_ACCEPTANCE_SERVICES: Final = frozenset({"s3", "kms", "sns", "sqs", "sts"})


def acceptance_client_for_profile(service: str, profile: str | None, region: str) -> Any:
    """K2E2-F3a acceptance only (``tests/test_trust_audit_s3_live.py``, run by or with the
    customer against its non-production logging and workload accounts after approval): a client
    for a named credential profile, so the exporter, verifier, migration and an unauthorised
    principal are exercised separately. Never used by a runtime or the Factory."""
    if service not in F3A_ACCEPTANCE_SERVICES:
        raise ValueError(f"service not allowed for F3a acceptance: {service}")
    import boto3  # the single AWS SDK import
    from botocore.config import Config

    session = boto3.session.Session(profile_name=profile, region_name=region)
    return session.client(
        service,
        config=Config(
            connect_timeout=CONNECT_TIMEOUT_SECONDS,
            read_timeout=READ_TIMEOUT_SECONDS,
            retries={"max_attempts": MAX_ATTEMPTS, "mode": "standard"},
        ),
    )


# --- platform services (D16F-C2/C4) ----------------------------------------------------

PLATFORM_SERVICES: Final = frozenset({"secretsmanager", "cognito-idp", "s3"})
"""Client allow-list for the platform adapters: service-specific secret delivery at start-up
(``secret_files``, task role, named ARNs only), identity-provider global sign-out
(``cognito_sign_out``) and the Factory's artifact publishing (``artifact_store``, D16F-R3-R1,
AR-1123-1: one tenant prefix and key per store). Any other service is refused."""


def platform_client(service: str, region: str) -> Any:
    """A client with the task role's credentials (no static keys, no profiles)."""
    if service not in PLATFORM_SERVICES:
        raise PermissionError("service_not_allowed")
    import boto3  # the single AWS SDK import
    from botocore.config import Config

    session = boto3.session.Session(region_name=region)
    return session.client(
        service,
        config=Config(
            connect_timeout=CONNECT_TIMEOUT_SECONDS,
            read_timeout=READ_TIMEOUT_SECONDS,
            retries={"max_attempts": MAX_ATTEMPTS, "mode": "standard"},
        ),
    )


# --- Amazon Bedrock (Phase 5, MG-B4) ---------------------------------------------------

BEDROCK_SERVICES: Final = frozenset({"bedrock-runtime", "bedrock", "sts"})
"""Client allow-list for LOCAL_BEDROCK: inference (``bedrock-runtime``) and the read-only
preflight (``bedrock``, ``sts``). Any other service (DynamoDB, KMS, Secrets Manager, S3, …)
is refused, so a local Bedrock run can never touch customer infrastructure."""
BEDROCK_CONNECT_TIMEOUT_SECONDS: Final = 10


def bedrock_client(service: str, region: str, *, read_timeout_s: float) -> Any:
    """A Bedrock-family client. botocore retries are DISABLED (one attempt): the model
    gateway decides retries, and never retries a call whose billing is uncertain."""
    if service not in BEDROCK_SERVICES:
        raise PermissionError("service_not_allowed")
    import boto3  # the single AWS SDK import
    from botocore.config import Config

    session = boto3.session.Session(region_name=region)
    return session.client(
        service,
        config=Config(
            connect_timeout=BEDROCK_CONNECT_TIMEOUT_SECONDS,
            read_timeout=read_timeout_s,
            retries={"total_max_attempts": 1, "mode": "standard"},
        ),
    )


def credential_kind(region: str) -> str:
    """``temporary`` (STS/SSO session credentials), ``long_term`` (access keys without a
    session token — refused locally) or ``missing``. Never returns or logs a value."""
    import boto3

    try:
        credentials = boto3.session.Session(region_name=region).get_credentials()
        frozen = credentials.get_frozen_credentials() if credentials is not None else None
    except Exception:
        return "missing"
    if frozen is None or not frozen.access_key:
        return "missing"
    return "temporary" if frozen.token else "long_term"


_NOT_BILLED: Final = {
    "ThrottlingException": "model_rate_limited",
    "ServiceQuotaExceededException": "model_rate_limited",
    "TooManyRequestsException": "model_rate_limited",
    "ServiceUnavailableException": "model_unavailable",
    "ModelNotReadyException": "model_unavailable",
    "AccessDeniedException": "model_access_denied",
    "ResourceNotFoundException": "model_not_found",
    "ValidationException": "model_request_invalid",
    "UnrecognizedClientException": "model_credentials_unavailable",
    "ExpiredTokenException": "model_credentials_unavailable",
    "InvalidSignatureException": "model_credentials_unavailable",
}
_UNCERTAIN: Final = {
    "ModelTimeoutException": "model_timeout",
    "ModelErrorException": "model_unavailable",
    "InternalServerException": "model_unavailable",
}
_CREDENTIAL_ERRORS: Final = frozenset(
    {
        "NoCredentialsError",
        "PartialCredentialsError",
        "TokenRetrievalError",
        "SSOTokenLoadError",
        "UnauthorizedSSOTokenError",
        "CredentialRetrievalError",
        "NoAuthTokenError",
    }
)
_NOT_SENT: Final = frozenset({"ConnectTimeoutError", "EndpointConnectionError"})
_LOST_RESPONSE: Final = frozenset({"ReadTimeoutError", "ConnectionClosedError"})


def bedrock_failure(exc: BaseException) -> tuple[str, bool]:
    """Classify an SDK failure as ``(reason_code, billing_uncertain)``. Codes only.

    Not billed: throttling, unavailability before processing, access/validation errors,
    credential problems, and connection failures before the request was sent. Uncertain
    (the request may have been processed and billed): read timeouts and lost responses,
    model timeouts and model/internal errors, and anything unrecognised."""
    code = error_code(exc)
    if code is not None:
        if code in _NOT_BILLED:
            return _NOT_BILLED[code], False
        return _UNCERTAIN.get(code, "model_unavailable"), True
    name = type(exc).__name__
    if name in _CREDENTIAL_ERRORS:
        return "model_credentials_unavailable", False
    if name in _NOT_SENT:
        return "model_unavailable", False
    if name in _LOST_RESPONSE:
        return "model_timeout", True
    return "model_unavailable", True


# ``logs`` is used read-only, by F7 W5 criterion 10 (the ECS override probe's start-up log).
F6_ACCEPTANCE_SERVICES: Final = frozenset(
    {"s3", "kms", "sts", "dynamodb", "secretsmanager", "logs"}
)


def f6_acceptance_client_for_profile(service: str, profile: str, region: str) -> Any:
    """D16F F6 acceptance only (``tests/test_f6_security_live.py``; F6-D3, AR-1124-1), run by
    or with the customer against a NAMED non-production account after separate approval: a
    client for one named credential profile, so the publisher, each tenant runtime, the
    approval system and an outsider are exercised as separate principals. Never used by a
    runtime or the Factory. A profile is mandatory (no ambient credentials)."""
    if service not in F6_ACCEPTANCE_SERVICES:
        raise ValueError(f"service not allowed for F6 acceptance: {service}")
    if not profile:
        raise ValueError("a named credential profile is required for F6 acceptance")
    import boto3  # the single AWS SDK import
    from botocore.config import Config

    session = boto3.session.Session(profile_name=profile, region_name=region)
    return session.client(
        service,
        config=Config(
            connect_timeout=CONNECT_TIMEOUT_SECONDS,
            read_timeout=READ_TIMEOUT_SECONDS,
            retries={"max_attempts": MAX_ATTEMPTS, "mode": "standard"},
        ),
    )
