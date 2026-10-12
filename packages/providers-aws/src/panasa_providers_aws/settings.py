"""Deployment configuration for the AWS providers (validated, fail closed).

Every value comes from the deployment environment (customer templates). Problems are
reported as ``code:VARIABLE`` only — never the value. PRODUCTION additionally requires every
store, TLS for Redis, a customer trust-anchor document, the ECS task role (no static access
keys) and no endpoint override.

Lifecycle values implement the approved decisions:
- KR-1: subject keys rotate within 90 days (``PANASA_SUBJECT_KEY_ROTATION_MAX_DAYS`` ≤ 90).
- OR-1: orphaned checkpoint payloads are swept daily at the latest and never before they are
  one hour old (``PANASA_ORPHAN_SWEEP_INTERVAL_HOURS`` ≤ 24, ``PANASA_ORPHAN_MIN_AGE_SECONDS``
  ≥ 3600).
- PC-2: Redis holds rate-limit counters only; monetary budgets live in DynamoDB.
- CS-1: the approval early-expiry margin and the drift alarm are Core constants and are not
  configurable here.
"""

import re
from collections.abc import Mapping
from typing import Final

from agent_harness.composition import ProviderConfigurationError
from panasa_runtime_core.contracts.common import CoreModel
from panasa_runtime_core.registry import RuntimeEnvironment

ENV_RUNTIME_ENVIRONMENT: Final = "RUNTIME_ENVIRONMENT"
ENV_REGION: Final = "AWS_REGION"
ENV_ENDPOINT: Final = "PANASA_AWS_ENDPOINT_URL"
ENV_REDIS_URL: Final = "PANASA_RATE_LIMIT_REDIS_URL"
ENV_TRUST_ANCHORS_FILE: Final = "PANASA_TRUST_ANCHORS_FILE"
ENV_ALERTS_TOPIC: Final = "PANASA_AWS_ALERTS_TOPIC_ARN"
ENV_INVALIDATION_TOPIC: Final = "PANASA_AWS_INVALIDATION_TOPIC_ARN"
ENV_RUN_PAYLOAD_BUCKET: Final = "PANASA_AWS_RUN_PAYLOAD_BUCKET"
ENV_ROTATION_DAYS: Final = "PANASA_SUBJECT_KEY_ROTATION_MAX_DAYS"
ENV_ORPHAN_MIN_AGE: Final = "PANASA_ORPHAN_MIN_AGE_SECONDS"
ENV_ORPHAN_SWEEP_HOURS: Final = "PANASA_ORPHAN_SWEEP_INTERVAL_HOURS"

TABLE_VARIABLES: Final = {
    "definitions": "PANASA_AWS_DEFINITIONS_TABLE",
    "activations": "PANASA_AWS_ACTIVATIONS_TABLE",
    "run_state": "PANASA_AWS_RUN_STATE_TABLE",
    "reviews": "PANASA_AWS_REVIEWS_TABLE",
    "budgets": "PANASA_AWS_BUDGETS_TABLE",
    "reconciliation": "PANASA_AWS_RECONCILIATION_TABLE",
    "subject_keys": "PANASA_AWS_SUBJECT_KEYS_TABLE",
    "audit": "PANASA_AWS_AUDIT_TABLE",
}
STATIC_CREDENTIAL_VARIABLES: Final = (
    "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
)

MAX_ROTATION_DAYS: Final = 90
MIN_ORPHAN_AGE_SECONDS: Final = 3600
MAX_ORPHAN_SWEEP_HOURS: Final = 24

_REGION = re.compile(r"^[a-z]{2}(-gov|-iso[a-z]?)?-[a-z]+-\d$")
_TABLE = re.compile(r"^[A-Za-z0-9_.-]{3,255}$")
_BUCKET = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")
_TOPIC = re.compile(r"^arn:aws[a-z-]*:sns:([a-z0-9-]+):\d{12}:[A-Za-z0-9_-]{1,256}$")


class AwsProviderSettings(CoreModel):
    environment: RuntimeEnvironment
    region: str
    tables: dict[str, str]
    run_payload_bucket: str | None
    alerts_topic_arn: str | None
    invalidation_topic_arn: str | None
    rate_limit_redis_url: str | None
    trust_anchors_file: str | None
    endpoint_url: str | None
    subject_key_rotation_max_days: int
    orphan_min_age_seconds: int
    orphan_sweep_interval_hours: int


def _int(
    env: Mapping[str, str], name: str, default: int, low: int, high: int, problems: list[str]
) -> int:
    raw = env.get(name)
    if raw is None:
        return default
    if not raw.isdigit() or not low <= int(raw) <= high:
        problems.append(f"invalid:{name}")
        return default
    return int(raw)


def load_aws_settings(env: Mapping[str, str]) -> AwsProviderSettings:
    """Parse and validate. Raises ``ProviderConfigurationError`` (codes only)."""
    problems: list[str] = []
    raw_environment = env.get(ENV_RUNTIME_ENVIRONMENT)
    try:
        environment = RuntimeEnvironment(raw_environment or "")
    except ValueError:
        raise ProviderConfigurationError([f"invalid:{ENV_RUNTIME_ENVIRONMENT}"]) from None
    production = environment is RuntimeEnvironment.PRODUCTION

    region = env.get(ENV_REGION, "")
    if not region:
        problems.append(f"missing:{ENV_REGION}")
    elif not _REGION.match(region):
        problems.append(f"invalid:{ENV_REGION}")

    tables: dict[str, str] = {}
    for key, name in TABLE_VARIABLES.items():
        value = env.get(name)
        if value is None:
            if production:
                problems.append(f"missing:{name}")
        elif not _TABLE.match(value):
            problems.append(f"invalid:{name}")
        else:
            tables[key] = value

    bucket = env.get(ENV_RUN_PAYLOAD_BUCKET)
    if bucket is None:
        if production:
            problems.append(f"missing:{ENV_RUN_PAYLOAD_BUCKET}")
    elif not _BUCKET.match(bucket) or ".." in bucket:
        problems.append(f"invalid:{ENV_RUN_PAYLOAD_BUCKET}")

    topics: dict[str, str | None] = {}
    for name, required in ((ENV_ALERTS_TOPIC, True), (ENV_INVALIDATION_TOPIC, False)):
        value = env.get(name)
        topics[name] = value
        if value is None:
            if production and required:
                problems.append(f"missing:{name}")
            continue
        match = _TOPIC.match(value)
        if match is None:
            problems.append(f"invalid:{name}")
        elif region and match.group(1) != region:
            problems.append(f"region_mismatch:{name}")

    redis_url = env.get(ENV_REDIS_URL)
    if redis_url is None:
        if production:
            problems.append(f"missing:{ENV_REDIS_URL}")
    elif not redis_url.startswith(("rediss://", "redis://")):
        problems.append(f"invalid:{ENV_REDIS_URL}")
    elif production and not redis_url.startswith("rediss://"):
        problems.append(f"tls_required:{ENV_REDIS_URL}")

    anchors = env.get(ENV_TRUST_ANCHORS_FILE)
    if anchors is None and production:
        problems.append(f"missing:{ENV_TRUST_ANCHORS_FILE}")

    endpoint = env.get(ENV_ENDPOINT)
    if endpoint is not None and production:
        problems.append(f"forbidden_in_production:{ENV_ENDPOINT}")
    if production:
        problems += [
            f"forbidden_in_production:{name}" for name in STATIC_CREDENTIAL_VARIABLES if name in env
        ]

    rotation = _int(env, ENV_ROTATION_DAYS, MAX_ROTATION_DAYS, 1, MAX_ROTATION_DAYS, problems)
    orphan_age = _int(
        env, ENV_ORPHAN_MIN_AGE, MIN_ORPHAN_AGE_SECONDS, MIN_ORPHAN_AGE_SECONDS, 7 * 86400, problems
    )
    sweep = _int(
        env, ENV_ORPHAN_SWEEP_HOURS, MAX_ORPHAN_SWEEP_HOURS, 1, MAX_ORPHAN_SWEEP_HOURS, problems
    )

    if problems:
        raise ProviderConfigurationError(sorted(set(problems)))
    return AwsProviderSettings(
        environment=environment,
        region=region,
        tables=tables,
        run_payload_bucket=bucket,
        alerts_topic_arn=topics[ENV_ALERTS_TOPIC],
        invalidation_topic_arn=topics[ENV_INVALIDATION_TOPIC],
        rate_limit_redis_url=redis_url,
        trust_anchors_file=anchors,
        endpoint_url=endpoint,
        subject_key_rotation_max_days=rotation,
        orphan_min_age_seconds=orphan_age,
        orphan_sweep_interval_hours=sweep,
    )
