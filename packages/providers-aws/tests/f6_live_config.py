"""D16F F6 (F6-D3, AR-1124-1) and F7 W5: the gate in front of the real-AWS security acceptance
suite (``test_f6_security_live.py``) and its cleanup tool (``f6_live_cleanup.py``). The suite
runs ONLY when every condition holds; otherwise it is refused with a reason code. The refusals
are tested locally (``test_f6_live_refusals.py``), so the suite can be prepared without ever
contacting AWS.

Conditions (all required):

* ``PANASA_LIVE_ACCEPTANCE=f6`` (an explicit opt-in, not merely a configuration file);
* ``PANASA_F6_LIVE_CONFIG`` names a readable JSON configuration (below);
* the configuration names ONE non-production account (``environment`` is ``nonprod``, ``dev``
  or ``test``; ``account_id`` is 12 digits) and an ``approval_ref`` for the separate approval;
* every principal has its OWN credential profile: ``publisher``, ``runtime_a``,
  ``runtime_b``, ``approval_writer``, ``outsider`` (no two principals share a profile);
* no ambient credential variables are set (``AWS_ACCESS_KEY_ID``, ``AWS_SECRET_ACCESS_KEY``,
  ``AWS_SESSION_TOKEN``, ``AWS_PROFILE``): every call names its principal's profile;
* (F7 W5) the region is in ``ALLOWED_REGIONS``, a constant in THIS code, never configuration
  (``region_not_allowed``);
* (F7 W5) ``expected_roles`` names one distinct role ARN (``arn:aws:iam::<account>:role/<name>``)
  per principal, in ``account_id``;
* (F7 W5) every configured resource is in acceptance scope: the bucket matches
  ``^panasa-(nonprod|dev|test)-[a-z0-9-]+-<account_id>$``, the activation table name contains
  the environment, every tenant id starts with ``acceptance-``, and no configured name contains
  ``production`` or a ``prod`` that is not part of ``nonprod``;
* (F7 W5) ``PANASA_F6_EVIDENCE_DIR`` names an existing directory for the evidence, the report
  and the cleanup manifest;
* (F7 W5) ``PANASA_F6_APPROVAL_FILE`` names an approval record (JSON: ``approval_ref``,
  ``account_id``, ``region``, ``approver``, ``scope`` = ``"f6-acceptance"``, ``expires_at``
  RFC 3339 UTC) that matches the configuration and is unexpired.

**The approval file is tracking only. It is NOT proof of authorisation**: anyone can write it.
The authorisation itself lives in the customer's change system under ``approval_ref``; the file
only stops a run whose configuration drifted from what was approved, or whose approval window
has passed.

At run time each profile's STS identity must be the assumed-role form of exactly its expected
role (``arn:aws:sts::<account>:assumed-role/<name>/<session>``), checked by the suite before
any other call; a mismatch stops the run (``role_identity_mismatch``).

Configuration::

    {
      "environment": "nonprod", "account_id": "111111111111", "region": "eu-west-2",
      "approval_ref": "CHG-....",
      "bucket": "panasa-nonprod-artifacts-111111111111",
      "tenants": {"a": "acceptance-a", "b": "acceptance-b"},
      "tenant_kms_keys": {"a": "arn:aws:kms:...", "b": "arn:aws:kms:..."},
      "activation_table": "panasa-nonprod-activations",
      "runner_in_vpc": false,
      "profiles": {"publisher": "...", "runtime_a": "...", "runtime_b": "...",
                   "approval_writer": "...", "outsider": "..."},
      "expected_roles": {"publisher": "arn:aws:iam::111111111111:role/...", ...},
      "break_glass_profile": null,
      "tenant_runtime": null,
      "revocation_secrets": {"a": "arn:aws:secretsmanager:eu-west-2:111111111111:secret:..."},
      "revocation_poll_seconds": 60,
      "revocation_check": null,
      "ecs_override_probe": null,
      "terraform_plan_json": null
    }

``runner_in_vpc``: the bucket only admits the publisher and runtimes through the S3 gateway
endpoint, so the separation tests need a runner INSIDE the VPC, and the endpoint test needs one
OUTSIDE it (two runs). ``break_glass_profile`` (optional) enables the governance-bypass check.
``tenant_runtime`` (optional: ``{"chat_url": ..., "token_file": ...,
"service_restart_profile": ..., "phase": "before"|"after"}``) enables the end-to-end revocation
and restart check (criterion 8).

Optional F7 criteria:

* ``revocation_secrets`` (tenant key -> Secrets Manager ARN in the account and region) and
  ``revocation_check`` (``{"phase": "baseline"|"revoked", "tenant": "a",
  "secret_version_id": ...}``, needs ``tenant_runtime``): criterion 9, revocation propagation
  within ``revocation_poll_seconds`` (default 60, bounds 30-900) plus a margin;
* ``ecs_override_probe`` (``{"log_group": ..., "log_stream_prefix": ..., "reader": <principal,
  default "publisher">}``): criterion 10, the probe task's start-up refusal, read from
  CloudWatch Logs (read-only);
* ``terraform_plan_json`` (path to ``terraform show -json`` output made by the customer):
  criterion 11, parsed locally only."""

import json
import re
import secrets
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Final

ENABLE: Final = "PANASA_LIVE_ACCEPTANCE"
CONFIG: Final = "PANASA_F6_LIVE_CONFIG"
APPROVAL_FILE: Final = "PANASA_F6_APPROVAL_FILE"
EVIDENCE_DIR: Final = "PANASA_F6_EVIDENCE_DIR"
PRINCIPALS: Final = ("publisher", "runtime_a", "runtime_b", "approval_writer", "outsider")
NONPRODUCTION: Final = frozenset({"nonprod", "dev", "test"})
ALLOWED_REGIONS: Final = frozenset({"eu-west-2"})  # code, never configuration
APPROVAL_SCOPE: Final = "f6-acceptance"
TENANT_PREFIX: Final = "acceptance-"
AMBIENT: Final = ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_PROFILE")
REVOCATION_POLL_DEFAULT: Final = 60
REVOCATION_POLL_BOUNDS: Final = (30, 900)
APPROVAL_NOTICE: Final = (
    "The approval file is tracking only and is NOT proof of authorisation; the authorisation "
    "lives in the customer's change system under approval_ref."
)
_ACCOUNT: Final = re.compile(r"^[0-9]{12}$")
_ROLE_NAME: Final = r"[A-Za-z0-9+=,.@_-]{1,64}"
RUN_ID: Final = re.compile(r"^[0-9]{10,}-[0-9a-f]{8}$")


class AcceptanceRefusedError(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True)
class LiveConfig:
    data: dict[str, Any]
    evidence_dir: Path | None = None
    approval: dict[str, Any] | None = None

    @property
    def account_id(self) -> str:
        return str(self.data["account_id"])

    @property
    def region(self) -> str:
        return str(self.data["region"])

    def profile(self, principal: str) -> str:
        return str(self.data["profiles"][principal])

    def expected_role(self, principal: str) -> str:
        return str(self.data["expected_roles"][principal])

    def tenant(self, key: str) -> str:
        return str(self.data["tenants"][key])

    @property
    def revocation_poll_seconds(self) -> int:
        return int(self.data.get("revocation_poll_seconds") or REVOCATION_POLL_DEFAULT)


def is_production_name(name: str) -> bool:
    """``production`` anywhere, or ``prod`` anywhere that is not part of ``nonprod``."""
    lowered = name.lower()
    return "production" in lowered or "prod" in lowered.replace("nonprod", "")


def role_name(role_arn: str, account_id: str) -> str | None:
    """The role name of ``arn:aws:iam::<account_id>:role/<name>`` (no path), else ``None``."""
    match = re.fullmatch(rf"arn:aws:iam::{re.escape(account_id)}:role/({_ROLE_NAME})", role_arn)
    return match.group(1) if match else None


def role_identity_matches(sts_arn: str, expected_role_arn: str, account_id: str) -> bool:
    """True only if ``sts_arn`` is ``arn:aws:sts::<account>:assumed-role/<name>/<session>`` for
    exactly the expected role (an IAM user, root, another role or account all fail)."""
    name = role_name(expected_role_arn, account_id)
    if name is None:
        return False
    pattern = rf"arn:aws:sts::{re.escape(account_id)}:assumed-role/{re.escape(name)}/[^/]+"
    return re.fullmatch(pattern, sts_arn) is not None


def new_run_id(now: datetime | None = None) -> str:
    moment = now or datetime.now(UTC)
    return f"{int(moment.timestamp())}-{secrets.token_hex(4)}"


def key_prefix(tenant_id: str, run_id: str) -> str:
    return f"tenants/{tenant_id}/artifacts/f6-acceptance-{run_id}-"


def bucket_in_scope(bucket: str, data: Mapping[str, Any]) -> bool:
    account = re.escape(str(data.get("account_id", "")))
    return re.fullmatch(
        rf"panasa-(nonprod|dev|test)-[a-z0-9-]+-{account}", bucket
    ) is not None and not is_production_name(bucket)


def table_in_scope(table: str, data: Mapping[str, Any]) -> bool:
    environment = str(data.get("environment", ""))
    return bool(environment) and environment in table and not is_production_name(table)


def check_object_scope(
    data: Mapping[str, Any], bucket: str, tenant_id: str, key: str, run_id: str
) -> None:
    """Every mutating S3 call re-checks this first (``bucket_out_of_scope``,
    ``tenant_out_of_scope``, ``key_out_of_scope``)."""
    if bucket != data.get("bucket") or not bucket_in_scope(bucket, data):
        raise AcceptanceRefusedError("bucket_out_of_scope")
    if not tenant_id.startswith(TENANT_PREFIX) or tenant_id not in data["tenants"].values():
        raise AcceptanceRefusedError("tenant_out_of_scope")
    prefix = key_prefix(tenant_id, run_id)
    if (
        not RUN_ID.fullmatch(run_id)
        or not key.startswith(prefix)
        or len(key) <= len(prefix)
        or ".." in key
    ):
        raise AcceptanceRefusedError("key_out_of_scope")


def check_table_scope(data: Mapping[str, Any], table: str, tenant_id: str) -> None:
    """Every mutating DynamoDB call re-checks this first."""
    if table != data.get("activation_table") or not table_in_scope(table, data):
        raise AcceptanceRefusedError("activation_table_out_of_scope")
    if not tenant_id.startswith(TENANT_PREFIX) or tenant_id not in data["tenants"].values():
        raise AcceptanceRefusedError("tenant_out_of_scope")


def _secret_arn_in_scope(arn: Any, data: Mapping[str, Any]) -> bool:
    pattern = (
        rf"arn:aws:secretsmanager:{re.escape(str(data['region']))}:"
        rf"{re.escape(str(data['account_id']))}:secret:[A-Za-z0-9/_+=.@-]+"
    )
    return isinstance(arn, str) and re.fullmatch(pattern, arn) is not None


def _check_roles(data: Mapping[str, Any]) -> None:
    roles = data.get("expected_roles")
    if not isinstance(roles, dict) or any(not roles.get(p) for p in PRINCIPALS):
        raise AcceptanceRefusedError("expected_roles_incomplete")
    for principal in PRINCIPALS:
        arn = roles[principal]
        if not isinstance(arn, str) or role_name(arn, str(data["account_id"])) is None:
            raise AcceptanceRefusedError("expected_role_invalid")
    if len({roles[p] for p in PRINCIPALS}) != len(PRINCIPALS):
        raise AcceptanceRefusedError("expected_roles_shared")


def _check_scope(data: Mapping[str, Any]) -> None:
    tenants = data["tenants"]
    if not isinstance(tenants, dict):
        raise AcceptanceRefusedError("tenant_out_of_scope")
    names: list[str] = [
        str(data["bucket"]),
        str(data["activation_table"]),
        *map(str, tenants.values()),
        *map(str, data["expected_roles"].values()),
    ]
    revocation = data.get("revocation_secrets")
    if isinstance(revocation, dict):
        names.extend(map(str, revocation.values()))
    probe = data.get("ecs_override_probe")
    if isinstance(probe, dict):
        names.extend(str(probe.get(k, "")) for k in ("log_group", "log_stream_prefix"))
    if any(is_production_name(name) for name in names):
        raise AcceptanceRefusedError("production_name_refused")
    if not bucket_in_scope(str(data["bucket"]), data):
        raise AcceptanceRefusedError("bucket_out_of_scope")
    if not table_in_scope(str(data["activation_table"]), data):
        raise AcceptanceRefusedError("activation_table_out_of_scope")
    if any(not str(t).startswith(TENANT_PREFIX) for t in tenants.values()):
        raise AcceptanceRefusedError("tenant_out_of_scope")


def _check_optional(data: Mapping[str, Any]) -> None:
    revocation = data.get("revocation_secrets")
    if revocation is not None and (
        not isinstance(revocation, dict)
        or any(
            k not in data["tenants"] or not _secret_arn_in_scope(v, data)
            for k, v in revocation.items()
        )
    ):
        raise AcceptanceRefusedError("revocation_secret_invalid")
    poll = data.get("revocation_poll_seconds", REVOCATION_POLL_DEFAULT)
    low, high = REVOCATION_POLL_BOUNDS
    if isinstance(poll, bool) or not isinstance(poll, int) or not low <= poll <= high:
        raise AcceptanceRefusedError("revocation_poll_seconds_invalid")
    check = data.get("revocation_check")
    if check is not None and (
        not isinstance(check, dict)
        or check.get("phase") not in {"baseline", "revoked"}
        or check.get("tenant") not in (revocation or {})
        or not data.get("tenant_runtime")
    ):
        raise AcceptanceRefusedError("revocation_check_invalid")
    probe = data.get("ecs_override_probe")
    if probe is not None and (
        not isinstance(probe, dict)
        or any(
            not isinstance(probe.get(k), str) or not probe[k]
            for k in ("log_group", "log_stream_prefix")
        )
        or probe.get("reader", "publisher") not in PRINCIPALS
    ):
        raise AcceptanceRefusedError("ecs_override_probe_invalid")
    plan = data.get("terraform_plan_json")
    if plan is not None and (not isinstance(plan, str) or not plan):
        raise AcceptanceRefusedError("terraform_plan_json_invalid")


def parse_utc(value: Any) -> datetime | None:
    """An RFC 3339 timestamp in UTC (``Z`` or ``+00:00``), else ``None``."""
    if not isinstance(value, str) or not value.endswith(("Z", "+00:00")):
        return None
    try:
        moment = datetime.fromisoformat(value)
    except ValueError:
        return None
    if moment.tzinfo is None or moment.utcoffset() != timedelta(0):
        return None
    return moment


def load_approval(env: Mapping[str, str], data: Mapping[str, Any], now: datetime) -> dict[str, Any]:
    """The approval RECORD. Tracking only, NOT proof of authorisation (see module docstring)."""
    path = env.get(APPROVAL_FILE, "")
    if not path:
        raise AcceptanceRefusedError("approval_file_missing")
    try:
        approval = json.loads(Path(path).read_text(encoding="utf-8"))
    except OSError:
        raise AcceptanceRefusedError("approval_file_unreadable") from None
    except ValueError:
        raise AcceptanceRefusedError("approval_file_malformed") from None
    fields = ("approval_ref", "account_id", "region", "approver", "scope", "expires_at")
    if not isinstance(approval, dict) or any(
        not isinstance(approval.get(f), str) or not approval[f] for f in fields
    ):
        raise AcceptanceRefusedError("approval_file_malformed")
    expires = parse_utc(approval["expires_at"])
    if expires is None:
        raise AcceptanceRefusedError("approval_file_malformed")
    if approval["scope"] != APPROVAL_SCOPE:
        raise AcceptanceRefusedError("approval_file_scope_invalid")
    if any(approval[k] != str(data[k]) for k in ("approval_ref", "account_id", "region")):
        raise AcceptanceRefusedError("approval_file_mismatch")
    if now >= expires:
        raise AcceptanceRefusedError("approval_file_expired")
    return approval


def load_live_config(env: Mapping[str, str], now: datetime | None = None) -> LiveConfig:
    """Raises ``AcceptanceRefusedError`` with a reason code unless every condition holds.
    ``now`` is injectable for tests (approval expiry)."""
    if env.get(ENABLE) != "f6":
        raise AcceptanceRefusedError("not_enabled")
    if any(env.get(name) for name in AMBIENT):
        raise AcceptanceRefusedError("ambient_credentials_present")
    path = env.get(CONFIG, "")
    if not path:
        raise AcceptanceRefusedError("config_missing")
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except OSError:
        raise AcceptanceRefusedError("config_unreadable") from None
    except ValueError:
        raise AcceptanceRefusedError("config_malformed") from None
    if not isinstance(data, dict):
        raise AcceptanceRefusedError("config_malformed")
    if data.get("environment") not in NONPRODUCTION:
        raise AcceptanceRefusedError("environment_not_nonproduction")
    if not _ACCOUNT.fullmatch(str(data.get("account_id", ""))):
        raise AcceptanceRefusedError("account_id_invalid")
    if not data.get("approval_ref"):
        raise AcceptanceRefusedError("approval_ref_missing")
    profiles = data.get("profiles")
    if not isinstance(profiles, dict) or any(not profiles.get(p) for p in PRINCIPALS):
        raise AcceptanceRefusedError("profiles_incomplete")
    if len({profiles[p] for p in PRINCIPALS}) != len(PRINCIPALS):
        raise AcceptanceRefusedError("profiles_shared")
    for key in ("region", "bucket", "tenants", "tenant_kms_keys", "activation_table"):
        if not data.get(key):
            raise AcceptanceRefusedError(f"missing:{key}")
    if not isinstance(data["region"], str) or data["region"] not in ALLOWED_REGIONS:
        raise AcceptanceRefusedError("region_not_allowed")
    _check_roles(data)
    _check_scope(data)
    _check_optional(data)
    evidence = env.get(EVIDENCE_DIR, "")
    if not evidence or not Path(evidence).is_dir():
        raise AcceptanceRefusedError("evidence_dir_missing")
    approval = load_approval(env, data, now or datetime.now(UTC))
    return LiveConfig(data, Path(evidence), approval)
