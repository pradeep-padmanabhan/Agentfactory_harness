"""Trusted deployment configuration (I-9).

The runtime environment and the key-retention policy come ONLY from the deployment's
environment variables (set by the customer's deployment templates), never from request
input. Nothing defaults to DEVELOPMENT or TEST: ``RUNTIME_ENVIRONMENT`` must be present and
exactly one of ``production``/``development``/``test``. Every problem is reported by
variable name and code, never by value.
"""

from collections.abc import Mapping
from datetime import timedelta
from typing import Final

from panasa_runtime_core.config import RuntimeConfig, RuntimeConfigError
from panasa_runtime_core.config.runtime_config import ENV_ENVIRONMENT
from panasa_runtime_core.contracts.common import CoreModel
from panasa_runtime_core.contracts.subject import KeyRetentionPolicy
from panasa_runtime_core.registry import RuntimeEnvironment
from pydantic import ValidationError

from agent_harness.errors import HarnessStartupError

ENV_ALLOW_PIN_ONLY: Final = "PANASA_ALLOW_PIN_ONLY"
"""Development/test only: ``true`` permits the unsigned pin-only path. Refused in PRODUCTION."""
ENV_MAX_APPROVAL_HOURS: Final = "SUBJECT_KEY_MAX_APPROVAL_HOURS"
ENV_MAX_CHECKPOINT_HOURS: Final = "SUBJECT_KEY_MAX_CHECKPOINT_HOURS"
ENV_RESUME_WINDOW_HOURS: Final = "SUBJECT_KEY_RESUME_WINDOW_HOURS"
ENV_SAFETY_MARGIN_HOURS: Final = "SUBJECT_KEY_SAFETY_MARGIN_HOURS"
ENV_MODEL_CALL_RESERVATION_USD: Final = "QUOTA_MODEL_CALL_RESERVATION_USD"
"""Amount held against the monthly budget before each model call (draft.8 C8-5). It is a
HOLD, not a maximum call cost: the customer sets it to at least the worst-case cost of one
call at the definition's ``max_tokens``. Required in PRODUCTION (A43-3); the default below
is a temporary development setting only."""
DEFAULT_MODEL_CALL_RESERVATION_USD: Final = 0.10
MAX_MODEL_CALL_RESERVATION_USD: Final = 1000.0

_RETENTION_VARIABLES: Final = {
    ENV_MAX_APPROVAL_HOURS: "max_approval_lifetime",
    ENV_MAX_CHECKPOINT_HOURS: "max_checkpoint_lifetime",
    ENV_RESUME_WINDOW_HOURS: "max_resume_window",
    ENV_SAFETY_MARGIN_HOURS: "safety_margin",
}


class DeploymentConfig(CoreModel):
    """Everything the Harness takes from the deployment; nothing from requests."""

    runtime: RuntimeConfig
    retention: KeyRetentionPolicy
    allow_pin_only: bool
    model_call_reservation_usd: float = DEFAULT_MODEL_CALL_RESERVATION_USD

    @property
    def environment(self) -> RuntimeEnvironment:
        return self.runtime.environment


def _environment(env: Mapping[str, str], problems: list[str]) -> RuntimeEnvironment | None:
    raw = env.get(ENV_ENVIRONMENT)
    if raw is None or raw == "":
        problems.append(f"missing:{ENV_ENVIRONMENT}")
        return None
    try:
        return RuntimeEnvironment(raw)  # exact, case-sensitive, no trimming
    except ValueError:
        problems.append(f"invalid:{ENV_ENVIRONMENT}")
        return None


def _allow_pin_only(
    env: Mapping[str, str], environment: RuntimeEnvironment | None, problems: list[str]
) -> bool:
    raw = env.get(ENV_ALLOW_PIN_ONLY)
    if raw is None:
        return False
    if environment is RuntimeEnvironment.PRODUCTION:
        problems.append(f"forbidden_in_production:{ENV_ALLOW_PIN_ONLY}")
        return False
    if raw not in ("true", "false"):
        problems.append(f"invalid:{ENV_ALLOW_PIN_ONLY}")
        return False
    return raw == "true"


def _retention(env: Mapping[str, str], problems: list[str]) -> KeyRetentionPolicy | None:
    values: dict[str, timedelta] = {}
    for variable, field in _RETENTION_VARIABLES.items():
        raw = env.get(variable)
        if raw is None:
            continue  # Core defaults are the safe (longest) values
        if not raw.isdigit():
            problems.append(f"invalid:{variable}")
            continue
        values[field] = timedelta(hours=int(raw))
    try:
        return KeyRetentionPolicy(**values)
    except ValidationError:
        problems.append("invalid:subject_key_retention_policy")
        return None


def _reservation(
    env: Mapping[str, str], environment: RuntimeEnvironment | None, problems: list[str]
) -> float:
    raw = env.get(ENV_MODEL_CALL_RESERVATION_USD)
    if raw is None:
        if environment is RuntimeEnvironment.PRODUCTION:
            problems.append(f"missing:{ENV_MODEL_CALL_RESERVATION_USD}")
        return DEFAULT_MODEL_CALL_RESERVATION_USD
    try:
        value = float(raw)
    except ValueError:
        value = -1.0
    if not 0 < value <= MAX_MODEL_CALL_RESERVATION_USD:
        problems.append(f"invalid:{ENV_MODEL_CALL_RESERVATION_USD}")
        return DEFAULT_MODEL_CALL_RESERVATION_USD
    return value


def load_deployment_config(env: Mapping[str, str]) -> DeploymentConfig:
    """Parse the deployment environment. Raises ``HarnessStartupError`` on any problem."""
    problems: list[str] = []
    environment = _environment(env, problems)
    allow_pin_only = _allow_pin_only(env, environment, problems)
    retention = _retention(env, problems)
    reservation = _reservation(env, environment, problems)
    runtime: RuntimeConfig | None = None
    try:
        runtime = RuntimeConfig.from_env(env)
    except RuntimeConfigError as exc:
        problems.extend(f"{code}:{name}" for code, name in exc.problems)
    if problems or runtime is None or retention is None or environment is None:
        raise HarnessStartupError(sorted(set(problems)))
    return DeploymentConfig(
        runtime=runtime,
        retention=retention,
        allow_pin_only=allow_pin_only,
        model_call_reservation_usd=reservation,
    )
