"""Trusted deployment configuration (I-9).

The runtime environment and the key-retention policy come ONLY from the deployment's
environment variables (set by the customer's deployment templates), never from request
input. Nothing defaults to DEVELOPMENT or TEST: ``RUNTIME_ENVIRONMENT`` must be present and
exactly one of ``production``/``development``/``test``. Every problem is reported by
variable name and code, never by value.
"""

from collections.abc import Mapping
from datetime import timedelta
from enum import StrEnum
from typing import Final

from panasa_runtime_core.config import RuntimeConfig, RuntimeConfigError
from panasa_runtime_core.config.runtime_config import ENV_ENVIRONMENT
from panasa_runtime_core.contracts.common import CoreModel
from panasa_runtime_core.contracts.context import DEFAULT_MAX_CONTEXT_CHARS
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
ENV_MODEL_CONTEXT_MAX_CHARS: Final = "MODEL_CONTEXT_MAX_CHARS"
"""Total model-context limit (characters) for one model call (draft.9). Optional; default
Core ``DEFAULT_MAX_CONTEXT_CHARS``. Set it below the model's context window."""
MIN_MODEL_CONTEXT_CHARS: Final = 1_000
MAX_MODEL_CONTEXT_CHARS: Final = 10_000_000
MAX_MODEL_CALL_RESERVATION_USD: Final = 1000.0

ENV_DEPLOYMENT_TARGET: Final = "PANASA_DEPLOYMENT_TARGET"
ENV_MODEL_MODE: Final = "PANASA_MODEL_MODE"


class DeploymentTarget(StrEnum):
    """Where the runtime runs (Phase 5, H-1). ``local`` is a developer workstation."""

    LOCAL = "local"
    PANASA_AWS = "panasa_aws"
    CUSTOMER_AWS = "customer_aws"


class ModelMode(StrEnum):
    """Which model path is wired (Phase 5, H-1). ``mock`` is deterministic and offline."""

    MOCK = "mock"
    BEDROCK = "bedrock"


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
    model_context_max_chars: int = DEFAULT_MAX_CONTEXT_CHARS
    deployment_target: DeploymentTarget = DeploymentTarget.LOCAL
    model_mode: ModelMode = ModelMode.MOCK

    @property
    def is_local_test_mode(self) -> bool:
        """LOCAL_MOCK or LOCAL_BEDROCK: never production (refused at load)."""
        return self.deployment_target is DeploymentTarget.LOCAL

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


def _context_limit(env: Mapping[str, str], problems: list[str]) -> int:
    raw = env.get(ENV_MODEL_CONTEXT_MAX_CHARS)
    if raw is None:
        return DEFAULT_MAX_CONTEXT_CHARS
    if not raw.isdigit() or not MIN_MODEL_CONTEXT_CHARS <= int(raw) <= MAX_MODEL_CONTEXT_CHARS:
        problems.append(f"invalid:{ENV_MODEL_CONTEXT_MAX_CHARS}")
        return DEFAULT_MAX_CONTEXT_CHARS
    return int(raw)


def _mode(
    env: Mapping[str, str], environment: RuntimeEnvironment | None, problems: list[str]
) -> tuple[DeploymentTarget, ModelMode]:
    """Production must name a non-local target and the real model path explicitly; local
    and mock are refused there. Development/test default to LOCAL_MOCK (offline). Test
    never selects a paid model (LOCAL_BEDROCK is development only)."""
    production = environment is RuntimeEnvironment.PRODUCTION
    raw_target = env.get(ENV_DEPLOYMENT_TARGET)
    raw_mode = env.get(ENV_MODEL_MODE)
    target, mode = DeploymentTarget.LOCAL, ModelMode.MOCK
    if raw_target is None:
        if production:
            problems.append(f"missing:{ENV_DEPLOYMENT_TARGET}")
    else:
        try:
            target = DeploymentTarget(raw_target)
        except ValueError:
            problems.append(f"invalid:{ENV_DEPLOYMENT_TARGET}")
    if raw_mode is None:
        if production:
            problems.append(f"missing:{ENV_MODEL_MODE}")
    else:
        try:
            mode = ModelMode(raw_mode)
        except ValueError:
            problems.append(f"invalid:{ENV_MODEL_MODE}")
    if production and target is DeploymentTarget.LOCAL and raw_target is not None:
        problems.append(f"forbidden_in_production:{ENV_DEPLOYMENT_TARGET}")
    if production and mode is ModelMode.MOCK and raw_mode is not None:
        problems.append(f"forbidden_in_production:{ENV_MODEL_MODE}")
    if environment is RuntimeEnvironment.TEST and mode is ModelMode.BEDROCK:
        problems.append(f"forbidden_in_test:{ENV_MODEL_MODE}")
    if not production and target is not DeploymentTarget.LOCAL and mode is ModelMode.MOCK:
        problems.append(f"mock_requires_local:{ENV_MODEL_MODE}")
    return target, mode


def load_deployment_config(env: Mapping[str, str]) -> DeploymentConfig:
    """Parse the deployment environment. Raises ``HarnessStartupError`` on any problem."""
    problems: list[str] = []
    environment = _environment(env, problems)
    allow_pin_only = _allow_pin_only(env, environment, problems)
    retention = _retention(env, problems)
    reservation = _reservation(env, environment, problems)
    context_limit = _context_limit(env, problems)
    target, mode = _mode(env, environment, problems)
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
        model_context_max_chars=context_limit,
        deployment_target=target,
        model_mode=mode,
    )
