"""Runtime configuration from the environment (D3).

Reads only the agent identity and the deployment pin. It never reads secrets, never
reads Factory registry table names, and reports every problem without echoing values.
A legacy-only environment (``AGENT_CONFIG_HASH`` without a definition pin) is reported
as needing the legacy registry adapter (DT-20); it is not silently handled.
"""

from collections.abc import Mapping
from typing import Final

from pydantic import ValidationError

from panasa_runtime_core.config.artifact import DefinitionPin
from panasa_runtime_core.config.errors import Problem, RuntimeConfigError
from panasa_runtime_core.contracts.common import CoreModel
from panasa_runtime_core.registry.descriptors import RuntimeEnvironment

ENV_AGENT_ID: Final = "AGENT_ID"
ENV_TENANT_ID: Final = "TENANT_ID"
ENV_DEFINITION_VERSION: Final = "AGENT_DEFINITION_VERSION"
ENV_DEFINITION_HASH: Final = "AGENT_DEFINITION_HASH"
ENV_LEGACY_CONFIG_HASH: Final = "AGENT_CONFIG_HASH"
ENV_ENVIRONMENT: Final = "RUNTIME_ENVIRONMENT"

READ_VARIABLES: Final = frozenset(
    {
        ENV_AGENT_ID,
        ENV_TENANT_ID,
        ENV_DEFINITION_VERSION,
        ENV_DEFINITION_HASH,
        ENV_LEGACY_CONFIG_HASH,
        ENV_ENVIRONMENT,
    }
)


class RuntimeConfig(CoreModel):
    pin: DefinitionPin
    environment: RuntimeEnvironment

    @classmethod
    def from_env(cls, env: Mapping[str, str]) -> "RuntimeConfig":
        problems: list[Problem] = []
        agent_id = env.get(ENV_AGENT_ID)
        tenant_id = env.get(ENV_TENANT_ID)
        version_text = env.get(ENV_DEFINITION_VERSION)
        definition_hash = env.get(ENV_DEFINITION_HASH)
        legacy_hash = env.get(ENV_LEGACY_CONFIG_HASH) or None

        for name, value in ((ENV_AGENT_ID, agent_id), (ENV_TENANT_ID, tenant_id)):
            if not value:
                problems.append(("missing", name))
        if not version_text and not definition_hash and legacy_hash:
            problems.append(("legacy_registry_adapter_required", ENV_DEFINITION_VERSION))
        else:
            if not version_text:
                problems.append(("missing", ENV_DEFINITION_VERSION))
            if not definition_hash:
                problems.append(("missing", ENV_DEFINITION_HASH))

        version: int | None = None
        if version_text:
            if version_text.isdigit() and int(version_text) >= 1:
                version = int(version_text)
            else:
                problems.append(("invalid", ENV_DEFINITION_VERSION))

        raw_environment = env.get(ENV_ENVIRONMENT, RuntimeEnvironment.PRODUCTION.value)
        try:
            environment = RuntimeEnvironment(raw_environment)
        except ValueError:
            problems.append(("invalid", ENV_ENVIRONMENT))
            environment = RuntimeEnvironment.PRODUCTION

        if problems:
            raise RuntimeConfigError(problems)

        try:
            pin = DefinitionPin(
                tenant_id=tenant_id,  # type: ignore[arg-type]
                agent_id=agent_id,  # type: ignore[arg-type]
                version=version,  # type: ignore[arg-type]
                definition_hash=definition_hash,  # type: ignore[arg-type]
                legacy_config_hash=legacy_hash,
            )
        except ValidationError as exc:
            fields = sorted({str(error["loc"][0]) for error in exc.errors() if error["loc"]})
            raise RuntimeConfigError([("invalid", field) for field in fields]) from None
        return cls(pin=pin, environment=environment)
