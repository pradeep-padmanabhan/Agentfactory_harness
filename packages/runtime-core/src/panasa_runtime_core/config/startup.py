"""Runtime start-up boundary (R4-3): signed activation is mandatory in PRODUCTION.

``load_runtime_definition`` is the single entry point the runtime (Harness) uses to obtain
its ``VerifiedDefinition``. In PRODUCTION it accepts only a customer-signed activation
verified by a trusted, production-grade ``SignatureVerifier``. Every refusal is audited
(``agent.activation_refused``, reason codes only) and raises
``ActivationVerificationError``; a failure to write the audit event never turns a refusal
into a success.

``require_verified_activation`` is the guard for any code that receives a
``VerifiedDefinition`` from elsewhere: in PRODUCTION a definition without a verified
activation is refused.
"""

import logging
import uuid
from datetime import datetime
from typing import Final

from pydantic import ValidationError

from panasa_runtime_core.config.activation import (
    ActivationRecordSource,
    SignatureVerifier,
    verify_activation,
)
from panasa_runtime_core.config.errors import ActivationVerificationError
from panasa_runtime_core.config.runtime_config import RuntimeConfig
from panasa_runtime_core.config.sources import (
    AgentDefinitionSource,
    load_active_definition,
    load_pinned_definition,
)
from panasa_runtime_core.config.verified import VerifiedDefinition
from panasa_runtime_core.contracts.audit import AuditEvent, AuditEventType, AuditResult, AuditSink
from panasa_runtime_core.contracts.auth import AgentIdentity
from panasa_runtime_core.registry.descriptors import RuntimeEnvironment

RUNTIME_PRINCIPAL: Final = "agent-runtime"
"""Principal recorded on start-up audit events (the runtime itself, not a caller)."""

_log = logging.getLogger(__name__)


async def _refuse(
    config: RuntimeConfig, audit: AuditSink, now: datetime, reasons: list[str]
) -> ActivationVerificationError:
    try:
        await audit.write(
            AuditEvent(
                event_id=f"activation-refused-{uuid.uuid4().hex}",
                timestamp=now,
                tenant_id=config.pin.tenant_id,
                agent_id=config.pin.agent_id,
                event_type=AuditEventType.ACTIVATION_REFUSED,
                principal_id=RUNTIME_PRINCIPAL,
                action="runtime.start",
                resource=f"definition:{config.pin.version}",
                result=AuditResult.DENIED,
                attributes={
                    "reason_codes": ",".join(reasons)[:256],
                    "environment": config.environment.value,
                },
            )
        )
    except Exception:  # an audit failure never weakens the refusal
        _log.error("activation refusal could not be audited", extra={"reasons": reasons})
    return ActivationVerificationError(reasons)


async def load_runtime_definition(
    config: RuntimeConfig,
    *,
    source: AgentDefinitionSource,
    activation_source: ActivationRecordSource | None,
    verifier: SignatureVerifier | None,
    audit: AuditSink,
    now: datetime,
    allow_pin_only_outside_production: bool = False,
) -> VerifiedDefinition:
    """Obtain the runtime's ``VerifiedDefinition``.

    - Signed path (verifier and activation source supplied): verify the signed activation
      record for ``config`` and load exactly the signed definition.
    - PRODUCTION: only the signed path; anything else is refused and audited.
    - DEVELOPMENT/TEST: the pin-only path (``load_pinned_definition``) is allowed only when
      ``allow_pin_only_outside_production`` is explicitly True; it is logged.
    """
    production = config.environment is RuntimeEnvironment.PRODUCTION
    if activation_source is None or verifier is None:
        if production or not allow_pin_only_outside_production:
            missing = []
            if verifier is None:
                missing.append("verifier_missing")
            if activation_source is None:
                missing.append("activation_record_source_missing")
            raise await _refuse(config, audit, now, missing)
        _log.warning(
            "pin-only definition loading outside production",
            extra={"environment": config.environment.value},
        )
        return await load_pinned_definition(source, config.pin)

    identity = AgentIdentity(tenant_id=config.pin.tenant_id, agent_id=config.pin.agent_id)
    try:
        signed = await activation_source.load(identity, config.pin.version)
    except (LookupError, ValidationError, ValueError, OSError):
        raise await _refuse(config, audit, now, ["activation_record_missing"]) from None
    try:
        activation = await verify_activation(signed, verifier, config, now)
    except ActivationVerificationError as exc:
        raise await _refuse(config, audit, now, list(exc.reasons)) from None
    return await load_active_definition(source, activation)


def require_verified_activation(
    verified: VerifiedDefinition, environment: RuntimeEnvironment
) -> None:
    """Guard (R4-3): in PRODUCTION a definition must carry a verified activation.
    Returns nothing, so the guard can never be used to obtain a verified object."""
    if environment is RuntimeEnvironment.PRODUCTION and verified.activation is None:
        raise ActivationVerificationError(["activation_required"])
