"""High-risk delegation policy (D13-11).

HIGH-risk work can be delegated only when ALL of these hold; the Factory configures the
first two, never grants the third on its own, and the runtime enforces all four:

1. **Parent grant:** the orchestrator version grants the specialist ``max_risk=HIGH``.
2. **Specialist acceptance:** the specialist's OWN version accepts this orchestrator up to
   HIGH. The Factory never writes this on the specialist's behalf; changing it creates a
   new immutable specialist version, and the orchestrator must explicitly re-pin it.
3. **Initiator authority:** the person starting the run holds the verified runtime scope
   ``agent:delegate_high_risk``. A tenant admin grants it to a specific account; no Factory
   role implies it (an editor role alone never authorises high-risk execution).
4. **Specialist HITL:** the specialist's HIGH operation still pauses for human approval.

DESTRUCTIVE operations are never delegable in Phase 1.

Configuring or changing HIGH policy (1 or 2) is a tenant-admin decision: a developer can
save every other change, including changes to an agent that already has HIGH policy, as
long as the HIGH policy itself is unchanged.
"""

from collections.abc import Mapping
from typing import Any, Final

HIGH_RISK_SCOPE: Final = "agent:delegate_high_risk"
"""The verified runtime scope that gives an initiating principal HIGH authority. It is the
orchestrator definition's ``identity.high_risk_initiator_scopes`` whenever it grants HIGH."""

RUNTIME_SCOPES: Final = frozenset({HIGH_RISK_SCOPE})
"""Every runtime scope a tenant admin may grant to an account."""


def high_policy(role: str, configuration: Mapping[str, Any] | None) -> frozenset[str]:
    """A fingerprint of the version's HIGH delegation policy: ``grant:<specialist>`` for an
    orchestrator, ``accept:<orchestrator>`` for a specialist."""
    if not isinstance(configuration, Mapping):
        return frozenset()
    if role == "orchestrator":
        orchestration = configuration.get("orchestration")
        refs = orchestration.get("sub_agents") if isinstance(orchestration, Mapping) else None
        return frozenset(
            f"grant:{ref.get('agent_id')}"
            for ref in refs or ()
            if isinstance(ref, Mapping)
            and isinstance(ref.get("grant"), Mapping)
            and ref["grant"].get("max_risk") == "HIGH"
        )
    return frozenset(
        f"accept:{entry.get('orchestrator_agent_id')}"
        for entry in configuration.get("delegation_acceptance") or ()
        if isinstance(entry, Mapping) and entry.get("max_risk") == "HIGH"
    )


__all__ = ["HIGH_RISK_SCOPE", "RUNTIME_SCOPES", "high_policy"]
