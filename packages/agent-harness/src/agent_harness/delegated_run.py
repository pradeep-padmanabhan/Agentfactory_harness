"""draft.11 delegated runs (specialist side): the grant a VERIFIED delegation gives a run.

A ``DelegatedRunGrant`` is created only by ``agent_harness.delegation_receiver`` after
``verify_delegation_assertion`` passed. It carries the run's lineage (never taken from
request input), the delegating parent's service principal and the EFFECTIVE authority
(grant ∩ acceptance ∩ initiator ∩ the specialist's own exposed operations; DESTRUCTIVE
never). The execution loop stores the authority in the run state and re-applies it at every
step, so it survives checkpoint, pause and resume and can only narrow what the definition
already allows.
"""

from collections.abc import Mapping
from typing import Any, Final, NoReturn

from panasa_runtime_core.config.agent_definition import ExposedOperation
from panasa_runtime_core.config.catalog import ToolRisk, risk_rank
from panasa_runtime_core.contracts.delegation import (
    EffectiveAuthority,
    EnvelopeSlice,
    VerifiedDelegation,
)
from panasa_runtime_core.contracts.lineage import RunLineage, SpecialistPin

from agent_harness.run_identity import RUN_REF_PATTERN

DELEGATION_DATA_KEY: Final = "delegation"
_RISK: Final = {"LOW": ToolRisk.LOW, "MEDIUM": ToolRisk.MEDIUM, "HIGH": ToolRisk.HIGH}
_GRANT_TOKEN: Final = object()


def service_principal(parent: SpecialistPin) -> str:
    """The specialist-side principal id of a delegating parent (Core
    ``specialist_security_context_fields``)."""
    return f"agent:{parent.agent_id}@v{parent.version}"


class DelegatedRunGrant:
    """Immutable, process-local; never serialised, copied or built from request input."""

    __slots__ = (
        "_audience",
        "_authority",
        "_delegation_key",
        "_envelope",
        "_lineage",
        "_principal",
        "_root_run_ref",
    )
    _audience: SpecialistPin
    _authority: EffectiveAuthority
    _delegation_key: str
    _envelope: EnvelopeSlice
    _lineage: RunLineage
    _principal: str
    _root_run_ref: str

    def __init__(
        self, token: object, verified: VerifiedDelegation, authority: EffectiveAuthority
    ) -> None:
        if token is not _GRANT_TOKEN:
            raise TypeError("DelegatedRunGrant is created by the delegation receiver only")
        claims = verified.claims
        if claims.lineage.parent != claims.issuer:
            raise ValueError("lineage parent must be the verified issuer")
        for name, value in (
            ("_audience", claims.audience),
            ("_authority", authority),
            ("_delegation_key", claims.delegation_key),
            ("_envelope", claims.envelope),
            ("_lineage", claims.lineage),
            ("_principal", service_principal(claims.issuer)),
            ("_root_run_ref", claims.root_run_ref),
        ):
            object.__setattr__(self, name, value)

    def __setattr__(self, name: str, value: Any) -> NoReturn:
        raise AttributeError("DelegatedRunGrant is immutable")

    def __reduce__(self) -> NoReturn:
        raise TypeError("DelegatedRunGrant cannot be pickled")

    def __copy__(self) -> NoReturn:
        raise TypeError("DelegatedRunGrant cannot be copied")

    def __deepcopy__(self, memo: dict[int, Any]) -> NoReturn:
        raise TypeError("DelegatedRunGrant cannot be copied")

    @property
    def audience(self) -> SpecialistPin:
        return self._audience

    @property
    def lineage(self) -> RunLineage:
        return self._lineage

    @property
    def service_principal(self) -> str:
        return self._principal

    @property
    def delegation_key(self) -> str:
        return self._delegation_key

    def run_data(self) -> dict[str, Any]:
        """What the run state keeps (JSON): key and authority only, never claims."""
        return {
            "key": self._delegation_key,
            "operations": sorted(self._authority.operations),
            "max_risk": self._authority.max_risk,
            "allow_review_pause": self._authority.allow_review_pause,
            "envelope": self._envelope.model_dump(mode="json"),
            # G-O1: the tree this run's model calls are capped by (from the verified
            # assertion, never from request input).
            "root_run_ref": self._root_run_ref,
        }

    @property
    def envelope(self) -> EnvelopeSlice:
        return self._envelope


def authority_from_data(data: Mapping[str, Any]) -> EffectiveAuthority | None:
    """The stored authority of a delegated run, ``None`` for a normal run. Malformed data
    raises ``ValueError`` (callers fail closed)."""
    if DELEGATION_DATA_KEY not in data:
        return None
    stored = data[DELEGATION_DATA_KEY]
    if not isinstance(stored, Mapping):
        raise ValueError("malformed delegation data")
    operations = stored.get("operations")
    if not isinstance(operations, list | tuple) or not all(isinstance(o, str) for o in operations):
        raise ValueError("malformed delegation data")
    return EffectiveAuthority.model_validate(
        {
            "operations": frozenset(operations),
            "max_risk": stored.get("max_risk"),
            "allow_review_pause": stored.get("allow_review_pause"),
        }
    )


def envelope_from_data(data: Mapping[str, Any]) -> EnvelopeSlice | None:
    """draft.12: the run-tree slice a delegated run must stay within (``None`` for a normal
    run). Malformed data raises ``ValueError`` (callers fail closed)."""
    if DELEGATION_DATA_KEY not in data:
        return None
    stored = data[DELEGATION_DATA_KEY]
    if not isinstance(stored, Mapping) or "envelope" not in stored:
        raise ValueError("malformed delegation data")
    return EnvelopeSlice.model_validate(stored["envelope"])


TREE_REF_DATA_KEY: Final = "tree_ref"


def tree_ref_from_data(data: Mapping[str, Any]) -> str | None:
    """G-O1: the run tree a run's model calls hold against. A root orchestrator stores
    its own ledger reference under ``tree_ref`` when it opens its tree; a delegated run
    uses the ``root_run_ref`` of its verified assertion; a standalone run has none.
    Malformed data raises ``ValueError`` (callers fail closed)."""
    own = data.get(TREE_REF_DATA_KEY)
    if own is not None:
        if not isinstance(own, str) or not RUN_REF_PATTERN.fullmatch(own):
            raise ValueError("malformed tree reference")
        return own
    if DELEGATION_DATA_KEY not in data:
        return None
    stored = data[DELEGATION_DATA_KEY]
    if not isinstance(stored, Mapping):
        raise ValueError("malformed delegation data")
    root = stored.get("root_run_ref")
    if root is None:  # a delegated run checkpointed before G-O1
        return None
    if not isinstance(root, str) or not RUN_REF_PATTERN.fullmatch(root):
        raise ValueError("malformed tree reference")
    return root


def permits(authority: EffectiveAuthority, op: ExposedOperation) -> bool:
    """Defence in depth at every step: listed, never DESTRUCTIVE, within the risk ceiling,
    and an approval-gated operation only when review pauses are allowed."""
    return (
        op.model_visible_name in authority.operations
        and op.effective_risk is not ToolRisk.DESTRUCTIVE
        and risk_rank(op.effective_risk) <= risk_rank(_RISK[authority.max_risk])
        and (authority.allow_review_pause or not op.needs_approval)
    )


__all__ = [
    "DELEGATION_DATA_KEY",
    "TREE_REF_DATA_KEY",
    "DelegatedRunGrant",
    "authority_from_data",
    "envelope_from_data",
    "permits",
    "service_principal",
    "tree_ref_from_data",
]
