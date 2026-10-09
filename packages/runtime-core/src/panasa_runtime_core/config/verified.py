"""``VerifiedDefinition``: proof that a definition passed pin verification (draft.4 §3, P3-F4).

Only the pinned loaders in ``sources.py`` can create one. The Harness and runtime APIs
accept ``VerifiedDefinition`` only, never a bare ``AgentDefinition`` or a
``DefinitionArtifact`` returned by ``AgentDefinitionSource.load()`` (DT-22). Like
``ResolvedCapabilities`` it is token-guarded and immutable, and like ``SecurityContext`` it
cannot be pickled or copied: a process re-verifies instead of restoring.
"""

from typing import Any, Final, NoReturn

from panasa_runtime_core.config.activation import VerifiedActivation
from panasa_runtime_core.config.agent_definition import AgentDefinition
from panasa_runtime_core.config.artifact import DefinitionPin

_ISSUE_TOKEN: Final = object()


class VerifiedDefinition:
    __slots__ = ("_activation", "_definition", "_definition_hash", "_pin")
    _definition: AgentDefinition
    _pin: DefinitionPin
    _definition_hash: str
    _activation: VerifiedActivation | None

    def __init__(
        self,
        token: object,
        definition: AgentDefinition,
        pin: DefinitionPin,
        definition_hash: str,
        activation: VerifiedActivation | None = None,
    ) -> None:
        if token is not _ISSUE_TOKEN:
            raise TypeError("VerifiedDefinition is created by the pinned definition loaders only")
        object.__setattr__(self, "_definition", definition)
        object.__setattr__(self, "_pin", pin)
        object.__setattr__(self, "_definition_hash", definition_hash)
        object.__setattr__(self, "_activation", activation)

    def __setattr__(self, name: str, value: Any) -> NoReturn:
        raise AttributeError("VerifiedDefinition is immutable")

    def __delattr__(self, name: str) -> NoReturn:
        raise AttributeError("VerifiedDefinition is immutable")

    def __reduce__(self) -> NoReturn:
        raise TypeError("VerifiedDefinition cannot be pickled; load and verify again")

    def __copy__(self) -> NoReturn:
        raise TypeError("VerifiedDefinition cannot be copied")

    def __deepcopy__(self, memo: dict[int, Any]) -> NoReturn:
        raise TypeError("VerifiedDefinition cannot be copied")

    @property
    def definition(self) -> AgentDefinition:
        return self._definition

    @property
    def pin(self) -> DefinitionPin:
        return self._pin

    @property
    def definition_hash(self) -> str:
        return self._definition_hash

    @property
    def activation(self) -> VerifiedActivation | None:
        """The verified activation the definition was loaded under (draft.4 §5), if any."""
        return self._activation

    def __repr__(self) -> str:
        d = self._definition
        return (
            f"VerifiedDefinition(tenant_id={d.tenant_id!r}, agent_id={d.agent_id!r}, "
            f"version={d.version})"
        )


def _issue_verified_definition(
    definition: AgentDefinition,
    pin: DefinitionPin,
    definition_hash: str,
    activation: VerifiedActivation | None = None,
) -> VerifiedDefinition:
    """Private (R4-2): called only by ``config/sources.py`` after ``verify_artifact``
    succeeded. An architecture test enforces that no other module references it."""
    return VerifiedDefinition(_ISSUE_TOKEN, definition, pin, definition_hash, activation)
