"""Shared base model, identifier types and helpers for all contracts.

Phase 1.1 hardening (P0_PHASE1_REVIEW.md):

- F-1: ``model_copy(update=...)`` re-validates, so a copy can never violate a
  validator.
- F-2: ``model_construct`` (unvalidated construction) is disabled for every
  contract.
- F-3: dict/list values are deep-frozen after validation, so contents cannot
  change after a check (no post-validation injection, no change of approved
  tool arguments).
"""

from collections.abc import Mapping
from datetime import UTC, datetime
from typing import Annotated, Any, ClassVar, NoReturn, Self

from pydantic import AfterValidator, BaseModel, ConfigDict, JsonValue, StringConstraints

# Identifiers: 1-256 chars, no control characters, no leading/trailing whitespace.
# Whitespace is rejected rather than stripped so security-relevant values are
# never silently normalised.
_ID_PATTERN = r"^[^\x00-\x1f\x7f\s](?:[^\x00-\x1f\x7f]*[^\x00-\x1f\x7f\s])?$"

Identifier = Annotated[str, StringConstraints(min_length=1, max_length=256, pattern=_ID_PATTERN)]

TenantId = Identifier
AgentId = Identifier
RunId = Identifier
SessionId = Identifier
ReviewId = Identifier
RequestId = Identifier
PrincipalId = Identifier
SubjectId = Identifier

ReasonCode = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_.]{0,63}$")]
"""Content-free machine code (e.g. ``rpm_exceeded``). Never free text."""

VersionLabel = Annotated[
    str, StringConstraints(min_length=1, max_length=64, pattern=r"^[A-Za-z0-9][A-Za-z0-9._+-]*$")
]

DefinitionHash = Annotated[str, StringConstraints(pattern=r"^sha256:[0-9a-f]{64}$")]
"""Hash of a pinned Agent Definition artifact (``sha256:<64 hex>``)."""


def _immutable(*_args: Any, **_kwargs: Any) -> NoReturn:
    raise TypeError("contract values are immutable")


class FrozenDict(dict[Any, Any]):
    """A ``dict`` that cannot be modified after creation. Serialises as a plain dict."""

    __setitem__ = _immutable
    __delitem__ = _immutable
    __ior__ = _immutable
    clear = _immutable
    pop = _immutable
    popitem = _immutable
    setdefault = _immutable
    update = _immutable

    def __hash__(self) -> int:  # type: ignore[override]
        return hash(frozenset(self.items()))

    def __copy__(self) -> Self:
        return self

    def __deepcopy__(self, memo: dict[int, Any]) -> Self:
        return self

    def __reduce__(self) -> tuple[type["FrozenDict"], tuple[dict[Any, Any]]]:
        return (FrozenDict, (dict(self),))


class FrozenList(list[Any]):
    """A ``list`` that cannot be modified after creation. Serialises as a plain list."""

    __setitem__ = _immutable
    __delitem__ = _immutable
    __iadd__ = _immutable
    __imul__ = _immutable
    append = _immutable
    extend = _immutable
    insert = _immutable
    remove = _immutable
    pop = _immutable
    clear = _immutable
    sort = _immutable
    reverse = _immutable

    def __hash__(self) -> int:  # type: ignore[override]
        return hash(tuple(self))

    def __copy__(self) -> Self:
        return self

    def __deepcopy__(self, memo: dict[int, Any]) -> Self:
        return self

    def __reduce__(self) -> tuple[type["FrozenList"], tuple[list[Any]]]:
        return (FrozenList, (list(self),))


def deep_freeze(value: Any) -> Any:
    """Recursively replace dicts and lists with immutable equivalents."""
    if isinstance(value, dict):
        return FrozenDict({key: deep_freeze(item) for key, item in value.items()})
    if isinstance(value, list):
        return FrozenList(deep_freeze(item) for item in value)
    return value


Frozen = AfterValidator(deep_freeze)
"""Annotate container fields with this to make their contents immutable (F-3)."""

FrozenJsonObject = Annotated[dict[str, JsonValue], Frozen]
FrozenJsonValue = Annotated[JsonValue, Frozen]


class CoreModel(BaseModel):
    """Base for every Panasa runtime contract model.

    Immutable (including container contents), rejects unknown fields, never strips
    or rewrites string content, and has no unvalidated construction or copy path.
    """

    # validate_default: defaults (e.g. ``default_factory=dict``) go through the same
    # validators, so default containers are frozen too.
    model_config = ConfigDict(frozen=True, extra="forbid", validate_default=True)

    CANONICAL_OMIT_IF_DEFAULT: ClassVar[frozenset[str]] = frozenset()
    """draft.11 hash stability: fields added after a model became part of a hashed
    document (agent definitions) are left out of the CANONICAL form while they hold their
    default, so every existing definition keeps its exact hash (see
    ``config.integrity.canonical_definition_json``). Ordinary serialisation is unchanged."""

    @classmethod
    def model_construct(  # type: ignore[override]  # pydantic plugin rewrites the signature
        cls, _fields_set: set[str] | None = None, **values: Any
    ) -> Self:
        """Disabled (F-2): every contract instance must pass validation."""
        raise TypeError(f"{cls.__name__}.model_construct is disabled; use validated construction")

    def model_copy(self, *, update: Mapping[str, Any] | None = None, deep: bool = False) -> Self:
        """Copy; when ``update`` is given the result is fully re-validated (F-1).

        Models that require trusted construction (``SecurityContext``,
        ``MemoryScope``) therefore cannot be copied with changes at all.
        """
        if not update:
            return self  # immutable: sharing is safe
        merged = {name: getattr(self, name) for name in type(self).model_fields}
        merged.update(update)
        return type(self).model_validate(merged)

    def __copy__(self) -> Self:
        return self

    def __deepcopy__(self, memo: dict[int, Any] | None = None) -> Self:
        return self


def utc_now() -> datetime:
    """Return the current time as a timezone-aware UTC datetime."""
    return datetime.now(UTC)
