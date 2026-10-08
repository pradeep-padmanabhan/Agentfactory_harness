"""Shared base model, identifier types and helpers for all contracts."""

from datetime import UTC, datetime
from typing import Annotated

from pydantic import BaseModel, ConfigDict, StringConstraints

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


class CoreModel(BaseModel):
    """Base for every Panasa runtime contract model.

    Immutable, rejects unknown fields, never strips or rewrites string content.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")


def utc_now() -> datetime:
    """Return the current time as a timezone-aware UTC datetime."""
    return datetime.now(UTC)
