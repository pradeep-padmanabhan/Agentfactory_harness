"""Per-run subject binding for paused runs (draft.4 D4-Q3; R4-5 in contract draft.5).

A paused run stores a keyed hash that binds its subject to THAT run. On resume, the freshly
authenticated ``SecurityContext`` must reproduce it, so another user of the same agent
cannot resume someone else's run. Because the run id is part of the HMAC input, two runs of
the same user carry unrelated bindings: checkpoints cannot be used to correlate a user's
runs (R4-5).

Key handling: keys are customer-held and versioned, supplied by a ``SubjectKeyRing``
adapter (customer secret store). Keys are at least 32 bytes, fetched per operation, never
stored on the binder, never logged and never part of ``repr`` or error text. A binding
records its key version, so a run paused before a rotation still resumes while the old
version is retained; a retired or missing version fails closed (no match).

G2 (0.4.2): neither the binder nor the key ring can be pickled, copied or deep-copied, so
key bytes cannot leave the process through serialisation. ``HmacSubjectBinder`` refuses a
ring that does not declare the same protection; rings can inherit ``ProtectedKeyMaterial``.

G4 (0.4.2): retention. A key version stops being CURRENT when it is superseded by a
rotation; from then on it remains usable for ``matches`` for the ring's declared
``retention_period()`` and then EXPIRES. ``HmacSubjectBinder`` refuses a ring whose
retention is shorter than ``KeyRetentionPolicy.minimum_retention``:

    max(max_approval_lifetime + max_resume_window, max_checkpoint_lifetime) + safety_margin

so rotation never invalidates a legitimate paused run. Only an explicit customer
revocation (``revoke_subject_key``, always audited) can end a version early. Expired,
revoked and unknown versions fail closed.
"""

import hashlib
import hmac
import re
import uuid
from datetime import datetime, timedelta
from typing import Annotated, Any, Final, NoReturn, Protocol, Self, runtime_checkable

from pydantic import NonNegativeInt, StringConstraints, model_validator

from panasa_runtime_core.contracts.audit import (
    AuditEvent,
    AuditEventType,
    AuditResult,
    AuditSink,
)
from panasa_runtime_core.contracts.common import (
    AgentId,
    CoreModel,
    PrincipalId,
    ReasonCode,
    TenantId,
)
from panasa_runtime_core.contracts.hitl import MAX_APPROVAL_TIMEOUT_HOURS
from panasa_runtime_core.contracts.security import SecurityContext

SubjectBinding = Annotated[
    str, StringConstraints(pattern=r"^hmac-sha256:v[0-9]{1,4}:[0-9a-f]{64}$")
]

MIN_KEY_BYTES: Final = 32
_DOMAIN: Final = b"panasa.subject_binding.v1"
_BINDING: Final = re.compile(r"^hmac-sha256:v([0-9]{1,4}):([0-9a-f]{64})$")


class ProtectedKeyMaterial:
    """Mixin for objects that hold or reach key material (G2): no pickling, no copying and
    a fixed, redacted ``repr``. Production key rings must provide the same guarantees."""

    __slots__ = ()

    def __reduce__(self) -> NoReturn:
        raise TypeError("key material cannot be pickled")

    def __reduce_ex__(self, protocol: Any) -> NoReturn:
        raise TypeError("key material cannot be pickled")

    def __copy__(self) -> NoReturn:
        raise TypeError("key material cannot be copied")

    def __deepcopy__(self, memo: dict[int, Any]) -> NoReturn:
        raise TypeError("key material cannot be copied")

    def __repr__(self) -> str:
        return f"{type(self).__name__}(<redacted>)"


def _declares_protection(obj: object) -> bool:
    cls = type(obj)
    return (
        cls.__reduce_ex__ is not object.__reduce_ex__
        and cls.__reduce__ is not object.__reduce__
        and callable(getattr(cls, "__copy__", None))
        and callable(getattr(cls, "__deepcopy__", None))
        and cls.__repr__ is not object.__repr__
    )


@runtime_checkable
class SubjectKeyRing(Protocol):
    """Customer secret-store adapter for subject-binding keys."""

    def current_version(self) -> int:
        """Version used for NEW bindings."""
        ...

    def key(self, version: int) -> bytes | None:
        """Key material for ``version``; None if unknown, expired or revoked."""
        ...

    def retention_period(self) -> timedelta:
        """How long a SUPERSEDED version stays usable before it expires (G4)."""
        ...


@runtime_checkable
class RevocableSubjectKeyRing(SubjectKeyRing, Protocol):
    def revoke(self, version: int) -> None:
        """Make ``version`` permanently unusable. Never the current version (rotate first)."""
        ...


MIN_SAFETY_MARGIN: Final = timedelta(hours=24)
DEFAULT_SAFETY_MARGIN: Final = timedelta(days=7)


class KeyRetentionPolicy(CoreModel):
    """G4: the minimum time a superseded subject-key version must stay usable.

    Defaults to the platform's longest permitted approval lifetime, so a deployment that
    allows any permitted HITL timeout is covered. Every duration is a deployment setting.
    """

    max_approval_lifetime: timedelta = timedelta(hours=MAX_APPROVAL_TIMEOUT_HOURS)
    """Longest HITL approval lifetime any agent in the deployment may request."""
    max_checkpoint_lifetime: timedelta = timedelta(hours=MAX_APPROVAL_TIMEOUT_HOURS)
    """How long a paused checkpoint is kept and may be resumed."""
    max_resume_window: timedelta = timedelta(hours=24)
    """Time allowed between a human decision and the resume call that consumes it."""
    safety_margin: timedelta = DEFAULT_SAFETY_MARGIN
    """Clock skew, retries and operational delay. At least 24 hours."""

    @model_validator(mode="after")
    def _bounds(self) -> Self:
        if self.max_approval_lifetime <= timedelta(0):
            raise ValueError("max_approval_lifetime must be positive")
        if self.max_approval_lifetime > timedelta(hours=MAX_APPROVAL_TIMEOUT_HOURS):
            raise ValueError("max_approval_lifetime exceeds the platform maximum")
        if self.max_checkpoint_lifetime <= timedelta(0):
            raise ValueError("max_checkpoint_lifetime must be positive")
        if self.max_resume_window < timedelta(0):
            raise ValueError("max_resume_window must not be negative")
        if self.safety_margin < MIN_SAFETY_MARGIN:
            raise ValueError("safety_margin must be at least 24 hours")
        return self

    @property
    def minimum_retention(self) -> timedelta:
        paused = max(
            self.max_approval_lifetime + self.max_resume_window, self.max_checkpoint_lifetime
        )
        return paused + self.safety_margin

    def covers_approval_timeout(self, timeout_hours: int) -> bool:
        """An agent may only request an approval lifetime this policy covers."""
        return timedelta(hours=timeout_hours) <= self.max_approval_lifetime


@runtime_checkable
class SubjectBinder(Protocol):
    def bind(self, security_context: SecurityContext, run_id: str) -> SubjectBinding | None:
        """Per-run binding of the context's subject, or None when there is no subject."""
        ...

    def matches(self, security_context: SecurityContext, run_id: str, stored: str | None) -> bool:
        """True only if ``security_context`` reproduces ``stored`` for ``run_id``, using the
        key version recorded in ``stored``. Absent matches only absent."""
        ...


def _field(value: str) -> bytes:
    data = value.encode("utf-8")
    return len(data).to_bytes(4, "big") + data


def _mac(key: bytes, security_context: SecurityContext, run_id: str, subject: str) -> str:
    message = b"".join(
        (
            _field(_DOMAIN.decode()),
            _field(security_context.tenant_id),
            _field(security_context.agent_id),
            _field(run_id),
            _field(subject),
        )
    )
    return hmac.new(key, message, hashlib.sha256).hexdigest()


def _usable(key: bytes | None) -> bytes | None:
    return key if key is not None and len(key) >= MIN_KEY_BYTES else None


class HmacSubjectBinder(ProtectedKeyMaterial):
    """Reference ``SubjectBinder`` (standard library only). Holds the key RING, never keys.
    Cannot be pickled or copied, and accepts only a ring that is protected the same way."""

    __slots__ = ("_keys",)
    _keys: SubjectKeyRing

    def __init__(self, keys: SubjectKeyRing, *, retention: KeyRetentionPolicy) -> None:
        if not isinstance(keys, SubjectKeyRing):
            raise TypeError("HmacSubjectBinder requires a SubjectKeyRing")
        if not _declares_protection(keys):
            raise TypeError(
                "the key ring must refuse pickling and copying and redact its repr "
                "(inherit ProtectedKeyMaterial)"
            )
        if not isinstance(retention, KeyRetentionPolicy):
            raise TypeError("HmacSubjectBinder requires a KeyRetentionPolicy")
        if keys.retention_period() < retention.minimum_retention:
            raise ValueError("key ring retention is shorter than the required minimum (G4)")
        object.__setattr__(self, "_keys", keys)

    def __setattr__(self, name: str, value: Any) -> NoReturn:
        raise AttributeError("HmacSubjectBinder is immutable")

    def __repr__(self) -> str:
        return "HmacSubjectBinder(keys=<redacted>)"

    def bind(self, security_context: SecurityContext, run_id: str) -> SubjectBinding | None:
        subject = security_context.subject.subject_id
        if subject is None:
            return None
        version = self._keys.current_version()
        key = _usable(self._keys.key(version))
        if key is None:
            raise ValueError("subject-binding key unavailable or too short")
        return f"hmac-sha256:v{version}:{_mac(key, security_context, run_id, subject)}"

    def matches(self, security_context: SecurityContext, run_id: str, stored: str | None) -> bool:
        subject = security_context.subject.subject_id
        if stored is None or subject is None:
            return stored is None and subject is None
        parsed = _BINDING.fullmatch(stored)
        if parsed is None:
            return False
        key = _usable(self._keys.key(int(parsed.group(1))))
        if key is None:
            return False  # retired/unknown version: fail closed
        expected = _mac(key, security_context, run_id, subject)
        return hmac.compare_digest(expected.encode("ascii"), parsed.group(2).encode("ascii"))


async def revoke_subject_key(
    ring: RevocableSubjectKeyRing,
    version: NonNegativeInt,
    *,
    audit: AuditSink,
    tenant_id: TenantId,
    agent_id: AgentId,
    revoked_by: PrincipalId,
    reason_code: ReasonCode,
    now: datetime,
) -> None:
    """G4: explicit customer revocation of a subject-key version, always audited.

    The revocation takes effect FIRST (security never waits for the audit store); the
    ``subject_key.revoked`` event is then written. If the audit write fails, the error
    propagates so the operator knows the record is missing; the key stays revoked.
    Paused runs bound under ``version`` can no longer resume.
    """
    if version == ring.current_version():
        raise ValueError("rotate before revoking the current subject-key version")
    ring.revoke(version)
    await audit.write(
        AuditEvent(
            event_id=f"subject-key-revoked-{uuid.uuid4().hex}",
            timestamp=now,
            tenant_id=tenant_id,
            agent_id=agent_id,
            event_type=AuditEventType.SUBJECT_KEY_REVOKED,
            principal_id=revoked_by,
            action="subject_key.revoke",
            resource=f"subject_key_version:{version}",
            result=AuditResult.SUCCESS,
            attributes={"key_version": version, "reason_code": reason_code},
        )
    )


def bindings_equal(stored: str | None, presented: str | None) -> bool:
    """Constant-time comparison. Two absent bindings match; absent vs present never does."""
    if stored is None or presented is None:
        return stored is None and presented is None
    return hmac.compare_digest(stored.encode("ascii"), presented.encode("ascii"))
