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
"""

import hashlib
import hmac
import re
from typing import Annotated, Final, Protocol, runtime_checkable

from pydantic import StringConstraints

from panasa_runtime_core.contracts.security import SecurityContext

SubjectBinding = Annotated[
    str, StringConstraints(pattern=r"^hmac-sha256:v[0-9]{1,4}:[0-9a-f]{64}$")
]

MIN_KEY_BYTES: Final = 32
_DOMAIN: Final = b"panasa.subject_binding.v1"
_BINDING: Final = re.compile(r"^hmac-sha256:v([0-9]{1,4}):([0-9a-f]{64})$")


@runtime_checkable
class SubjectKeyRing(Protocol):
    """Customer secret-store adapter for subject-binding keys."""

    def current_version(self) -> int:
        """Version used for NEW bindings."""
        ...

    def key(self, version: int) -> bytes | None:
        """Key material for ``version``; None if unknown or retired."""
        ...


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


class HmacSubjectBinder:
    """Reference ``SubjectBinder`` (standard library only). Holds the key RING, never keys."""

    __slots__ = ("_keys",)

    def __init__(self, keys: SubjectKeyRing) -> None:
        self._keys = keys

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


def bindings_equal(stored: str | None, presented: str | None) -> bool:
    """Constant-time comparison. Two absent bindings match; absent vs present never does."""
    if stored is None or presented is None:
        return stored is None and presented is None
    return hmac.compare_digest(stored.encode("ascii"), presented.encode("ascii"))
