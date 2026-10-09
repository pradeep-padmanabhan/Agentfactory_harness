"""Subject binding for paused runs (draft.4 D4-Q3).

A paused run stores a keyed hash of its subject, never the subject id. On resume the
freshly authenticated ``SecurityContext`` must produce the same binding, so another user
of the same agent cannot resume someone else's run (and pull their own memory into it).

The key is customer-held and versioned; computing a binding is an adapter's job
(``SubjectBinder``). Core holds no key. The version is part of the binding, so a run paused
before a key rotation can still be resumed while the old key version is retained.
"""

import hmac
from typing import Annotated, Protocol, runtime_checkable

from pydantic import StringConstraints

from panasa_runtime_core.contracts.security import SecurityContext

SubjectBinding = Annotated[
    str, StringConstraints(pattern=r"^hmac-sha256:v[0-9]{1,4}:[0-9a-f]{64}$")
]


@runtime_checkable
class SubjectBinder(Protocol):
    def bind(self, security_context: SecurityContext) -> SubjectBinding | None:
        """Keyed hash of the context's subject, or None when the context has no subject."""
        ...


def bindings_equal(stored: str | None, presented: str | None) -> bool:
    """Constant-time comparison. Two absent bindings match; absent vs present never does."""
    if stored is None or presented is None:
        return stored is None and presented is None
    return hmac.compare_digest(stored.encode("ascii"), presented.encode("ascii"))
