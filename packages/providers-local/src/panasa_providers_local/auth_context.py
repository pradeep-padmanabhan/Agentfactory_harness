"""Local ``Authenticator`` and advisory ``ContextProvider``.

Authentication: the local developer holds a random bearer token stored in the local data
directory (created on first use, never in source or logs). ``authenticate`` compares it
in constant time and returns ``None`` on any failure (fail closed, R39). The runner
authenticates every command through it; there is no other principal locally.

Context: advisory only (draft.10 X10-1). It proposes the request's optional untrusted items
in order within ``max_untrusted_chars`` and reports the rest; Core
``assemble_model_context`` still builds the model context.
"""

import contextlib
import hmac
import os
import secrets
from pathlib import Path

from panasa_runtime_core.contracts import (
    AgentIdentity,
    ContentTrust,
    ContextRequest,
    Credentials,
    DroppedContext,
    PreparedContext,
    PreparedItem,
    PrincipalType,
    SecurityContext,
    Subject,
    SubjectSource,
    optional_segments,
    utc_now,
)

LOCAL_PRINCIPAL = "local-developer"


def local_token(path: Path) -> str:
    """The local developer token, created on first use (best-effort owner-only file)."""
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(secrets.token_urlsafe(32), encoding="utf-8")
        with contextlib.suppress(OSError):
            os.chmod(path, 0o600)
    return path.read_text(encoding="utf-8").strip()


class LocalDeveloperAuthenticator:
    def __init__(self, token_file: Path, tenant_id: str, agent_id: str) -> None:
        self._token_file = token_file
        self._owner = (tenant_id, agent_id)

    async def authenticate(
        self, credentials: Credentials, agent: AgentIdentity
    ) -> SecurityContext | None:
        try:
            expected = local_token(self._token_file)
            provided = credentials.token.get_secret_value()
            owned = (agent.tenant_id, agent.agent_id) == self._owner
            if not owned or not hmac.compare_digest(provided, expected):
                return None
            return SecurityContext.issue(
                tenant_id=agent.tenant_id,
                agent_id=agent.agent_id,
                principal_id=LOCAL_PRINCIPAL,
                principal_type=PrincipalType.JWT,
                authenticated_at=utc_now(),
                subject=Subject(subject_id=LOCAL_PRINCIPAL, source=SubjectSource.AUTHENTICATED),
            )
        except Exception:
            return None


class LocalContextProvider:
    async def prepare_context(self, request: ContextRequest) -> PreparedContext:
        budget = request.max_untrusted_chars
        items: list[PreparedItem] = []
        dropped: dict[ContentTrust, list[int]] = {}
        segments = optional_segments(request.memory, request.retrieved, request.plan)
        for rank, segment in enumerate(segments):
            if segment.content and len(segment.content) <= budget:
                budget -= len(segment.content)
                items.append(
                    PreparedItem(
                        trust=segment.trust,
                        content=segment.content,
                        source_refs=(segment.source_ref or "unknown",),
                        rank=rank,
                    )
                )
            else:
                counts = dropped.setdefault(segment.trust, [0, 0])
                counts[0] += 1
                counts[1] += len(segment.content)
        return PreparedContext(
            items=tuple(items),
            dropped=tuple(
                DroppedContext(trust=t, items=n, chars=c, reason_code="context_size_limit")
                for t, (n, c) in dropped.items()
            ),
        )
