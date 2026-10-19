"""Local ``Authenticator`` and advisory ``ContextProvider``.

Authentication: the local developer holds a random bearer token stored in the local data
directory (created on first use, never in source or logs). ``authenticate`` compares it
in constant time and returns ``None`` on any failure (fail closed, R39). The runner
authenticates every command through it.

Factory principal tokens (D13-11, development only): the local Factory presents its
VERIFIED user for one call, signed with this runtime's ``factory_principal_key`` (written
by the Factory supervisor). Format ``fp1.<b64url claims>.<b64url HMAC-SHA256>``; claims
``t`` tenant, ``a`` agent, ``u`` user, ``s`` scopes, ``iat``/``exp`` (≤ 120 s), ``n``
single-use nonce. Only scopes in ``FACTORY_PRINCIPAL_SCOPES`` are accepted; any other
scope, a wrong tenant or agent, an expired, replayed or tampered token → ``None``.

Context: advisory only (draft.10 X10-1). It proposes the request's optional untrusted items
in order within ``max_untrusted_chars`` and reports the rest; Core
``assemble_model_context`` still builds the model context.
"""

import base64
import contextlib
import hashlib
import hmac
import json
import os
import re
import secrets
import threading
import time
from pathlib import Path
from typing import Final

from panasa_runtime_core.contracts import (
    AgentIdentity,
    ContentTrust,
    ContextRequest,
    Credentials,
    DroppedContext,
    OperatorScope,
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


ENV_DEVELOPER_SCOPES: Final = "PANASA_LOCAL_DEVELOPER_SCOPES"
FACTORY_PRINCIPAL_PREFIX: Final = "fp1."
FACTORY_PRINCIPAL_KEY_FILE: Final = "factory_principal_key"
FACTORY_PRINCIPAL_SCOPES: Final = frozenset({"agent:delegate_high_risk"})
_MAX_TOKEN_LIFETIME: Final = 120
_CLOCK_SKEW: Final = 5
_USER_ID: Final = re.compile(r"^usr-[a-z0-9_-]{1,64}$")


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


class _NonceCache:
    """Process-local single-use guard for Factory principal tokens (they live ≤ 120 s)."""

    def __init__(self) -> None:
        self._seen: dict[str, float] = {}
        self._lock = threading.Lock()

    def first_use(self, nonce: str, expires_at: float, now: float) -> bool:
        with self._lock:
            for key in [k for k, exp in self._seen.items() if exp < now]:
                del self._seen[key]
            if nonce in self._seen:
                return False
            self._seen[nonce] = expires_at
            return True


class LocalDeveloperAuthenticator:
    """``scopes``: DEVELOPMENT/TEST only (``PANASA_LOCAL_DEVELOPER_SCOPES``), e.g. a
    definition's ``high_risk_initiator_scopes`` to exercise HIGH-risk delegation locally.
    Local providers are refused in production, so these can never reach a customer run."""

    def __init__(
        self, token_file: Path, tenant_id: str, agent_id: str, scopes: tuple[str, ...] = ()
    ) -> None:
        self._token_file = token_file
        self._owner = (tenant_id, agent_id)
        self._scopes = scopes
        self._nonces = _NonceCache()

    def _factory_principal(self, token: str, agent: AgentIdentity) -> SecurityContext | None:
        key_file = self._token_file.parent / FACTORY_PRINCIPAL_KEY_FILE
        if not key_file.exists():
            return None
        key = key_file.read_text(encoding="utf-8").strip().encode()
        body = token[len(FACTORY_PRINCIPAL_PREFIX) :]
        payload, _, signature = body.partition(".")
        if not payload or not signature:
            return None
        expected = hmac.new(
            key, (FACTORY_PRINCIPAL_PREFIX + payload).encode(), hashlib.sha256
        ).digest()
        if not hmac.compare_digest(_unb64(signature), expected):
            return None
        claims = json.loads(_unb64(payload))
        now = time.time()
        user, scopes = claims.get("u"), claims.get("s")
        issued, expires, nonce = claims.get("iat"), claims.get("exp"), claims.get("n")
        if (
            (claims.get("t"), claims.get("a")) != self._owner
            or (agent.tenant_id, agent.agent_id) != self._owner
            or not isinstance(user, str)
            or not _USER_ID.fullmatch(user)
            or not isinstance(scopes, list)
            or not set(scopes) <= FACTORY_PRINCIPAL_SCOPES
            or not isinstance(issued, int)
            or not isinstance(expires, int)
            or not isinstance(nonce, str)
            or not 16 <= len(nonce) <= 64
            or issued > now + _CLOCK_SKEW
            or expires <= now
            or expires - issued > _MAX_TOKEN_LIFETIME
            or not self._nonces.first_use(nonce, float(expires), now)
        ):
            return None
        return SecurityContext.issue(
            tenant_id=agent.tenant_id,
            agent_id=agent.agent_id,
            principal_id=user,
            principal_type=PrincipalType.JWT,
            authenticated_at=utc_now(),
            scopes=tuple(sorted(set(scopes))),
            subject=Subject(subject_id=user, source=SubjectSource.AUTHENTICATED),
        )

    async def authenticate(
        self, credentials: Credentials, agent: AgentIdentity
    ) -> SecurityContext | None:
        try:
            provided = credentials.token.get_secret_value()
            if provided.startswith(FACTORY_PRINCIPAL_PREFIX):
                return self._factory_principal(provided, agent)
            expected = local_token(self._token_file)
            owned = (agent.tenant_id, agent.agent_id) == self._owner
            if not owned or not hmac.compare_digest(provided, expected):
                return None
            return SecurityContext.issue(
                tenant_id=agent.tenant_id,
                agent_id=agent.agent_id,
                principal_id=LOCAL_PRINCIPAL,
                principal_type=PrincipalType.JWT,
                authenticated_at=utc_now(),
                scopes=self._scopes,
                subject=Subject(subject_id=LOCAL_PRINCIPAL, source=SubjectSource.AUTHENTICATED),
            )
        except Exception:
            return None


def local_recovery_context(tenant_id: str, agent_id: str) -> SecurityContext:
    """draft.14 RECOVERY principal of ONE local runtime: an OPERATOR whose only scope is
    ``run:recover``, for this tenant/agent, used in-process by the runtime's own recovery
    sweep. It is never issued over HTTP, never decides HITL, never starts or resumes a
    run, and carries no user authority (the Harness continues a crashed run as its
    checkpointed initiator, verified against the run's subject binding).

    Production: a dedicated workload identity (e.g. a customer IAM role) authenticated by
    the provider MUST yield exactly this shape; the local providers are refused there."""
    return SecurityContext.issue(
        tenant_id=tenant_id,
        agent_id=agent_id,
        principal_id=f"recovery:{agent_id}",
        principal_type=PrincipalType.OPERATOR,
        authenticated_at=utc_now(),
        scopes=(OperatorScope.RUN_RECOVER.value,),
    )


LOCAL_OPERATOR: Final = "local-factory"
OPERATOR_SCOPES: Final = (OperatorScope.HITL_DECIDE.value, OperatorScope.RUN_READ.value)


class LocalOperatorAuthenticator:
    """The local Factory's operator credential for ONE runtime (a token file the local
    deployer writes into that runtime's data directory). It yields an OPERATOR context for
    exactly this tenant/agent with ``hitl:decide`` and ``run:read`` only; it can never
    start, resume or delegate a run (``ensure_agent_run_principal`` refuses operators)."""

    def __init__(self, token_file: Path, tenant_id: str, agent_id: str) -> None:
        self._token_file = token_file
        self._owner = (tenant_id, agent_id)

    def authenticate(self, token: str) -> SecurityContext | None:
        try:
            if not self._token_file.exists():
                return None
            expected = self._token_file.read_text(encoding="utf-8").strip()
            if not expected or not hmac.compare_digest(token, expected):
                return None
            return SecurityContext.issue(
                tenant_id=self._owner[0],
                agent_id=self._owner[1],
                principal_id=LOCAL_OPERATOR,
                principal_type=PrincipalType.OPERATOR,
                authenticated_at=utc_now(),
                scopes=OPERATOR_SCOPES,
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
