"""Factory principal tokens: the verified Factory user, presented to ONE local runtime.

LOCAL_MOCK / development only. The playground used to reach a runtime as one static local
developer; the runtime could not tell users apart or know their authority. Instead, for
every playground call the Factory mints a short-lived token for the authenticated user,
signed with a per-runtime key the supervisor provisions (``factory_principal_key`` in the
runtime's data directory, never logged or returned). The runtime verifies it
(``panasa_providers_local.auth_context``) and builds the run's ``SecurityContext`` from it,
so HIGH-risk delegation authority comes only from VERIFIED scopes (D13-11).

Format (shared with the runtime; the Factory imports no runtime code):

    fp1.<base64url(JSON claims)>.<base64url(HMAC-SHA256(key, "fp1." + payload))>

Claims: ``t`` tenant, ``a`` agent, ``u`` Factory user id, ``s`` sorted scopes (only from
the account record, ⊆ ``RUNTIME_SCOPES``), ``iat``/``exp`` (60 s), ``n`` single-use nonce.
Production deployments use the customer's identity provider instead (deferred).
"""

import base64
import contextlib
import hashlib
import hmac
import json
import secrets
import time
from collections.abc import Iterable
from pathlib import Path
from typing import Final

from panasa_factory_api.delegation_policy import RUNTIME_SCOPES

PREFIX: Final = "fp1."
KEY_FILE: Final = "factory_principal_key"
LIFETIME_SECONDS: Final = 60


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def ensure_key(data_dir: Path) -> Path:
    """The runtime's principal key, created once (best-effort owner-only file)."""
    path = data_dir / KEY_FILE
    if not path.exists():
        path.write_text(secrets.token_urlsafe(32), encoding="utf-8")
        with contextlib.suppress(OSError):
            path.chmod(0o600)
    return path


def mint(
    key_file: Path,
    *,
    tenant_id: str,
    agent_id: str,
    user_id: str,
    scopes: Iterable[str],
    now: float | None = None,
) -> str:
    granted = sorted(set(scopes))
    if set(granted) - RUNTIME_SCOPES:
        raise ValueError("unknown runtime scope")
    issued = int(time.time() if now is None else now)
    claims = {
        "t": tenant_id,
        "a": agent_id,
        "u": user_id,
        "s": granted,
        "iat": issued,
        "exp": issued + LIFETIME_SECONDS,
        "n": secrets.token_urlsafe(16),
    }
    payload = _b64(json.dumps(claims, sort_keys=True, separators=(",", ":")).encode())
    key = key_file.read_text(encoding="utf-8").strip().encode()
    signature = hmac.new(key, (PREFIX + payload).encode(), hashlib.sha256).digest()
    return f"{PREFIX}{payload}.{_b64(signature)}"


__all__ = ["KEY_FILE", "LIFETIME_SECONDS", "PREFIX", "ensure_key", "mint"]
