"""D13-11: the local runtime verifies Factory principal tokens (development only).

Tokens are built here from the documented format (``fp1.<claims>.<HMAC>``), independently
of the Factory's minter, so this also pins the shared format.
"""

import base64
import hashlib
import hmac
import json
import secrets
import time
from pathlib import Path
from typing import Any

import pytest
from panasa_runtime_core.contracts import AgentIdentity, Credentials, PrincipalType, SubjectSource
from pydantic import SecretStr

from panasa_providers_local.auth_context import (
    FACTORY_PRINCIPAL_KEY_FILE,
    LocalDeveloperAuthenticator,
    local_token,
)

TENANT, AGENT = "tenant-a", "coordinator-a"
HIGH = "agent:delegate_high_risk"
KEY = "synthetic-principal-key"


def _b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def token(key: str = KEY, **overrides: Any) -> str:
    now = int(time.time())
    claims = {
        "t": TENANT,
        "a": AGENT,
        "u": "usr-0123456789abcdef01234567",
        "s": [HIGH],
        "iat": now,
        "exp": now + 60,
        "n": secrets.token_urlsafe(16),
        **overrides,
    }
    payload = _b64(json.dumps(claims, sort_keys=True, separators=(",", ":")).encode())
    signature = hmac.new(key.encode(), f"fp1.{payload}".encode(), hashlib.sha256).digest()
    return f"fp1.{payload}.{_b64(signature)}"


@pytest.fixture
def auth(tmp_path: Path) -> LocalDeveloperAuthenticator:
    (tmp_path / FACTORY_PRINCIPAL_KEY_FILE).write_text(KEY, encoding="utf-8")
    return LocalDeveloperAuthenticator(tmp_path / "developer_token", TENANT, AGENT)


async def _check(auth: LocalDeveloperAuthenticator, value: str, agent: str = AGENT) -> Any:
    return await auth.authenticate(
        Credentials(token=SecretStr(value)), AgentIdentity(tenant_id=TENANT, agent_id=agent)
    )


async def test_a_valid_token_yields_the_verified_user_and_scopes(
    auth: LocalDeveloperAuthenticator,
) -> None:
    ctx = await _check(auth, token())
    assert ctx is not None
    assert ctx.principal_id == "usr-0123456789abcdef01234567"
    assert ctx.principal_type is PrincipalType.JWT
    assert ctx.scopes == frozenset({HIGH})
    assert ctx.subject.subject_id == ctx.principal_id
    assert ctx.subject.source is SubjectSource.AUTHENTICATED
    assert (await _check(auth, token(s=[]))) is not None  # no scope: MEDIUM authority only


@pytest.mark.parametrize(
    "bad",
    [
        {"t": "tenant-b"},
        {"a": "other-agent"},
        {"s": ["agent:everything"]},
        {"s": "agent:delegate_high_risk"},
        {"u": "local-developer"},
        {"exp": int(time.time()) - 1},
        {"iat": int(time.time()) + 600, "exp": int(time.time()) + 660},
        {"exp": int(time.time()) + 3600},
        {"n": "short"},
    ],
)
async def test_invalid_claims_fail_closed(
    auth: LocalDeveloperAuthenticator, bad: dict[str, Any]
) -> None:
    assert await _check(auth, token(**bad)) is None


async def test_tampering_a_foreign_key_and_replay_fail_closed(
    auth: LocalDeveloperAuthenticator,
) -> None:
    assert await _check(auth, token(key="another-runtime-key")) is None
    good = token()
    prefix, payload, signature = good.split(".")
    claims = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    claims["s"] = [HIGH, HIGH]
    forged = _b64(json.dumps(claims).encode())
    assert await _check(auth, f"{prefix}.{forged}.{signature}") is None
    assert await _check(auth, "fp1.garbage") is None
    assert await _check(auth, good) is not None
    assert await _check(auth, good) is None  # single use
    assert await _check(auth, token(), agent="other-agent") is None


async def test_without_a_provisioned_key_every_principal_token_is_refused(
    tmp_path: Path,
) -> None:
    auth = LocalDeveloperAuthenticator(tmp_path / "developer_token", TENANT, AGENT)
    assert await _check(auth, token()) is None
    developer = local_token(tmp_path / "developer_token")  # the service credential still works
    ctx = await _check(auth, developer)
    assert ctx is not None and ctx.principal_id == "local-developer" and not ctx.scopes
