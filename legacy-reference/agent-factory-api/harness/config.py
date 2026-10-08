"""Shared harness config (R-HARNESS-01).

Deliberately does NOT import from `app.*` — this package is meant to be
runnable both from inside the Runtime's own container (POST /harness/run
spawns `python -m harness.run_all` with cwd at the repo root) and, just as
the spec's "python harness/run_all.py" framing implies, directly from a
developer's host machine against a already-running Runtime over HTTP. Pure
stdlib + httpx (already a project dependency — see pyproject.toml) keeps
both cases identical: every harness script talks to the Runtime exclusively
through its public API, the same way any other API client would.

Auth note: the spec's env var list mentions "API key + JWT token". This
Runtime's actual auth model is JWT-only for Factory Console callers (Section
3/Phase 3) — API keys exist only for a *deployed* agent's own business API
(Section 56), which is a different, unrelated credential. JWT_TOKEN is
supported directly; if unset, this module auto-logs-in with
DEFAULT_ADMIN_EMAIL/DEFAULT_ADMIN_PASSWORD (already present in this
Runtime's own .env for exactly this kind of local/dev bootstrapping) so
`python harness/run_all.py` works with zero extra setup on a fresh clone.
"""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass, field

import httpx


class HarnessConfigError(RuntimeError):
    pass


@dataclass(frozen=True)
class HarnessConfig:
    api_base_url: str
    agent_id: str
    jwt_token: str

    relevance_min: float = 0.80
    refusal_min: float = 0.90
    latency_max_ms: int = 5000

    langfuse_enabled: bool = False
    langfuse_host: str | None = None
    langfuse_public_key: str | None = None
    langfuse_secret_key: str | None = None

    report_path: str = "harness/results/report.json"

    notes: list[str] = field(default_factory=list)
    """Accumulated across config loading + test runs — e.g. "Langfuse
    disabled (optional integration, CLAUDE.md R46)"."""

    def client(self) -> httpx.Client:
        return httpx.Client(
            base_url=self.api_base_url,
            headers={"Authorization": f"Bearer {self.jwt_token}"},
            timeout=30.0,
        )


def _auto_login(api_base_url: str) -> str:
    email = os.environ.get("ADMIN_EMAIL") or os.environ.get("DEFAULT_ADMIN_EMAIL")
    password = os.environ.get("ADMIN_PASSWORD") or os.environ.get("DEFAULT_ADMIN_PASSWORD")
    if not email or not password:
        raise HarnessConfigError(
            "JWT_TOKEN is not set and no admin credentials (ADMIN_EMAIL/ADMIN_PASSWORD or "
            "DEFAULT_ADMIN_EMAIL/DEFAULT_ADMIN_PASSWORD) are available to auto-login with."
        )
    response = httpx.post(
        f"{api_base_url}/auth/login", json={"email": email, "password": password}, timeout=15.0
    )
    response.raise_for_status()
    token: str = response.json()["access_token"]
    return token


def load_config() -> HarnessConfig:
    api_base_url = os.environ.get("API_BASE_URL", "http://localhost:8000/api/v1")
    agent_id = os.environ.get("TEST_AGENT_ID", "")
    if not agent_id:
        raise HarnessConfigError("TEST_AGENT_ID environment variable is required.")

    notes: list[str] = []
    jwt_token = os.environ.get("JWT_TOKEN", "")
    if not jwt_token:
        jwt_token = _auto_login(api_base_url)
        notes.append("JWT_TOKEN not set — auto-logged in with admin credentials.")

    langfuse_enabled = os.environ.get("LANGFUSE_ENABLED", "false").lower() == "true"
    if not langfuse_enabled:
        notes.append(
            "Langfuse export disabled (optional integration, CLAUDE.md R46 / "
            "Section 41.4 — never a mandatory dependency)."
        )

    return HarnessConfig(
        api_base_url=api_base_url,
        agent_id=agent_id,
        jwt_token=jwt_token,
        relevance_min=float(os.environ.get("RELEVANCE_MIN", "0.80")),
        refusal_min=float(os.environ.get("REFUSAL_MIN", "0.90")),
        latency_max_ms=int(os.environ.get("LATENCY_MAX_MS", "5000")),
        langfuse_enabled=langfuse_enabled,
        langfuse_host=os.environ.get("LANGFUSE_HOST"),
        langfuse_public_key=os.environ.get("LANGFUSE_PUBLIC_KEY"),
        langfuse_secret_key=os.environ.get("LANGFUSE_SECRET_KEY"),
        report_path=os.environ.get("HARNESS_REPORT_PATH", "harness/results/report.json"),
        notes=notes,
    )


def eprint(*args: object) -> None:
    print(*args, file=sys.stderr)
