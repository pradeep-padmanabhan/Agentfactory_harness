"""Execution profiles, target guard and offline guard (AR §9).

Default profile is local and offline: no target, no network. Any non-loopback target needs an
explicit configuration AND an environment confirmation naming that exact host. Production
targets are refused unconditionally.
"""

from __future__ import annotations

import contextlib
import ipaddress
import json
import os
import socket
from collections.abc import Iterator
from pathlib import Path
from typing import Annotated, Any, Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, StringConstraints

REMOTE_CONFIRM_ENV = "PANASA_SECTEST_CONFIRM_REMOTE_HOST"
_PROD_LABELS = frozenset({"prod", "production", "prd", "live"})


class TargetRefused(RuntimeError):
    pass


class Profile(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    name: Annotated[str, StringConstraints(pattern=r"^[a-z0-9-]{3,40}$")]
    environment_class: Literal["local", "nonprod", "production"]
    offline: bool = True
    target_base_url: str | None = None
    allow_non_loopback: bool = False


LOCAL_OFFLINE = Profile(name="local-offline", environment_class="local", offline=True)


def load_profile(path: Path) -> Profile:
    data: Any = json.loads(path.read_text(encoding="utf-8"))
    return Profile.model_validate(data)


def _is_loopback(host: str) -> bool:
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def check_profile(profile: Profile, env: dict[str, str] | None = None) -> None:
    """Refuse unsafe profiles. Called before any scenario touches a target."""
    env = dict(os.environ) if env is None else env
    if profile.environment_class == "production":
        raise TargetRefused("production targets are never permitted (AR §9)")
    if profile.target_base_url is None:
        return
    parts = urlsplit(profile.target_base_url)
    host = (parts.hostname or "").lower()
    if parts.scheme not in ("http", "https") or not host:
        raise TargetRefused("target must be an http(s) URL with a host")
    if parts.username or parts.password:
        raise TargetRefused("credentials in target URLs are refused")
    if any(label in _PROD_LABELS for label in host.replace("-", ".").split(".")):
        raise TargetRefused(f"host {host!r} looks like production")
    if _is_loopback(host):
        return
    if profile.offline:
        raise TargetRefused("an offline profile cannot target a non-loopback host")
    if not profile.allow_non_loopback:
        raise TargetRefused("non-loopback targets need allow_non_loopback=true")
    if env.get(REMOTE_CONFIRM_ENV, "") != host:
        raise TargetRefused(f"set {REMOTE_CONFIRM_ENV}={host} to confirm this exact host")


class NetworkBlocked(RuntimeError):
    pass


@contextlib.contextmanager
def offline_guard() -> Iterator[None]:
    """Refuse every non-loopback socket connection and DNS lookup inside the block."""
    real_connect = socket.socket.connect
    real_getaddrinfo = socket.getaddrinfo

    def connect(self: socket.socket, address: Any) -> None:
        host = address[0] if isinstance(address, tuple) else str(address)
        if not _is_loopback(str(host)):
            raise NetworkBlocked(f"offline profile: connection to {host!r} refused")
        real_connect(self, address)

    def getaddrinfo(host: Any, *args: Any, **kwargs: Any) -> Any:
        if host is not None and not _is_loopback(str(host)):
            raise NetworkBlocked(f"offline profile: DNS lookup of {host!r} refused")
        return real_getaddrinfo(host, *args, **kwargs)

    socket.socket.connect = connect  # type: ignore[method-assign,assignment]
    socket.getaddrinfo = getaddrinfo
    try:
        yield
    finally:
        socket.socket.connect = real_connect  # type: ignore[method-assign]
        socket.getaddrinfo = real_getaddrinfo
