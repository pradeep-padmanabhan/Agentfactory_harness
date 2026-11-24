"""``python -m panasa_runtime_api``: one runtime process for ONE pinned agent version, or
(``PANASA_RUNTIME_MODE=tenant-host``, D16F F2) the shared runtime of ONE tenant serving many
of its agents (``tenant_host``). Any other mode value is refused.

Environment only (I-9). Binds to loopback by default (``PANASA_RUNTIME_HOST``). F-E4 (D16-E,
approved 2026-11-17): exactly ``0.0.0.0`` (the task's network namespace) is accepted only
with ``PANASA_LISTEN_SCOPE=task-network``, an explicit non-``local``
``PANASA_DEPLOYMENT_TARGET`` (never with the local-mock providers) and no egress guard; any
other non-loopback value is refused. Exposure stays controlled by the network (private
subnets, security groups, internal ALB). A Harness start-up refusal exits with status 3 and
prints reason codes only (no secrets, no content)."""

import asyncio
import os
import socket
import sys
from typing import Any, Final

import uvicorn
from agent_harness.errors import HarnessStartupError

from panasa_runtime_api.app import create_app
from panasa_runtime_api.composition import compose_runtime
from panasa_runtime_api.tenant_host import ENV_MODE, TENANT_HOST, TenantHostApp, TenantRuntimeHost

ENV_HOST: Final = "PANASA_RUNTIME_HOST"
ENV_PORT: Final = "PANASA_RUNTIME_PORT"
ENV_RECOVERY_INTERVAL: Final = "PANASA_RECOVERY_INTERVAL_SECONDS"
ENV_EGRESS_GUARD: Final = "PANASA_EGRESS_GUARD_FILE"
LOOPBACK: Final = frozenset({"127.0.0.1", "::1", "localhost"})
EXIT_REFUSED: Final = 3
ENV_LISTEN_SCOPE: Final = "PANASA_LISTEN_SCOPE"
ENV_DEPLOYMENT_TARGET: Final = "PANASA_DEPLOYMENT_TARGET"
ALL_INTERFACES: Final = "0.0.0.0"  # noqa: S104 - F-E4: only under the conditions in listen_host
TASK_NETWORK: Final = "task-network"


def listen_host(env: dict[str, str]) -> str | None:
    """The address to bind, or None when the configured address is refused.

    Loopback (the default) is always accepted. Exactly ``0.0.0.0`` is accepted only when ALL
    hold: ``PANASA_LISTEN_SCOPE=task-network``; ``PANASA_DEPLOYMENT_TARGET`` is set and is
    not ``local`` (the local-mock providers require ``local``); no egress guard configured.
    Every other value (a specific address, a host name, ``::``) is refused."""
    host = env.get(ENV_HOST, "127.0.0.1")
    if host in LOOPBACK:
        return host
    target = env.get(ENV_DEPLOYMENT_TARGET, "")
    if (
        host == ALL_INTERFACES
        and env.get(ENV_LISTEN_SCOPE) == TASK_NETWORK
        and target not in ("", "local")
        and not env.get(ENV_EGRESS_GUARD)
    ):
        return host
    return None


def install_egress_guard(env: dict[str, str]) -> None:
    """DEVELOPMENT/TEST evidence: refuse every non-loopback connection and record the
    attempt (address only) in ``PANASA_EGRESS_GUARD_FILE``. Never enabled in production."""
    path = env.get(ENV_EGRESS_GUARD)
    if not path or env.get("RUNTIME_ENVIRONMENT") not in ("development", "test"):
        return
    real_connect = socket.socket.connect

    def loopback_only(self: socket.socket, address: Any) -> Any:
        host = address[0] if isinstance(address, tuple) else address
        if host not in LOOPBACK:
            with open(path, "a", encoding="utf-8") as handle:
                handle.write(repr(address) + "\n")
            raise OSError("egress refused by the local egress guard")
        return real_connect(self, address)

    socket.socket.connect = loopback_only  # type: ignore[method-assign,assignment]


async def serve(env: dict[str, str]) -> int:
    install_egress_guard(env)
    host = listen_host(env)
    if host is None:
        print("refused: runtime_host_not_loopback", file=sys.stderr)
        return EXIT_REFUSED
    try:
        port = int(env[ENV_PORT])
    except (KeyError, ValueError):
        print("refused: runtime_port_required", file=sys.stderr)
        return EXIT_REFUSED
    interval = float(env.get(ENV_RECOVERY_INTERVAL, "15"))
    mode = env.get(ENV_MODE, "")
    app: Any
    try:
        if mode == TENANT_HOST:
            # D16F F2 (AR-1118-16): one shared runtime for ONE tenant, many agents.
            app = TenantHostApp(TenantRuntimeHost.from_env(env), recovery_interval=interval)
        elif mode == "":
            app = create_app(await compose_runtime(env), recovery_interval=interval)
        else:
            raise HarnessStartupError(["runtime_mode_invalid"])
    except HarnessStartupError as error:
        print("refused: " + ",".join(error.reasons), file=sys.stderr)
        return EXIT_REFUSED
    config = uvicorn.Config(
        app, host=host, port=port, log_level="warning", access_log=False, lifespan="on"
    )
    await uvicorn.Server(config).serve()
    return 0


def main() -> int:
    return asyncio.run(serve(dict(os.environ)))


if __name__ == "__main__":
    sys.exit(main())
