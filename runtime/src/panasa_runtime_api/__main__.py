"""``python -m panasa_runtime_api``: one runtime process for ONE pinned agent version.

Environment only (I-9). Binds to loopback only (``PANASA_RUNTIME_HOST`` must be a loopback
address in local modes). A Harness start-up refusal exits with status 3 and prints reason
codes only (no secrets, no content)."""

import asyncio
import os
import socket
import sys
from typing import Any, Final

import uvicorn
from agent_harness.errors import HarnessStartupError

from panasa_runtime_api.app import create_app
from panasa_runtime_api.composition import compose_runtime

ENV_HOST: Final = "PANASA_RUNTIME_HOST"
ENV_PORT: Final = "PANASA_RUNTIME_PORT"
ENV_RECOVERY_INTERVAL: Final = "PANASA_RECOVERY_INTERVAL_SECONDS"
ENV_EGRESS_GUARD: Final = "PANASA_EGRESS_GUARD_FILE"
LOOPBACK: Final = frozenset({"127.0.0.1", "::1", "localhost"})
EXIT_REFUSED: Final = 3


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
    host = env.get(ENV_HOST, "127.0.0.1")
    if host not in LOOPBACK:
        print("refused: runtime_host_not_loopback", file=sys.stderr)
        return EXIT_REFUSED
    try:
        port = int(env[ENV_PORT])
    except (KeyError, ValueError):
        print("refused: runtime_port_required", file=sys.stderr)
        return EXIT_REFUSED
    try:
        composition = await compose_runtime(env)
    except HarnessStartupError as error:
        print("refused: " + ",".join(error.reasons), file=sys.stderr)
        return EXIT_REFUSED
    interval = float(env.get(ENV_RECOVERY_INTERVAL, "15"))
    app = create_app(composition, recovery_interval=interval)
    config = uvicorn.Config(
        app, host=host, port=port, log_level="warning", access_log=False, lifespan="on"
    )
    await uvicorn.Server(config).serve()
    return 0


def main() -> int:
    return asyncio.run(serve(dict(os.environ)))


if __name__ == "__main__":
    sys.exit(main())
