"""Container HEALTHCHECK for the Panasa service images (G2, D16-E W8). Standard library only.

    python -I /opt/panasa/healthcheck.py runtime|control-plane|decision-authority

Every service binds loopback only (source behaviour, unchanged), so the probe always targets
127.0.0.1 inside the container's own network namespace. It reads ports from the same
environment variables the service itself reads. It never reads a secret, never sends a
credential and prints nothing on success (exit 0) and one reason code on failure (exit 1).

* ``runtime``: ``GET /health`` on ``PANASA_RUNTIME_PORT`` must return 200.
* ``control-plane``: ``GET /api/v1/platform/health`` on ``PANASA_FACTORY_PORT`` (default
  8000). That route requires a bearer token; the probe sends none, so 401 proves the process
  and its authentication layer answer (LIVENESS only). 200 is also accepted. 5xx, a refused
  connection or a timeout fail.
* ``decision-authority``: the Decision Authority serves mutual TLS only, with a client CA
  that issues only the identity proxy's certificate, so the container has no credential
  for ``/v1/health``. The probe is a TCP connect to ``PANASA_DA_PORT``; when that is unset
  (the identity-proxy sidecar from the same image) to ``PANASA_IDP_PORT``. One-shot commands
  from this image (relay, version_preflight) set neither port: the task definition must
  disable or override the health check for them.
"""

import os
import socket
import sys
import urllib.error
import urllib.request

TIMEOUT = 3.0


def _fail(reason: str) -> int:
    print(f"unhealthy: {reason}", file=sys.stderr)
    return 1


def _http_status(port: str, path: str) -> int:
    request = urllib.request.Request(f"http://127.0.0.1:{int(port)}{path}", method="GET")  # noqa: S310
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # never a proxy
    try:
        with opener.open(request, timeout=TIMEOUT) as response:
            return int(response.status)
    except urllib.error.HTTPError as error:
        return int(error.code)


def _tcp(port: str) -> None:
    with socket.create_connection(("127.0.0.1", int(port)), timeout=TIMEOUT):
        pass


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        return _fail("usage")
    service, env = argv[1], os.environ
    try:
        if service == "runtime":
            port = env.get("PANASA_RUNTIME_PORT")
            if not port:
                return _fail("panasa_runtime_port_unset")
            status = _http_status(port, "/health")
            return 0 if status == 200 else _fail(f"status_{status}")
        if service == "control-plane":
            status = _http_status(env.get("PANASA_FACTORY_PORT", "8000"), "/api/v1/platform/health")
            return 0 if status in (200, 401) else _fail(f"status_{status}")
        if service == "decision-authority":
            port = env.get("PANASA_DA_PORT") or env.get("PANASA_IDP_PORT")
            if not port:
                return _fail("no_listening_port_configured")
            _tcp(port)
            return 0
    except (OSError, ValueError) as error:
        return _fail(type(error).__name__)
    return _fail("unknown_service")


if __name__ == "__main__":
    sys.exit(main(sys.argv))
