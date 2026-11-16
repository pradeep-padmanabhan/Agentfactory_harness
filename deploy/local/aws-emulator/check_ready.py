"""Wait until a local AWS Emulator container is ready (stdlib only; no AWS SDK, no AWS call).

    python deploy/local/aws-emulator/check_ready.py [--port 9297] [--timeout 60]

Ready means: the emulator wrote its per-run files under ~/.aws/emulator/<port>/ (credentials,
config, ca.pem) and ``GET https://127.0.0.1:<port>/__admin/health`` returns 200 ``ok`` over TLS
verified with THAT run's ca.pem (never with verification disabled). Exit 0 when ready, 1 with
a reason otherwise. The endpoint is always loopback."""

import argparse
import ssl
import sys
import time
import urllib.request
from pathlib import Path


def emulator_dir(port: int) -> Path:
    return Path.home() / ".aws" / "emulator" / str(port)


def check(port: int) -> str | None:
    """None when ready, otherwise the reason."""
    files = emulator_dir(port)
    for name in ("emulator_credentials", "config", "ca.pem"):
        if not (files / name).is_file():
            return f"missing {files / name}"
    context = ssl.create_default_context(cafile=str(files / "ca.pem"))
    try:
        with urllib.request.urlopen(
            f"https://127.0.0.1:{port}/__admin/health", context=context, timeout=3
        ) as response:
            body = response.read().decode("utf-8", errors="replace").strip()
    except Exception as exc:  # connection refused, TLS failure, timeout
        return f"health check failed: {type(exc).__name__}: {exc}"
    return None if body == "ok" else f"unexpected health body: {body[:40]!r}"


def wait(port: int, timeout: float) -> str | None:
    deadline = time.monotonic() + timeout
    reason: str | None = "not checked"
    while time.monotonic() < deadline:
        reason = check(port)
        if reason is None:
            return None
        time.sleep(0.5)
    return reason


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=9297)
    parser.add_argument("--timeout", type=float, default=60.0)
    args = parser.parse_args()
    reason = wait(args.port, args.timeout)
    if reason is None:
        print(f"aws-emulator ready on https://127.0.0.1:{args.port} ({emulator_dir(args.port)})")
        return 0
    print(f"aws-emulator NOT ready on port {args.port}: {reason}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main())
