"""Controlled local CPU load for the B7 test-setup remediation (AR-20261202-B7-TEST-01).

    python -I cpu_load.py <host_workers> <container_workers> <seconds> [container]

Runs ``host_workers`` busy-loop processes on the host and ``container_workers`` busy shell
loops inside the local PostgreSQL container, for at most ``seconds``. The load stops earlier
when the file ``cpu_load.stop`` appears next to this script (host side), which also creates
``/tmp/b7_load_stop`` in the container. It needs no credentials, takes no database connection
and changes no database state.
"""

import multiprocessing
import subprocess
import sys
import time
from pathlib import Path

STOP = Path(__file__).with_name("cpu_load.stop")
IN_CONTAINER_STOP = "/tmp/b7_load_stop"  # noqa: S108 - inside the local container only


def spin(until: float, stop: str) -> None:
    x, marker, n = 0, Path(stop), 0
    while time.time() < until:
        x = (x * 31 + 7) % 1_000_003
        n += 1
        if n % 2_000_000 == 0 and marker.exists():
            return


def main() -> None:
    host, inside, seconds = (int(a) for a in sys.argv[1:4])
    container = sys.argv[4] if len(sys.argv) > 4 else "panasa-local-postgres-1"
    STOP.unlink(missing_ok=True)
    subprocess.run(["docker", "exec", container, "rm", "-f", IN_CONTAINER_STOP], check=False)  # noqa: S603, S607
    until = time.time() + seconds
    workers = [multiprocessing.Process(target=spin, args=(until, str(STOP))) for _ in range(host)]
    for w in workers:
        w.start()
    loop = f"while [ ! -e {IN_CONTAINER_STOP} ]; do :; done"
    shells = [
        subprocess.Popen(  # noqa: S603, S607 - fixed argv
            ["docker", "exec", container, "timeout", str(seconds), "sh", "-c", loop],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )  # fmt: skip
        for _ in range(inside)
    ]
    print(f"load: {host} host + {inside} container workers, at most {seconds}s", flush=True)
    while time.time() < until and not STOP.exists():
        time.sleep(1)
    subprocess.run(["docker", "exec", container, "touch", IN_CONTAINER_STOP], check=False)  # noqa: S603, S607
    for w in workers:
        w.join()
    for s in shells:
        s.wait()
    subprocess.run(["docker", "exec", container, "rm", "-f", IN_CONTAINER_STOP], check=False)  # noqa: S603, S607
    STOP.unlink(missing_ok=True)
    print("load: stopped", flush=True)


if __name__ == "__main__":
    main()
