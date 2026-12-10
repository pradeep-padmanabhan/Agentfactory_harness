"""Disposable test-stack isolation for every Docker Compose operation run by tests (P2-R1).

AR-20261209-P2R1-CONTINUATION-02 §3. A product test once ran ``docker compose -f compose.yaml
restart/up postgres`` without a project name. ``compose.yaml`` declares
``name: panasa-local``, so the command recreated the PERSISTENT container. From now on, every
test path that runs Docker Compose goes through ``compose_run``, and the regression gate
calls ``require`` before starting. Both refuse unless all of the following hold. Every check
runs BEFORE any Docker lifecycle command.

* An explicit run identity: ``PANASA_TEST_RUN_ID`` (8-32 lowercase hex/alphanumerics) and
  ``PANASA_TEST_COMPOSE_PROJECT == "panasa-test-<run id>"`` (a unique project per run).
* No implicit selection: ``COMPOSE_PROJECT_NAME``, if set, must equal that project.
  ``COMPOSE_FILE`` must not be set. Every command carries an explicit ``-p`` and ``-f``.
* Persistent names refused: the persistent project (the ``name:`` of ``compose.yaml``, plus
  ``panasa-local``) and any volume name in it.
* Explicit disposable ports: ``PANASA_PG_PORT`` and ``PANASA_CLAMD_PORT`` must be set and must
  not be a persistent or default port (55532, 55432; 3310).
* Temporary credentials: ``secrets/.panasa-test-run`` in the stack's own ``deploy/local``
  must contain the run id. A persistent checkout's credential directory has no such marker,
  and ``init_secrets`` refuses to write next to existing unmarked credentials.
* Ownership before lifecycle: every container of the project and its data volume must
  carry ``panasa.test.run=<run id>`` (set by ``compose.test-isolation.yaml``). Anything
  else is refused.
* Owned cleanup only: ``down`` removes the run's own project and volume. There is no global
  prune and no label-wide sweep.

``persistent_snapshot`` records the persistent project's containers and volumes (identity,
creation, state, start time) so a gate can stop as soon as they change.

CLI (from a dedicated worktree, never from the persistent checkout)::

    python deploy/local/compose_isolation.py new      # prints a fresh run id and project
    python deploy/local/compose_isolation.py up       # temp credentials + owned stack
    python deploy/local/compose_isolation.py check    # verifies the environment and ownership
    python deploy/local/compose_isolation.py down     # removes only this run's resources
"""

from __future__ import annotations

import json
import os
import re
import secrets
import subprocess
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
BASE_FILE = "compose.yaml"
OVERRIDE_FILE = "compose.test-isolation.yaml"
MARKER = ".panasa-test-run"
RUN_LABEL = "panasa.test.run"
PROJECT_LABEL = "com.docker.compose.project"
ENV_RUN_ID = "PANASA_TEST_RUN_ID"
ENV_PROJECT = "PANASA_TEST_COMPOSE_PROJECT"
KNOWN_PERSISTENT_PROJECTS = frozenset({"panasa-local"})
FORBIDDEN_PG_PORTS = frozenset({55532, 55432, 5432})
FORBIDDEN_CLAMD_PORTS = frozenset({3310})
ROLES = ("pg_bootstrap", "pg_migrator", "pg_provisioner", "pg_ops", "pg_secadmin")
# Commands that act on containers or volumes: ownership is verified first
LIFECYCLE = frozenset(
    {"up", "down", "restart", "stop", "start", "kill", "rm", "exec", "run", "create",
     "pause", "unpause"}
)  # fmt: skip
_RUN_ID = re.compile(r"^[a-z0-9]{8,32}$")

Runner = Callable[..., Any]


class IsolationError(RuntimeError):
    """The requested Docker operation is not provably confined to this test run."""


@dataclass(frozen=True)
class Isolation:
    run_id: str
    project: str
    pg_port: int
    clamd_port: int
    compose_dir: Path

    @property
    def volume(self) -> str:
        return f"{self.project}_pgdata"

    def argv(self, *args: str) -> list[str]:
        return [
            "docker", "compose", "-p", self.project,
            "-f", str(self.compose_dir / BASE_FILE), "-f", str(self.compose_dir / OVERRIDE_FILE),
            *args,
        ]  # fmt: skip

    def env(self, base: Mapping[str, str]) -> dict[str, str]:
        return {**base, "COMPOSE_PROJECT_NAME": self.project}


def persistent_projects(compose_dir: Path = HERE) -> frozenset[str]:
    """The persistent project names: the base file's ``name:`` plus the known ones."""
    names = set(KNOWN_PERSISTENT_PROJECTS)
    base = compose_dir / BASE_FILE
    if base.is_file():
        for line in base.read_text(encoding="utf-8").splitlines():
            match = re.match(r"^name:\s*['\"]?([A-Za-z0-9_.-]+)", line)
            if match:
                names.add(match.group(1))
    return frozenset(names)


def check_volume_name(name: str, compose_dir: Path = HERE) -> None:
    for project in persistent_projects(compose_dir):
        if name == project or name.startswith(f"{project}_"):
            raise IsolationError(f"refused: volume {name!r} belongs to persistent project")


def _port(env: Mapping[str, str], key: str, forbidden: frozenset[int]) -> int:
    raw = env.get(key)
    if not raw:
        raise IsolationError(f"refused: {key} must be set explicitly to a disposable port")
    try:
        port = int(raw)
    except ValueError:
        raise IsolationError(f"refused: {key} is not a port") from None
    if port in forbidden or not 1024 <= port <= 65535:
        raise IsolationError(f"refused: {key}={port} is a persistent or default port")
    return port


def load(env: Mapping[str, str] | None = None, compose_dir: Path = HERE) -> Isolation:
    """Validate the run's isolation configuration. Raises before any Docker call."""
    env = os.environ if env is None else env
    run_id = env.get(ENV_RUN_ID, "")
    project = env.get(ENV_PROJECT, "")
    if not _RUN_ID.fullmatch(run_id):
        raise IsolationError(f"refused: {ENV_RUN_ID} missing or malformed")
    persistent = persistent_projects(compose_dir)
    if project in persistent:
        raise IsolationError(f"refused: {project!r} is a persistent compose project")
    if project != f"panasa-test-{run_id}":
        raise IsolationError(f"refused: {ENV_PROJECT} must be panasa-test-<{ENV_RUN_ID}>")
    implicit = env.get("COMPOSE_PROJECT_NAME")
    if implicit is not None and implicit != project:
        raise IsolationError("refused: COMPOSE_PROJECT_NAME differs from the run's project")
    if env.get("COMPOSE_FILE"):
        raise IsolationError("refused: COMPOSE_FILE selects files implicitly")
    pg_port = _port(env, "PANASA_PG_PORT", FORBIDDEN_PG_PORTS)
    clamd_port = _port(env, "PANASA_CLAMD_PORT", FORBIDDEN_CLAMD_PORTS)
    isolation = Isolation(run_id, project, pg_port, clamd_port, compose_dir)
    check_volume_name(isolation.volume, compose_dir)
    marker = compose_dir / "secrets" / MARKER
    if not marker.is_file() or marker.read_text(encoding="utf-8").strip() != run_id:
        raise IsolationError(
            "refused: deploy/local/secrets is not this run's temporary credential set"
        )
    return isolation


def _read(runner: Runner, argv: Sequence[str]) -> str:
    done = runner(list(argv), capture_output=True, text=True, check=False, timeout=120)
    if done.returncode != 0:
        return ""
    return str(done.stdout)


def verify_owned(iso: Isolation, runner: Runner = subprocess.run, *, allow_empty: bool) -> int:
    """Every container of the run's project, and its volume, carries the run label.
    Read-only Docker queries only. Returns the number of owned containers."""
    listing = _read(
        runner,
        ["docker", "ps", "-a", "--filter", f"label={PROJECT_LABEL}={iso.project}",
         "--format", "{{.ID}}\t{{.Label \"" + RUN_LABEL + "\"}}\t{{.Label \"" + PROJECT_LABEL
         + "\"}}"],
    )  # fmt: skip
    rows = [line.split("\t") for line in listing.splitlines() if line.strip()]
    for row in rows:
        if len(row) != 3 or row[1] != iso.run_id or row[2] != iso.project:
            raise IsolationError(f"refused: container {row[0]} is not owned by this run")
    volume = _read(
        runner, ["docker", "volume", "inspect", iso.volume, "--format",
                 "{{index .Labels \"" + RUN_LABEL + "\"}}"]
    ).strip()  # fmt: skip
    if volume and volume != iso.run_id:
        raise IsolationError(f"refused: volume {iso.volume} is not owned by this run")
    if not rows and not allow_empty:
        raise IsolationError("refused: the run's stack does not exist (nothing owned to act on)")
    if rows and not volume:
        raise IsolationError(f"refused: volume {iso.volume} missing or unlabelled")
    return len(rows)


def compose_run(
    args: Sequence[str],
    *,
    env: Mapping[str, str] | None = None,
    compose_dir: Path = HERE,
    runner: Runner = subprocess.run,
    stdin: bytes | None = None,
    timeout: float = 600,
) -> Any:
    """Run ``docker compose`` for THIS run only (explicit -p and -f; ownership verified first).
    Returns the CompletedProcess (bytes output); raises IsolationError on any refusal."""
    if not args:
        raise IsolationError("refused: no compose command")
    base_env = os.environ if env is None else env
    iso = load(base_env, compose_dir)
    if args[0] in LIFECYCLE:
        verify_owned(iso, runner, allow_empty=args[0] == "up")
    return runner(
        iso.argv(*args),
        input=stdin,
        capture_output=True,
        check=False,
        timeout=timeout,
        env=iso.env(base_env),
    )


def _read_strict(runner: Runner, argv: Sequence[str]) -> str:
    """Like ``_read`` but a failed Docker query is an error, never an empty answer: an
    unreachable engine must not make two snapshots compare equal."""
    done = runner(list(argv), capture_output=True, text=True, check=False, timeout=120)
    if done.returncode != 0:
        raise IsolationError(f"refused: docker {argv[1]} failed; persistent state unknown")
    return str(done.stdout)


def persistent_snapshot(runner: Runner = subprocess.run, compose_dir: Path = HERE) -> list[str]:
    """Identity, creation, state and start time of every persistent-project container and
    volume (read-only). Compare before and after a regression run. Raises ``IsolationError``
    when Docker cannot be queried (fail closed)."""
    out: list[str] = []
    for project in sorted(persistent_projects(compose_dir)):
        ids = _read_strict(runner, ["docker", "ps", "-a", "-q", "--filter",
                             f"label={PROJECT_LABEL}={project}"]).split()  # fmt: skip
        for cid in sorted(ids):
            out.append("container " + _read_strict(runner, [
                "docker", "inspect", cid, "--format",
                ("{{.Name}} {{.Id}} created={{.Created}} state={{.State.Status}} "
                 "started={{.State.StartedAt}} restarts={{.RestartCount}}"),
            ]).strip())  # fmt: skip
        volumes = _read_strict(runner, ["docker", "volume", "ls", "-q", "--filter",
                                 f"label={PROJECT_LABEL}={project}"]).split()  # fmt: skip
        for name in sorted(volumes):
            out.append("volume " + _read_strict(runner, [
                "docker", "volume", "inspect", name, "--format", "{{.Name}} {{.CreatedAt}}",
            ]).strip())  # fmt: skip
    return out


def init_secrets(run_id: str, compose_dir: Path = HERE) -> None:
    """Temporary credentials for this run. Refuses next to existing unmarked credentials
    (a persistent checkout), and never overwrites another run's set."""
    directory = compose_dir / "secrets"
    marker = directory / MARKER
    existing = [p for p in directory.glob("*")] if directory.is_dir() else []
    if existing:
        if not marker.is_file():
            raise IsolationError(
                "refused: deploy/local/secrets holds non-test credentials; use a worktree"
            )
        if marker.read_text(encoding="utf-8").strip() != run_id:
            raise IsolationError("refused: deploy/local/secrets belongs to another test run")
        return
    directory.mkdir(mode=0o700, exist_ok=True)
    for role in ROLES:
        path = directory / role
        path.write_text(secrets.token_urlsafe(32), encoding="ascii")
        os.chmod(path, 0o600)
    marker.write_text(run_id, encoding="ascii")


def _cli(argv: Sequence[str]) -> int:
    command = argv[0] if argv else ""
    if command == "new":
        run_id = secrets.token_hex(6)
        print(f"{ENV_RUN_ID}={run_id}")
        print(f"{ENV_PROJECT}=panasa-test-{run_id}")
        return 0
    if command == "up":
        run_id = os.environ.get(ENV_RUN_ID, "")
        if not _RUN_ID.fullmatch(run_id):
            raise IsolationError(f"refused: {ENV_RUN_ID} missing or malformed")
        init_secrets(run_id, HERE)
        done = compose_run(["up", "-d", "--wait", "--no-build", "--pull", "never"], timeout=900)
    elif command == "check":
        iso = load()
        count = verify_owned(iso, allow_empty=True)
        print(json.dumps({"project": iso.project, "volume": iso.volume, "owned": count}))
        return 0
    elif command == "down":
        done = compose_run(["down", "-v", "--remove-orphans"])
    else:
        print(__doc__)
        return 2
    sys.stdout.write(done.stdout.decode(errors="replace") if done.stdout else "")
    sys.stderr.write(done.stderr.decode(errors="replace") if done.stderr else "")
    return int(done.returncode)


if __name__ == "__main__":
    try:
        raise SystemExit(_cli(sys.argv[1:]))
    except IsolationError as error:
        print(str(error), file=sys.stderr)
        raise SystemExit(3) from None
