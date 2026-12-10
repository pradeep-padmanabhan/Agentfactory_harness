"""P2-R1 (AR-20261209-P2R1-CONTINUATION-02 §3): the disposable-stack guard refuses every
Docker Compose operation that is not provably owned by the current test run, BEFORE any
Docker lifecycle command.

Negative controls only use a recording fake runner and a temporary compose directory. They
never start Docker and never target the real persistent container.
"""

from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from tests.conftest import compose_isolation

guard = compose_isolation()
RUN = "a1b2c3d4e5f6"
PROJECT = f"panasa-test-{RUN}"


class FakeDocker:
    """Records every argv. ``ps`` / ``volume inspect`` answer from ``owned``."""

    def __init__(self, containers: list[str] | None = None, volume_label: str = RUN) -> None:
        self.calls: list[list[str]] = []
        self.containers = [f"c1\t{RUN}\t{PROJECT}"] if containers is None else containers
        self.volume_label = volume_label

    def __call__(self, argv: list[str], **_: Any) -> SimpleNamespace:
        self.calls.append(argv)
        out = ""
        if argv[:2] == ["docker", "ps"]:
            out = "\n".join(self.containers)
        elif argv[:3] == ["docker", "volume", "inspect"]:
            out = self.volume_label
        return SimpleNamespace(
            returncode=0, stdout=out if argv[1] != "compose" else b"", stderr=b""
        )

    @property
    def lifecycle_calls(self) -> list[list[str]]:
        return [c for c in self.calls if c[:2] == ["docker", "compose"]]


@pytest.fixture
def stack(tmp_path: Path) -> Path:
    (tmp_path / "compose.yaml").write_text("name: panasa-local\nservices: {}\n", encoding="utf-8")
    (tmp_path / "compose.test-isolation.yaml").write_text("services: {}\n", encoding="utf-8")
    (tmp_path / "secrets").mkdir()
    (tmp_path / "secrets" / ".panasa-test-run").write_text(RUN, encoding="ascii")
    return tmp_path


def env(**overrides: str | None) -> dict[str, str]:
    base: dict[str, str | None] = {
        "PANASA_TEST_RUN_ID": RUN,
        "PANASA_TEST_COMPOSE_PROJECT": PROJECT,
        "PANASA_PG_PORT": "55642",
        "PANASA_CLAMD_PORT": "3312",
        **overrides,
    }
    return {k: v for k, v in base.items() if v is not None}


REFUSALS = {
    "missing_run_id": env(PANASA_TEST_RUN_ID=None),
    "missing_project": env(PANASA_TEST_COMPOSE_PROJECT=None),
    "persistent_project_name": env(PANASA_TEST_COMPOSE_PROJECT="panasa-local"),
    "project_not_bound_to_run": env(PANASA_TEST_COMPOSE_PROJECT="panasa-test-otherrun1"),
    "implicit_compose_project_persistent": env(COMPOSE_PROJECT_NAME="panasa-local"),
    "implicit_compose_file": env(COMPOSE_FILE="compose.yaml"),
    "missing_pg_port": env(PANASA_PG_PORT=None),
    "persistent_pg_port_55532": env(PANASA_PG_PORT="55532"),
    "default_pg_port_55432": env(PANASA_PG_PORT="55432"),
    "missing_clamd_port": env(PANASA_CLAMD_PORT=None),
    "persistent_clamd_port_3310": env(PANASA_CLAMD_PORT="3310"),
}


@pytest.mark.parametrize("case", sorted(REFUSALS))
@pytest.mark.parametrize("command", ["restart", "up", "down", "exec"])
def test_misconfiguration_is_refused_before_any_docker_call(
    stack: Path, case: str, command: str
) -> None:
    docker = FakeDocker()
    with pytest.raises(guard.IsolationError):
        guard.compose_run([command, "postgres"], env=REFUSALS[case], compose_dir=stack,
                          runner=docker)  # fmt: skip
    assert docker.calls == []  # nothing ran, not even a read-only query


def test_the_persistent_checkout_credentials_are_refused(stack: Path) -> None:
    (stack / "secrets" / ".panasa-test-run").unlink()  # a persistent checkout has no marker
    (stack / "secrets" / "pg_bootstrap").write_text("persistent", encoding="ascii")
    docker = FakeDocker()
    with pytest.raises(guard.IsolationError, match="temporary credential"):
        guard.compose_run(["restart", "postgres"], env=env(), compose_dir=stack, runner=docker)
    assert docker.calls == []
    with pytest.raises(guard.IsolationError, match="non-test credentials"):
        guard.init_secrets(RUN, stack)  # never writes next to persistent credentials
    assert (stack / "secrets" / "pg_bootstrap").read_text(encoding="ascii") == "persistent"


def test_another_runs_credentials_are_refused(stack: Path) -> None:
    (stack / "secrets" / ".panasa-test-run").write_text("ffffffffffff", encoding="ascii")
    docker = FakeDocker()
    with pytest.raises(guard.IsolationError):
        guard.compose_run(["restart", "postgres"], env=env(), compose_dir=stack, runner=docker)
    assert docker.calls == []


@pytest.mark.parametrize("name", ["panasa-local_pgdata", "panasa-local", "panasa-local_x"])
def test_persistent_volume_names_are_refused(stack: Path, name: str) -> None:
    with pytest.raises(guard.IsolationError):
        guard.check_volume_name(name, stack)


@pytest.mark.parametrize(
    ("containers", "volume_label"),
    [
        ([f"c1\totherrun12345\t{PROJECT}"], RUN),  # container of another run
        ([f"c1\t\t{PROJECT}"], RUN),  # unlabelled container
        ([f"c1\t{RUN}\t{PROJECT}"], "otherrun12345"),  # volume of another run
        ([f"c1\t{RUN}\t{PROJECT}"], ""),  # unlabelled / missing volume
        ([], ""),  # nothing owned to restart
    ],
)
def test_lifecycle_on_unowned_resources_is_refused(
    stack: Path, containers: list[str], volume_label: str
) -> None:
    docker = FakeDocker(containers, volume_label)
    with pytest.raises(guard.IsolationError):
        guard.compose_run(["restart", "postgres"], env=env(), compose_dir=stack, runner=docker)
    assert docker.lifecycle_calls == []  # only read-only ownership queries ran


def test_owned_stack_runs_with_explicit_project_and_files(stack: Path) -> None:
    docker = FakeDocker()
    guard.compose_run(["restart", "postgres"], env=env(), compose_dir=stack, runner=docker)
    (argv,) = docker.lifecycle_calls
    assert argv == [
        "docker", "compose", "-p", PROJECT,
        "-f", str(stack / "compose.yaml"), "-f", str(stack / "compose.test-isolation.yaml"),
        "restart", "postgres",
    ]  # fmt: skip
    # the ownership checks ran first, scoped to this run's project and volume
    assert docker.calls[0][:2] == ["docker", "ps"]
    assert f"label=com.docker.compose.project={PROJECT}" in docker.calls[0]
    assert docker.calls[1] == [
        "docker", "volume", "inspect", f"{PROJECT}_pgdata", "--format",
        '{{index .Labels "panasa.test.run"}}',
    ]  # fmt: skip


def test_down_removes_only_the_runs_own_project(stack: Path) -> None:
    docker = FakeDocker()
    guard.compose_run(["down", "-v", "--remove-orphans"], env=env(), compose_dir=stack,
                      runner=docker)  # fmt: skip
    (argv,) = docker.lifecycle_calls
    assert argv[:4] == ["docker", "compose", "-p", PROJECT] and argv[-3:] == [
        "down", "-v", "--remove-orphans",
    ]  # fmt: skip
    assert not any("prune" in part for call in docker.calls for part in call)


def test_persistent_snapshot_detects_a_recreated_container(stack: Path) -> None:
    state = {"id": "aaa", "created": "2026-12-09T16:10:21Z"}

    def runner(argv: list[str], **_: Any) -> SimpleNamespace:
        out = ""
        if argv[:2] == ["docker", "ps"]:
            out = "cid1"
        elif argv[:2] == ["docker", "inspect"]:
            out = f"/panasa-local-postgres-1 {state['id']} created={state['created']} state=running"
        elif argv[:3] == ["docker", "volume", "ls"]:
            out = "panasa-local_pgdata"
        elif argv[:3] == ["docker", "volume", "inspect"]:
            out = "panasa-local_pgdata 2026-10-19T11:20:40Z"
        return SimpleNamespace(returncode=0, stdout=out, stderr="")

    before = guard.persistent_snapshot(runner, stack)
    assert before == guard.persistent_snapshot(runner, stack)
    state["id"] = "bbb"  # the incident: the container was recreated
    assert guard.persistent_snapshot(runner, stack) != before


@pytest.mark.parametrize(
    "failing", [("ps",), ("inspect",), ("volume", "ls"), ("volume", "inspect")]
)
def test_persistent_snapshot_fails_closed_when_docker_cannot_be_queried(
    stack: Path, failing: tuple[str, ...]
) -> None:
    """2026-12-10: with the engine stopped, two empty snapshots compared equal and a run was
    reported as 'persistent unchanged'. An unanswerable query is now an error."""

    def runner(argv: list[str], **_: Any) -> SimpleNamespace:
        if tuple(argv[1 : 1 + len(failing)]) == failing:
            return SimpleNamespace(returncode=1, stdout="", stderr="cannot connect")
        out = {"ps": "cid1", "inspect": "/c x", "volume": "v1"}.get(argv[1], "")
        return SimpleNamespace(returncode=0, stdout=out, stderr="")

    with pytest.raises(guard.IsolationError, match="persistent state unknown"):
        guard.persistent_snapshot(runner, stack)


def test_persistent_snapshot_with_engine_down_never_equals_a_real_snapshot(stack: Path) -> None:
    def down(argv: list[str], **_: Any) -> SimpleNamespace:
        return SimpleNamespace(returncode=1, stdout="", stderr="engine not running")

    with pytest.raises(guard.IsolationError):
        guard.persistent_snapshot(down, stack)
