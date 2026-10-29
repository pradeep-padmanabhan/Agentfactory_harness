"""One test runner at a time on the shared local PostgreSQL cluster
(``shared_cluster_lock``). This test session already holds the lock (its ``database``
fixture claimed it), so a second process is exactly the overlapping runner of 2026-10-29."""

import os
import subprocess
import sys
from pathlib import Path

import pytest

from panasa_providers_postgres.shared_cluster_lock import TOKEN_ENV, hold_for_gate
from tests.conftest import ProvisionedDatabase, role_settings

PACKAGE = Path(__file__).resolve().parents[1]
CLAIM = (
    "from panasa_providers_postgres.shared_cluster_lock import claim_shared_cluster\n"
    "from tests.conftest import role_settings\n"
    "claim_shared_cluster(role_settings('postgres', 'panasa'))\n"
    "print('admitted')\n"
)


def _other_runner(token: str | None) -> subprocess.CompletedProcess[str]:
    env = {k: v for k, v in os.environ.items() if k != TOKEN_ENV}
    if token is not None:
        env[TOKEN_ENV] = token
    return subprocess.run(
        [sys.executable, "-c", CLAIM],
        cwd=PACKAGE,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )


def test_a_second_runner_is_refused_and_told_who_holds_the_cluster(
    database: ProvisionedDatabase,
) -> None:
    result = _other_runner(None)
    assert result.returncode != 0
    assert "SharedClusterBusyError" in result.stderr
    assert f"panasa-cluster-lock:{os.getpid()}" in result.stderr  # names this session
    assert "admitted" not in result.stdout


def test_a_child_of_the_holder_is_admitted_only_with_its_token(
    database: ProvisionedDatabase,
) -> None:
    """A gate runner exports its token to the test processes it starts; here the holder
    is this session, whose token is its process id."""
    admitted = _other_runner(str(os.getpid()))
    assert admitted.returncode == 0, admitted.stderr
    assert "admitted" in admitted.stdout
    refused = _other_runner("someoneelse")
    assert refused.returncode != 0 and "SharedClusterBusyError" in refused.stderr


def test_a_second_gate_cannot_take_the_cluster(database: ProvisionedDatabase) -> None:
    from panasa_providers_postgres.shared_cluster_lock import SharedClusterBusyError

    with pytest.raises(SharedClusterBusyError):
        hold_for_gate(role_settings("postgres", "panasa"), "secondgate")
    with pytest.raises(ValueError):
        hold_for_gate(role_settings("postgres", "panasa"), "not a token")
