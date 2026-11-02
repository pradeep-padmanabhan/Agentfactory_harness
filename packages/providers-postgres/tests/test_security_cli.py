"""``panasa-db`` security administration (D16-C D-B / K-2a), as a real separate process with
the security-administration login (password from a FILE, never a command line)."""

import os
import secrets
import subprocess
import sys
from pathlib import Path
from typing import Any

from tests.conftest import HOST, PORT, SECRET_OF, SECRETS, ProvisionedDatabase


def _cli(database: ProvisionedDatabase, *args: str, user: str = "panasa_secadmin_login") -> Any:
    env = {
        **{k: v for k, v in os.environ.items() if not k.startswith("PANASA_DB_")},
        "PANASA_DB_HOST": HOST,
        "PANASA_DB_PORT": str(PORT),
        "PANASA_DB_NAME": database.name,
        "PANASA_DB_USER": user,
        "PANASA_DB_PASSWORD_FILE": str(SECRETS / SECRET_OF[user]),
        "PANASA_DB_SSLMODE": "disable",
    }
    return subprocess.run(
        [sys.executable, "-m", "panasa_providers_postgres.cli", *args],
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        cwd=Path(__file__).resolve().parents[1],
    )


def test_register_revoke_and_status(database: ProvisionedDatabase) -> None:
    kid = "oa-cli-" + secrets.token_hex(3)
    registered = _cli(database, "register-key", "--issuer", "panasa-factory:cli", "--kid", kid)
    assert registered.returncode == 0, registered.stderr
    revoked = _cli(
        database,
        "revoke-key",
        "--issuer",
        "panasa-factory:cli",
        "--kid",
        kid,
        "--reason",
        "key compromise drill",
    )
    assert revoked.returncode == 0, revoked.stderr
    assert "SECURITY: operator signing key" in revoked.stdout  # the database's warning
    status = _cli(database, "security-status")
    assert f"kid={kid} status=revoked" in status.stdout


def test_a_database_refusal_is_reported_as_one(database: ProvisionedDatabase) -> None:
    refused = _cli(
        database,
        "set-enforcement",
        "--tenant",
        "tenant-nonexistent-" + secrets.token_hex(3),
        "--state",
        "authority_enabled",
        "--reason",
        "cut-over attempt for an unknown tenant",
    )
    assert refused.returncode == 3 and "unknown tenant" in refused.stderr


def test_another_identity_cannot_use_the_security_commands(database: ProvisionedDatabase) -> None:
    refused = _cli(
        database, "register-key", "--issuer", "i", "--kid", "k", user="panasa_ops"
    )  # read-only administration
    assert refused.returncode == 3 and "permission denied" in refused.stderr


def test_missing_arguments_are_refused_before_connecting(database: ProvisionedDatabase) -> None:
    refused = _cli(database, "revoke-key", "--issuer", "i", "--kid", "k")
    assert refused.returncode == 2 and "--reason" in refused.stderr
