"""Decision Authority test suite configuration: credential scrubbing of reports (D16F B7-A)."""

from pathlib import Path

from panasa_providers_postgres.pytest_redaction import (  # noqa: F401 - pytest hooks (D16F B7-A)
    pytest_collectreport,
    pytest_runtest_logreport,
    register_local_secret_directory,
)

register_local_secret_directory(
    Path(__file__).resolve().parents[2] / "deploy" / "local" / "secrets"
)
