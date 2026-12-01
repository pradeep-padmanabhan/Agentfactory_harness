"""pytest hooks that scrub credentials from test reports (D16F B7-A, safety net).

Import the hooks into a test suite's ``conftest.py``::

    from panasa_providers_postgres.pytest_redaction import (  # noqa: F401 - pytest hooks
        pytest_collectreport,
        pytest_runtest_logreport,
    )

Every failure report (the long traceback, including frame arguments) and every captured
section (stdout, stderr, log) is passed through ``redaction.scrub_text`` before pytest prints
or stores it. Structural prevention lives at the connection boundary
(``redaction.sanitize_connect_error``); this layer catches what tests themselves print.
Test-only module: nothing in the services imports it.
"""

from pathlib import Path
from typing import Any

import pytest

from panasa_providers_postgres.redaction import register_secret_files, scrub_text


def register_local_secret_directory(directory: Path) -> None:
    """Register the local cluster's administrative secrets (``deploy/local/secrets``)."""
    if directory.is_dir():
        register_secret_files(sorted(p for p in directory.iterdir() if p.is_file()))


def scrub_report(report: Any) -> None:
    longrepr = getattr(report, "longrepr", None)
    if longrepr is not None:
        text = str(longrepr)
        cleaned = scrub_text(text)
        if cleaned != text:
            report.longrepr = cleaned
    sections = getattr(report, "sections", None)
    if sections:
        report.sections = [(title, scrub_text(content)) for title, content in sections]


@pytest.hookimpl(tryfirst=True)
def pytest_runtest_logreport(report: Any) -> None:
    scrub_report(report)


@pytest.hookimpl(tryfirst=True)
def pytest_collectreport(report: Any) -> None:
    scrub_report(report)


__all__ = [
    "pytest_collectreport",
    "pytest_runtest_logreport",
    "register_local_secret_directory",
    "scrub_report",
]
