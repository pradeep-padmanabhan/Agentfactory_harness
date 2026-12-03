"""Interruption recovery for pytest temporary directories (B1-B4 remediation,
AR-20261203-RELEASE-SECURITY-02). Development machines only.

Every package sets ``tmp_path_retention_policy = "none"``, so pytest deletes each test's
temporary directory (disposable test keys, credential files) after the test, passed or failed.
A run that is KILLED never reaches that cleanup and leaves ``pytest-of-<user>/pytest-<N>``
behind with a ``.lock`` file naming the dead process. This tool removes only such directories:

* a numbered directory whose ``.lock`` names a process that is still running is kept;
* a numbered directory whose lock owner is gone, or that has no lock (finished run), is removed;
* nothing outside ``<temp>/pytest-of-<user>/pytest-<N>`` is ever touched.

It prints paths and file counts only, never file contents. Default is a dry run.

    python -I deploy/local/clean_test_temp.py [--temp DIR] [--apply]

``--temp`` defaults to the TMP/TEMP directory the gate uses (``tempfile.gettempdir()``)."""

import getpass
import os
import re
import shutil
import sys
import tempfile
from pathlib import Path

NUMBERED = re.compile(r"^pytest-\d+$")


def process_running(pid: int) -> bool:
    if pid <= 0:
        return False
    if sys.platform == "win32":
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.OpenProcess.restype = wintypes.HANDLE
        handle = kernel32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
        if not handle:
            return ctypes.get_last_error() == 5  # access denied: it exists
        try:
            code = wintypes.DWORD()
            kernel32.GetExitCodeProcess(handle, ctypes.byref(code))
            return code.value == 259  # STILL_ACTIVE
        finally:
            kernel32.CloseHandle(handle)
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    return True


def owner_alive(numbered: Path) -> bool:
    lock = numbered / ".lock"
    if not lock.is_file():
        return False
    try:
        return process_running(int(lock.read_text(encoding="utf-8").strip() or "0"))
    except (OSError, ValueError):
        return True  # unreadable lock: keep it, never guess


def main(argv: list[str]) -> int:
    apply = "--apply" in argv
    temp = Path(tempfile.gettempdir())
    if "--temp" in argv:
        temp = Path(argv[argv.index("--temp") + 1])
    base = temp / f"pytest-of-{getpass.getuser()}"
    if not base.is_dir():
        print(f"{base}: not present, nothing to do")
        return 0
    for numbered in sorted(p for p in base.iterdir() if p.is_dir() and NUMBERED.match(p.name)):
        files = sum(len(f) for _, _, f in os.walk(numbered))
        if owner_alive(numbered):
            print(f"KEEP   {numbered} ({files} files): lock owner is running")
            continue
        print(f"{'REMOVE' if apply else 'WOULD REMOVE'} {numbered} ({files} files)")
        if apply:
            shutil.rmtree(numbered)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
