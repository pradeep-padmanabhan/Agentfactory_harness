"""Run the providers-aws test suite against the local AWS Emulator (OPTIONAL; not part of the
default gate). Each test starts and stops its own emulator container from the pinned image, so
no emulator needs to be running beforehand.

    python deploy/local/aws-emulator/run_emulator_suite.py OUT_DIR [extra pytest args]

Writes OUT_DIR/pytest.txt, OUT_DIR/junit.xml and OUT_DIR/compatibility_matrix.json. Refuses to
run if real AWS credential variables are set in the calling environment (they are removed for
the tests anyway; refusing makes the operator notice). Exit code = pytest's."""

import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
PACKAGE = ROOT / "packages" / "providers-aws"
REAL = ("AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_PROFILE")


def main() -> int:
    if len(sys.argv) < 2:
        print(__doc__, file=sys.stderr)
        return 2
    out = Path(sys.argv[1]).resolve()
    out.mkdir(parents=True, exist_ok=True)
    present = [name for name in REAL if os.environ.get(name)]
    if present:
        print(f"refused: unset real AWS credential variables first: {present}", file=sys.stderr)
        return 2
    uv = os.environ.get("UV") or shutil.which("uv") or str(Path.home() / ".local/bin/uv.exe")
    env = dict(os.environ)
    env["AWS_TEST_BACKEND"] = "emulator"
    env["PANASA_AWS_EMULATOR_MATRIX"] = str(out / "compatibility_matrix.json")
    command = [
        uv, "run", "--offline", "pytest", "-q", "-p", "no:cacheprovider", "-rfE",
        f"--junitxml={out / 'junit.xml'}", *sys.argv[2:],
    ]  # fmt: skip
    with (out / "pytest.txt").open("w", encoding="utf-8") as log:
        result = subprocess.run(command, cwd=PACKAGE, env=env, stdout=log, stderr=subprocess.STDOUT)
    tail = (out / "pytest.txt").read_text(encoding="utf-8").strip().splitlines()[-1:]
    print(f"emulator suite: {tail[0] if tail else '(no output)'} -> {out}")
    return result.returncode


if __name__ == "__main__":
    sys.exit(main())
