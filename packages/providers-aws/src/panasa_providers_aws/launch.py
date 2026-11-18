"""Container entrypoint for the separate start-up step (D16F-C7, AR-1118-15).

``python -I -m panasa_providers_aws.launch -- <service command...>``

1. If ``PANASA_SECRET_MANIFEST`` is set, deliver the listed secrets to owner-only tmpfs files
   (``secret_files``). Any refusal exits non-zero BEFORE the service starts (fail closed).
2. Replace this process with the service command (``os.execv``). The new process image starts
   from scratch: the AWS SDK loaded for step 1 is not present in the service process.

Without a manifest (local development), step 1 is skipped; the services themselves still
refuse to start when their configured secret files are missing. The command is the service's
own argv (never configuration or secrets)."""

import os
import shutil
import sys
from collections.abc import Callable, Mapping, Sequence

from panasa_providers_aws import secret_files


def main(
    argv: Sequence[str] | None = None,
    env: Mapping[str, str] | None = None,
    *,
    execv: Callable[[str, list[str]], object] = os.execv,
) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if args[:1] == ["--"]:
        args = args[1:]
    if not args:
        print("launch_refused:command_missing", file=sys.stderr)
        return 2
    values = os.environ if env is None else env
    if values.get(secret_files.ENV_MANIFEST):
        code = secret_files.main([], values)
        if code != 0:
            return code  # the refusal code is already on stderr
    program = args[0] if os.path.isabs(args[0]) else shutil.which(args[0])
    if program is None:
        print("launch_refused:command_not_found", file=sys.stderr)
        return 2
    sys.stdout.flush()
    sys.stderr.flush()
    execv(program, args)
    return 0  # reached only with an injected execv (tests)


if __name__ == "__main__":
    raise SystemExit(main())
