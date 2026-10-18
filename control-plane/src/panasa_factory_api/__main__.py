"""``python -m panasa_factory_api serve|create-user`` (LOCAL development/test only).

- ``serve``: binds loopback only (``PANASA_FACTORY_PORT``, default 8000 for the UI).
- ``create-user --tenant T --email E --role R``: the password is read from
  ``PANASA_NEW_USER_PASSWORD`` or stdin, never from the command line (shell history).
  ``--runtime-scope S`` (repeatable) grants an explicit runtime scope (D13-11); this is the
  host operator's bootstrap path, the API path is a tenant admin for another account.
"""

import argparse
import asyncio
import os
import sys

import uvicorn

from panasa_factory_api.app import build_services, create_app
from panasa_factory_api.delegation_policy import RUNTIME_SCOPES
from panasa_factory_api.local_auth import LocalAuthRefusedError, Role


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="panasa_factory_api")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("serve")
    user = sub.add_parser("create-user")
    user.add_argument("--tenant", required=True)
    user.add_argument("--email", required=True)
    user.add_argument("--role", required=True, choices=[r.value for r in Role])
    user.add_argument(
        "--runtime-scope", action="append", default=[], choices=sorted(RUNTIME_SCOPES)
    )
    args = parser.parse_args(argv)
    env = dict(os.environ)
    try:
        services = build_services(env)
    except (LocalAuthRefusedError, ValueError) as error:
        print(f"refused: {error}", file=sys.stderr)
        return 3
    if args.command == "create-user":
        password = env.get("PANASA_NEW_USER_PASSWORD") or sys.stdin.readline().rstrip("\n")
        account = services.accounts.create(
            args.tenant, args.email, Role(args.role), password, tuple(args.runtime_scope)
        )
        services.audit.write(
            "account.created",
            tenant_id=args.tenant,
            actor="host-operator",
            result="success",
            target_user=account.user_id,
            runtime_scopes=",".join(account.runtime_scopes) or "none",
        )
        print(account.user_id)
        return 0
    port = int(env.get("PANASA_FACTORY_PORT", "8000"))
    config = uvicorn.Config(
        create_app(services), host="127.0.0.1", port=port, log_level="warning", access_log=False
    )
    asyncio.run(uvicorn.Server(config).serve())
    return 0


if __name__ == "__main__":
    sys.exit(main())
