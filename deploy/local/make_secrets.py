"""Create random role passwords for the local environment (``deploy/local/secrets/``).

Never committed (``secrets/`` is ignored). Existing files are kept unless ``--rotate`` is
given, because the database stores the passwords at first initialisation. In a VPC these
values come from the secret manager instead.
"""

import argparse
import os
import secrets
from pathlib import Path

ROLES = ("pg_bootstrap", "pg_migrator", "pg_provisioner", "pg_ops", "pg_secadmin")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--rotate", action="store_true", help="replace existing files")
    args = parser.parse_args()
    directory = Path(__file__).resolve().parent / "secrets"
    directory.mkdir(mode=0o700, exist_ok=True)
    for role in ROLES:
        path = directory / role
        if path.exists() and not args.rotate:
            continue
        path.write_text(secrets.token_urlsafe(32), encoding="ascii")
        os.chmod(path, 0o600)
        print(f"wrote {path.name}")


if __name__ == "__main__":
    main()
