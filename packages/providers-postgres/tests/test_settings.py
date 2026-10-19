"""Connection settings: secrets from files only; authenticated TLS off loopback."""

from pathlib import Path

import pytest

from panasa_providers_postgres.settings import DatabaseSettings, DatabaseSettingsError


def _env(tmp_path: Path, **overrides: str) -> dict[str, str]:
    secret = tmp_path / "pw"
    secret.write_text("s3cret\n", encoding="utf-8")
    env = {
        "PANASA_DB_HOST": "127.0.0.1",
        "PANASA_DB_NAME": "panasa",
        "PANASA_DB_USER": "panasa_runtime",
        "PANASA_DB_PASSWORD_FILE": str(secret),
        "PANASA_DB_SSLMODE": "disable",
    }
    env.update(overrides)
    return env


def test_password_comes_from_the_file_and_is_never_repr(tmp_path: Path) -> None:
    settings = DatabaseSettings.from_env(_env(tmp_path))
    assert settings.password == "s3cret"
    assert "s3cret" not in repr(settings)


def test_password_in_an_environment_variable_is_refused(tmp_path: Path) -> None:
    with pytest.raises(DatabaseSettingsError, match="refused"):
        DatabaseSettings.from_env(_env(tmp_path, PANASA_DB_PASSWORD="inline"))


@pytest.mark.parametrize("mode", ["disable", "require"])
def test_non_loopback_hosts_require_verified_tls(tmp_path: Path, mode: str) -> None:
    with pytest.raises(DatabaseSettingsError, match="verify-full"):
        DatabaseSettings.from_env(
            _env(tmp_path, PANASA_DB_HOST="db.internal.example", PANASA_DB_SSLMODE=mode)
        )
    settings = DatabaseSettings.from_env(
        _env(tmp_path, PANASA_DB_HOST="db.internal.example", PANASA_DB_SSLMODE="verify-full")
    )
    context = settings.ssl_context()
    assert not isinstance(context, bool)
    assert context.check_hostname


def test_default_is_verify_full(tmp_path: Path) -> None:
    env = _env(tmp_path)
    del env["PANASA_DB_SSLMODE"]
    assert DatabaseSettings.from_env(env).sslmode == "verify-full"


def test_missing_settings_are_reported_without_values(tmp_path: Path) -> None:
    with pytest.raises(DatabaseSettingsError, match="PANASA_DB_HOST"):
        DatabaseSettings.from_env(_env(tmp_path, PANASA_DB_HOST=""))
