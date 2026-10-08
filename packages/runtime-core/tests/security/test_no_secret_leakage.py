"""No contract can carry secret material except ``Credentials.token`` (as SecretStr)."""

import importlib
import inspect
import pkgutil

from pydantic import SecretStr

import panasa_runtime_core.contracts as contracts_pkg
from panasa_runtime_core.contracts import CoreModel, Credentials, ErrorInfo
from panasa_runtime_core.errors import AuthenticationError

SECRET = "sk-live-0123456789-DO-NOT-LEAK"
FORBIDDEN_PARTS = {"password", "secret", "token", "credential", "credentials", "apikey"}
FORBIDDEN_PHRASES = {"api_key"}
ALLOWED = {("Credentials", "token")}


def _all_models() -> list[type[CoreModel]]:
    models: dict[str, type[CoreModel]] = {}
    for info in pkgutil.walk_packages(contracts_pkg.__path__, f"{contracts_pkg.__name__}."):
        module = importlib.import_module(info.name)
        for name, obj in inspect.getmembers(module, inspect.isclass):
            if issubclass(obj, CoreModel) and obj is not CoreModel:
                models[f"{obj.__module__}.{name}"] = obj
    return list(models.values())


def test_models_discovered() -> None:
    assert len(_all_models()) >= 40


def test_no_secret_shaped_field_names() -> None:
    offenders = []
    for model in _all_models():
        for field in model.model_fields:
            if (model.__name__, field) in ALLOWED:
                continue
            parts = set(field.lower().split("_"))
            if parts & FORBIDDEN_PARTS or any(p in field.lower() for p in FORBIDDEN_PHRASES):
                offenders.append(f"{model.__name__}.{field}")
    assert offenders == []


def test_only_credentials_holds_secretstr() -> None:
    holders = [
        f"{m.__name__}.{name}"
        for m in _all_models()
        for name, info in m.model_fields.items()
        if info.annotation is SecretStr
    ]
    assert holders == ["Credentials.token"]


def test_credentials_dump_is_masked() -> None:
    creds = Credentials(token=SecretStr(SECRET))
    assert SECRET not in str(creds.model_dump(mode="json"))
    assert SECRET not in creds.model_dump_json()
    assert SECRET not in repr(creds)


def test_exceptions_never_echo_secrets() -> None:
    cause = RuntimeError(f"upstream rejected Authorization: Bearer {SECRET}")
    try:
        raise AuthenticationError() from cause
    except AuthenticationError as exc:
        assert SECRET not in str(exc)
        assert SECRET not in repr(exc)
        assert SECRET not in ErrorInfo.from_exception(exc).model_dump_json()
    assert SECRET not in ErrorInfo.from_exception(cause).model_dump_json()
