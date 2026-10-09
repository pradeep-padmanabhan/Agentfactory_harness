import hashlib
import json

from panasa_runtime_core.config import definition_hash, hashes_equal, legacy_config_hash
from panasa_runtime_core.testing.builders import make_definition


def _independent_legacy_hash(stored_json: str) -> str:
    # Independent re-implementation of legacy services/agent-runtime/config_hash.py
    loaded = json.loads(stored_json)
    return hashlib.sha256(json.dumps(loaded, sort_keys=True, default=str).encode()).hexdigest()


def test_legacy_hash_matches_independent_implementation() -> None:
    stored = json.dumps({"model_id": "m", "temperature": 0.3, "tools": [], "z": {"b": 1, "a": 2}})
    assert legacy_config_hash(json.loads(stored)) == _independent_legacy_hash(stored)


def test_legacy_hash_is_key_order_independent_and_hex() -> None:
    a = legacy_config_hash({"a": 1, "b": [1, 2], "c": None})
    b = legacy_config_hash({"c": None, "b": [1, 2], "a": 1})
    assert a == b and len(a) == 64 and int(a, 16) >= 0


def test_legacy_hash_uses_default_str_and_ascii_escaping() -> None:
    # default=str and ensure_ascii=True are part of the legacy canonicalisation
    stored = {"name": "café", "when": object.__new__(type("X", (), {"__str__": lambda s: "x"}))}
    expected = hashlib.sha256(
        json.dumps(stored, sort_keys=True, default=str).encode("utf-8")
    ).hexdigest()
    assert legacy_config_hash(stored) == expected


def test_definition_hash_stable_and_prefixed() -> None:
    h1 = definition_hash(make_definition())
    h2 = definition_hash(make_definition())
    assert h1 == h2 and h1.startswith("sha256:") and len(h1) == 71


def test_any_change_changes_definition_hash() -> None:
    base = definition_hash(make_definition())
    assert definition_hash(make_definition(version=2)) != base
    assert definition_hash(make_definition(prompt={"system_prompt": "Other."})) != base
    assert (
        definition_hash(
            make_definition(model={"provider": "bedrock", "model_id": "m", "temperature": 0.31})
        )
        != base
    )


def test_hashes_equal() -> None:
    assert hashes_equal("abc", "abc")
    assert not hashes_equal("abc", "abd")
