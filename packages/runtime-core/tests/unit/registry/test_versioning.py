import pytest

from panasa_runtime_core import CONTRACT_VERSION
from panasa_runtime_core.registry import ContractVersion, is_compatible


@pytest.mark.parametrize("text", ["0.0.1", "1.2.3", "10.20.30", "1.0.0-draft.2", "2.0.0-rc.1"])
def test_parse_valid(text: str) -> None:
    assert str(ContractVersion.parse(text)) == text


@pytest.mark.parametrize(
    "text", ["", "1.0", "01.0.0", "1.0.0-", "v1.0.0", "1.0.0+build", "1.0.0 ", "a.b.c"]
)
def test_parse_invalid(text: str) -> None:
    with pytest.raises(ValueError):
        ContractVersion.parse(text)


def test_parse_non_string_rejected() -> None:
    with pytest.raises(ValueError):
        ContractVersion.parse(1.0)  # type: ignore[arg-type]


def test_current_contract_is_compatible_with_itself() -> None:
    assert is_compatible(CONTRACT_VERSION)


def test_draft_requires_exact_match() -> None:
    core = ContractVersion.parse(CONTRACT_VERSION)
    base = f"{core.major}.{core.minor}.{core.patch}"
    assert not is_compatible(f"{base}-other", CONTRACT_VERSION)
    assert not is_compatible(base, f"{base}-draft.9")  # released vs draft core
    assert not is_compatible(f"{base}-draft.9", base)  # draft provider vs released core
    assert is_compatible(f"{base}-draft.9", f"{base}-draft.9")


@pytest.mark.parametrize(
    ("provider", "core", "expected"),
    [
        ("1.2.0", "1.3.0", True),
        ("1.3.0", "1.3.0", True),
        ("1.0.5", "1.0.0", True),
        ("1.4.0", "1.3.0", False),
        ("2.0.0", "1.9.0", False),
        ("1.9.0", "2.0.0", False),
    ],
)
def test_released_same_major_and_minor_not_newer(provider: str, core: str, expected: bool) -> None:
    assert is_compatible(provider, core) is expected


@pytest.mark.parametrize("bad", ["", "latest", "1.0"])
def test_unparseable_versions_are_incompatible(bad: str) -> None:
    assert not is_compatible(bad, CONTRACT_VERSION)
    assert not is_compatible(CONTRACT_VERSION, bad)
