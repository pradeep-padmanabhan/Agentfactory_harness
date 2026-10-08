"""Contract version parsing and compatibility (SemVer subset, no external dependency)."""

import re
from dataclasses import dataclass
from typing import Final

from panasa_runtime_core import CONTRACT_VERSION

_SEMVER: Final = re.compile(
    r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$"
)


@dataclass(frozen=True, slots=True)
class ContractVersion:
    major: int
    minor: int
    patch: int
    prerelease: str | None = None

    @classmethod
    def parse(cls, text: str) -> "ContractVersion":
        match = _SEMVER.fullmatch(text) if isinstance(text, str) else None
        if match is None:
            raise ValueError("invalid contract version")
        major, minor, patch, pre = match.groups()
        return cls(int(major), int(minor), int(patch), pre)

    @property
    def is_prerelease(self) -> bool:
        return self.prerelease is not None

    def __str__(self) -> str:
        base = f"{self.major}.{self.minor}.{self.patch}"
        return f"{base}-{self.prerelease}" if self.prerelease else base


def is_compatible(provider_version: str, core_version: str = CONTRACT_VERSION) -> bool:
    """Draft (pre-release) contracts must match exactly (approved Q3). Released contracts:
    same major, and the provider's minor not newer than Core's."""
    try:
        provider = ContractVersion.parse(provider_version)
        core = ContractVersion.parse(core_version)
    except ValueError:
        return False
    if provider.is_prerelease or core.is_prerelease:
        return provider == core
    return provider.major == core.major and provider.minor <= core.minor
