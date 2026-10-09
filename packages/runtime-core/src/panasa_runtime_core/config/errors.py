"""Configuration errors on the existing CONFIGURATION_ERROR code (no error-contract change).

Messages carry only problem codes and field paths, never configuration values.
"""

from collections.abc import Iterable

from panasa_runtime_core.errors import ConfigurationError

Problem = tuple[str, str]
"""(code, field path), e.g. ("conflict:knowledge_base", "kb_id")."""


def _join(problems: Iterable[Problem]) -> str:
    return "; ".join(f"{code}({field})" for code, field in problems)


class ProjectionError(ConfigurationError):
    """A legacy configuration cannot be projected. ALL problems are reported."""

    def __init__(self, problems: Iterable[Problem]) -> None:
        self.problems: tuple[Problem, ...] = tuple(problems)
        super().__init__(f"Legacy configuration projection failed: {_join(self.problems)}")


class DefinitionIntegrityError(ConfigurationError):
    """An artifact does not match its pin or its own hash. The runtime must not start."""

    def __init__(self, mismatches: Iterable[str]) -> None:
        self.mismatches: tuple[str, ...] = tuple(mismatches)
        super().__init__(f"Agent definition integrity check failed: {', '.join(self.mismatches)}")


class DefinitionNotFoundError(ConfigurationError):
    """The pinned definition version does not exist. There is no fallback version."""


class RuntimeConfigError(ConfigurationError):
    """Runtime environment configuration is missing or invalid. ALL problems are reported."""

    def __init__(self, problems: Iterable[Problem]) -> None:
        self.problems: tuple[Problem, ...] = tuple(problems)
        super().__init__(f"Runtime configuration invalid: {_join(self.problems)}")


class ActivationVerificationError(ConfigurationError):
    """A signed activation record failed verification (draft.4 §5). The runtime must not
    start. ``reasons`` are codes only; no record values, keys or signatures."""

    def __init__(self, reasons: Iterable[str]) -> None:
        self.reasons: tuple[str, ...] = tuple(reasons)
        super().__init__(f"Activation verification failed: {', '.join(self.reasons)}")
