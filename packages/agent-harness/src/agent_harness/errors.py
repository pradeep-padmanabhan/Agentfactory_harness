"""Harness-specific errors. Reason codes only; never configuration values or key material."""

from collections.abc import Iterable

from panasa_runtime_core.errors import ConfigurationError, PolicyBlockedError


class HarnessStartupError(ConfigurationError):
    """The Harness refuses to start (fail closed). ``reasons`` are machine codes only."""

    def __init__(self, reasons: Iterable[str]) -> None:
        self.reasons: tuple[str, ...] = tuple(reasons)
        super().__init__(f"Harness start-up refused: {', '.join(self.reasons)}")


class TrustAnchorError(ConfigurationError):
    """A customer trust anchor is unusable (wrong type, private key, unknown algorithm)."""

    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__(f"Trust anchor refused: {reason}")


class SubjectKeyStoreError(ConfigurationError):
    """The customer secret store returned unusable subject-key material."""

    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__(f"Subject-key store refused: {reason}")


class RuntimeObjectLeakError(TypeError):
    """A trusted runtime object (or a value derived from one) was about to cross a model,
    tool or serialization boundary (I-8)."""

    def __init__(self, boundary: str, reason: str) -> None:
        self.boundary = boundary
        self.reason = reason
        super().__init__(f"Refused at {boundary} boundary: {reason}")


class ActivationRefusedError(PolicyBlockedError):
    """A43-1: the authoritative activation status of a definition is revoked, expired,
    invalid or unknown right now. Fail closed. ``reasons`` are codes only."""

    def __init__(self, reasons: Iterable[str]) -> None:
        self.reasons: tuple[str, ...] = tuple(reasons)
        super().__init__()
