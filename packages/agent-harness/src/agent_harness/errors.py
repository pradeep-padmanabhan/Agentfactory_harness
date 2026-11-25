"""Harness-specific errors. Reason codes only; never configuration values or key material."""

from collections.abc import Iterable

from panasa_runtime_core.errors import (
    ConfigurationError,
    DependencyUnavailableError,
    PolicyBlockedError,
)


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


ORCHESTRATION_NOT_AVAILABLE = "orchestration_not_available"


class OrchestrationUnavailableError(ConfigurationError):
    """H-6 (2026-10-15): an ``orchestrator`` definition reached a Harness that has no
    orchestration path yet. Fail closed: it is NEVER run as a single agent. ``reason`` is
    the code ``orchestration_not_available``."""

    def __init__(self) -> None:
        self.reason = ORCHESTRATION_NOT_AVAILABLE
        super().__init__("Orchestrator definitions are not supported by this runtime yet")


class ActivationRefusedError(PolicyBlockedError):
    """A43-1: the authoritative activation status of a definition is revoked, expired,
    invalid or unknown right now. Fail closed. ``reasons`` are codes only."""

    def __init__(self, reasons: Iterable[str]) -> None:
        self.reasons: tuple[str, ...] = tuple(reasons)
        super().__init__()


class RunInterruptedError(DependencyUnavailableError):
    """D16F F7.1 (F71-D8): a store or dependency failed while a run was being started,
    resumed or finished, or the response was withheld at release (F71-D9).

    ``side_effects_possible`` is True once the run crossed its first side-effect boundary in
    this request (a tool call started: its write-ahead journal entry was written; a HITL
    review or a delegation was created; a resume claimed its review). Then a retry is NEVER
    safe: recovery goes through the durable tool journal and reconciliation, never through
    an automatic replay. False means nothing of the run executed in this request.

    ``cause_code`` is a machine code only (never a message, value or payload); the original
    exception is chained as ``__cause__`` for the composing runtime's classification."""

    def __init__(self, run_id: str | None, *, side_effects_possible: bool, cause_code: str) -> None:
        self.run_id = run_id
        self.side_effects_possible = side_effects_possible
        self.cause_code = cause_code
        super().__init__(retryable=not side_effects_possible)
