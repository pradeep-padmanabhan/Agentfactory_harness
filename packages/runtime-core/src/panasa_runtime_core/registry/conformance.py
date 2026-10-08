"""Protocol conformance check used at registration and by the test kits.

``isinstance`` on a ``@runtime_checkable`` Protocol only checks method names. This
also checks async-ness and parameter names. Problem strings carry method and
parameter names only.
"""

import inspect
from collections.abc import Callable
from typing import Any


def protocol_methods(protocol: type) -> dict[str, Callable[..., Any]]:
    return {
        name: member
        for name, member in vars(protocol).items()
        if not name.startswith("_") and inspect.isfunction(member)
    }


def conformance_problems(provider: object, protocol: type) -> list[str]:
    """Return every way ``provider`` fails ``protocol``; empty list means conformant."""
    problems: list[str] = []
    for name, expected in protocol_methods(protocol).items():
        actual = getattr(provider, name, None)
        if actual is None or not callable(actual):
            problems.append(f"{type(provider).__name__} lacks {name}()")
            continue
        expected_async = inspect.iscoroutinefunction(expected)
        if expected_async != inspect.iscoroutinefunction(actual):
            problems.append(f"{name}() must be {'async' if expected_async else 'sync'}")
        expected_params = list(inspect.signature(expected).parameters)[1:]  # drop self
        try:
            actual_params = list(inspect.signature(actual).parameters)
        except (TypeError, ValueError):
            problems.append(f"{name}() signature cannot be inspected")
            continue
        if expected_params != actual_params:
            problems.append(f"{name}() parameters {actual_params} != contract {expected_params}")
    if not problems and not isinstance(provider, protocol):
        problems.append(f"{type(provider).__name__} is not a {protocol.__name__}")
    return problems
