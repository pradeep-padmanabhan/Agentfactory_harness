"""Panasa Agent Runtime Core.

Framework-neutral contracts, error model and capability interfaces shared by
the Agent Harness and capability packages. See
``docs/architecture/00_AGENT_RUNTIME_CORE.md``.
"""

__version__ = "0.9.0"

CONTRACT_VERSION = "1.0.0-draft.16"
"""Version of the shared Panasa runtime contracts.

Frozen as ``1.0.0`` only at "Freeze Core Contract v1". Removing or renaming a
field is a major change; adding an optional field is a minor change.
"""

__all__ = ["CONTRACT_VERSION", "__version__"]
