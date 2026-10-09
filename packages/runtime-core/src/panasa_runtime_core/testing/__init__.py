"""Test support for Runtime Core and capability packages (P4-D7).

Contract kits (``kits``, ``engine_kit``), the in-memory reference engine and providers,
activation and subject-binding doubles, and builders for valid test data. Dependencies:
pydantic and the standard library only; no pytest. Runtime modules never import this
package (enforced by an architecture test), and its doubles are not production grade:
``activation.TestSignatureVerifier`` is refused in PRODUCTION by default.

Import the submodule you need, e.g. ``from panasa_runtime_core.testing import engine_kit``.
"""
