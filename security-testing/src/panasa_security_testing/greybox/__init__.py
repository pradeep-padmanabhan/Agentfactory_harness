"""Tier 2 (grey-box) security testing, P2 (AR-20261208-AI-SECURITY-P2-01).

This subpackage is the ONLY place in the suite that may import Panasa product packages. It is
installed only through the optional ``greybox`` dependency group, in its own environment
(``UV_PROJECT_ENVIRONMENT=.venv-greybox``). The black-box tier never imports it.

It composes the REAL assembled runtime (``panasa_runtime_api.composition.compose_runtime`` and
``create_app``: Core, Harness, providers-local stores on PostgreSQL with forced RLS) and swaps
only the content-producing edges for controlled adversaries and simulators:

- the model adapter -> a scripted malicious model (CONTROLLED SIMULATED MODEL RESPONSES);
- the guardrail provider -> allow-all / raising / development rules;
- the tool provider -> simulated external tools with an independent effect ledger.

Swapping happens only inside this test process, by replacing names in the local provider
modules for the duration of one composition. No production source, lock or packaging is
modified.
"""
