"""Local runner settings, read only from the environment (codes only in errors).

| Variable | Meaning | Default |
|---|---|---|
| ``PANASA_LOCAL_DATA_DIR`` | SQLite store, key file, JSONL audit/alerts, spend ledger | required |
| ``PANASA_DEFINITIONS_DIR`` | definition artifacts | ``<data>/definitions`` |
| ``PANASA_MODEL_CATALOG_FILE`` | route catalog (``panasa-model-gateway``) | required |
| ``PANASA_MODEL_BUDGET_USD`` | local spend allocation | ``20`` |
| ``PANASA_MODEL_RUN_BUDGET_USD`` | local per-run cap | ``0.50`` |
| ``PANASA_TREE_LEDGER_FILE`` | run-tree ledger (G-O1) | ``<data>/tree_spend.sqlite`` |

The run-tree ledger must be the SAME file for a parent and all its specialists (one per
tenant); otherwise a specialist's model calls fail closed (``model_tree_unknown``).

``PANASA_DEPLOYMENT_TARGET`` must be ``local`` and ``RUNTIME_ENVIRONMENT`` must not be
``production``: the local providers refuse to build otherwise (correction 8).
"""

import math
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from agent_harness.composition import ProviderConfigurationError

ENV_DATA_DIR: Final = "PANASA_LOCAL_DATA_DIR"
ENV_DEFINITIONS_DIR: Final = "PANASA_DEFINITIONS_DIR"
ENV_CATALOG: Final = "PANASA_MODEL_CATALOG_FILE"
ENV_BUDGET: Final = "PANASA_MODEL_BUDGET_USD"
ENV_RUN_BUDGET: Final = "PANASA_MODEL_RUN_BUDGET_USD"
ENV_TREE_LEDGER: Final = "PANASA_TREE_LEDGER_FILE"
DEFAULT_BUDGET_USD: Final = 20.0
DEFAULT_RUN_BUDGET_USD: Final = 0.50
_AWS_INFRASTRUCTURE: Final = (
    "PANASA_AWS_ACTIVATIONS_TABLE",
    "PANASA_AWS_RUN_PAYLOAD_BUCKET",
    "PANASA_AWS_ALERTS_TOPIC_ARN",
)


@dataclass(frozen=True, slots=True)
class LocalSettings:
    data_dir: Path
    definitions_dir: Path
    catalog_file: Path
    budget_usd: float
    run_budget_usd: float
    model_mode: str
    tree_ledger_file: Path | None = None

    @property
    def database(self) -> Path:
        return self.data_dir / "local.sqlite"

    @property
    def ledger(self) -> Path:
        return self.data_dir / "spend.sqlite"

    @property
    def tree_ledger(self) -> Path:
        """G-O1: a parent and its specialists must share this file, or a specialist's
        model calls fail closed (``model_tree_unknown``)."""
        return self.tree_ledger_file or self.data_dir / "tree_spend.sqlite"


def _amount(env: Mapping[str, str], name: str, default: float, problems: list[str]) -> float:
    raw = env.get(name)
    if raw is None:
        return default
    try:
        value = float(raw)
    except ValueError:
        value = math.nan
    if not math.isfinite(value) or value <= 0 or value > 1000:
        problems.append(f"invalid:{name}")
        return default
    return value


def load_local_settings(env: Mapping[str, str]) -> LocalSettings:
    problems: list[str] = []
    if env.get("RUNTIME_ENVIRONMENT") == "production":
        problems.append("forbidden_in_production:local_providers")
    if env.get("PANASA_DEPLOYMENT_TARGET") != "local":
        problems.append("required:PANASA_DEPLOYMENT_TARGET=local")
    problems += [f"forbidden_with_local:{n}" for n in _AWS_INFRASTRUCTURE if n in env]
    mode = env.get("PANASA_MODEL_MODE", "mock")
    if mode not in ("mock", "bedrock"):
        problems.append("invalid:PANASA_MODEL_MODE")
    data = env.get(ENV_DATA_DIR)
    catalog = env.get(ENV_CATALOG)
    if not data:
        problems.append(f"missing:{ENV_DATA_DIR}")
    if not catalog:
        problems.append(f"missing:{ENV_CATALOG}")
    budget = _amount(env, ENV_BUDGET, DEFAULT_BUDGET_USD, problems)
    run_budget = _amount(env, ENV_RUN_BUDGET, DEFAULT_RUN_BUDGET_USD, problems)
    if run_budget > budget:
        problems.append(f"invalid:{ENV_RUN_BUDGET}")
    if problems or not data or not catalog:
        raise ProviderConfigurationError(sorted(set(problems)))
    data_dir = Path(data)
    return LocalSettings(
        data_dir=data_dir,
        definitions_dir=Path(env.get(ENV_DEFINITIONS_DIR) or data_dir / "definitions"),
        catalog_file=Path(catalog),
        budget_usd=budget,
        run_budget_usd=run_budget,
        model_mode=mode,
        tree_ledger_file=Path(env[ENV_TREE_LEDGER]) if env.get(ENV_TREE_LEDGER) else None,
    )
