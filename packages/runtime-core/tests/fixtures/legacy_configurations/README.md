# Legacy configuration fixtures (Phase 3)

Real legacy `AgentConfiguration` documents, used by the D4 projection, LF-1 and
R-MAP-10 hash-parity tests. **Tests never import legacy code**; they read these files.

| File | Shape | Source of the shape |
|---|---|---|
| `wizard_kb_tools.json` | Factory wizard create payload: `kb_id`, `tool_instances`, `output_schema`, no `knowledge_base`/`tools` (LF-1) | `AgentWizard.tsx` `toCreateAgentRequest` |
| `task_planner.json` | Task Planner: `kb_id`, `tool_instances`, catalog skill id inside `skills` | `app/modules/task_planner/executor.py` |
| `pre_wizard_kyc.json` | Pre-wizard API: `knowledge_base`, `tools`, `tool_policies`, `human_review`; retired `agent_type` `task` | Legacy spec §5.1 |

Each file holds:
- `agent`: the agent-record fields the projection needs;
- `stored_configuration`: the configuration exactly as the legacy versioner stores it,
  `json.dumps(AgentConfiguration.model_dump(mode="json"))`, with every default filled in;
- `legacy_config_hash`: the legacy `AGENT_CONFIG_HASH` from `app/shared/config_hash.compute_config_hash`.

## Provenance

- Generated once on 2026-10-08 (Phase 3) by the script below.
- The legacy model was imported from the read-only snapshot `legacy-reference/agent-factory-api`
  (`main@dc1c9b4` + working tree).
- The interpreter was the OLD project's existing virtual environment, run with
  `PYTHONDONTWRITEBYTECODE=1` and `-B`. Nothing was installed or updated, and nothing was
  written to the old project or the snapshot (both verified unchanged afterwards).
- The generator asserts that the legacy runtime's recomputation (`json.loads` of the stored
  string, then `json.dumps(sort_keys=True, default=str)`) equals the control-plane hash.

## Generator (not executed by tests)

```python
"""Generate legacy AgentConfiguration fixtures for Phase 3 (run once, read-only).

Run with the OLD project's existing interpreter, bytecode writing disabled:
    PYTHONDONTWRITEBYTECODE=1 <old>/.venv/Scripts/python.exe -B generate_legacy_fixtures.py <snapshot_root> <out_dir>

Imports the legacy model from the read-only snapshot (legacy-reference/agent-factory-api),
stores each configuration exactly as the legacy versioner does
(json.dumps(model.model_dump(mode="json"))) and records the legacy AGENT_CONFIG_HASH
from app.shared.config_hash.compute_config_hash.
"""

import hashlib
import json
import sys
from pathlib import Path

snapshot_root, out_dir = Path(sys.argv[1]), Path(sys.argv[2])
sys.dont_write_bytecode = True
sys.path.insert(0, str(snapshot_root))

from app.modules.registry.models import AgentConfiguration  # noqa: E402
from app.shared.config_hash import compute_config_hash  # noqa: E402


def tool_instance_defaults(connector_id: str) -> dict:
    """Mirror of AgentWizard.tsx toolInstanceDefaults()."""
    return {
        "connector_id": connector_id,
        "timeout_ms": 10000,
        "retry_count": 1,
        "cache_enabled": False,
        "cache_ttl_seconds": 300,
        "error_handling": "fail_request",
        "fallback_connector_id": None,
        "parallel_calls_allowed": True,
    }


FIXTURES = {
    # AgentWizard.tsx toCreateAgentRequest() shape (lines 157-182): kb_id, tool_instances,
    # output_schema, memory, guardrail_policy_id, rate limits. No knowledge_base/tools (LF-1).
    "wizard_kb_tools": (
        {
            "tenant_id": "tenant-acme",
            "agent_id": "kyc-assistant-a1b2c3",
            "version": 1,
            "name": "KYC Assistant",
            "agent_type": "standard",
        },
        AgentConfiguration(
            model_id="anthropic.claude-3-5-sonnet-20241022-v2:0",
            model_provider="bedrock",
            system_prompt="You are a KYC document assistant for {{company_name}}.",
            temperature=0.2,
            top_p=0.9,
            max_tokens=1024,
            fallback_model_string=None,
            kb_id="kb-kyc-policies",
            guardrail_policy_id="gp-kyc-strict",
            tool_instances=[
                tool_instance_defaults("conn-companies-house"),
                tool_instance_defaults("conn-jira"),
            ],
            output_schema={
                "format": "json",
                "schema_definition": {
                    "type": "object",
                    "properties": {"decision": {"type": "string"}},
                    "required": ["decision"],
                },
                "strict_mode": True,
                "max_retries": 2,
                "fallback_on_max_retries": "return_error",
            },
            memory={
                "memory_type": "session",
                "persistent_memory_ttl_days": 30,
                "max_session_turns": 50,
            },
            rate_limit_rpm=60,
            rate_limit_rpd=5000,
            monthly_budget_usd=250.0,
        ),
    ),
    # task_planner/executor.py:178-186 shape: kb_id, guardrail_policy_id, tool_instances,
    # catalog skill ids inside `skills`.
    "task_planner": (
        {
            "tenant_id": "tenant-acme",
            "agent_id": "payroll-verifier-d4e5f6",
            "version": 1,
            "name": "Payroll Verification Agent",
            "agent_type": "standard",
        },
        AgentConfiguration(
            model_id="anthropic.claude-3-5-sonnet-20241022-v2:0",
            model_provider="bedrock",
            system_prompt="You verify payroll records against payroll policy.",
            kb_id="kb-payroll-policy",
            guardrail_policy_id="gp-financial",
            tool_instances=[
                {"connector_id": "conn-payroll-api", "timeout_ms": 10000, "retry_count": 1}
            ],
            skills=[{"skill_id": "skill-payroll-compliance", "enabled": True}],
        ),
    ),
    # Legacy spec §5.1 KYC request (pre-wizard API shape): knowledge_base/tools/human_review.
    # agent_type "task" is a retired value (normalised to standard).
    "pre_wizard_kyc": (
        {
            "tenant_id": "tenant-acme",
            "agent_id": "kyc-agent-a1b2c3",
            "version": 3,
            "name": "KYC Agent",
            "agent_type": "task",
        },
        AgentConfiguration(
            model_id="anthropic.claude-3-5-sonnet-20241022-v2:0",
            model_provider="bedrock",
            temperature=0.2,
            max_tokens=2048,
            system_prompt="You are a KYC verification agent for {{company_name}}...",
            system_prompt_variables=["company_name"],
            guardrails={
                "prompt_injection": True,
                "pii_detection": True,
                "toxicity_filter": True,
                "hallucination_check": True,
                "pii_strip_output": True,
            },
            knowledge_base={
                "enabled": True,
                "kb_id": "kb-kyc-documents",
                "kb_name": "kyc-documents",
                "s3_bucket": "customer-kyc-kb",
                "top_k": 5,
            },
            tools=[
                {
                    "tool_id": "companies-house",
                    "tool_name": "Companies House Lookup",
                    "executor_type": "http",
                    "endpoint": "https://api.companieshouse.gov.uk",
                    "credentials_secret_arn": "arn:aws:secretsmanager:eu-west-2:123456789012:secret:ch-api",
                }
            ],
            tool_policies=[{"tool": "companies-house", "allowed": True, "risk": "LOW"}],
            human_review={
                "enabled": True,
                "trigger_conditions": ["high_risk_decision"],
                "approval_timeout_hours": 4,
            },
            token_budget_daily=1000000,
            observability_enabled=True,
            audit_enabled=True,
        ),
    ),
}

out_dir.mkdir(parents=True, exist_ok=True)
for name, (agent, configuration) in FIXTURES.items():
    stored = json.dumps(configuration.model_dump(mode="json"))  # legacy versioner encoding
    legacy_hash = compute_config_hash(configuration)
    # Sanity: the legacy RUNTIME recomputes over the stored JSON after json.loads.
    runtime_side = hashlib.sha256(
        json.dumps(json.loads(stored), sort_keys=True, default=str).encode("utf-8")
    ).hexdigest()
    assert runtime_side == legacy_hash, name
    document = {
        "fixture": name,
        "agent": agent,
        "stored_configuration": stored,
        "legacy_config_hash": legacy_hash,
    }
    (out_dir / f"{name}.json").write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")
    print(name, legacy_hash)
```