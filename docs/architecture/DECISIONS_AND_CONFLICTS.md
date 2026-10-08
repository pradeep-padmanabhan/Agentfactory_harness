# Decisions and conflicts — review with Mohan

| Topic | Original source | Latest requested design | Required action |
|---|---|---|---|
| Deployment approvals | F1/F5 remove PLAN_REVIEW and require auto-apply | Six-stage customer pipeline has human approval for infrastructure changes | RESOLVED: customer human approval required for production infrastructure and config-only changes; config-only skips Terraform |
| Factory placement | Legacy supports prototype Panasa AWS and enterprise customer AWS | Customer-hosted control plane and all modules preinstalled in customer VPC | Keep prototype mode isolated for internal testing; make enterprise customer-hosted canonical |
| Source code layout | Original two repos; generated agent runtime in builder tree | Separate team-owned Harness/capability repos + runtime integration repo | Extract incrementally with compatibility tests; no functional deletion |
| Framework | Legacy LangGraph-specific code paths | RESOLVED: LangGraph selected; LiteLLM retains multi-model routing | One LangGraph adapter behind Panasa contracts; no framework selection needed |
| Cloud | Legacy AWS-specific Step Functions/DynamoDB/ECS templates | Cloud selector + AWS/Azure/GCP/on-prem execution/IaC adapters | Keep AWS implementation; add portable interfaces and new adapters incrementally |
| Image references | Legacy examples use `:latest` | Signed immutable image digest pinned per agent | Migrate deployment specs and add tested rollback |
| Model location | Some old diagrams imply Panasa model providers | Customer-owned model credentials/router; no business data through Panasa | Place router/provider integrations in customer environment |
| Runtime/registry coupling | Section 51 runtime reads DynamoDB registry; F8 says no registry access | Agent runtime loads its own immutable customer-local config only | Define agent-scoped config projection/read-only store; resolve conflict before coding |
| Human approval and long runs | Older automatic pipeline; runtime HITL already exists | Pipeline human approval PLUS runtime HITL; durable queue/checkpoint resume | Implement distinct approval domains and timeout/recovery tests |
| Repo count | Separate teams requested | Separate repos vs monorepo undecided | Start with clear package boundaries; decide repository hosting after team ownership review |
| Telemetry | Original opt-in telemetry URL exists | Enterprise zero egress by default | Preserve optional feature but never enable Panasa export without explicit customer approval |
| Original missing content | Original explicitly flags sections 33–38 missing | Preserve all available source functionality | Retrieve missing sections separately; do not fabricate |

**No silently resolved conflicts:** Discuss all decisions above with Mohan. Customer policy and six-stage gates in the latest design are a deliberate change from original F1; do not claim both are simultaneously active.

## Approved overrides

LangGraph is fixed. Human approval is mandatory for production infrastructure deployments and config-only activations. Legacy automatic production apply and framework-selection instructions are superseded only on these points; all other original functionality remains required.
