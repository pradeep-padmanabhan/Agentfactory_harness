"""Static checks of the Panasa AWS non-production Terraform (D16E G1/G5/G6). Offline: reads
the files under ``deploy/aws``, renders the IAM policy templates with placeholder values and
checks them. Nothing here calls Terraform or AWS (``terraform validate``/``test`` evidence is
recorded separately in ``docs/architecture/evidence/d16e``)."""

import json
import re
from datetime import timedelta
from pathlib import Path
from typing import Any

import pytest

from panasa_providers_aws.trust_audit_s3 import KEY_PREFIX, AuditDestination, iam_policies

DEPLOY = Path(__file__).resolve().parents[3] / "deploy" / "aws"
MODULES = DEPLOY / "modules"
ENVS = DEPLOY / "environments" / "nonprod"
WORKLOAD, LOGGING = "111111111111", "222222222222"

VALUES = {
    "account_id": WORKLOAD,
    "region": "eu-west-2",
    "environment": "nonprod",
    "boundary_arn": f"arn:aws:iam::{WORKLOAD}:policy/panasa-nonprod-workload-boundary",
    "plan_role_arn": f"arn:aws:iam::{WORKLOAD}:role/panasa-nonprod-cicd-plan",
    "apply_role_arn": f"arn:aws:iam::{WORKLOAD}:role/panasa-nonprod-cicd-apply",
    "state_bucket_arn": f"arn:aws:s3:::panasa-nonprod-tfstate-{WORKLOAD}",
    "state_key_prefix": "nonprod/",
    "state_kms_key_arn": f"arn:aws:kms:eu-west-2:{WORKLOAD}:key/state",
    "audit_bucket_name": f"panasa-nonprod-trust-audit-{LOGGING}",
    "mirror_bucket_arn": f"arn:aws:s3:::panasa-nonprod-clamav-mirror-{WORKLOAD}",
    "bucket_arn": f"arn:aws:s3:::panasa-nonprod-trust-audit-{LOGGING}",
    "key_prefix": KEY_PREFIX,
    "exporter_role_arn": f"arn:aws:iam::{WORKLOAD}:role/panasa-nonprod-trust-audit-exporter-task",
    "exporter_principals": json.dumps(
        f"arn:aws:iam::{WORKLOAD}:role/panasa-nonprod-trust-audit-exporter-task"
    ),
    "tenant_exporter_statements": "",
    "migration_role_arn": f"arn:aws:iam::{WORKLOAD}:role/panasa-nonprod-db-migration-task",
    "kms_key_arn": f"arn:aws:kms:eu-west-2:{LOGGING}:key/audit",
    "retention_admin_role_arn": f"arn:aws:iam::{LOGGING}:role/panasa-logging-retention-admin",
}


def render(path: Path) -> dict[str, Any]:
    text = path.read_text(encoding="utf-8")
    assert "%{" not in text, f"{path.name}: templates use plain ${{var}} only"

    def sub(match: re.Match[str]) -> str:
        name = match.group(1)
        assert name in VALUES, f"{path.name}: unknown template variable {name}"
        return VALUES[name]

    return json.loads(re.sub(r"\$\{([a-z_]+)\}", sub, text))


def statements(doc: dict[str, Any], effect: str) -> list[dict[str, Any]]:
    return [s for s in doc["Statement"] if s["Effect"] == effect]


def actions(st: dict[str, Any], key: str = "Action") -> list[str]:
    value = st.get(key, [])
    return [value] if isinstance(value, str) else list(value)


def by_sid(doc: dict[str, Any], sid: str) -> dict[str, Any]:
    [st] = [s for s in doc["Statement"] if s.get("Sid") == sid]
    return st


POLICIES = MODULES / "cicd_roles" / "policies"
# Whole-service wildcards that are deliberately allowed, each limited by region and the
# explicit denies (reviewed in D16E_IMPLEMENTATION_REPORT.md §3).
APPROVED_SERVICE_WILDCARDS = {"elasticloadbalancing:*", "servicediscovery:*", "cognito-idp:*"}


@pytest.mark.parametrize("path", sorted(MODULES.rglob("*.json.tpl")), ids=lambda p: p.name)
def test_every_policy_template_renders_to_valid_json(path: Path) -> None:
    doc = render(path)
    assert doc["Version"] == "2012-10-17"
    assert all("Effect" in s for s in doc["Statement"])


@pytest.mark.parametrize(
    "name",
    [
        "apply_workload",
        "apply_logging",
        "plan_readonly",
        "boundary_workload",
        "apply_security_bootstrap",
    ],
)
def test_no_allow_grants_everything(name: str) -> None:
    doc = render(POLICIES / f"{name}.json.tpl")
    for st in statements(doc, "Allow"):
        for action in actions(st):
            assert action != "*", f"{name}: Action '*'"
            if action.endswith(":*"):
                assert action in APPROVED_SERVICE_WILDCARDS, f"{name}: unreviewed wildcard {action}"
        assert "NotAction" not in st, f"{name}: Allow with NotAction"


def test_apply_role_creates_roles_only_with_the_boundary() -> None:
    doc = render(POLICIES / "apply_workload.json.tpl")
    creating = [
        s
        for s in statements(doc, "Allow")
        if {"iam:CreateRole", "iam:PutRolePolicy"} & set(actions(s))
    ]
    assert creating, "the apply role must be able to create service roles"
    for st in creating:
        assert st["Condition"]["StringEquals"]["iam:PermissionsBoundary"] == VALUES["boundary_arn"]
        assert st["Resource"].endswith(":role/panasa-nonprod-*")
    every_allowed = {a for s in statements(doc, "Allow") for a in actions(s)}
    assert not every_allowed & {"iam:AttachRolePolicy", "iam:CreatePolicy", "iam:CreateUser"}
    denied = {a for s in statements(doc, "Deny") for a in actions(s)}
    assert {
        "iam:DeleteRolePermissionsBoundary",
        "iam:AttachRolePolicy",
        "iam:CreatePolicy",
        "iam:CreatePolicyVersion",
        "iam:CreateUser",
        "iam:CreateAccessKey",
        "iam:CreateOpenIDConnectProvider",
    } <= denied


def test_pass_role_is_limited_to_service_roles_and_approved_services() -> None:
    doc = render(POLICIES / "apply_workload.json.tpl")
    passing = [s for s in statements(doc, "Allow") if "iam:PassRole" in actions(s)]
    assert len(passing) == 1
    [st] = passing
    assert st["Resource"] == f"arn:aws:iam::{WORKLOAD}:role/panasa-nonprod-*"
    services = st["Condition"]["StringEquals"]["iam:PassedToService"]
    assert "ecs-tasks.amazonaws.com" in services
    assert not {"iam.amazonaws.com", "ec2.amazonaws.com", "lambda.amazonaws.com"} & set(services)
    # No other statement grants PassRole (e.g. through a wildcard).
    for other in statements(doc, "Allow"):
        assert not any(a in {"iam:*", "iam:Pass*"} for a in actions(other))


def test_apply_role_can_never_touch_pipeline_identities_or_chain_roles() -> None:
    doc = render(POLICIES / "apply_workload.json.tpl")
    guard = by_sid(doc, "NeverTouchPipelineIdentities")
    assert guard["Effect"] == "Deny" and guard["Action"] == "iam:*"
    for arn in (VALUES["plan_role_arn"], VALUES["apply_role_arn"], VALUES["boundary_arn"]):
        assert arn in guard["Resource"]
    chain = by_sid(doc, "NoCrossAccountOrRoleChaining")
    assert chain["Effect"] == "Deny" and "sts:AssumeRole" in chain["Action"]
    secrets = by_sid(doc, "TerraformNeverHandlesSecretValues")
    assert {"secretsmanager:GetSecretValue", "secretsmanager:PutSecretValue"} <= set(
        secrets["Action"]
    )


def test_no_deploy_role_can_weaken_audit_retention() -> None:
    workload = render(POLICIES / "apply_workload.json.tpl")
    never = by_sid(workload, "NeverWeakenRetention")
    assert never["Resource"] == "*"
    assert {
        "s3:BypassGovernanceRetention",
        "s3:PutObjectRetention",
        "s3:PutObjectLegalHold",
        "s3:DeleteObjectVersion",
    } <= set(never["Action"])
    config = by_sid(workload, "BucketRetentionConfigOnlyForTheSignatureMirror")
    assert config["NotResource"] == [VALUES["mirror_bucket_arn"]]
    logging = render(POLICIES / "apply_logging.json.tpl")
    deny = by_sid(logging, "NeverDeleteEvidenceOrWeakenRetention")
    assert {
        "s3:DeleteObjectVersion",
        "s3:BypassGovernanceRetention",
        "s3:PutObjectRetention",
        "s3:DeleteBucket",
        "kms:ScheduleKeyDeletion",
    } <= set(deny["Action"])
    # The audit bucket policy itself reserves retention controls to the break-glass role.
    bucket = render(MODULES / "audit_bucket" / "bucket_policy.json.tpl")
    protect = by_sid(bucket, "ProtectRetentionControls")
    assert (
        protect["Condition"]["ArnNotEquals"]["aws:PrincipalArn"]
        == VALUES["retention_admin_role_arn"]
    )
    assert {"s3:PutBucketObjectLockConfiguration", "s3:PutBucketPolicy"} <= set(protect["Action"])


def test_plan_role_is_read_only_apart_from_its_lock_file() -> None:
    doc = render(POLICIES / "plan_readonly.json.tpl")
    writes = re.compile(
        r":(Create|Delete|Put|Update|Modify|Attach|Detach|Associate|Authorize|Revoke|Register|Tag|Untag|Set|Change|Enable|Disable|Schedule|Run|Start|Stop|Pass)"
    )
    for st in statements(doc, "Allow"):
        for action in actions(st):
            if writes.search(action):
                assert st["Sid"] == "TerraformLockFileOnly", f"plan role write {action}"
                assert all(r.endswith(".tflock") for r in st["Resource"])
    assert by_sid(doc, "PlanNeverWrites")["Effect"] == "Deny"


def test_boundary_caps_every_workload_role() -> None:
    doc = render(POLICIES / "boundary_workload.json.tpl")
    deny = by_sid(doc, "NoIdentityOrAccountChanges")
    assert {"iam:*", "organizations:*", "sts:AssumeRole"} <= set(deny["Action"])
    assert "s3:BypassGovernanceRetention" in by_sid(doc, "NeverWeakenAuditRetention")["Action"]


def test_audit_bucket_policy_contains_every_generated_statement() -> None:
    destination = AuditDestination(
        bucket=VALUES["audit_bucket_name"],
        logging_account_id=LOGGING,
        workload_account_id=WORKLOAD,
        kms_key_arn=VALUES["kms_key_arn"],
        min_retention=timedelta(days=1),
    )
    generated = iam_policies(
        destination, VALUES["exporter_role_arn"], migration_role_arn=VALUES["migration_role_arn"]
    )["bucket"]
    template = render(MODULES / "audit_bucket" / "bucket_policy.json.tpl")
    for st in generated["Statement"]:
        assert by_sid(template, st["Sid"]) == st, f"bucket policy drifted: {st['Sid']}"


def test_the_generated_bucket_policy_lets_the_cross_account_exporter_write() -> None:
    destination = AuditDestination(
        bucket=VALUES["audit_bucket_name"],
        logging_account_id=LOGGING,
        workload_account_id=WORKLOAD,
        kms_key_arn=VALUES["kms_key_arn"],
        min_retention=timedelta(days=1),
    )
    bucket = iam_policies(destination, VALUES["exporter_role_arn"])["bucket"]
    write = by_sid(bucket, "ExporterCrossAccountWrite")
    assert write["Effect"] == "Allow"
    assert write["Principal"] == {"AWS": VALUES["exporter_role_arn"]}
    assert "s3:PutObject" in write["Action"]
    assert not {"s3:DeleteObject", "s3:DeleteObjectVersion"} & set(write["Action"])
    # The Allow never weakens the write-once and key denies, which still apply to it.
    assert by_sid(bucket, "RequireWriteOnce")["Effect"] == "Deny"
    assert by_sid(bucket, "CustomerKeyOnly")["Effect"] == "Deny"


# ------------------------------------------------------------------ module ownership (G5)


def hcl_files(root: Path) -> list[Path]:
    return [p for p in root.rglob("*.tf") if ".terraform" not in p.parts]


def resources(path: Path) -> set[str]:
    return set(re.findall(r'^resource\s+"([a-z0-9_]+)"', path.read_text(encoding="utf-8"), re.M))


SHARED_ONLY = {
    "aws_vpc",
    "aws_subnet",
    "aws_vpc_endpoint",
    "aws_internet_gateway",
    "aws_route_table",
    "aws_service_discovery_private_dns_namespace",
    "aws_security_group",
    "aws_db_instance",
    "aws_ecs_cluster",
    "aws_ecr_repository",
}


def test_shared_network_resources_are_owned_by_the_network_module_only() -> None:
    network_types = {
        "aws_vpc",
        "aws_subnet",
        "aws_vpc_endpoint",
        "aws_internet_gateway",
        "aws_route_table",
        "aws_service_discovery_private_dns_namespace",
    }
    for path in hcl_files(DEPLOY):
        if MODULES / "network" in path.parents:
            continue
        overlap = resources(path) & network_types
        assert not overlap, f"{path.relative_to(DEPLOY)} creates network resources {overlap}"


def test_per_agent_stacks_create_no_shared_infrastructure() -> None:
    for root in (
        MODULES / "agent_runtime",
        MODULES / "ecs_service",
        ENVS / "agent-runtime-example",
    ):
        for path in hcl_files(root):
            overlap = resources(path) & SHARED_ONLY
            assert not overlap, f"{path.relative_to(DEPLOY)} creates shared resources {overlap}"


def test_no_nat_gateway_and_no_administrator_access_anywhere() -> None:
    for path in hcl_files(DEPLOY):
        text = path.read_text(encoding="utf-8")
        assert "aws_nat_gateway" not in resources(path), path
        assert not re.search(r"policy/AdministratorAccess|managed_policy_arns", text), path
        for line in text.splitlines():
            if '"0.0.0.0/0"' in line:
                # Only the ingress subnets' route and the validation that REFUSES open ingress.
                assert path.parent.name == "network" or "!contains(" in line, f"{path}: {line}"


def test_images_are_deployed_by_digest_and_local_auth_is_refused() -> None:
    variables = (MODULES / "ecs_service" / "variables.tf").read_text(encoding="utf-8")
    assert "@sha256:[0-9a-f]{64}$" in variables
    assert "PANASA_DEPLOYMENT_TARGET" in variables  # local mock auth refused
    assert (
        '!contains(keys(var.environment_variables), "PANASA_ORCHESTRATOR_TEST_ACTIVATION")'
        in variables
    )
    assert 'contains(["prod", "production", "live"], lower(var.environment))' in variables


def test_example_configuration_uses_placeholders_only() -> None:
    accounts = re.compile(r"\b\d{12}\b")
    for path in [*ENVS.rglob("*.example")]:
        text = path.read_text(encoding="utf-8")
        for account in accounts.findall(text):
            assert account in {WORKLOAD, LOGGING, "000000000000"}, (
                f"{path.name}: non-placeholder account {account}"
            )
        assert not re.search(r"(?i)(secret|password|token)\s*=\s*\"[^\"]+\"", text), path.name
    assert not list(ENVS.rglob("*.tfvars")), "real tfvars must not be committed"
    assert not list(ENVS.rglob("backend.hcl")), "real backend configuration must not be committed"


def test_every_stack_pins_its_account_and_is_non_production() -> None:
    for stack in sorted(p for p in ENVS.iterdir() if p.is_dir()):
        versions = (stack / "versions.tf").read_text(encoding="utf-8")
        assert "allowed_account_ids" in versions, stack.name
        common = (stack / "variables.common.tf").read_text(encoding="utf-8")
        assert '!contains(["prod", "production", "live"], lower(var.environment))' in common, (
            stack.name
        )


# ------------------------------------------------------------------ CI/CD definitions (D16E §11)

WORKFLOWS = DEPLOY.parents[1] / ".github" / "workflows"
D16E_WORKFLOWS = sorted(WORKFLOWS.glob("d16e-*.yml"))


def test_d16e_pipelines_exist_and_are_not_activated() -> None:
    assert {p.name for p in D16E_WORKFLOWS} == {"d16e-verify.yml", "d16e-deploy-nonprod.yml"}
    for path in D16E_WORKFLOWS:
        text = path.read_text(encoding="utf-8")
        trigger = text.split("\non:", 1)[1].split("\npermissions:", 1)[0]
        assert "workflow_dispatch" in trigger, path.name
        for event in ("push", "pull_request", "schedule", "workflow_run", "release"):
            assert not re.search(rf"^\s+{event}\s*:", trigger, re.M), f"{path.name}: {event}"


def test_d16e_pipelines_pin_actions_and_never_use_stored_aws_keys() -> None:
    for path in D16E_WORKFLOWS:
        text = path.read_text(encoding="utf-8")
        for ref in re.findall(r"uses:\s*(\S+)", text):
            version = ref.split("@", 1)[1]
            assert re.fullmatch(r"[0-9a-f]{40}", version) or version == "PIN_REQUIRED", ref
        assert not re.search(r"(?i)aws[-_]access[-_]key|aws[-_]secret[-_]access", text), path.name
        assert "secrets.AWS" not in text, path.name


def test_deploy_pipeline_gates_apply_on_the_approved_plan_digest() -> None:
    text = (WORKFLOWS / "d16e-deploy-nonprod.yml").read_text(encoding="utf-8")
    apply = text.split("\n  apply:", 1)[1].split("\n  sign-images:", 1)[0]
    assert "environment: nonprod-workload-apply" in apply
    assert "approved_plan_sha256" in apply and "sha256sum -c" in apply
    assert "terraform apply -input=false plan.bin" in apply
    assert "-detailed-exitcode" in apply  # second plan must show no changes
    plan = text.split("\n  plan:", 1)[1].split("\n  apply:", 1)[0]
    assert "environment: nonprod-workload-plan" in plan and "terraform apply" not in plan
    # The OIDC trust (cicd_roles) binds each role to exactly these environment names.
    trust = (MODULES / "cicd_roles" / "main.tf").read_text(encoding="utf-8")
    assert "environment:${var.environment}-${var.kind}-${each.key}" in trust


def test_d16f_cognito_sign_out_is_the_only_identity_provider_action_and_pool_scoped() -> None:
    """D16F-C4: the boundary admits exactly AdminUserGlobalSignOut; the Factory's task policy
    grants it on its own user pool only; no other workload gets it."""
    doc = render(POLICIES / "boundary_workload.json.tpl")
    allowed = by_sid(doc, "WorkloadServiceActionsCeiling")["Action"]
    assert [a for a in allowed if a.startswith("cognito-idp:")] == [
        "cognito-idp:AdminUserGlobalSignOut"
    ]
    platform = (ENVS / "platform" / "main.tf").read_text(encoding="utf-8")
    assert platform.count("cognito-idp:AdminUserGlobalSignOut") == 1
    assert "Resource = module.cognito.user_pool_arn" in platform


def test_d16f_no_service_injects_secrets_into_the_environment() -> None:
    """D16F-C2: every stack passes secret_files, never the superseded secrets map."""
    for path in [*ENVS.rglob("*.tf"), *MODULES.rglob("*.tf")]:
        if ".terraform" in path.parts or path.parent.name == "ecs_service":
            continue
        text = path.read_text(encoding="utf-8")
        assert "\n  secrets = {" not in text, path


# ------------------------------------------------------- D16F F2: shared runtime per tenant


def test_d16f_c1_no_per_agent_compute_in_panasa_nonprod() -> None:
    """AR-1118-16: agents never get their own ECS service in Panasa non-production. Only the
    superseded, documented per-agent example still uses modules/agent_runtime."""
    users = sorted(
        path.relative_to(DEPLOY).as_posix()
        for path in hcl_files(ENVS)
        if re.search(r'source\s*=\s*"[./]*modules/agent_runtime"', path.read_text("utf-8"))
    )
    assert users == ["environments/nonprod/agent-runtime-example/main.tf"]
    for marked in (
        MODULES / "agent_runtime" / "main.tf",
        ENVS / "agent-runtime-example" / "main.tf",
    ):
        assert "SUPERSEDED for Panasa non-production" in marked.read_text("utf-8")
    stack = (ENVS / "tenant-runtime" / "main.tf").read_text("utf-8")
    assert 'source               = "../../../modules/tenant_runtime"' in stack
    assert "agent_id" not in stack and "agent_version" not in stack


def test_d16f_tenant_runtime_is_never_pinned_and_creates_no_shared_infrastructure() -> None:
    module = (MODULES / "tenant_runtime" / "main.tf").read_text("utf-8")
    assert 'variable "agent_id"' not in module and 'variable "agent_version"' not in module
    # whitespace-insensitive: terraform fmt re-aligns "=" when longer keys are added
    assert re.search(r'PANASA_RUNTIME_MODE\s*=\s*"tenant-host"', module)
    assert re.search(r'name\s*=\s*"rt-tenant-\$\{var\.tenant_id\}"', module)
    # D16F-F2-R5: the tenant's connection budget reaches the runtime, bounded by validation
    assert re.search(
        r"PANASA_TENANT_DB_MAX_CONNECTIONS\s*=\s*tostring\(var\.limits\.db_max_connections\)",
        module,
    )
    assert "var.limits.db_max_connections <= 100" in module
    for root in (MODULES / "tenant_runtime", ENVS / "tenant-runtime"):
        for path in hcl_files(root):
            overlap = resources(path) & SHARED_ONLY
            assert not overlap, f"{path.relative_to(DEPLOY)} creates shared resources {overlap}"
    # its credentials come from THIS tenant's parameters only
    assert '"/panasa/${var.environment}/tenants/${var.tenant_id}"' in module
    assert "runtime_db_secret_arn" not in module.split("tenant_keys")[0]


def test_d16f_each_tenant_has_its_own_runtime_login_and_control_credential() -> None:
    platform = (ENVS / "platform" / "main.tf").read_text("utf-8")
    assert '[for t in var.synthetic_tenants : "runtime-${t}"]' in platform
    assert '"${t}/runtime_db_secret_arn"      = local.db_logins["runtime-${t}"]' in platform
    assert 'resource "aws_secretsmanager_secret" "tenant_runtime_control"' in platform
    assert 'PANASA_FACTORY_RUNTIME_TOPOLOGY  = "per-tenant"' in platform
    # control values are written by the operator, never generated into Terraform state
    assert "aws_secretsmanager_secret_version" not in platform
    assert "random_password" not in platform


# --- D16F-R3 (AR-1120-1/2, AR-1123-1): the non-production artifact store --------------------------


def test_d16f_r3_artifact_bucket_is_governance_locked_with_one_key_per_tenant() -> None:
    module = (MODULES / "artifact_store" / "main.tf").read_text("utf-8")
    assert "object_lock_enabled = true" in module and "force_destroy       = false" in module
    assert re.search(r'mode\s*=\s*"GOVERNANCE"', module)  # D-R3-4; COMPLIANCE is separate
    assert "COMPLIANCE" not in module.split("# Object Lock protects")[1]
    assert re.search(
        r'resource "aws_kms_key" "tenant" \{\s*for_each\s*=\s*toset\(var\.tenants\)', module
    )
    assert '"kms:EncryptionContext:panasa-tenant" = each.value' in module  # D-R3-3
    assert "s3:if-none-match" in module  # write once
    assert "aws:SourceVpce" in module  # through the gateway endpoint only


def test_d16f_r3_terraform_policies_cover_the_adapters_iam_policies() -> None:
    """The Terraform task policies and bucket policy carry every action the adapter's
    ``iam_policies`` allows or denies (the adapter is the reference)."""
    from datetime import timedelta

    from panasa_providers_aws.artifact_store import ArtifactLocation, iam_policies

    module = (MODULES / "artifact_store" / "main.tf").read_text("utf-8")
    policies = iam_policies(
        ArtifactLocation(
            "panasa-nonprod-artifacts-111111111111",
            "111111111111",
            "synthetic-a",
            "arn:aws:kms:eu-west-2:111111111111:key/a",
            timedelta(days=30),
        )
    )
    for document in policies.values():
        for statement in document["Statement"]:
            actions = statement["Action"]
            for action in actions if isinstance(actions, list) else [actions]:
                assert f'"{action}"' in module, action


def test_d16f_r3_pull_delivery_stays_off_until_f5() -> None:
    platform = (ENVS / "platform" / "main.tf").read_text("utf-8")
    variables = (ENVS / "platform" / "variables.tf").read_text("utf-8")
    assert re.search(
        r'variable "artifact_delivery" \{[^}]*default\s*=\s*"control"', variables, re.S
    )
    factory_env = platform.split('module "control_plane"')[1].split("secret_files")[0]
    assert 'var.artifact_delivery == "artifact-store" ? {' in factory_env
    assert 'PANASA_FACTORY_ARTIFACT_STORE        = "s3"' in factory_env
    # the publisher permissions are a separate resource (no cycle with the service)
    assert 'resource "aws_iam_role_policy" "factory_artifact_publisher"' in platform
    tenant = (MODULES / "tenant_runtime" / "main.tf").read_text("utf-8")
    assert re.search(r'variable "artifact_delivery" \{.*?default\s*=\s*"control"', tenant, re.S)
    stack = (ENVS / "tenant-runtime" / "main.tf").read_text("utf-8")
    assert re.search(r'variable "artifact_delivery" \{.*?default\s*=\s*"control"', stack, re.S)


# --- D16F F6 (AR-1123-9, AR-1124-1): signed activation in AWS non-production ----------------


def _activation_trust() -> str:
    """F7 (AR-1124-5) moved the F6 activation resources from the platform stack's
    activation.tf into modules/activation_trust (moved blocks keep the addresses); the actions
    now live in named lists that the policies reference. Same assertions, new location."""
    stack = (ENVS / "platform" / "activation.tf").read_text("utf-8")
    assert 'source                          = "../../../modules/activation_trust"' in stack
    return (MODULES / "activation_trust" / "main.tf").read_text("utf-8")


def _block(text: str, start: str) -> str:
    return text.split(start)[1].split("\n  ]")[0]


def test_d16f_f6_activation_records_are_written_only_by_the_customer_approval_system() -> None:
    activation = _activation_trust()
    table_policy = activation.split('resource "aws_dynamodb_resource_policy" "activations"')[1]
    table_policy = table_policy.split("resource ")[0]
    assert '"Deny"' in table_policy and 'Principal = "*"' in table_policy
    assert "Action    = local.table_write_actions" in table_policy
    actions = _block(activation, "table_write_actions = [")
    for action in ("PutItem", "UpdateItem", "DeleteItem", "BatchWriteItem"):
        assert f'"dynamodb:{action}"' in actions, action
    assert (
        '"aws:PrincipalArn" = [var.activation_writer_role_arn, var.break_glass_role_arn]'
        in table_policy
    )
    assert (
        "point_in_time_recovery" in activation
        and "deletion_protection_enabled = true" in activation
    )


def test_d16f_f6_the_anchor_document_is_changed_only_by_the_customer_trust_publisher() -> None:
    activation = _activation_trust()
    anchors = activation.split(
        'resource "aws_secretsmanager_secret_policy" "tenant_activation_anchors"'
    )[1]
    assert "policy     = local.secret_policy" in anchors.split("resource ")[0]
    policy = activation.split("secret_policy = jsonencode(")[1]
    value_rule = policy.split("PolicyAndLifecycleOnlyByBreakGlass")[0]
    assert "Action    = local.secret_write_actions" in value_rule
    for action in ("PutSecretValue", "UpdateSecret", "UpdateSecretVersionStage", "RotateSecret"):
        assert f'"secretsmanager:{action}"' in _block(activation, "secret_write_actions = ["), (
            action
        )
    assert (
        '"aws:PrincipalArn" = [var.trust_publisher_role_arn, var.break_glass_role_arn]'
        in value_rule
    )
    lifecycle_rule = policy.split("PolicyAndLifecycleOnlyByBreakGlass")[1]
    assert "Action    = local.secret_lifecycle_actions" in lifecycle_rule
    for action in ("PutResourcePolicy", "DeleteResourcePolicy", "DeleteSecret"):
        assert f'"secretsmanager:{action}"' in _block(activation, "secret_lifecycle_actions = ["), (
            action
        )
    assert '"aws:PrincipalArn" = var.break_glass_role_arn' in lifecycle_rule
    # the document is written by the customer, never generated into Terraform state
    assert "aws_secretsmanager_secret_version" not in activation


def test_d16f_f6_every_tenant_runtime_runs_signed_with_a_pinned_anchor_document() -> None:
    tenant = (MODULES / "tenant_runtime" / "main.tf").read_text("utf-8")
    assert 'PANASA_TENANT_ACTIVATION     = "signed"' in tenant
    assert "PANASA_TRUST_ANCHORS_SHA256  = var.activation_anchor_sha256" in tenant
    assert 'activation_anchors = { arn = local.t["activation_anchors_secret_arn"] }' in tenant
    assert '"dynamodb:LeadingKeys" = ["TENANT#${var.tenant_id}#AGENT#*"]' in tenant
    # no variable can switch signed activation off
    assert 'variable "activation_mode"' not in tenant and "pin-only" not in tenant


# --- D16F F7 (AR-1124-5) --------------------------------------------------------------------


def test_d16f_f7_the_deployment_guard_is_mandatory_in_the_platform_stack() -> None:
    """F7-D2 L3: task-definition, service, image and role-passing changes only through the
    pipeline. The guard has no switch (no count, no enabled flag) and its inputs are required."""
    stack = (ENVS / "platform" / "activation.tf").read_text("utf-8")
    guard = stack.split('module "deployment_guard"')[1].split("\n}")[0]
    assert not re.search(r"^\s*(count|for_each|enabled)\s*=", guard, re.M)
    for name in ("deployment_pipeline_role_arns", "deployment_guarded_role_names"):
        block = stack.split(f'variable "{name}"')[1].split("\n}")[0]
        assert "default" not in block, name
    ecr = (ENVS / "platform" / "main.tf").read_text("utf-8").split('module "ecr"')[1]
    assert "push_principal_arns = concat(var.deployment_pipeline_role_arns" in ecr.split("\n}")[0]


def test_d16f_f7_every_tenant_runtime_polls_its_own_revocation_document() -> None:
    """F7.1 (F71-D1/D1b): the document is read from the customer's revocation LEDGER (the
    tenant's own prefix); the F7 secret channel is retired and no longer published."""
    tenant = (MODULES / "tenant_runtime" / "main.tf").read_text("utf-8")
    assert "PANASA_TRUST_LEDGER_BUCKET                   = local.ledger_bucket" in tenant
    assert 'local.p["trust_ledger_bucket_owner"]' in tenant
    assert '"arn:aws:s3:::${local.ledger_bucket}/revocations/${var.tenant_id}/*"' in tenant
    assert '"s3:prefix" = "revocations/${var.tenant_id}/"' in tenant
    assert 'local.t["activation_revocations_secret_arn"]' not in tenant
    assert '"activation_revocations_secret_arn", # D16F F7-D3' not in tenant
    stack = (ENVS / "platform" / "main.tf").read_text("utf-8")
    assert "module.activation_trust.revocations_secret_arns[t]" not in stack
    for name in ("trust_ledger_bucket", "trust_ledger_bucket_owner", "trust_ledger_kms_key_arn"):
        assert re.search(rf"\b{name}\s*=\s*var\.{name}\b", stack), name


# --- D16F F7.1 (AR-1124-9) ------------------------------------------------------------------


def test_d16f_f71_workload_pipeline_never_changes_trust_resource_policies() -> None:
    """F71-D7: the apply role creates the F6/F7 resources on named resources only, and the
    trust resource/key policies belong to the separate customer security-bootstrap role."""
    doc = render(POLICIES / "apply_workload.json.tpl")
    allowed = [s for s in statements(doc, "Allow")]
    for action in (
        "dynamodb:CreateTable",
        "events:PutRule",
        "logs:PutMetricFilter",
        "ecr:SetRepositoryPolicy",
    ):
        [st] = [s for s in allowed if action in actions(s)]
        for res in actions(st, "Resource"):
            assert res != "*" and "panasa" in res, (action, res)
    every_allowed = {a for s in allowed for a in actions(s)}
    assert not every_allowed & {
        "dynamodb:PutResourcePolicy",
        "secretsmanager:PutResourcePolicy",
        "dynamodb:DeleteResourcePolicy",
        "secretsmanager:DeleteResourcePolicy",
    }
    assert "kms:PutKeyPolicy" in by_sid(doc, "TrustKeyPoliciesOnlyBySecurityBootstrap")["Action"]
    bootstrap = render(POLICIES / "apply_security_bootstrap.json.tpl")
    assert "iam:*" in by_sid(bootstrap, "NoEscalation")["Action"]
    assert (
        "secretsmanager:PutSecretValue" in by_sid(bootstrap, "NeverHandlesTrustContent")["Action"]
    )
    logging = render(POLICIES / "apply_logging.json.tpl")
    assert by_sid(logging, "RevocationLedgerOnlyBySecurityBootstrap")["Effect"] == "Deny"


def test_d16f_f71_the_revocation_ledger_is_write_once_compliance_and_tenant_scoped() -> None:
    ledger = (MODULES / "revocation_ledger" / "main.tf").read_text("utf-8")
    assert 'mode = "COMPLIANCE"' in ledger
    assert 'Condition = { Null = { "s3:if-none-match" = "true" } }' in ledger
    assert '"s3:prefix" = "${local.prefix}${t}/"' in ledger
    assert (
        '"kms:EncryptionContext:aws:s3:arn" = "${local.bucket_arn}/${local.prefix}${t}/*"' in ledger
    )
    assert "bucket_key_enabled = false" in ledger
    # D16F F7.2 (F72-D1): the ledger lives in the security-evidence stack, not the logging one
    evidence = (ENVS / "security-evidence" / "main.tf").read_text("utf-8")
    assert 'source                   = "../../../modules/revocation_ledger"' in evidence
    logging = (ENVS / "logging" / "main.tf").read_text("utf-8")
    assert "modules/revocation_ledger" not in logging


def test_d16f_f72_the_security_evidence_stack_is_owned_by_the_security_bootstrap_role() -> None:
    """F72-D1: only the customer's security-bootstrap role manages the evidence alarms; the
    logging pipeline is denied them (and the ledger); neither can delete or silence them."""
    bootstrap = render(POLICIES / "apply_security_bootstrap.json.tpl")
    alarms = by_sid(bootstrap, "EvidenceMonitoringAlarmsOnly")
    assert alarms["Effect"] == "Allow"
    assert alarms["Resource"] == [
        f"arn:aws:cloudwatch:eu-west-2:{WORKLOAD}:alarm:panasa-nonprod-evidence-*"
    ]
    assert "cloudwatch:DeleteAlarms" not in alarms["Action"]
    never = by_sid(bootstrap, "NeverDeleteEvidenceOrWeakenRetention")["Action"]
    assert {"cloudwatch:DeleteAlarms", "cloudwatch:DisableAlarmActions"} <= set(never)
    logging = render(POLICIES / "apply_logging.json.tpl")
    denied = by_sid(logging, "EvidenceAlarmsOnlyBySecurityBootstrap")
    assert denied["Effect"] == "Deny"
    assert {"cloudwatch:PutMetricAlarm", "cloudwatch:DeleteAlarms"} <= set(denied["Action"])
    assert by_sid(logging, "RevocationLedgerOnlyBySecurityBootstrap")["Effect"] == "Deny"
    workload = render(POLICIES / "apply_workload.json.tpl")
    assert "sts:AssumeRole" not in {a for s in statements(workload, "Allow") for a in actions(s)}
    stack = (ENVS / "security-evidence" / "main.tf").read_text("utf-8")
    assert 'source                 = "../../../modules/evidence_monitoring"' in stack
    versions = (ENVS / "security-evidence" / "versions.tf").read_text("utf-8")
    assert "allowed_account_ids = [var.logging_account_id]" in versions


def test_d16f_f72_exporter_policies_are_tenant_scoped_write_once_and_never_delete() -> None:
    stack = (ENVS / "security-evidence" / "main.tf").read_text("utf-8")
    # D16F F7 closure (AR-1124-14): narrowed to the tenant's run-audit stream; the key context
    # is the BUCKET ARN (S3 Bucket Keys), the object-ARN context could never match
    assert '"${local.evidence_bucket}/${local.evidence_prefix}${t}/run-audit.*"' in stack
    assert 'Sid         = "NeverAnotherTenant"' in stack
    assert (
        'NotResource = ["${local.evidence_bucket}/${local.evidence_prefix}${t}/run-audit.*"]'
        in stack
    )
    assert '"kms:EncryptionContext:aws:s3:arn" = local.evidence_bucket' in stack
    assert 'Sid    = "NeverAlterEvidence"' in stack
    assert (
        'local.evidence_prefix = "panasa-trust-audit/"' in stack
        or 'evidence_prefix = "panasa-trust-audit/"' in stack
    )
    # the prefix is the exporter's own (duplicate exports re-verify, never overwrite)
    assert KEY_PREFIX == "panasa-trust-audit/"
    monitoring = (MODULES / "evidence_monitoring" / "main.tf").read_text("utf-8")
    assert 'treat_missing_data  = "breaching"' in monitoring
    bucket = (MODULES / "audit_bucket" / "main.tf").read_text("utf-8")
    assert '"cloudwatch:namespace" = "Panasa/EvidenceVerification"' in bucket


# Minimal EventBridge pattern matcher (the subset the deployment guard uses: literal lists,
# exists, prefix, anything-but wildcard, nested objects and $or). AWS semantics are to be
# verified live; this checks that the patterns say what the module claims for sample events.


def _wildcard(pattern: str, value: str) -> bool:
    return re.fullmatch(".*".join(re.escape(p) for p in pattern.split("*")), value) is not None


def _leaf(rule: Any, value: Any, present: bool) -> bool:
    if isinstance(rule, dict):
        if "exists" in rule:
            return present == rule["exists"]
        if not present:
            return False
        if "prefix" in rule:
            return isinstance(value, str) and value.startswith(rule["prefix"])
        if "anything-but" in rule:
            but = rule["anything-but"]
            return isinstance(value, str) and not any(_wildcard(w, value) for w in but["wildcard"])
        raise AssertionError(f"unsupported rule {rule}")
    return present and value == rule


def _matches(pattern: dict[str, Any], event: dict[str, Any]) -> bool:
    for key, rule in pattern.items():
        if key == "$or":
            if not any(_matches(alt, event) for alt in rule):
                return False
            continue
        present = key in event
        value = event.get(key)
        if isinstance(rule, dict):
            if not isinstance(value, dict) or not _matches(rule, value):
                return False
            continue
        values = value if isinstance(value, list) and value else [value]
        if isinstance(value, list) and not value:
            present = False
        if not any(_leaf(r, v, present) for r in rule for v in values):
            return False
    return True


GUARD_PATTERNS = MODULES / "deployment_guard" / "event_patterns"
ALLOWED_IDENTITIES = [
    f"arn:aws:sts::{WORKLOAD}:assumed-role/panasa-nonprod-cicd-apply/*",
    f"arn:aws:sts::{WORKLOAD}:assumed-role/break-glass/*",
]


def _pattern(name: str) -> dict[str, Any]:
    text = (GUARD_PATTERNS / f"{name}.json.tftpl").read_text("utf-8")
    text = text.replace("${allowed_identities}", json.dumps(ALLOWED_IDENTITIES))
    text = text.replace("${protected_role_name_prefix}", "panasa-nonprod-")
    assert "${" not in text
    return json.loads(text)


def _event(
    source: str, name: str, arn: str | None, params: dict[str, Any] | None = None
) -> dict[str, Any]:
    identity = {"type": "AssumedRole"} if arn is None else {"arn": arn}
    return {
        "source": source,
        "detail-type": "AWS API Call via CloudTrail",
        "detail": {"eventName": name, "userIdentity": identity, "requestParameters": params or {}},
    }


PIPELINE = f"arn:aws:sts::{WORKLOAD}:assumed-role/panasa-nonprod-cicd-apply/GitHubActions"
BREAK_GLASS = f"arn:aws:sts::{WORKLOAD}:assumed-role/break-glass/alice"
OPERATOR = f"arn:aws:sts::{WORKLOAD}:assumed-role/operator/bob"
IAM_USER = f"arn:aws:iam::{WORKLOAD}:user/mallory"
ROOT = f"arn:aws:iam::{WORKLOAD}:root"
FOREIGN_ROLE = f"arn:aws:iam::{WORKLOAD}:role/panasa-nonprod-rt-tenant-synthetic-a-task"


@pytest.mark.parametrize(
    ("arn", "expected"),
    [(PIPELINE, False), (BREAK_GLASS, False), (OPERATOR, True), (IAM_USER, True), (ROOT, True)],
)
def test_d16f_f71_deployment_rule_matches_everyone_but_pipeline_and_break_glass(
    arn: str, expected: bool
) -> None:
    pattern = _pattern("deployment_outside_pipeline")
    for source, name in (
        ("aws.ecs", "RegisterTaskDefinition"),
        ("aws.ecs", "ExecuteCommand"),
        ("aws.ecs", "CreateTaskSet"),
        ("aws.ecr", "PutImage"),
        ("aws.scheduler", "CreateSchedule"),
    ):
        assert _matches(pattern, _event(source, name, arn)) is expected, (name, arn)
    assert not _matches(pattern, _event("aws.ecs", "ListServices", OPERATOR))
    assert "PassRole" not in pattern["detail"]["eventName"]


def test_d16f_f71_role_passing_and_overrides_are_detected_from_request_parameters() -> None:
    pattern = _pattern("role_passing_outside_pipeline")
    register = {"family": "x", "taskRoleArn": FOREIGN_ROLE}
    assert _matches(pattern, _event("aws.ecs", "RegisterTaskDefinition", OPERATOR, register))
    assert _matches(pattern, _event("aws.ecs", "RegisterTaskDefinition", ROOT, register))
    assert not _matches(pattern, _event("aws.ecs", "RegisterTaskDefinition", PIPELINE, register))
    assert not _matches(
        pattern, _event("aws.ecs", "RegisterTaskDefinition", OPERATOR, {"family": "x"})
    )
    override = {"overrides": {"containerOverrides": [{"command": ["sh"]}]}}
    assert _matches(pattern, _event("aws.ecs", "RunTask", IAM_USER, override))
    role_override = {"overrides": {"taskRoleArn": FOREIGN_ROLE}}
    assert _matches(pattern, _event("aws.ecs", "StartTask", OPERATOR, role_override))
    exec_on = {"service": "s", "enableExecuteCommand": True}
    assert _matches(pattern, _event("aws.ecs", "UpdateService", OPERATOR, exec_on))
    assert not _matches(
        pattern,
        _event(
            "aws.ecs", "UpdateService", OPERATOR, {"service": "s", "enableExecuteCommand": False}
        ),
    )
    assert _matches(pattern, _event("aws.ecs", "ExecuteCommand", OPERATOR))
    # events invoked by AWS services carry no userIdentity.arn: not matched (documented gap)
    assert not _matches(pattern, _event("aws.ecs", "ExecuteCommand", None))


def test_d16f_f71_iam_rule_watches_panasa_roles_and_organisation_policies() -> None:
    pattern = _pattern("iam_outside_pipeline")
    put = {"roleName": "panasa-nonprod-rt-tenant-synthetic-a-task", "policyName": "x"}
    assert _matches(pattern, _event("aws.iam", "PutRolePolicy", OPERATOR, put))
    assert _matches(pattern, _event("aws.iam", "UpdateAssumeRolePolicy", ROOT, put))
    assert not _matches(pattern, _event("aws.iam", "PutRolePolicy", PIPELINE, put))
    assert not _matches(
        pattern, _event("aws.iam", "PutRolePolicy", OPERATOR, {"roleName": "other"})
    )
    assert _matches(pattern, _event("aws.organizations", "DetachPolicy", OPERATOR))


def test_the_evidence_stack_exporter_policy_matches_the_generator() -> None:
    """D16F F7 closure (AR-1124-14): the security-evidence stack's per-tenant exporter identity
    policy (HCL) and ``trust_audit_s3.tenant_exporter_policy`` declare the same statements, the
    same run-audit-only scope and the same bucket-ARN key condition."""
    from panasa_providers_aws.trust_audit_s3 import tenant_exporter_policy

    text = (MODULES.parent / "environments/nonprod/security-evidence/main.tf").read_text("utf-8")
    block = text[text.index("tenant_exporter_policies") :]
    block = block[: block.index("\n}\n")]
    hcl_sids = re.findall(r'Sid\s*=\s*"(\w+)"', block)
    destination = AuditDestination(
        bucket=VALUES["audit_bucket_name"],
        logging_account_id=LOGGING,
        workload_account_id=WORKLOAD,
        kms_key_arn=VALUES["kms_key_arn"],
        min_retention=timedelta(days=1),
    )
    generated = tenant_exporter_policy(destination, "synthetic-a", "eu-west-2")
    assert hcl_sids == [s["Sid"] for s in generated["Statement"]]
    assert block.count("${t}/run-audit.*") == 2  # the Allow and the NotResource deny
    assert '"kms:EncryptionContext:aws:s3:arn" = local.evidence_bucket' in block


def test_workflows_pin_every_action_and_scanner_image() -> None:
    """N-2 (AR-1124-15): no placeholder remains; every action is a full 40-hex commit SHA with
    its reviewed tag as a comment; every scanner image is referenced by digest only."""
    for name in ("d16e-verify.yml", "d16e-deploy-nonprod.yml"):
        text = (WORKFLOWS / name).read_text("utf-8")
        assert "@PIN_REQUIRED" not in text, name
        for line in text.splitlines():
            if re.match(r"\s*-?\s*uses:\s*", line):
                assert re.search(r"@[0-9a-f]{40} # v[0-9][\w.]*\s*$", line), (name, line)
        for image in re.findall(r"(?:anchore/grype|anchore/syft|aquasec/trivy)[@:][^\s\\]+", text):
            assert re.fullmatch(r"[\w/]+@sha256:[0-9a-f]{64}", image), (name, image)
