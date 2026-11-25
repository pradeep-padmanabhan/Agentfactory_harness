{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ApprovedResourceTypesInRegion",
      "Effect": "Allow",
      "Action": [
        "ec2:CreateVpc", "ec2:DeleteVpc", "ec2:ModifyVpcAttribute",
        "ec2:CreateSubnet", "ec2:DeleteSubnet", "ec2:ModifySubnetAttribute",
        "ec2:CreateRouteTable", "ec2:DeleteRouteTable", "ec2:AssociateRouteTable", "ec2:DisassociateRouteTable",
        "ec2:CreateRoute", "ec2:DeleteRoute",
        "ec2:CreateInternetGateway", "ec2:DeleteInternetGateway", "ec2:AttachInternetGateway", "ec2:DetachInternetGateway",
        "ec2:CreateSecurityGroup", "ec2:DeleteSecurityGroup",
        "ec2:AuthorizeSecurityGroupIngress", "ec2:AuthorizeSecurityGroupEgress",
        "ec2:RevokeSecurityGroupIngress", "ec2:RevokeSecurityGroupEgress",
        "ec2:ModifySecurityGroupRules", "ec2:UpdateSecurityGroupRuleDescriptionsIngress", "ec2:UpdateSecurityGroupRuleDescriptionsEgress",
        "ec2:CreateVpcEndpoint", "ec2:DeleteVpcEndpoints", "ec2:ModifyVpcEndpoint",
        "ec2:CreateFlowLogs", "ec2:DeleteFlowLogs",
        "ec2:CreateTags", "ec2:DeleteTags", "ec2:Describe*",
        "ecs:CreateCluster", "ecs:DeleteCluster", "ecs:UpdateCluster", "ecs:PutClusterCapacityProviders",
        "ecs:RegisterTaskDefinition", "ecs:DeregisterTaskDefinition",
        "ecs:CreateService", "ecs:UpdateService", "ecs:DeleteService",
        "ecs:TagResource", "ecs:UntagResource", "ecs:Describe*", "ecs:List*",
        "elasticloadbalancing:*",
        "wafv2:CreateWebACL", "wafv2:UpdateWebACL", "wafv2:DeleteWebACL", "wafv2:AssociateWebACL",
        "wafv2:DisassociateWebACL", "wafv2:TagResource", "wafv2:UntagResource", "wafv2:Get*", "wafv2:List*",
        "servicediscovery:*",
        "route53:CreateHostedZone", "route53:DeleteHostedZone", "route53:GetHostedZone",
        "route53:ChangeResourceRecordSets", "route53:ListResourceRecordSets", "route53:GetChange",
        "route53:ChangeTagsForResource", "route53:ListTagsForResource",
        "rds:CreateDBInstance", "rds:ModifyDBInstance", "rds:DeleteDBInstance", "rds:RebootDBInstance",
        "rds:CreateDBSubnetGroup", "rds:ModifyDBSubnetGroup", "rds:DeleteDBSubnetGroup",
        "rds:CreateDBParameterGroup", "rds:ModifyDBParameterGroup", "rds:DeleteDBParameterGroup",
        "rds:AddTagsToResource", "rds:RemoveTagsFromResource", "rds:Describe*", "rds:ListTagsForResource",
        "logs:CreateLogGroup", "logs:DeleteLogGroup", "logs:PutRetentionPolicy", "logs:AssociateKmsKey",
        "logs:TagResource", "logs:UntagResource", "logs:Describe*", "logs:ListTagsForResource",
        "cloudwatch:PutMetricAlarm", "cloudwatch:DeleteAlarms", "cloudwatch:TagResource", "cloudwatch:Describe*", "cloudwatch:ListTagsForResource",
        "sns:CreateTopic", "sns:DeleteTopic", "sns:SetTopicAttributes", "sns:GetTopicAttributes", "sns:TagResource", "sns:ListTagsForResource",
        "secretsmanager:CreateSecret", "secretsmanager:DeleteSecret", "secretsmanager:UpdateSecret",
        "secretsmanager:TagResource", "secretsmanager:DescribeSecret", "secretsmanager:GetResourcePolicy",
        "ssm:PutParameter", "ssm:DeleteParameter", "ssm:AddTagsToResource", "ssm:GetParameter", "ssm:GetParameters", "ssm:DescribeParameters", "ssm:ListTagsForResource",
        "ecr:CreateRepository", "ecr:DeleteRepository", "ecr:PutLifecyclePolicy", "ecr:PutImageScanningConfiguration",
        "ecr:TagResource", "ecr:Describe*", "ecr:GetLifecyclePolicy", "ecr:ListTagsForResource",
        "kms:CreateKey", "kms:CreateAlias", "kms:DeleteAlias", "kms:UpdateAlias", "kms:PutKeyPolicy",
        "kms:EnableKeyRotation", "kms:TagResource", "kms:ScheduleKeyDeletion", "kms:DescribeKey",
        "kms:GetKeyPolicy", "kms:GetKeyRotationStatus", "kms:ListAliases", "kms:ListResourceTags", "kms:CreateGrant",
        "cognito-idp:*",
        "scheduler:CreateSchedule", "scheduler:UpdateSchedule", "scheduler:DeleteSchedule", "scheduler:GetSchedule",
        "s3:CreateBucket", "s3:DeleteBucket", "s3:PutBucketVersioning", "s3:PutEncryptionConfiguration",
        "s3:PutBucketPublicAccessBlock", "s3:PutBucketOwnershipControls", "s3:PutBucketPolicy", "s3:PutBucketTagging",
        "s3:PutBucketObjectLockConfiguration", "s3:PutLifecycleConfiguration",
        "s3:GetBucket*", "s3:GetEncryptionConfiguration", "s3:GetLifecycleConfiguration", "s3:ListBucket"
      ],
      "Resource": "*",
      "Condition": {"StringEquals": {"aws:RequestedRegion": "${region}"}}
    },
    {
      "Sid": "ActivationTableOnly",
      "Effect": "Allow",
      "Action": [
        "dynamodb:CreateTable", "dynamodb:UpdateTable", "dynamodb:DescribeTable",
        "dynamodb:UpdateContinuousBackups", "dynamodb:DescribeContinuousBackups", "dynamodb:DescribeTimeToLive",
        "dynamodb:TagResource", "dynamodb:UntagResource", "dynamodb:ListTagsOfResource", "dynamodb:GetResourcePolicy"
      ],
      "Resource": ["arn:aws:dynamodb:${region}:${account_id}:table/panasa-${environment}-*"]
    },
    {
      "Sid": "PanasaEventRulesOnly",
      "Effect": "Allow",
      "Action": [
        "events:PutRule", "events:PutTargets", "events:DeleteRule", "events:RemoveTargets",
        "events:DescribeRule", "events:ListTargetsByRule", "events:TagResource", "events:UntagResource", "events:ListTagsForResource"
      ],
      "Resource": [
        "arn:aws:events:${region}:${account_id}:rule/panasa-${environment}-*",
        "arn:aws:events:us-east-1:${account_id}:rule/panasa-${environment}-*"
      ]
    },
    {
      "Sid": "MetricFiltersOnPanasaLogGroupsOnly",
      "Effect": "Allow",
      "Action": ["logs:PutMetricFilter", "logs:DeleteMetricFilter"],
      "Resource": ["arn:aws:logs:${region}:${account_id}:log-group:/panasa/${environment}/*"]
    },
    {
      "Sid": "PanasaRepositoryPoliciesOnly",
      "Effect": "Allow",
      "Action": ["ecr:SetRepositoryPolicy", "ecr:GetRepositoryPolicy"],
      "Resource": ["arn:aws:ecr:${region}:${account_id}:repository/panasa/${environment}/*"]
    },
    {
      "Sid": "StateAccess",
      "Effect": "Allow",
      "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"],
      "Resource": ["${state_bucket_arn}/${state_key_prefix}*"]
    },
    {
      "Sid": "StateKey",
      "Effect": "Allow",
      "Action": ["kms:Decrypt", "kms:Encrypt", "kms:GenerateDataKey"],
      "Resource": ["${state_kms_key_arn}"]
    },
    {
      "Sid": "ServiceRolesOnlyWithBoundary",
      "Effect": "Allow",
      "Action": ["iam:CreateRole", "iam:PutRolePolicy", "iam:PutRolePermissionsBoundary"],
      "Resource": "arn:aws:iam::${account_id}:role/panasa-${environment}-*",
      "Condition": {"StringEquals": {"iam:PermissionsBoundary": "${boundary_arn}"}}
    },
    {
      "Sid": "ManageServiceRoles",
      "Effect": "Allow",
      "Action": [
        "iam:GetRole", "iam:GetRolePolicy", "iam:ListRolePolicies", "iam:ListAttachedRolePolicies",
        "iam:ListRoleTags", "iam:TagRole", "iam:UntagRole", "iam:DeleteRolePolicy", "iam:DeleteRole",
        "iam:UpdateAssumeRolePolicy", "iam:UpdateRole", "iam:ListInstanceProfilesForRole"
      ],
      "Resource": "arn:aws:iam::${account_id}:role/panasa-${environment}-*"
    },
    {
      "Sid": "PassServiceRolesToApprovedServicesOnly",
      "Effect": "Allow",
      "Action": "iam:PassRole",
      "Resource": "arn:aws:iam::${account_id}:role/panasa-${environment}-*",
      "Condition": {"StringEquals": {"iam:PassedToService": ["ecs-tasks.amazonaws.com", "vpc-flow-logs.amazonaws.com", "scheduler.amazonaws.com", "monitoring.rds.amazonaws.com"]}}
    },
    {
      "Sid": "ReadPolicies",
      "Effect": "Allow",
      "Action": ["iam:GetPolicy", "iam:GetPolicyVersion", "iam:GetOpenIDConnectProvider"],
      "Resource": "*"
    },
    {
      "Sid": "NeverTouchPipelineIdentities",
      "Effect": "Deny",
      "Action": "iam:*",
      "Resource": [
        "${plan_role_arn}",
        "${apply_role_arn}",
        "${boundary_arn}",
        "arn:aws:iam::${account_id}:role/panasa-${environment}-cicd-*",
        "arn:aws:iam::${account_id}:oidc-provider/*"
      ]
    },
    {
      "Sid": "NeverRemoveBoundaries",
      "Effect": "Deny",
      "Action": ["iam:DeleteRolePermissionsBoundary", "iam:AttachRolePolicy", "iam:CreatePolicy", "iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion"],
      "Resource": "*"
    },
    {
      "Sid": "NoUsersKeysOrFederation",
      "Effect": "Deny",
      "Action": [
        "iam:CreateUser", "iam:CreateAccessKey", "iam:CreateLoginProfile", "iam:AttachUserPolicy",
        "iam:PutUserPolicy", "iam:AddUserToGroup", "iam:CreateOpenIDConnectProvider",
        "iam:DeleteOpenIDConnectProvider", "iam:UpdateOpenIDConnectProviderThumbprint",
        "iam:AddClientIDToOpenIDConnectProvider", "iam:CreateSAMLProvider"
      ],
      "Resource": "*"
    },
    {
      "Sid": "NoOrgAccountOrAuditTampering",
      "Effect": "Deny",
      "Action": [
        "organizations:*", "account:*",
        "cloudtrail:StopLogging", "cloudtrail:DeleteTrail", "cloudtrail:UpdateTrail", "cloudtrail:PutEventSelectors",
        "guardduty:DeleteDetector", "guardduty:DisassociateFromMasterAccount", "guardduty:UpdateDetector",
        "config:DeleteConfigurationRecorder", "config:StopConfigurationRecorder", "config:DeleteDeliveryChannel"
      ],
      "Resource": "*"
    },
    {
      "Sid": "NeverWeakenRetention",
      "Effect": "Deny",
      "Action": ["s3:BypassGovernanceRetention", "s3:PutObjectRetention", "s3:PutObjectLegalHold", "s3:DeleteObjectVersion"],
      "Resource": "*"
    },
    {
      "Sid": "BucketRetentionConfigOnlyForTheSignatureMirror",
      "Effect": "Deny",
      "Action": ["s3:PutBucketObjectLockConfiguration", "s3:PutLifecycleConfiguration"],
      "NotResource": ["${mirror_bucket_arn}"]
    },
    {
      "Sid": "NoCrossAccountOrRoleChaining",
      "Effect": "Deny",
      "Action": ["sts:AssumeRole", "sts:AssumeRoleWithWebIdentity"],
      "Resource": "*"
    },
    {
      "Sid": "TrustResourcePoliciesOnlyBySecurityBootstrap",
      "Effect": "Deny",
      "Action": [
        "dynamodb:PutResourcePolicy", "dynamodb:DeleteResourcePolicy",
        "secretsmanager:PutResourcePolicy", "secretsmanager:DeleteResourcePolicy"
      ],
      "Resource": [
        "arn:aws:dynamodb:*:${account_id}:table/panasa-${environment}-activations",
        "arn:aws:dynamodb:*:${account_id}:table/panasa-${environment}-activations/*",
        "arn:aws:secretsmanager:*:${account_id}:secret:panasa/${environment}/tenants/*"
      ]
    },
    {
      "Sid": "TrustKeyPoliciesOnlyBySecurityBootstrap",
      "Effect": "Deny",
      "Action": [
        "kms:PutKeyPolicy", "kms:TagResource", "kms:UntagResource", "kms:CreateGrant",
        "kms:ScheduleKeyDeletion", "kms:DisableKey"
      ],
      "Resource": "*",
      "Condition": {"StringEquals": {"aws:ResourceTag/panasa:purpose": ["activation-records", "revocation-ledger"]}}
    },
    {
      "Sid": "TerraformNeverHandlesSecretValues",
      "Effect": "Deny",
      "Action": ["secretsmanager:GetSecretValue", "secretsmanager:PutSecretValue", "kms:Sign", "kms:Decrypt"],
      "NotResource": ["${state_kms_key_arn}"]
    }
  ]
}
